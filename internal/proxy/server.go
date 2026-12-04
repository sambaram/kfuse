// Package proxy implements the loopback reverse proxy used by kfuse.
package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/scanner"
)

const hardStopJSON = `{"error":{"message":"[KFUSE HARD STOP] Session budget limit exceeded"}}`

// Recorder receives sanitized proxy events for persistence and audit. The CLI
// session implements it; a nil recorder disables persistence.
type Recorder interface {
	RecordSecrets(provider string, findings []scanner.Finding, blocked bool)
	RecordBudgetTrip(snapshot budget.Snapshot)
}

// Config configures the loopback proxy.
type Config struct {
	AnthropicTarget  string
	OpenAITarget     string
	GeminiTarget     string
	OpenRouterTarget string
	// CustomUpstreams maps route names to http(s) origins.
	CustomUpstreams map[string]string
	Tracker         *budget.Tracker
	Scanner         *scanner.Scanner
	Recorder        Recorder
	Stderr          io.Writer
}

// Stats is a sanitized snapshot of session counters.
type Stats struct {
	Requests         int64
	BudgetRejected   int64
	SecretRequests   int64
	SecretsCaught    int64
	RedactedRequests int64
	BlockedRequests  int64
	ScannerErrors    int64
}

// Server is a loopback HTTP reverse proxy with secret scanning and a live
// budget circuit breaker.
type Server struct {
	tracker   *budget.Tracker
	scanner   *scanner.Scanner
	router    *Router
	proxies   map[string]*httputil.ReverseProxy
	transport http.RoundTripper
	stderr    io.Writer
	recorder  Recorder

	statsMu sync.Mutex
	stats   Stats

	tripMu       sync.Mutex
	tripReported bool
}

// New builds the proxy. Both upstream targets default to the official APIs.
func New(cfg Config) (*Server, error) {
	if cfg.Tracker == nil {
		return nil, fmt.Errorf("proxy requires a budget tracker")
	}
	if cfg.Scanner == nil {
		return nil, fmt.Errorf("proxy requires a secret scanner")
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}

	router, err := NewRouterWithConfig(RouterConfig{
		AnthropicTarget:  cfg.AnthropicTarget,
		OpenAITarget:     cfg.OpenAITarget,
		GeminiTarget:     cfg.GeminiTarget,
		OpenRouterTarget: cfg.OpenRouterTarget,
		CustomUpstreams:  cfg.CustomUpstreams,
	})
	if err != nil {
		return nil, err
	}

	transport := http.DefaultTransport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}

	s := &Server{
		tracker:   cfg.Tracker,
		scanner:   cfg.Scanner,
		router:    router,
		proxies:   make(map[string]*httputil.ReverseProxy),
		transport: transport,
		stderr:    cfg.Stderr,
		recorder:  cfg.Recorder,
	}
	for _, route := range router.Routes() {
		route := route
		s.proxies[route.Name] = s.newReverseProxy(route)
	}
	return s, nil
}

func (s *Server) newReverseProxy(route Route) *httputil.ReverseProxy {
	target := route.Target
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.Host = target.Host
			// Force an inspectable, uncompressed SSE byte stream.
			pr.Out.Header.Set("Accept-Encoding", "identity")
		},
		FlushInterval: -1,
		Transport:     s.transport,
		ErrorLog:      log.New(s.stderr, "[kfuse proxy] ", 0),
		ModifyResponse: func(resp *http.Response) error {
			if resp.Body == nil {
				return nil
			}
			contentType := resp.Header.Get("Content-Type")
			if isEventStream(contentType) {
				if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
					return fmt.Errorf("compressed SSE response (%s) cannot be inspected safely", enc)
				}
				modelHint := ""
				if resp.Request != nil {
					modelHint = modelHintFromPath(route, resp.Request.URL.Path)
				}
				resp.Body = &trackedSSEBody{
					body:    resp.Body,
					parser:  budget.NewStreamParserWithModel(route.Provider, s.tracker, modelHint),
					tracker: s.tracker,
					server:  s,
				}
				return nil
			}
			if resp.StatusCode == http.StatusOK && isJSONContentType(contentType) {
				return s.trackJSONResponse(route, resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			fmt.Fprintf(s.stderr, "[KFUSE] upstream request failed: %v\n", err)
			writeError(w, http.StatusBadGateway, "kfuse_upstream_error", "upstream API request failed", nil)
		},
	}
}

// ServeHTTP routes, scans, and forwards one local API request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route, suffix, ok := s.router.Match(r.URL.Path)
	if !ok {
		writeError(w, http.StatusNotFound, "kfuse_route_not_found",
			"unknown kfuse route; expected /anthropic, /openai, /gemini, /openrouter, or /custom/<name>", nil)
		return
	}

	s.incRequest()
	if !s.tracker.AllowRequest() {
		s.rejectBudget(w)
		return
	}

	if !s.filterRequest(w, r, route, suffix) {
		return
	}
	// Scanning happens before forwarding and can overlap a concurrent stream
	// that trips the breaker. Re-check to keep the admission decision honest.
	if !s.tracker.AllowRequest() {
		s.rejectBudget(w)
		return
	}

	r.URL.Path = suffix
	r.URL.RawPath = ""
	r.Header.Set("Accept-Encoding", "identity")

	proxy := s.proxies[route.Name]
	if proxy == nil {
		writeError(w, http.StatusBadGateway, "kfuse_upstream_error", "no upstream configured", nil)
		return
	}
	proxy.ServeHTTP(w, r)
}

func (s *Server) filterRequest(w http.ResponseWriter, r *http.Request, route Route, upstreamPath string) bool {
	queryFindings, ok := s.filterQuery(w, r, route)
	if !ok {
		return false
	}
	findings := queryFindings

	bodyToForward := []byte(nil)
	if shouldScan(r) {
		if enc := strings.TrimSpace(r.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
			writeError(w, http.StatusUnsupportedMediaType, "kfuse_unsupported_encoding",
				"compressed request bodies cannot be inspected safely", nil)
			return false
		}

		originalBody := r.Body
		body, err := io.ReadAll(originalBody)
		_ = originalBody.Close()
		if err != nil {
			writeError(w, http.StatusBadRequest, "kfuse_invalid_request", "could not read request body", nil)
			return false
		}

		result, err := s.scanner.ScanJSON(body)
		if err != nil {
			s.incScannerError()
			writeError(w, http.StatusInternalServerError, "kfuse_scanner_error",
				"could not inspect outbound request; refusing to forward it", nil)
			return false
		}
		findings = append(findings, result.Findings...)
		bodyToForward = body
		if result.Modified {
			bodyToForward = result.Body
		}
	}

	if countFindings(findings) > 0 {
		s.recordSecrets(route.Name, findings, s.scanner.Mode() == scanner.ModeBlock)
		if s.scanner.Mode() == scanner.ModeBlock {
			types := findingTypes(findings)
			writeError(w, http.StatusForbidden, "kfuse_secret_blocked",
				"outbound request blocked: detected "+strings.Join(types, ", ")+
					"; remove the credential or use --mode redact",
				types)
			return false
		}
	}

	if !shouldScan(r) {
		return true
	}

	// Streaming Chat Completions responses only carry a usage chunk when the
	// client asks for it. Inject the option after scanning so the upstream
	// receives the redacted, rewritten body. OpenRouter's Chat Completions
	// endpoint accepts the same option.
	if route.IsChatCompletionsPath(upstreamPath) {
		if rewritten, changed := ensureOpenAIStreamUsage(bodyToForward); changed {
			bodyToForward = rewritten
		}
	}

	r.Body = io.NopCloser(bytes.NewReader(bodyToForward))
	r.ContentLength = int64(len(bodyToForward))
	r.Header.Set("Content-Length", strconv.Itoa(len(bodyToForward)))
	r.Header.Del("Transfer-Encoding")
	r.TransferEncoding = nil
	return true
}

func (s *Server) recordSecrets(provider string, findings []scanner.Finding, blocked bool) {
	s.statsMu.Lock()
	s.stats.SecretRequests++
	s.stats.SecretsCaught += int64(countFindings(findings))
	if blocked {
		s.stats.BlockedRequests++
	} else {
		s.stats.RedactedRequests++
	}
	recorder := s.recorder
	s.statsMu.Unlock()

	if recorder != nil {
		recorder.RecordSecrets(provider, findings, blocked)
	}
}

func (s *Server) rejectBudget(w http.ResponseWriter) {
	s.incBudgetRejected()
	s.reportTrip()
	writeHardStop(w)
}

func (s *Server) incRequest() {
	s.statsMu.Lock()
	s.stats.Requests++
	s.statsMu.Unlock()
}

func (s *Server) incBudgetRejected() {
	s.statsMu.Lock()
	s.stats.BudgetRejected++
	s.statsMu.Unlock()
}

func (s *Server) incScannerError() {
	s.statsMu.Lock()
	s.stats.ScannerErrors++
	s.statsMu.Unlock()
}

// Stats returns a consistent counter snapshot.
func (s *Server) Stats() Stats {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	return s.stats
}

// Routes returns the configured local route table for banners.
func (s *Server) Routes() []Route {
	return s.router.Routes()
}

func (s *Server) reportTrip() {
	s.tripMu.Lock()
	if s.tripReported {
		s.tripMu.Unlock()
		return
	}
	s.tripReported = true
	snapshot := s.tracker.Snapshot()
	recorder := s.recorder
	s.tripMu.Unlock()

	reason := snapshot.TripReason
	if reason == "" {
		reason = "session_budget"
	}
	fmt.Fprintf(s.stderr,
		"\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"+
			"[KFUSE] BUDGET EXHAUSTED - HARD STOP\n"+
			"  reason: %s\n"+
			"  spent:  $%.6f / $%.2f\n",
		reason, snapshot.SpentUSD, snapshot.LimitUSD)
	if snapshot.DailyLimitUSD > 0 {
		fmt.Fprintf(s.stderr, "  daily:  $%.6f / $%.2f\n",
			snapshot.DailySpentUSD, snapshot.DailyLimitUSD)
	}
	fmt.Fprint(s.stderr,
		"  action: future requests receive HTTP 429; active streams are terminated\n"+
			"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n")

	if recorder != nil {
		recorder.RecordBudgetTrip(snapshot)
	}
}

func countFindings(findings []scanner.Finding) int {
	total := 0
	for _, finding := range findings {
		total += finding.Count
	}
	return total
}

func findingTypes(findings []scanner.Finding) []string {
	types := make([]string, 0, len(findings))
	for _, finding := range findings {
		types = append(types, finding.Type)
	}
	return types
}

func shouldScan(r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return false
	}
	return isJSONContentType(r.Header.Get("Content-Type"))
}

func isJSONContentType(contentType string) bool {
	if i := strings.IndexByte(contentType, ';'); i >= 0 {
		contentType = contentType[:i]
	}
	contentType = strings.ToLower(strings.TrimSpace(contentType))
	return contentType == "application/json" || strings.HasSuffix(contentType, "+json")
}

func isEventStream(contentType string) bool {
	if i := strings.IndexByte(contentType, ';'); i >= 0 {
		contentType = contentType[:i]
	}
	return strings.EqualFold(strings.TrimSpace(contentType), "text/event-stream")
}

// modelHintFromPath extracts a Gemini-style /models/<id> path segment so usage
// can be priced before the response body names the model.
func modelHintFromPath(route Route, path string) string {
	if route.Provider != budget.ProviderGemini && route.Provider != budget.ProviderCustom {
		return ""
	}
	const marker = "/models/"
	index := strings.Index(path, marker)
	if index < 0 {
		return ""
	}
	model := path[index+len(marker):]
	if end := strings.IndexAny(model, ":?/"); end >= 0 {
		model = model[:end]
	}
	return model
}

// filterQuery scans query values and rewrites only when a credential was
// found. Gemini authenticates with ?key=..., which is treated exactly like an
// authentication header: the built-in Gemini route excludes it from scanning
// and restores it untouched.
func (s *Server) filterQuery(w http.ResponseWriter, r *http.Request, route Route) ([]scanner.Finding, bool) {
	if r.URL.RawQuery == "" {
		return nil, true
	}
	values := r.URL.Query()
	var authKeys []string
	if route.Provider == budget.ProviderGemini {
		authKeys = values["key"]
		values.Del("key")
	}
	query := values.Encode()
	if query == "" {
		return nil, true
	}
	result := s.scanner.ScanText("?" + query)
	if !result.Modified {
		return result.Findings, true
	}
	redacted, err := url.ParseQuery(strings.TrimPrefix(string(result.Body), "?"))
	if err != nil {
		s.incScannerError()
		writeError(w, http.StatusInternalServerError, "kfuse_scanner_error",
			"could not rewrite inspected request; refusing to forward it", nil)
		return nil, false
	}
	for _, key := range authKeys {
		redacted.Add("key", key)
	}
	r.URL.RawQuery = redacted.Encode()
	return result.Findings, true
}

// ensureOpenAIStreamUsage adds stream_options.include_usage=true to a
// streaming Chat Completions request so the upstream emits a final usage
// chunk. Existing stream_options fields are preserved. Bodies that are not
// streaming JSON objects, or that already enable include_usage, are returned
// unchanged.
func ensureOpenAIStreamUsage(body []byte) ([]byte, bool) {
	var payload map[string]json.RawMessage
	if len(body) == 0 || json.Unmarshal(body, &payload) != nil || payload == nil {
		return body, false
	}

	var stream bool
	rawStream, ok := payload["stream"]
	if !ok || json.Unmarshal(rawStream, &stream) != nil || !stream {
		return body, false
	}

	options := map[string]json.RawMessage{}
	if raw, ok := payload["stream_options"]; ok {
		if err := json.Unmarshal(raw, &options); err != nil || options == nil {
			options = map[string]json.RawMessage{}
		}
	}
	if raw, ok := options["include_usage"]; ok {
		var enabled bool
		if json.Unmarshal(raw, &enabled) == nil && enabled {
			return body, false
		}
	}

	options["include_usage"] = json.RawMessage("true")
	encodedOptions, err := json.Marshal(options)
	if err != nil {
		return body, false
	}
	payload["stream_options"] = encodedOptions
	rewritten, err := json.Marshal(payload)
	if err != nil {
		return body, false
	}
	return rewritten, true
}

// maxInspectableJSONBytes bounds the non-streaming JSON response buffered for
// usage accounting. Larger responses are forwarded without being charged.
const maxInspectableJSONBytes = 32 << 20

// trackJSONResponse buffers a complete, non-streaming JSON response so its
// top-level usage object can be priced. The response body, status, and headers
// are forwarded unchanged; encoded or oversized responses skip accounting.
func (s *Server) trackJSONResponse(route Route, resp *http.Response) error {
	if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		// Decompressing would change the bytes the client expects, so leave the
		// encoded response untouched instead of inspecting it.
		return nil
	}

	original := resp.Body
	body, err := io.ReadAll(io.LimitReader(original, maxInspectableJSONBytes+1))
	if err != nil {
		_ = original.Close()
		return fmt.Errorf("reading JSON response for usage accounting: %w", err)
	}
	if int64(len(body)) > maxInspectableJSONBytes {
		resp.Body = &replacedBody{
			Reader: io.MultiReader(bytes.NewReader(body), original),
			closer: original,
		}
		return nil
	}

	resp.Body = &replacedBody{Reader: bytes.NewReader(body), closer: original}
	modelHint := ""
	if resp.Request != nil {
		modelHint = modelHintFromPath(route, resp.Request.URL.Path)
	}
	if s.tracker.ChargeJSONResponseWithModel(route.Provider, modelHint, body) {
		s.reportTrip()
	}
	return nil
}

// replacedBody serves replacement bytes while retaining the original upstream
// body, so ReverseProxy's Close still releases the connection.
type replacedBody struct {
	io.Reader
	closer io.Closer
}

func (b *replacedBody) Close() error {
	return b.closer.Close()
}

type trackedSSEBody struct {
	body    io.ReadCloser
	parser  *budget.StreamParser
	tracker *budget.Tracker
	server  *Server
	done    bool
}

func (b *trackedSSEBody) Read(p []byte) (int, error) {
	if b.done {
		return 0, budget.ErrBudgetExceeded
	}
	// Terminate other in-flight streams as soon as any stream trips the global
	// breaker, not only when the next usage event arrives on this stream.
	if b.tracker.Tripped() {
		b.done = true
		b.server.reportTrip()
		return 0, budget.ErrBudgetExceeded
	}

	n, err := b.body.Read(p)
	if n > 0 {
		if b.parser.Feed(p[:n]) {
			b.done = true
			b.server.reportTrip()
			// Drop this chunk rather than forwarding bytes observed after the
			// breaker crossed its limit.
			return 0, budget.ErrBudgetExceeded
		}
	}
	return n, err
}

func (b *trackedSSEBody) Close() error {
	return b.body.Close()
}

type errorPayload struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Type    string   `json:"type"`
	Message string   `json:"message"`
	Types   []string `json:"types,omitempty"`
}

func writeError(w http.ResponseWriter, status int, kind, message string, types []string) {
	writeJSON(w, status, errorPayload{Error: errorDetail{
		Type:    kind,
		Message: message,
		Types:   types,
	}})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeHardStop(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, hardStopJSON)
}
