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
	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/scanner"
)

const hardStopJSON = `{"error":{"message":"[KFUSE HARD STOP] Session budget limit exceeded"}}`

// Config configures the loopback proxy.
type Config struct {
	AnthropicTarget string
	OpenAITarget    string
	Tracker         *budget.Tracker
	Scanner         *scanner.Scanner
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
	proxies   map[budget.Provider]*httputil.ReverseProxy
	transport http.RoundTripper
	stderr    io.Writer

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
	if cfg.AnthropicTarget == "" {
		cfg.AnthropicTarget = config.DefaultAnthropic
	}
	if cfg.OpenAITarget == "" {
		cfg.OpenAITarget = config.DefaultOpenAI
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}

	router, err := NewRouter(cfg.AnthropicTarget, cfg.OpenAITarget)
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
		proxies:   make(map[budget.Provider]*httputil.ReverseProxy),
		transport: transport,
		stderr:    cfg.Stderr,
	}
	for _, route := range router.Routes() {
		route := route
		s.proxies[route.Provider] = s.newReverseProxy(route)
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
			if resp.Body == nil || !isEventStream(resp.Header.Get("Content-Type")) {
				return nil
			}
			if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
				return fmt.Errorf("compressed SSE response (%s) cannot be inspected safely", enc)
			}
			resp.Body = &trackedSSEBody{
				body:    resp.Body,
				parser:  budget.NewStreamParser(route.Provider, s.tracker),
				tracker: s.tracker,
				server:  s,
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
			"unknown kfuse route; expected /anthropic or /openai", nil)
		return
	}

	s.incRequest()
	if !s.tracker.AllowRequest() {
		s.rejectBudget(w)
		return
	}

	if !s.filterRequest(w, r) {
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

	proxy := s.proxies[route.Provider]
	if proxy == nil {
		writeError(w, http.StatusBadGateway, "kfuse_upstream_error", "no upstream configured", nil)
		return
	}
	proxy.ServeHTTP(w, r)
}

func (s *Server) filterRequest(w http.ResponseWriter, r *http.Request) bool {
	var findings []scanner.Finding
	if r.URL.RawQuery != "" {
		queryResult := s.scanner.ScanText("?" + r.URL.Query().Encode())
		findings = append(findings, queryResult.Findings...)
		if queryResult.Modified {
			redactedQuery := strings.TrimPrefix(string(queryResult.Body), "?")
			values, err := url.ParseQuery(redactedQuery)
			if err != nil {
				s.incScannerError()
				writeError(w, http.StatusInternalServerError, "kfuse_scanner_error",
					"could not rewrite inspected request; refusing to forward it", nil)
				return false
			}
			r.URL.RawQuery = values.Encode()
		}
	}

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
		s.recordSecrets(findings, s.scanner.Mode() == scanner.ModeBlock)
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
	r.Body = io.NopCloser(bytes.NewReader(bodyToForward))
	r.ContentLength = int64(len(bodyToForward))
	r.Header.Set("Content-Length", strconv.Itoa(len(bodyToForward)))
	r.Header.Del("Transfer-Encoding")
	r.TransferEncoding = nil
	return true
}

func (s *Server) recordSecrets(findings []scanner.Finding, blocked bool) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	s.stats.SecretRequests++
	s.stats.SecretsCaught += int64(countFindings(findings))
	if blocked {
		s.stats.BlockedRequests++
	} else {
		s.stats.RedactedRequests++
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

func (s *Server) reportTrip() {
	s.tripMu.Lock()
	defer s.tripMu.Unlock()
	if s.tripReported {
		return
	}
	s.tripReported = true
	snapshot := s.tracker.Snapshot()
	fmt.Fprintf(s.stderr,
		"\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"+
			"[KFUSE] SESSION BUDGET EXHAUSTED - HARD STOP\n"+
			"  spent:  $%.6f / $%.2f\n"+
			"  action: active stream terminated; future requests receive HTTP 429\n"+
			"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n",
		snapshot.SpentUSD, snapshot.LimitUSD)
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
	contentType := r.Header.Get("Content-Type")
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
