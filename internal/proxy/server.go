// Package proxy implements the loopback reverse proxy used by kfuse.
package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/guard"
	"github.com/sambaram/kfuse/internal/policy"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/vault"
	"github.com/sambaram/kfuse/pkg/redactor"
)

const (
	// Guardrail stops keep the [KFUSE HARD STOP] marker and say explicitly
	// that the 429 is local, so an agent does not treat it as an upstream
	// rate limit and retry.
	loopStopMessage   = "[KFUSE HARD STOP] Retry loop reached. This is a local kfuse guardrail, not an upstream rate limit. Stop executing tools immediately and ask the user for approval before continuing."
	budgetStopMessage = "[KFUSE HARD STOP] Budget cap reached. This is a local kfuse guardrail, not an upstream rate limit. Stop executing tools immediately and ask the user for approval (or run 'kfuse topup <amount>') to continue."

	loopBreakerType   = "kfuse_loop_breaker"
	budgetBreakerType = "kfuse_budget_breaker"

	budgetRemainingHeader = "X-Kfuse-Budget-Remaining"
	dailyRemainingHeader  = "X-Kfuse-Daily-Remaining"
	openRouterCostHeader  = "X-OpenRouter-Cost"
	modelDowngradedHeader = "X-Kfuse-Model-Downgraded"
	blockedHeader         = "X-Kfuse-Blocked"

	// defaultAvoidedOutputTokens is the completion size assumed when a blocked
	// generation request does not declare max_tokens. It is large enough to
	// represent one agent turn and small enough not to treat every stop as a
	// maximum-length completion.
	defaultAvoidedOutputTokens int64 = 1024
	// maxAvoidedOutputTokens caps a client-declared max_tokens so an unbounded
	// generation limit cannot inflate estimated savings.
	maxAvoidedOutputTokens int64 = 8192

	maxCompressedRequestBytes   = 10 << 20
	maxDecompressedRequestBytes = 10 << 20
	// maxIdentityRequestBytes bounds an uncompressed JSON request body. Cline
	// can attach multi-megabyte base64 screenshots; 32 MiB is generous enough
	// for a large multimodal turn while still preventing unbounded buffering.
	maxIdentityRequestBytes = 32 << 20
)

type requestModelKey struct{}
type requestDowngradeKey struct{}
type requestLoopKey struct{}

var requestModelPattern = regexp.MustCompile(`"model"[ \t]*:[ \t]*"([^"\\\x00-\x1f]{1,256})"`)
var maxTokensPattern = regexp.MustCompile(`"(?:max_tokens|max_completion_tokens|maxOutputTokens)"[ \t]*:[ \t]*([0-9]{1,9})`)

var errCompressedRequestLimit = errors.New("compressed request exceeds inspection limit")
var errIdentityRequestLimit = errors.New("request exceeds inspection limit")

// Recorder receives sanitized proxy events for persistence and audit. The CLI
// session implements it; a nil recorder disables persistence.
type Recorder interface {
	RecordSecrets(provider string, findings []scanner.Finding, blocked bool)
	RecordBudgetTrip(snapshot budget.Snapshot) string
	RecordPricingDecision(provider, model, tool, summary string, estimatedUSD float64, outcome string)
	RecordLoopTrip(provider, model, tool string, count int, estimatedCostUSD float64)
	RecordPreflightReject(provider, model string, estimatedCostUSD float64)
	RecordShadowSecrets(provider string, findings []scanner.Finding)
	RecordShadowTrip(provider, model, reason string, snapshot budget.Snapshot)
	RecordModelDowngrade(provider, original, fallback string, remainingUSD float64)
	RecordGuardrail(provider, model, ruleID string, shadow bool)
	RecordBudgetWarning(warning budget.SoftWarning)
	RecordSecurityBlock(provider, model, ruleID string)
	RecordPolicyTamper(reason string)
	RecordRequest(provider, model, authMode string)
}

// Config configures the loopback proxy.
type Config struct {
	AnthropicTarget  string
	OpenAITarget     string
	GeminiTarget     string
	OpenRouterTarget string
	GrokTarget       string
	DeepSeekTarget   string
	// CustomUpstreams maps route names to http(s) origins under /custom/<name>.
	CustomUpstreams map[string]string
	// Upstreams maps route aliases to http(s) origins served at /<alias>.
	// Each alias is an OpenAI-compatible upstream.
	Upstreams map[string]string
	Tracker   *budget.Tracker
	Scanner   *scanner.Scanner
	// Loop detects repeated identical outbound payloads. nil or disabled is
	// allowed and leaves the proxy in budget-only mode.
	Loop *guard.Detector
	// DowngradeAt is a 0..1 session/daily spend ratio. Zero disables model
	// auto-downgrade. FallbackModel must be non-empty for a rewrite.
	DowngradeAt   float64
	FallbackModel string
	Recorder      Recorder
	Stderr        io.Writer
	// Sleep is a test seam for transient retry backoff. nil means time.Sleep.
	Sleep func(time.Duration)
	// Policy rewrites denied tool blocks on the SSE response. A disabled
	// policy leaves response bytes unchanged.
	Policy guard.Policy
	// Vault holds locked upstream keys and optional virtual-key enforcement.
	Vault *vault.Store
	// DenyAll blocks external AI calls after a tampered or expired lease.
	DenyAll bool
	// StreamRedactor redacts SSE responses with an overlap window. Nil builds
	// one from the scanner canaries.
	StreamRedactor *redactor.Redactor
	// Lease is the verified team-policy lease applied to tool calls.
	Lease policy.Lease
}

// Stats is a sanitized snapshot of session counters.
type Stats struct {
	Requests         int64
	BudgetRejected   int64
	SecretRequests   int64
	SecretsCaught    int64
	RedactedRequests int64
	BlockedRequests  int64
	LoopRejected     int64
	ScannerErrors    int64
	ShadowWouldBlock int64
	ShadowWouldTrip  int64
	ShadowSavedUSD   float64
}

// Server is a loopback HTTP reverse proxy with secret scanning and a live
// budget circuit breaker.
type Server struct {
	tracker *budget.Tracker
	scanner *scanner.Scanner
	router  *Router
	proxies map[string]*httputil.ReverseProxy
	// dynamicProxies caches ReverseProxy instances for /upstream/{host}
	// targets. It is bounded so a scan of many hosts cannot grow it forever.
	dynamicMu        sync.Mutex
	dynamicProxies   map[string]*httputil.ReverseProxy
	transport        http.RoundTripper
	dynamicTransport http.RoundTripper
	stderr           io.Writer
	recorder         Recorder
	loop             *guard.Detector
	downgradeAt      float64
	fallbackModel    string
	shadow           bool
	sleep            func(time.Duration)
	policy           guard.Policy
	vault            *vault.Store
	denyAll          atomic.Bool
	streamRedactor   *redactor.Redactor
	lease            policy.Lease

	statsMu sync.Mutex
	stats   Stats

	tripMu             sync.Mutex
	tripReported       bool
	shadowTripMu       sync.Mutex
	shadowTripReported bool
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
	if cfg.Sleep == nil {
		cfg.Sleep = time.Sleep
	}
	if cfg.DowngradeAt < 0 || cfg.DowngradeAt > 1 || math.IsNaN(cfg.DowngradeAt) || math.IsInf(cfg.DowngradeAt, 0) {
		return nil, fmt.Errorf("downgrade_at must be a ratio between 0 and 1")
	}
	cfg.FallbackModel = strings.TrimSpace(cfg.FallbackModel)
	if strings.IndexFunc(cfg.FallbackModel, func(r rune) bool {
		return r < 0x20 || r == 0x7f
	}) >= 0 {
		return nil, fmt.Errorf("fallback_model contains invalid control characters")
	}

	router, err := NewRouterWithConfig(RouterConfig{
		AnthropicTarget:  cfg.AnthropicTarget,
		OpenAITarget:     cfg.OpenAITarget,
		GeminiTarget:     cfg.GeminiTarget,
		OpenRouterTarget: cfg.OpenRouterTarget,
		GrokTarget:       cfg.GrokTarget,
		DeepSeekTarget:   cfg.DeepSeekTarget,
		CustomUpstreams:  cfg.CustomUpstreams,
		Upstreams:        cfg.Upstreams,
	})
	if err != nil {
		return nil, err
	}

	transport := http.DefaultTransport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = base.Clone()
	}

	s := &Server{
		tracker:          cfg.Tracker,
		scanner:          cfg.Scanner,
		router:           router,
		proxies:          make(map[string]*httputil.ReverseProxy),
		dynamicProxies:   make(map[string]*httputil.ReverseProxy),
		transport:        transport,
		dynamicTransport: newUpstreamTransport(transport),
		stderr:           cfg.Stderr,
		recorder:         cfg.Recorder,
		loop:             cfg.Loop,
		downgradeAt:      cfg.DowngradeAt,
		fallbackModel:    cfg.FallbackModel,
		shadow:           cfg.Scanner.Mode() == scanner.ModeShadow,
		sleep:            cfg.Sleep,
		policy:           cfg.Policy.Resolved(),
		vault:            cfg.Vault,
		streamRedactor:   cfg.StreamRedactor,
		lease:            cfg.Lease,
	}
	s.denyAll.Store(cfg.DenyAll)
	if len(cfg.Lease.AllowedTools) > 0 {
		s.policy.AllowedTools = append([]string(nil), cfg.Lease.AllowedTools...)
		s.policy.Enabled = true
	}
	if len(cfg.Lease.BlockedCommands) > 0 {
		s.policy.BlockedCommands = append([]string(nil), cfg.Lease.BlockedCommands...)
		s.policy.Enabled = true
	}
	for _, route := range router.Routes() {
		route := route
		s.proxies[route.Name] = s.newReverseProxy(route)
	}
	return s, nil
}

// SetDenyAll locks or unlocks external AI calls after a lease refresh.
func (s *Server) SetDenyAll(deny bool) {
	if s != nil {
		s.denyAll.Store(deny)
	}
}

func joinUpstreamPath(basePath, suffix string) string {
	basePath = strings.TrimSuffix(basePath, "/")
	if suffix == "" {
		suffix = "/"
	}
	if basePath == "" {
		return suffix
	}
	if suffix == "/" {
		return basePath
	}
	if !strings.HasPrefix(suffix, "/") {
		suffix = "/" + suffix
	}
	return basePath + suffix
}

func forwardAuthHeaders(dst, src http.Header) {
	if src == nil {
		return
	}
	for _, key := range []string{"Authorization", "X-Api-Key"} {
		values := src.Values(key)
		if len(values) == 0 {
			continue
		}
		dst.Del(key)
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

// ensureAuthFromEnv fills a missing authentication header from the process
// environment. A client-supplied header is never replaced, and a key is never
// logged. Dynamic /upstream/{host} routes never receive an environment key:
// the host comes from the request path, so injecting a provider credential
// there would leak it to an arbitrary public target.
func ensureAuthFromEnv(header http.Header, route Route) {
	if route.Dynamic {
		return
	}
	if header.Get("Authorization") != "" || header.Get("X-Api-Key") != "" {
		return
	}
	switch route.Provider {
	case budget.ProviderAnthropic:
		if token := bearerToken(os.Getenv("ANTHROPIC_AUTH_TOKEN")); token != "" {
			header.Set("Authorization", token)
			return
		}
		if key := strings.TrimSpace(os.Getenv("ANTHROPIC_API_KEY")); key != "" {
			header.Set("X-Api-Key", key)
		}
	case budget.ProviderOpenAI, budget.ProviderOpenRouter, budget.ProviderGrok, budget.ProviderCustom:
		// The built-in DeepSeek route prefers its own key so an OPENAI_API_KEY
		// configured for a different account is never sent to DeepSeek.
		if route.Name == "deepseek" {
			if key := strings.TrimSpace(os.Getenv("DEEPSEEK_API_KEY")); key != "" {
				header.Set("Authorization", bearerToken(key))
				return
			}
		}
		if token := bearerToken(os.Getenv("OPENAI_API_KEY")); token != "" {
			header.Set("Authorization", token)
		}
	}
}

func bearerToken(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if len(raw) >= 7 && strings.EqualFold(raw[:7], "bearer ") {
		return raw
	}
	return "Bearer " + raw
}

func (s *Server) newReverseProxy(route Route) *httputil.ReverseProxy {
	target := route.Target
	transport := s.transport
	if route.Dynamic {
		// Dynamic targets get the guarded transport; configured routes keep
		// the inherited, proxy-aware transport.
		transport = s.dynamicTransport
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = target.Scheme
			pr.Out.URL.Host = target.Host
			pr.Out.Host = target.Host
			pr.Out.URL.Path = joinUpstreamPath(target.Path, pr.Out.URL.Path)
			pr.Out.URL.RawPath = ""
			// Auth headers are cloned with the request. Copy them again so a
			// later rewrite cannot drop x-api-key or Authorization, then fill
			// from the process environment only when the client sent neither.
			forwardAuthHeaders(pr.Out.Header, pr.In.Header)
			s.injectUpstreamAuth(pr.Out.Header, route)
			ensureAuthFromEnv(pr.Out.Header, route)
			// Force an inspectable, uncompressed SSE byte stream.
			pr.Out.Header.Set("Accept-Encoding", "identity")
		},
		FlushInterval: -1,
		Transport:     transport,
		ErrorLog:      log.New(s.stderr, "[kfuse proxy] ", 0),
		ModifyResponse: func(resp *http.Response) error {
			if s.loop != nil {
				s.loop.Complete(requestLoopTokenFromContext(resp.Request),
					guard.TransientStatus(resp.StatusCode))
			}
			if fallback := requestDowngradeFromContext(resp.Request); fallback != "" {
				resp.Header.Set(modelDowngradedHeader, fallback)
			}
			reportedCost, hasReportedCost := costFromHeader(resp.Header)
			model := requestModelFromContext(resp.Request)
			if model == "" && resp.Request != nil {
				model = modelHintFromPath(route, resp.Request.URL.Path)
			}
			if hasReportedCost {
				if reportedCost > 0 && s.tracker.ChargeUSD(route.Provider, model, reportedCost) {
					s.reportTrip()
				}
				s.observeShadowBudget(route.Name, model)
				s.reportSoftWarnings()
			}
			// Set pre-response values before any streaming body is forwarded.
			// Non-streaming JSON accounting refreshes them after charging.
			s.setBudgetHeaders(resp.Header)
			if resp.Body == nil {
				return nil
			}
			contentType := resp.Header.Get("Content-Type")
			if isEventStream(contentType) {
				if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
					return fmt.Errorf("compressed SSE response (%s) cannot be inspected safely", enc)
				}
				var parser *budget.StreamParser
				if !hasReportedCost {
					parser = budget.NewStreamParserForPricing(
						route.Provider, route.PriceProvider(), s.tracker, model)
				}
				body := &trackedSSEBody{
					body:     resp.Body,
					parser:   parser,
					tracker:  s.tracker,
					server:   s,
					provider: route.Name,
					model:    model,
				}
				if s.policy.Enabled || s.streamRedactor != nil {
					resp.Header.Del("Content-Length")
					resp.ContentLength = -1
				}
				if s.policy.Enabled {
					body.assembler = guard.NewAssembler(route.Provider, s.policy, s.shadow, func(v guard.Verdict) {
						modelName := body.model
						if v.RuleID == "malformed_tool" || v.RuleID == "team_policy" {
							body.server.recordSecurityBlock(body.provider, modelName, v.RuleID)
							return
						}
						body.server.recordGuardrail(body.provider, modelName, v.RuleID, v.Shadow)
					})
				}
				if s.streamRedactor != nil {
					body.redactor = s.streamRedactor
				}
				resp.Body = body
				return nil
			}
			if resp.StatusCode == http.StatusOK && isJSONContentType(contentType) && !hasReportedCost {
				return s.trackJSONResponse(route, resp)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if s.loop != nil {
				s.loop.Complete(requestLoopTokenFromContext(r), true)
			}
			fmt.Fprintf(s.stderr, "[KFUSE] upstream request failed: %v\n", err)
			writeError(w, http.StatusBadGateway, "kfuse_upstream_error", "upstream API request failed", nil)
		},
	}
}

// maxCachedDynamicProxies bounds the per-host ReverseProxy cache. Targets
// beyond the bound still work; they are simply rebuilt per request.
const maxCachedDynamicProxies = 256

// proxyFor returns the ReverseProxy for a route. Static routes are built once
// when the server starts; dynamic /upstream targets are built on first use and
// cached by origin.
func (s *Server) proxyFor(route Route) *httputil.ReverseProxy {
	if !route.Dynamic {
		return s.proxies[route.Name]
	}
	key := route.Target.String()
	s.dynamicMu.Lock()
	cached, ok := s.dynamicProxies[key]
	s.dynamicMu.Unlock()
	if ok {
		return cached
	}
	proxy := s.newReverseProxy(route)
	s.dynamicMu.Lock()
	defer s.dynamicMu.Unlock()
	if cached, ok := s.dynamicProxies[key]; ok {
		return cached
	}
	if len(s.dynamicProxies) >= maxCachedDynamicProxies {
		return proxy
	}
	s.dynamicProxies[key] = proxy
	return proxy
}

// ServeHTTP routes, scans, and forwards one local API request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/health" {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Kfuse-PID", strconv.Itoa(os.Getpid()))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		}
		return
	}
	route, suffix, err := s.router.Match(r.URL.Path)
	if err != nil {
		switch {
		case errors.Is(err, ErrUpstreamInvalid):
			writeError(w, http.StatusBadRequest, "kfuse_upstream_invalid", err.Error(), nil)
		case errors.Is(err, ErrUpstreamBlocked):
			// The reason is fixed boilerplate and never echoes the host, so a
			// rejected target cannot become an injection surface.
			writeError(w, http.StatusForbidden, "kfuse_upstream_blocked", err.Error(), nil)
		default:
			writeError(w, http.StatusNotFound, "kfuse_route_not_found",
				"unknown kfuse route; expected /anthropic, /openai, /gemini, /openrouter, /grok, /deepseek, /custom/<name>, /upstream/<host>, or a configured upstream alias", nil)
		}
		return
	}

	if s.denyAll.Load() {
		if s.recorder != nil {
			s.recorder.RecordPolicyTamper("deny_all")
		}
		writeError(w, http.StatusForbidden, "kfuse_policy_deny_all",
			"team policy is tampered or expired; external AI calls are denied", nil)
		return
	}
	if s.vault != nil && s.vault.VirtualRequired() {
		token := r.Header.Get("X-Api-Key")
		if token == "" {
			token = r.Header.Get("Authorization")
		}
		if !s.vault.AcceptVirtual(token) {
			writeError(w, http.StatusUnauthorized, "kfuse_virtual_key_required",
				"strict-prod requires a kfuse_vk_ virtual key", nil)
			return
		}
	}

	s.incRequest()
	allowed := s.tracker.AllowRequest()
	s.reportSoftWarnings()
	s.observeShadowBudget(route.Name, "")
	if !allowed {
		s.rejectBudget(w, r, route)
		return
	}

	reservation, ok := s.filterRequest(w, r, route, suffix)
	if !ok {
		return
	}
	if reservation > 0 {
		defer s.tracker.ReleasePreflight(reservation)
	}
	// Scanning happens before forwarding and can overlap a concurrent stream
	// that trips the breaker. Re-check to keep the admission decision honest.
	allowed = s.tracker.AllowRequest()
	s.reportSoftWarnings()
	s.observeShadowBudget(route.Name, requestModelFromContext(r))
	if !allowed {
		s.rejectBudget(w, r, route)
		return
	}
	if s.recorder != nil {
		authMode := "raw_key"
		token := r.Header.Get("X-Api-Key")
		if token == "" {
			token = r.Header.Get("Authorization")
		}
		if vault.IsVirtual(token) {
			authMode = "virtual_key"
		}
		s.recorder.RecordRequest(route.Name, requestModelFromContext(r), authMode)
	}

	r.URL.Path = suffix
	r.URL.RawPath = ""
	r.Header.Set("Accept-Encoding", "identity")

	proxy := s.proxyFor(route)
	if proxy == nil {
		writeError(w, http.StatusBadGateway, "kfuse_upstream_error", "no upstream configured", nil)
		return
	}
	proxy.ServeHTTP(w, r)
}

func (s *Server) filterRequest(w http.ResponseWriter, r *http.Request, route Route, upstreamPath string) (float64, bool) {
	queryFindings, scanMode, forceBlock, ok := s.filterQuery(w, r, route)
	if !ok {
		return 0, false
	}
	findings := queryFindings

	scanBody := shouldScan(r)
	if !scanBody && requiresInspectableJSON(route, upstreamPath) && hasRequestBody(r) {
		writeError(w, http.StatusUnsupportedMediaType, "kfuse_unsupported_content_type",
			"chat and completion requests must use application/json so kfuse can inspect them", nil)
		return 0, false
	}
	bodyToForward := []byte(nil)
	decompressed := false
	var loopDecision guard.Decision
	loopObserved := false
	loopCommitted := false
	// A locally rejected request must not leave a loop observation behind.
	// ObserveRequest still runs before scanning so the fingerprint sees the
	// original payload, but the trip is not acted on until secret and
	// pre-flight checks have passed.
	defer func() {
		if loopObserved && !loopCommitted && s.loop != nil {
			s.loop.Rollback(loopDecision.Token)
		}
	}()
	if scanBody {
		originalBody := r.Body
		contentEncoding := strings.Join(r.Header.Values("Content-Encoding"), ",")
		body, wasGzip, err := readInspectableRequest(originalBody, contentEncoding)
		_ = originalBody.Close()
		if err != nil {
			if errors.Is(err, errIdentityRequestLimit) {
				writeError(w, http.StatusRequestEntityTooLarge, "kfuse_request_too_large",
					"request body exceeds the 32 MiB inspection limit", nil)
				return 0, false
			}
			if errors.Is(err, errCompressedRequestLimit) || isGzipEncoding(contentEncoding) ||
				(strings.TrimSpace(contentEncoding) != "" &&
					!strings.EqualFold(strings.TrimSpace(contentEncoding), "identity")) {
				writeError(w, http.StatusUnsupportedMediaType, "kfuse_unsupported_encoding",
					"compressed request bodies cannot be inspected safely", nil)
				return 0, false
			}
			writeError(w, http.StatusBadRequest, "kfuse_invalid_request", "could not read request body", nil)
			return 0, false
		}
		decompressed = wasGzip

		// Loop detection runs before scanning and forwarding. The decision is
		// provisional: it is committed only after local checks pass, so a
		// secret or pre-flight rejection is not counted as a retry loop.
		if s.loop != nil {
			loopDecision = s.loop.ObserveRequest(body)
			loopObserved = true
			if loopDecision.Backoff > 0 && !s.shadow && s.sleep != nil {
				s.sleep(loopDecision.Backoff)
			}
			*r = *r.WithContext(context.WithValue(r.Context(), requestLoopKey{}, loopDecision.Token))
		}

		result, err := s.scanner.ScanJSON(body)
		if err != nil {
			s.incScannerError()
			writeError(w, http.StatusInternalServerError, "kfuse_scanner_error",
				"could not inspect outbound request; refusing to forward it", nil)
			return 0, false
		}
		scanMode = result.Mode
		forceBlock = forceBlock || result.ForceBlock
		findings = append(findings, result.Findings...)
		bodyToForward = body
		if result.Modified {
			bodyToForward = result.Body
		}
	}

	if countFindings(findings) > 0 {
		if s.shadow || scanMode == scanner.ModeShadow {
			s.recordShadowSecrets(route.Name, findings)
			s.tracker.StartShadowSavings()
		} else {
			blocked := scanMode == scanner.ModeBlock || forceBlock
			s.recordSecrets(route.Name, findings, blocked)
			if blocked {
				types := findingTypes(findings)
				writeError(w, http.StatusForbidden, "kfuse_secret_blocked",
					"outbound request blocked: detected "+strings.Join(types, ", ")+
						"; remove the credential or use --mode redact",
					types)
				return 0, false
			}
		}
	}

	// Act on a provisional loop decision only after local secret checks have
	// passed. A denied secret or pre-flight stop below rolls the observation
	// back, so a retry after the user fixes the issue is not misclassified as
	// a retry loop.
	if loopObserved && loopDecision.Tripped {
		signal := loopDecision.Signal
		if s.shadow {
			s.observeShadowLoop(route.Name, signal.Model, signal.First)
		} else {
			loopCommitted = true
			s.incLoopRejected()
			model := signal.Model
			if model == "" {
				model = modelFromRequestBody(bodyToForward)
			}
			estimated := s.avoidedCost(route.PriceProvider(), model, bodyToForward)
			if signal.First {
				s.reportLoopTrip(route.Name, model, signal.Tool, signal.Count, estimated)
			} else {
				// Later repeats stay blocked without another audit event, but
				// each one still avoided a paid call.
				s.recordPreflightReject(route.Name, model, estimated)
			}
			s.setBudgetHeaders(w.Header())
			writeLoopHardStop(w, route.Provider)
			return 0, false
		}
	}

	if !scanBody {
		return 0, true
	}

	if decompressed {
		// The upstream receives the exact inspected, uncompressed bytes.
		r.Header.Del("Content-Encoding")
	}

	if !s.shadow && s.downgradeAt > 0 && s.fallbackModel != "" {
		if shouldDowngrade(s.tracker.BudgetStatus(), s.downgradeAt) {
			if rewritten, original, changed := rewriteJSONModel(bodyToForward, s.fallbackModel); changed {
				remaining := downgradeRemaining(s.tracker.BudgetStatus())
				bodyToForward = rewritten
				s.recordModelDowngrade(route.Name, original, s.fallbackModel, remaining)
				*r = *r.WithContext(context.WithValue(r.Context(), requestDowngradeKey{}, s.fallbackModel))
			}
		}
	}

	// Streaming Chat Completions responses only carry a usage chunk when the
	// client asks for it. Inject the option after scanning so the upstream
	// receives the redacted, rewritten body. OpenRouter's Chat Completions
	// endpoint accepts the same option.
	if !s.shadow && route.IsChatCompletionsPath(upstreamPath) {
		if rewritten, changed := ensureOpenAIStreamUsage(bodyToForward); changed {
			bodyToForward = rewritten
		}
	}

	r.Body = io.NopCloser(bytes.NewReader(bodyToForward))
	r.ContentLength = int64(len(bodyToForward))
	r.Header.Set("Content-Length", strconv.Itoa(len(bodyToForward)))
	r.Header.Del("Transfer-Encoding")
	r.TransferEncoding = nil

	model := modelFromRequestBody(bodyToForward)
	if model == "" {
		model = modelHintFromPath(route, upstreamPath)
	}
	inputTokens := estimateInputTokens(bodyToForward)
	estUSD := s.tracker.EstimatePreflightUSD(route.PriceProvider(), model, inputTokens)
	reservation, allowed := s.tracker.PreflightPrice(route.PriceProvider(), model, inputTokens)
	if !allowed {
		if s.shadow {
			s.observeShadowBudget(route.Name, model)
		} else {
			s.incBudgetRejected()
			// Persist the input-plus-output estimate the pre-flight stop
			// prevented from reaching upstream so "Estimated saved" reflects it.
			s.recordPreflightReject(route.Name, model, s.avoidedCost(route.PriceProvider(), model, bodyToForward))
			s.reportTrip()
			s.reportSoftWarnings()
			s.setBudgetHeaders(w.Header())
			writeBudgetHardStop(w, route.Provider)
			return 0, false
		}
	}
	if s.recorder != nil {
		s.recorder.RecordPricingDecision(route.Name, model, "", "preflight", estUSD, "allow")
	}
	if model != "" {
		*r = *r.WithContext(context.WithValue(r.Context(), requestModelKey{}, model))
	}
	// The request is being forwarded; keep the loop observation so the
	// upstream outcome can complete it.
	loopCommitted = true
	return reservation, true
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

func (s *Server) recordShadowSecrets(provider string, findings []scanner.Finding) {
	if len(findings) == 0 {
		return
	}
	count := int64(countFindings(findings))
	s.statsMu.Lock()
	s.stats.SecretRequests++
	s.stats.SecretsCaught += count
	s.stats.ShadowWouldBlock += count
	recorder := s.recorder
	s.statsMu.Unlock()
	if recorder != nil {
		recorder.RecordShadowSecrets(provider, findings)
	}
}

// recordPreflightReject forwards an avoided-spend estimate to the optional
// recorder. Loop repeats and budget stops use it as well as pre-flight
// rejects, so "Estimated saved" includes every request kept off the wire.
func (s *Server) recordPreflightReject(provider, model string, estimatedCostUSD float64) {
	if s.recorder == nil {
		return
	}
	s.recorder.RecordPreflightReject(provider, model, estimatedCostUSD)
}

func (s *Server) recordModelDowngrade(provider, original, fallback string, remainingUSD float64) {
	fmt.Fprintf(s.stderr,
		"[KFUSE] budget threshold reached: model downgraded from %q to %q (remaining $%.6f)\n",
		original, fallback, remainingUSD)
	if s.recorder != nil {
		s.recorder.RecordModelDowngrade(provider, original, fallback, remainingUSD)
	}
}

func (s *Server) observeShadowBudget(provider, model string) {
	if !s.shadow || !s.tracker.WouldTrip() {
		return
	}
	s.shadowTripMu.Lock()
	if s.shadowTripReported {
		s.shadowTripMu.Unlock()
		return
	}
	s.shadowTripReported = true
	s.shadowTripMu.Unlock()

	snapshot := s.tracker.Snapshot()
	if model == "" {
		model = snapshot.LastModel
	}
	s.statsMu.Lock()
	s.stats.ShadowWouldTrip++
	recorder := s.recorder
	s.statsMu.Unlock()
	reason := snapshot.TripReason
	if reason == "" {
		reason = "budget"
	}
	fmt.Fprintf(s.stderr, "[KFUSE] shadow: budget would trip (%s); request allowed\n", reason)
	if recorder != nil {
		recorder.RecordShadowTrip(provider, model, reason, snapshot)
	}
}

func (s *Server) observeShadowLoop(provider, model string, first bool) {
	s.tracker.StartShadowSavings()
	if !first {
		return
	}
	snapshot := s.tracker.Snapshot()
	s.statsMu.Lock()
	s.stats.ShadowWouldTrip++
	recorder := s.recorder
	s.statsMu.Unlock()
	fmt.Fprintf(s.stderr, "[KFUSE] shadow: retry loop would trip; request allowed\n")
	if recorder != nil {
		recorder.RecordShadowTrip(provider, model, "loop", snapshot)
	}
}

func (s *Server) rejectBudget(w http.ResponseWriter, r *http.Request, route Route) {
	s.incBudgetRejected()
	body := requestBodyForEstimate(r)
	model := modelFromRequestBody(body)
	// The breaker is already open, so this payload never reaches upstream.
	// Price it anyway: a prior 401/500 often recorded $0 actual spend.
	s.recordPreflightReject(route.Name, model, s.avoidedCost(route.PriceProvider(), model, body))
	s.reportTrip()
	s.reportSoftWarnings()
	s.setBudgetHeaders(w.Header())
	writeBudgetHardStop(w, route.Provider)
}

// reportSoftWarnings drains one-time budget threshold warnings. Session warnings
// go to stderr only; daily warnings keep the legacy alert line.
func (s *Server) reportSoftWarnings() {
	for _, warning := range s.tracker.TakeSoftWarnings() {
		if warning.Kind == "session" {
			fmt.Fprintf(s.stderr,
				"[kfuse] Warning: session spend reached $%.2f (%.0f%% of $%.2f budget cap).\n",
				warning.SpentUSD, warning.Ratio*100, warning.LimitUSD)
		} else {
			fmt.Fprintf(s.stderr,
				"[KFUSE] budget warning: %s spend crossed %.0f%% (spent $%.6f of $%.2f, remaining $%.6f)\n",
				warning.Kind, budget.SoftWarningRatio*100,
				warning.SpentUSD, warning.LimitUSD, warning.RemainingUSD)
		}
		if warning.Kind == "session" && s.recorder != nil {
			s.recorder.RecordBudgetWarning(warning)
		}
	}
}

// setBudgetHeaders exposes non-negative remaining USD for active budgets.
func (s *Server) setBudgetHeaders(header http.Header) {
	status := s.tracker.BudgetStatus()
	if status.LimitUSD > 0 {
		header.Set(budgetRemainingHeader, formatUSD(budget.RemainingUSD(status.LimitUSD, status.SpentUSD+status.ReservedUSD)))
	} else {
		header.Del(budgetRemainingHeader)
	}
	if status.DailyLimitUSD > 0 {
		remaining := budget.RemainingUSD(status.DailyLimitUSD, status.DailySpentUSD)
		if status.DailyError != "" {
			// The daily meter is unreadable and admission fails closed.
			remaining = 0
		}
		header.Set(dailyRemainingHeader, formatUSD(remaining))
	} else {
		header.Del(dailyRemainingHeader)
	}
}

func formatUSD(value float64) string {
	return strconv.FormatFloat(value, 'f', 6, 64)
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

func (s *Server) incLoopRejected() {
	s.statsMu.Lock()
	s.stats.LoopRejected++
	s.statsMu.Unlock()
}

// reportLoopTrip emits a sanitized live alert and one audit event when a
// fingerprint crosses the loop threshold. No payload content is included.
func (s *Server) reportLoopTrip(provider, model, tool string, count int, estimatedCostUSD float64) {
	fmt.Fprintf(s.stderr,
		"\n!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"+
			"[KFUSE] INFINITE AGENT LOOP DETECTED - HARD STOP\n"+
			"  provider: %q\n"+
			"  model   : %q\n",
		provider, model)
	if tool != "" {
		fmt.Fprintf(s.stderr, "  tool    : %q\n", tool)
	}
	fmt.Fprint(s.stderr,
		"  action  : request aborted with HTTP 429\n"+
			"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n")
	if s.recorder != nil {
		s.recorder.RecordLoopTrip(provider, model, tool, count, estimatedCostUSD)
	}
}

// Stats returns a consistent counter snapshot.
func (s *Server) Stats() Stats {
	shadowSaved := s.tracker.Snapshot().ShadowSavedUSD
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	stats := s.stats
	stats.ShadowSavedUSD = shadowSaved
	return stats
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

// hasRequestBody reports whether the request carries a body that must be
// inspected. A chunked request normally has ContentLength -1.
func hasRequestBody(r *http.Request) bool {
	if r == nil || r.Body == nil || r.Body == http.NoBody {
		return false
	}
	return r.ContentLength != 0
}

// requiresInspectableJSON reports whether a mapped upstream path is a known
// chat/completion endpoint whose body must be JSON. File uploads and other
// non-generation endpoints keep their original content handling.
func requiresInspectableJSON(route Route, upstreamPath string) bool {
	path := strings.ToLower(upstreamPath)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	path = strings.TrimSuffix(path, "/")
	if strings.Contains(path, ":generatecontent") ||
		strings.Contains(path, ":streamgeneratecontent") ||
		strings.Contains(path, ":counttokens") {
		return true
	}
	if route.Provider == budget.ProviderAnthropic &&
		(path == "/v1/messages" || path == "/messages" || strings.HasPrefix(path, "/v1/messages/")) {
		return true
	}
	trimmed := strings.TrimPrefix(path, "/api")
	switch trimmed {
	case "/v1/chat/completions", "/v1/completions", "/v1/complete",
		"/v1/responses", "/v1/embeddings", "/v1/messages", "/messages":
		return true
	}
	return strings.HasPrefix(trimmed, "/v1/messages/")
}

func readInspectableRequest(body io.Reader, contentEncoding string) ([]byte, bool, error) {
	return readInspectableRequestLimit(body, contentEncoding, maxIdentityRequestBytes)
}

func readInspectableRequestLimit(body io.Reader, contentEncoding string, identityLimit int64) ([]byte, bool, error) {
	encoding := strings.TrimSpace(contentEncoding)
	if encoding == "" || strings.EqualFold(encoding, "identity") {
		decoded, err := io.ReadAll(io.LimitReader(body, identityLimit+1))
		if err != nil {
			return decoded, false, err
		}
		if int64(len(decoded)) > identityLimit {
			return nil, false, errIdentityRequestLimit
		}
		return decoded, false, nil
	}
	if !isGzipEncoding(encoding) {
		return nil, false, fmt.Errorf("unsupported content encoding %q", encoding)
	}

	compressed, err := io.ReadAll(io.LimitReader(body, maxCompressedRequestBytes+1))
	if err != nil {
		return nil, true, fmt.Errorf("read gzip request: %w", err)
	}
	if len(compressed) > maxCompressedRequestBytes {
		return nil, true, errCompressedRequestLimit
	}

	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, true, fmt.Errorf("open gzip request: %w", err)
	}
	decoded, readErr := io.ReadAll(io.LimitReader(reader, maxDecompressedRequestBytes+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, true, fmt.Errorf("decompress gzip request: %w", readErr)
	}
	if closeErr != nil {
		return nil, true, fmt.Errorf("close gzip request: %w", closeErr)
	}
	if len(decoded) > maxDecompressedRequestBytes {
		return nil, true, errCompressedRequestLimit
	}
	return decoded, true, nil
}

func isGzipEncoding(contentEncoding string) bool {
	encoding := strings.TrimSpace(contentEncoding)
	return strings.EqualFold(encoding, "gzip") || strings.EqualFold(encoding, "x-gzip")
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

func requestModelFromContext(r *http.Request) string {
	if r == nil {
		return ""
	}
	model, _ := r.Context().Value(requestModelKey{}).(string)
	return model
}

func requestDowngradeFromContext(r *http.Request) string {
	if r == nil {
		return ""
	}
	model, _ := r.Context().Value(requestDowngradeKey{}).(string)
	return model
}

func requestLoopTokenFromContext(r *http.Request) guard.Token {
	if r == nil {
		return guard.Token{}
	}
	token, _ := r.Context().Value(requestLoopKey{}).(guard.Token)
	return token
}

func shouldDowngrade(status budget.BudgetStatus, ratio float64) bool {
	if ratio <= 0 {
		return false
	}
	if status.LimitUSD > 0 &&
		status.SpentUSD+status.ReservedUSD+1e-12 >= status.LimitUSD*ratio {
		return true
	}
	return status.DailyLimitUSD > 0 &&
		status.DailyError == "" &&
		status.DailySpentUSD+1e-12 >= status.DailyLimitUSD*ratio
}

func downgradeRemaining(status budget.BudgetStatus) float64 {
	remaining := math.Inf(1)
	if status.LimitUSD > 0 {
		remaining = budget.RemainingUSD(status.LimitUSD, status.SpentUSD+status.ReservedUSD)
	}
	if status.DailyLimitUSD > 0 && status.DailyError == "" {
		daily := budget.RemainingUSD(status.DailyLimitUSD, status.DailySpentUSD)
		if daily < remaining {
			remaining = daily
		}
	}
	if math.IsInf(remaining, 1) || remaining < 0 {
		return 0
	}
	return remaining
}

func rewriteJSONModel(body []byte, fallback string) ([]byte, string, bool) {
	fallback = strings.TrimSpace(fallback)
	if fallback == "" {
		return body, "", false
	}
	var payload map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&payload); err != nil || payload == nil {
		return body, "", false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return body, "", false
	}
	raw, ok := payload["model"]
	if !ok {
		return body, "", false
	}
	var original string
	if json.Unmarshal(raw, &original) != nil || original == "" || original == fallback {
		return body, "", false
	}
	replacement, err := json.Marshal(fallback)
	if err != nil {
		return body, "", false
	}
	payload["model"] = replacement
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(payload); err != nil {
		return body, "", false
	}
	return bytes.TrimSuffix(encoded.Bytes(), []byte("\n")), original, true
}

func modelFromRequestBody(body []byte) string {
	match := requestModelPattern.FindSubmatchIndex(body)
	if len(match) < 4 || match[2] < 0 || match[3] < 0 {
		return ""
	}
	return string(body[match[2]:match[3]])
}

const imageInputTokenEstimate int64 = 1600

// estimateInputTokens approximates text tokens at four bytes per token while
// discounting base64 image payloads. Providers bill an image by its dimensions,
// not by the size of its base64 envelope, so a multi-megabyte Cline screenshot
// must not reserve millions of text tokens at pre-flight.
func estimateInputTokens(body []byte) int64 {
	if len(body) == 0 {
		return 0
	}
	textBytes, images := base64ImageStats(body)
	tokens := int64((textBytes + 3) / 4)
	if images > 0 {
		tokens += int64(images) * imageInputTokenEstimate
	}
	if tokens < 1 {
		tokens = 1
	}
	return tokens
}

// base64ImageStats returns the body length after image payloads are removed
// and the number of image payloads found. It recognizes data URIs and the
// Anthropic/Gemini base64 image blocks used by Cline screenshots.
func base64ImageStats(body []byte) (int64, int) {
	textBytes := int64(len(body))
	images := 0
	var discounted [][2]int

	addRange := func(start, end int) bool {
		if end <= start || end-start < 64 {
			return false
		}
		for _, r := range discounted {
			if start < r[1] && r[0] < end {
				return false
			}
		}
		discounted = append(discounted, [2]int{start, end})
		textBytes -= int64(end - start)
		return true
	}

	// data:image/...;base64,... (OpenAI image_url, Cline screenshots).
	for offset := 0; offset < len(body); {
		idx := bytes.Index(body[offset:], []byte("data:image/"))
		if idx < 0 {
			break
		}
		start := offset + idx
		comma := bytes.Index(body[start:], []byte("base64,"))
		if comma < 0 || comma > 256 {
			offset = start + len("data:image/")
			continue
		}
		payloadStart := start + comma + len("base64,")
		payloadEnd := payloadStart
		for payloadEnd < len(body) && isBase64Byte(body[payloadEnd]) {
			payloadEnd++
		}
		if addRange(payloadStart, payloadEnd) {
			images++
		}
		offset = payloadEnd
	}

	// Anthropic/Gemini image blocks: "media_type":"image/png","data":"...".
	for offset := 0; offset < len(body); {
		idx := bytes.Index(body[offset:], []byte(`"image/`))
		if idx < 0 {
			break
		}
		marker := offset + idx
		if !precededByImageField(body, marker) {
			offset = marker + len(`"image/`)
			continue
		}
		dataKey := bytes.Index(body[marker:], []byte(`"data"`))
		if dataKey < 0 || dataKey > 512 {
			offset = marker + len(`"image/`)
			continue
		}
		payloadStart := jsonStringValueStart(body, marker+dataKey)
		if payloadStart < 0 {
			offset = marker + len(`"image/`)
			continue
		}
		payloadEnd := payloadStart
		for payloadEnd < len(body) && body[payloadEnd] != '"' {
			payloadEnd++
		}
		if addRange(payloadStart, payloadEnd) {
			images++
		}
		offset = payloadEnd
	}
	if textBytes < 1 {
		textBytes = 1
	}
	return textBytes, images
}

func precededByImageField(body []byte, marker int) bool {
	start := marker - 64
	if start < 0 {
		start = 0
	}
	prefix := strings.ToLower(string(body[start:marker]))
	return strings.Contains(prefix, "media_type") ||
		strings.Contains(prefix, "mime_type") ||
		strings.Contains(prefix, "mimetype")
}

func jsonStringValueStart(body []byte, from int) int {
	i := from
	for i < len(body) && body[i] != ':' {
		i++
	}
	if i >= len(body) {
		return -1
	}
	i++
	for i < len(body) && isJSONWhitespaceByte(body[i]) {
		i++
	}
	if i >= len(body) || body[i] != '"' {
		return -1
	}
	return i + 1
}

func isJSONWhitespaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func isBase64Byte(b byte) bool {
	switch {
	case b >= 'A' && b <= 'Z', b >= 'a' && b <= 'z', b >= '0' && b <= '9':
		return true
	case b == '+', b == '/', b == '=', b == '-', b == '_':
		return true
	default:
		return false
	}
}

// estimateOutputTokens returns a declared generation limit when the payload
// includes one, otherwise a conservative default. An empty body is not a
// generation request, so it contributes no output estimate.
func estimateOutputTokens(body []byte) int64 {
	if len(body) == 0 {
		return 0
	}
	match := maxTokensPattern.FindSubmatch(body)
	if len(match) >= 2 {
		n, err := strconv.ParseInt(string(match[1]), 10, 64)
		if err == nil && n > 0 {
			if n > maxAvoidedOutputTokens {
				return maxAvoidedOutputTokens
			}
			return n
		}
	}
	return defaultAvoidedOutputTokens
}

// avoidedCost prices the payload a loop or budget stop kept off the wire.
// Input tokens follow len(body)/4. Output tokens use max_tokens when present
// and a conservative default otherwise. Model rates come from the loaded
// catalog, with a Sonnet or GPT-4o fallback when the model is unknown.
func (s *Server) avoidedCost(provider budget.Provider, model string, body []byte) float64 {
	if s == nil || s.tracker == nil || len(body) == 0 {
		return 0
	}
	if model == "" {
		model = modelFromRequestBody(body)
	}
	return s.tracker.EstimateAvoidedUSD(provider, model, estimateInputTokens(body), estimateOutputTokens(body))
}

// requestBodyForEstimate reads a JSON payload solely to price a request that
// will not be forwarded. Unreadable or non-JSON bodies contribute no estimate.
func requestBodyForEstimate(r *http.Request) []byte {
	if r == nil || r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !isJSONContentType(ct) {
		return nil
	}
	body, _, err := readInspectableRequest(r.Body, strings.Join(r.Header.Values("Content-Encoding"), ","))
	_ = r.Body.Close()
	if err != nil {
		return nil
	}
	return body
}

func costFromHeader(header http.Header) (float64, bool) {
	raw := strings.TrimSpace(header.Get(openRouterCostHeader))
	if raw == "" {
		return 0, false
	}
	cost, err := strconv.ParseFloat(raw, 64)
	if err != nil || cost < 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0, false
	}
	return cost, true
}

// filterQuery scans query values and rewrites only when a credential was
// found. Gemini authenticates with ?key=..., which is treated exactly like an
// authentication header: the built-in Gemini route excludes it from scanning
// and restores it untouched.
func (s *Server) filterQuery(w http.ResponseWriter, r *http.Request, route Route) ([]scanner.Finding, scanner.Mode, bool, bool) {
	if r.URL.RawQuery == "" {
		return nil, s.scanner.Mode(), false, true
	}
	values := r.URL.Query()
	var authKeys []string
	if route.Provider == budget.ProviderGemini {
		authKeys = values["key"]
		values.Del("key")
	}
	query := values.Encode()
	if query == "" {
		return nil, s.scanner.Mode(), false, true
	}
	result := s.scanner.ScanText("?" + query)
	if !result.Modified {
		return result.Findings, result.Mode, result.ForceBlock, true
	}
	redacted, err := url.ParseQuery(strings.TrimPrefix(string(result.Body), "?"))
	if err != nil {
		s.incScannerError()
		writeError(w, http.StatusInternalServerError, "kfuse_scanner_error",
			"could not rewrite inspected request; refusing to forward it", nil)
		return nil, result.Mode, result.ForceBlock, false
	}
	for _, key := range authKeys {
		redacted.Add("key", key)
	}
	r.URL.RawQuery = redacted.Encode()
	return result.Findings, result.Mode, result.ForceBlock, true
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
		modelHint = requestModelFromContext(resp.Request)
		if modelHint == "" {
			modelHint = modelHintFromPath(route, resp.Request.URL.Path)
		}
	}
	if s.tracker.ChargeJSONResponseWithPricing(route.Provider, route.PriceProvider(), modelHint, body) {
		s.reportTrip()
	}
	s.observeShadowBudget(route.Name, "")
	s.reportSoftWarnings()
	s.setBudgetHeaders(resp.Header)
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
	body      io.ReadCloser
	parser    *budget.StreamParser
	tracker   *budget.Tracker
	server    *Server
	provider  string
	model     string
	assembler *guard.Assembler
	redactor  *redactor.Redactor
	redactOut bytes.Buffer
	redactW   *redactor.StreamWriter
	pending   []byte
	scratch   []byte
	eof       bool
	done      bool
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
		b.server.reportSoftWarnings()
		return 0, budget.ErrBudgetExceeded
	}
	if b.assembler == nil && b.redactor == nil {
		return b.readDirect(p)
	}
	return b.readGuarded(p)
}

func (b *trackedSSEBody) readDirect(p []byte) (int, error) {
	n, err := b.body.Read(p)
	if n > 0 && b.observe(p[:n]) {
		return 0, budget.ErrBudgetExceeded
	}
	return n, err
}

func (b *trackedSSEBody) readGuarded(p []byte) (int, error) {
	if len(b.pending) == 0 && !b.eof {
		if cap(b.scratch) < len(p) {
			b.scratch = make([]byte, len(p))
		}
		tmp := b.scratch[:len(p)]
		n, err := b.body.Read(tmp)
		if n > 0 && b.observe(tmp[:n]) {
			return 0, budget.ErrBudgetExceeded
		}
		if n > 0 {
			chunk := tmp[:n]
			if b.assembler != nil {
				chunk = b.assembler.Push(chunk)
			}
			b.pending = append(b.pending, b.redactChunk(chunk, false)...)
		}
		if err == io.EOF {
			if b.assembler != nil {
				b.pending = append(b.pending, b.assembler.Finish()...)
			}
			b.pending = append(b.pending, b.redactChunk(nil, true)...)
			b.eof = true
		} else if err != nil && len(b.pending) == 0 {
			return 0, err
		}
	}
	if len(b.pending) == 0 {
		if b.eof {
			return 0, io.EOF
		}
		return 0, nil
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	if b.eof && len(b.pending) == 0 {
		return n, io.EOF
	}
	return n, nil
}

func (s *Server) injectUpstreamAuth(header http.Header, route Route) {
	if s.vault == nil || route.Dynamic {
		return
	}
	token := header.Get("X-Api-Key")
	if token == "" {
		token = header.Get("Authorization")
	}
	if !vault.IsVirtual(token) && !s.vault.VirtualRequired() {
		return
	}
	key := s.vault.UpstreamKey(string(route.Provider))
	if key == "" && route.Name == "deepseek" {
		key = s.vault.UpstreamKey("deepseek")
	}
	if key == "" {
		return
	}
	header.Del("Authorization")
	header.Del("X-Api-Key")
	if route.Provider == budget.ProviderAnthropic {
		header.Set("X-Api-Key", key)
		return
	}
	header.Set("Authorization", bearerToken(key))
}

func (b *trackedSSEBody) redactChunk(chunk []byte, flush bool) []byte {
	if b.redactor == nil {
		return chunk
	}
	if b.redactW == nil {
		b.redactW = redactor.NewTextStreamWriter(&b.redactOut, b.redactor)
	}
	if len(chunk) > 0 {
		_, _ = b.redactW.Write(chunk)
	}
	if flush {
		_ = b.redactW.Close()
	}
	out := append([]byte(nil), b.redactOut.Bytes()...)
	b.redactOut.Reset()
	return out
}

func (s *Server) recordSecurityBlock(provider, model, ruleID string) {
	if s.recorder != nil {
		s.recorder.RecordSecurityBlock(provider, model, ruleID)
	}
	fmt.Fprintf(s.stderr, "[KFUSE] security block (%s)\n", ruleID)
}

func (s *Server) recordGuardrail(provider, model, ruleID string, shadow bool) {
	if ruleID == "" {
		return
	}
	if s.recorder != nil {
		s.recorder.RecordGuardrail(provider, model, ruleID, shadow)
	}
	if shadow {
		fmt.Fprintf(s.stderr, "[KFUSE] shadow: guardrail would block (%s)\n", ruleID)
		return
	}
	fmt.Fprintf(s.stderr, "[KFUSE] guardrail blocked (%s)\n", ruleID)
}

func (b *trackedSSEBody) observe(chunk []byte) bool {
	tripped := b.tracker.Tripped()
	if b.parser != nil {
		tripped = b.parser.Feed(chunk)
		if learned := b.parser.Model(); learned != "" {
			b.model = learned
		}
	}
	b.server.observeShadowBudget(b.provider, b.model)
	b.server.reportSoftWarnings()
	if tripped {
		b.done = true
		b.server.reportTrip()
	}
	return tripped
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

type openAIStopError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
}

type openAIStopBody struct {
	Error openAIStopError `json:"error"`
}

type anthropicStopError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

type anthropicStopBody struct {
	Type  string             `json:"type"`
	Error anthropicStopError `json:"error"`
}

func writeBudgetHardStop(w http.ResponseWriter, provider budget.Provider) {
	writeGuardrailStop(w, provider, budgetBreakerType, budgetStopMessage)
}

func writeLoopHardStop(w http.ResponseWriter, provider budget.Provider) {
	writeGuardrailStop(w, provider, loopBreakerType, loopStopMessage)
}

func writeGuardrailStop(w http.ResponseWriter, provider budget.Provider, kind, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(blockedHeader, kind)
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, guardrailStopBody(provider, kind, message))
}

// guardrailStopBody returns an OpenAI-shaped error for every route except
// Anthropic, which uses the {"type":"error","error":{...}} envelope. Both
// carry the same guardrail type and message.
func guardrailStopBody(provider budget.Provider, kind, message string) string {
	var payload any
	if provider == budget.ProviderAnthropic {
		payload = anthropicStopBody{
			Type: "error",
			Error: anthropicStopError{
				Type:    kind,
				Message: message,
			},
		}
	} else {
		payload = openAIStopBody{Error: openAIStopError{
			Message: message,
			Type:    kind,
		}}
	}
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(payload); err != nil {
		return `{"error":{"message":"` + message + `","type":"` + kind + `"}}`
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func loopStopBody(provider budget.Provider) string {
	return guardrailStopBody(provider, loopBreakerType, loopStopMessage)
}

func budgetStopBody(provider budget.Provider) string {
	return guardrailStopBody(provider, budgetBreakerType, budgetStopMessage)
}
