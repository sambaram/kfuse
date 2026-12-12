// Package cli runs a child coding agent behind the kfuse loopback proxy.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/extensions"
	"github.com/sambaram/kfuse/internal/proxy"
	"github.com/sambaram/kfuse/internal/receipt"
	"github.com/sambaram/kfuse/internal/scanner"
)

// Options configures one kfuse session.
type Options struct {
	BudgetUSD          float64
	DailyBudgetUSD     float64
	Mode               scanner.Mode
	Command            []string
	Stdin              io.Reader
	Stdout             io.Writer
	Stderr             io.Writer
	Env                []string
	AnthropicUpstream  string
	OpenAIUpstream     string
	GeminiUpstream     string
	OpenRouterUpstream string
	GrokUpstream       string
	DeepSeekUpstream   string
	CustomUpstreams    map[string]string
	// Upstreams maps OpenAI-compatible aliases to origins served at /<alias>.
	Upstreams map[string]string
	// Allowlist holds user-supplied credential allowlist entries.
	Allowlist []string
	// DowngradeAt and FallbackModel enable automatic model downgrading.
	DowngradeAt   float64
	FallbackModel string
	// FallbackInputPer1M and FallbackOutputPer1M override the conservative
	// USD/MTok rate used for models missing from every pricing source.
	FallbackInputPer1M  float64
	FallbackOutputPer1M float64
	// RulesDir overrides ~/.kfuse/rules for tests or embedders.
	RulesDir string
	// ModelPricing overrides or adds per-1M-token USD rates by model ID.
	ModelPricing map[string]budget.ModelPrice
	// Pricing cache controls. Empty path/URL/client use production defaults.
	PricingCachePath  string
	PricingURL        string
	PricingClient     *http.Client
	AutoUpdatePricing bool
	// Offline disables the background pricing refresh. The embedded and local
	// catalogs are still loaded.
	Offline bool
	// Loop detection is disabled when LoopThreshold or LoopWindowSec is zero.
	LoopThreshold int
	LoopWindowSec int
	LoopMode      string
	// Extension is an optional commercial hook supplied by a private build.
	Extension extensions.Hook
	// AgentType is a sanitized label used for quota leases and cloud events.
	AgentType string
	// Cloud is an optional kfuse-cloud client created by `kfuse login`.
	Cloud *cloud.Client
	// CloudPolicyTimeout and CloudRefreshInterval override the production
	// timings, which keeps tests fast and deterministic.
	CloudPolicyTimeout   time.Duration
	CloudRefreshInterval time.Duration
	// LogPath overrides the live-alert log location. Empty means
	// ~/.kfuse/latest.log.
	LogPath string
	// StatePath and AuditPath override the persistent daily-state and audit
	// locations. Empty means ~/.kfuse/state.json and ~/.kfuse/audit.jsonl.
	StatePath string
	AuditPath string
	// Guardrails enables SSE tool denial loaded from .kfuse.yaml.
	Guardrails bool
	DenyShell  []string
	DenyPaths  []string
	// ExplicitUpstream means --upstream was passed. Inheritance from
	// ANTHROPIC_BASE_URL, OPENAI_BASE_URL, and Claude settings is skipped.
	ExplicitUpstream bool
	// ClaudeSettingsPath overrides ~/.claude/settings.json for tests.
	// Empty uses the home-directory file.
	ClaudeSettingsPath string
	// Receipt prints the compact end-of-session ASCII receipt.
	Receipt bool
	// WebhookURL receives sanitized rule alerts. Empty disables them.
	WebhookURL string
	// OnLimit is "block" or "ask".
	OnLimit string
}

// Summary is the concise post-session report printed to stderr.
type Summary struct {
	ExitCode         int
	SpentUSD         float64
	BudgetUSD        float64
	BudgetTripped    bool
	DailySpendUSD    float64
	DailyBudgetUSD   float64
	SecretsCaught    int64
	SecretRequests   int64
	RedactedRequests int64
	BlockedRequests  int64
	BudgetRejected   int64
	LoopRejected     int64
	ShadowWouldBlock int64
	ShadowWouldTrip  int64
	ShadowSavedUSD   float64
	Requests         int64
	LogPath          string
	LogErr           string
	StatePath        string
	StateErr         string
	AuditPath        string
	AuditErr         string
}

// Runner owns the proxy lifecycle and the child process.
type Runner struct {
	opts Options
}

// NewRunner creates a runner. Run validates the options.
func NewRunner(opts Options) *Runner {
	return &Runner{opts: opts}
}

// Run starts the loopback proxy, launches the child agent, forwards its stdio
// and termination signals, then shuts the proxy down and prints a summary.
func (r *Runner) Run(ctx context.Context) (Summary, error) {
	opts := r.opts
	if ctx == nil {
		ctx = context.Background()
	}
	if len(opts.Command) == 0 {
		return Summary{}, fmt.Errorf("no command supplied")
	}
	if opts.Mode == "" {
		opts.Mode = scanner.ModeRedact
	}
	if opts.Stdin == nil {
		opts.Stdin = os.Stdin
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.Env == nil {
		opts.Env = os.Environ()
	}
	if opts.AgentType == "" && len(opts.Command) > 0 {
		name := filepath.Base(opts.Command[0])
		opts.AgentType = strings.TrimSuffix(name, filepath.Ext(name))
	}
	// Reject invalid limits before opening the live log, state, or audit files.
	if opts.BudgetUSD <= 0 || math.IsNaN(opts.BudgetUSD) || math.IsInf(opts.BudgetUSD, 0) {
		return Summary{}, fmt.Errorf("budget must be a positive finite USD amount")
	}
	if opts.DailyBudgetUSD < 0 || math.IsNaN(opts.DailyBudgetUSD) || math.IsInf(opts.DailyBudgetUSD, 0) {
		return Summary{}, fmt.Errorf("daily budget must be a non-negative finite USD amount")
	}
	if opts.DowngradeAt < 0 || opts.DowngradeAt > 1 || math.IsNaN(opts.DowngradeAt) || math.IsInf(opts.DowngradeAt, 0) {
		return Summary{}, fmt.Errorf("downgrade ratio must be between 0 and 1")
	}

	// Live alerts must never touch the child's terminal: full-screen agents
	// own stderr while they run. Sanitized alerts go to the session log and
	// stderr is reserved for pre-launch notices and the post-exit summary.
	opts = applyInheritedUpstreams(opts)
	sess, err := newSession(sessionConfig{
		BudgetUSD:            opts.BudgetUSD,
		DailyBudgetUSD:       opts.DailyBudgetUSD,
		Mode:                 opts.Mode,
		Stderr:               opts.Stderr,
		AnthropicUpstream:    opts.AnthropicUpstream,
		OpenAIUpstream:       opts.OpenAIUpstream,
		GeminiUpstream:       opts.GeminiUpstream,
		OpenRouterUpstream:   opts.OpenRouterUpstream,
		GrokUpstream:         opts.GrokUpstream,
		DeepSeekUpstream:     opts.DeepSeekUpstream,
		CustomUpstreams:      opts.CustomUpstreams,
		Upstreams:            opts.Upstreams,
		Allowlist:            opts.Allowlist,
		DowngradeAt:          opts.DowngradeAt,
		FallbackModel:        opts.FallbackModel,
		FallbackInputPer1M:   opts.FallbackInputPer1M,
		FallbackOutputPer1M:  opts.FallbackOutputPer1M,
		RulesDir:             opts.RulesDir,
		ModelPricing:         opts.ModelPricing,
		PricingCachePath:     opts.PricingCachePath,
		PricingURL:           opts.PricingURL,
		PricingClient:        opts.PricingClient,
		AutoUpdatePricing:    opts.AutoUpdatePricing,
		Offline:              opts.Offline,
		LoopThreshold:        opts.LoopThreshold,
		LoopWindowSec:        opts.LoopWindowSec,
		LoopMode:             opts.LoopMode,
		Guardrails:           opts.Guardrails,
		DenyShell:            opts.DenyShell,
		DenyPaths:            opts.DenyPaths,
		WebhookURL:           opts.WebhookURL,
		OnLimit:              opts.OnLimit,
		Stdin:                opts.Stdin,
		Extension:            opts.Extension,
		AgentType:            opts.AgentType,
		Cloud:                opts.Cloud,
		CloudPolicyTimeout:   opts.CloudPolicyTimeout,
		CloudRefreshInterval: opts.CloudRefreshInterval,
		LogPath:              opts.LogPath,
		StatePath:            opts.StatePath,
		AuditPath:            opts.AuditPath,
	})
	if err != nil {
		return Summary{}, err
	}
	defer sess.shutdown("")
	sess.announceLog()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return Summary{}, fmt.Errorf("start loopback listener: %w", err)
	}

	server := &http.Server{
		Handler:           sess.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          log.New(sess.live, "[kfuse http] ", 0),
	}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.Serve(listener)
	}()

	baseURL := "http://" + listener.Addr().String()
	anthropicBase := baseURL + proxy.AnthropicPrefix
	// Codex and other OpenAI clients append /chat/completions when the base
	// already ends in /v1. The route still accepts both forms.
	openAIBase := baseURL + proxy.OpenAIPrefix + "/v1"

	fmt.Fprintf(sess.ui, "[KFUSE] listening on %s (loopback only)\n", listener.Addr().String())
	fmt.Fprintf(sess.ui, "[KFUSE] ANTHROPIC_BASE_URL=%s\n", anthropicBase)
	fmt.Fprintf(sess.ui, "[KFUSE] OPENAI_BASE_URL=%s\n", openAIBase)
	fmt.Fprintf(sess.ui, "[KFUSE] endpoints: %s%s %s%s %s%s\n",
		baseURL, proxy.GeminiPrefix, baseURL, proxy.OpenRouterPrefix, baseURL, proxy.GrokPrefix)
	for _, route := range sess.handler.Routes() {
		if strings.HasPrefix(route.Name, "custom/") {
			fmt.Fprintf(sess.ui, "[KFUSE] endpoint : %s%s\n", baseURL, route.Prefix)
		}
	}
	if opts.DailyBudgetUSD > 0 {
		fmt.Fprintf(sess.ui, "[KFUSE] budget $%.2f | daily $%.2f | mode %s\n",
			opts.BudgetUSD, opts.DailyBudgetUSD, opts.Mode)
	} else {
		fmt.Fprintf(sess.ui, "[KFUSE] budget $%.2f | mode %s\n", opts.BudgetUSD, opts.Mode)
	}
	if opts.DowngradeAt > 0 && strings.TrimSpace(opts.FallbackModel) != "" {
		fmt.Fprintf(sess.ui, "[KFUSE] downgrade: at %.0f%% -> %s\n",
			opts.DowngradeAt*100, opts.FallbackModel)
	}

	child := exec.Command(opts.Command[0], opts.Command[1:]...)
	child.Env = envWithOverrides(opts.Env,
		[2]string{"ANTHROPIC_BASE_URL", anthropicBase},
		[2]string{"OPENAI_BASE_URL", openAIBase},
	)
	child.Stdin = opts.Stdin
	child.Stdout = opts.Stdout
	child.Stderr = opts.Stderr

	if err := ctx.Err(); err != nil {
		_ = shutdownServer(server, listener, serveErr)
		return Summary{}, err
	}
	if err := child.Start(); err != nil {
		_ = shutdownServer(server, listener, serveErr)
		return Summary{}, fmt.Errorf("start %s: %w", opts.Command[0], err)
	}

	stopSignals := watchSignals(child)
	waitDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			if child.Process != nil {
				_ = child.Process.Kill()
			}
		case <-waitDone:
		}
	}()

	waitErr := child.Wait()
	close(waitDone)
	stopSignals()

	exitCode := 0
	var runErr error
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
			if exitCode < 0 {
				exitCode = 1
			}
		} else {
			runErr = fmt.Errorf("wait for child: %w", waitErr)
			exitCode = 1
		}
	}

	serverErr := shutdownServer(server, listener, serveErr)
	stats := sess.handler.Stats()
	snapshot := sess.tracker.Snapshot()
	receiptData := sess.receiptData()
	summary := Summary{
		ExitCode:         exitCode,
		SpentUSD:         snapshot.SpentUSD,
		BudgetUSD:        snapshot.LimitUSD,
		BudgetTripped:    snapshot.Tripped,
		DailySpendUSD:    snapshot.DailySpentUSD,
		DailyBudgetUSD:   snapshot.DailyLimitUSD,
		SecretsCaught:    stats.SecretsCaught,
		SecretRequests:   stats.SecretRequests,
		RedactedRequests: stats.RedactedRequests,
		BlockedRequests:  stats.BlockedRequests,
		BudgetRejected:   stats.BudgetRejected,
		LoopRejected:     stats.LoopRejected,
		ShadowWouldBlock: stats.ShadowWouldBlock,
		ShadowWouldTrip:  stats.ShadowWouldTrip,
		ShadowSavedUSD:   stats.ShadowSavedUSD,
		Requests:         stats.Requests,
		LogPath:          sess.logPath,
		LogErr:           sess.logErr,
		StatePath:        sess.statePath,
		StateErr:         sess.stateErr,
		AuditPath:        sess.auditPath,
		AuditErr:         sess.auditErr,
	}
	sess.shutdown(fmt.Sprintf("[KFUSE] session ended: exit=%d spend=$%.6f tripped=%t secrets=%d",
		exitCode, snapshot.SpentUSD, snapshot.Tripped, stats.SecretsCaught))
	printSummary(sess.ui, summary)
	if opts.Receipt {
		receipt.Render(sess.ui, receiptData)
	}

	if serverErr != nil {
		return summary, serverErr
	}
	return summary, runErr
}

func printSummary(w io.Writer, summary Summary) {
	percent := 0.0
	if summary.BudgetUSD > 0 {
		percent = summary.SpentUSD / summary.BudgetUSD * 100
	}
	breaker := "OK"
	if summary.BudgetTripped {
		breaker = "TRIPPED - HTTP 429 hard stop active"
	}

	fmt.Fprintln(w, "\n[KFUSE] ================= SESSION SUMMARY =================")
	fmt.Fprintf(w, "[KFUSE] exit code      : %d\n", summary.ExitCode)
	fmt.Fprintf(w, "[KFUSE] spend          : $%.6f of $%.2f (%.2f%%)\n", summary.SpentUSD, summary.BudgetUSD, percent)
	if summary.DailyBudgetUSD > 0 {
		fmt.Fprintf(w, "[KFUSE] daily spend    : $%.6f of $%.2f\n", summary.DailySpendUSD, summary.DailyBudgetUSD)
	} else if summary.DailySpendUSD > 0 {
		fmt.Fprintf(w, "[KFUSE] daily spend    : $%.6f (no daily cap)\n", summary.DailySpendUSD)
	}
	fmt.Fprintf(w, "[KFUSE] budget breaker : %s\n", breaker)
	fmt.Fprintf(w, "[KFUSE] secrets caught : %d in %d request(s)\n", summary.SecretsCaught, summary.SecretRequests)
	fmt.Fprintf(w, "[KFUSE] secret actions : %d redacted, %d blocked\n", summary.RedactedRequests, summary.BlockedRequests)
	if summary.BudgetRejected > 0 {
		fmt.Fprintf(w, "[KFUSE] requests refused by breaker: %d\n", summary.BudgetRejected)
	}
	if summary.LoopRejected > 0 {
		fmt.Fprintf(w, "[KFUSE] requests stopped by loop breaker: %d\n", summary.LoopRejected)
	}
	if summary.ShadowWouldBlock > 0 || summary.ShadowWouldTrip > 0 || summary.ShadowSavedUSD > 0 {
		fmt.Fprintf(w, "[KFUSE] SHADOW DRY-RUN: would block %d secret leak(s), would trip %d time(s), estimated savings $%.6f\n",
			summary.ShadowWouldBlock, summary.ShadowWouldTrip, summary.ShadowSavedUSD)
	}
	switch {
	case summary.LogPath != "" && summary.LogErr == "":
		fmt.Fprintf(w, "[KFUSE] session log    : %s\n", summary.LogPath)
	case summary.LogPath != "":
		fmt.Fprintf(w, "[KFUSE] session log    : %s (unavailable: %s)\n", summary.LogPath, summary.LogErr)
	case summary.LogErr != "":
		fmt.Fprintf(w, "[KFUSE] session log    : unavailable (%s)\n", summary.LogErr)
	}
	switch {
	case summary.StatePath != "":
		fmt.Fprintf(w, "[KFUSE] daily state    : %s\n", summary.StatePath)
	case summary.StateErr != "":
		fmt.Fprintf(w, "[KFUSE] daily state    : unavailable (%s)\n", summary.StateErr)
	}
	switch {
	case summary.AuditPath != "":
		fmt.Fprintf(w, "[KFUSE] audit log      : %s\n", summary.AuditPath)
	case summary.AuditErr != "":
		fmt.Fprintf(w, "[KFUSE] audit log      : unavailable (%s)\n", summary.AuditErr)
	}
	fmt.Fprintln(w, "[KFUSE] ===================================================")
}

func shutdownServer(server *http.Server, listener net.Listener, serveErr <-chan error) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		_ = server.Close()
	}
	_ = listener.Close()
	err := <-serveErr
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("proxy server: %w", err)
	}
	return nil
}

func watchSignals(child *exec.Cmd) func() {
	ch := make(chan os.Signal, 4)
	notifySignals(ch)
	done := make(chan struct{})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			signal.Stop(ch)
			close(done)
		})
	}

	go func() {
		count := 0
		for {
			select {
			case sig := <-ch:
				if sig == nil || child.Process == nil {
					continue
				}
				count++
				if count == 1 {
					// On Unix this forwards SIGINT/SIGTERM. On Windows the child
					// normally receives the console Ctrl+C directly; Process.Signal
					// reports that interrupt forwarding is unsupported.
					_ = forwardSignal(child.Process, sig)
				} else {
					_ = child.Process.Kill()
				}
			case <-done:
				return
			}
		}
	}()
	return stop
}

func lookupEnv(env []string, key string) (string, bool) {
	value := ""
	found := false
	for _, entry := range env {
		k, v, ok := strings.Cut(entry, "=")
		if ok && k == key {
			value, found = v, true
		}
	}
	return value, found
}

// ExplicitUpstreamURL validates --upstream and returns the base stored for
// both the Anthropic and OpenAI routes. A trailing /v1 is removed so the
// local route suffix is not doubled. Loopback kfuse URLs are rejected.
func ExplicitUpstreamURL(raw string) (string, error) {
	next, ok := inheritedUpstream(raw)
	if !ok {
		return "", fmt.Errorf("--upstream must be an http(s) URL without a query, fragment, or user info, and must not point at kfuse")
	}
	return next, nil
}

// applyInheritedUpstreams points the Anthropic and OpenAI routes at an
// existing provider base URL. A non-default upstream already loaded from
// config, or ExplicitUpstream from --upstream, wins. Loopback kfuse URLs are
// ignored so a previous session cannot proxy to itself.
func applyInheritedUpstreams(opts Options) Options {
	if opts.ExplicitUpstream {
		return opts
	}
	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	if !explicitOrigin(opts.AnthropicUpstream, config.DefaultAnthropic) {
		if value, ok := lookupEnv(env, "ANTHROPIC_BASE_URL"); ok && strings.TrimSpace(value) != "" {
			if next, good := inheritedUpstream(value); good {
				opts.AnthropicUpstream = next
			}
		} else if value := claudeSettingsAnthropicBase(opts.ClaudeSettingsPath); value != "" {
			if next, good := inheritedUpstream(value); good {
				opts.AnthropicUpstream = next
			}
		}
	}
	if !explicitOrigin(opts.OpenAIUpstream, config.DefaultOpenAI) {
		if value, ok := lookupEnv(env, "OPENAI_BASE_URL"); ok && strings.TrimSpace(value) != "" {
			if next, good := inheritedUpstream(value); good {
				opts.OpenAIUpstream = next
			}
		}
	}
	return opts
}

func explicitOrigin(value, fallback string) bool {
	value = strings.TrimSpace(value)
	return value != "" && value != fallback
}

func inheritedUpstream(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || isKfuseBaseURL(raw) {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", false
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	path = strings.TrimSuffix(path, "/v1")
	if path == "/" {
		path = ""
	}
	return u.Scheme + "://" + u.Host + path, true
}

func isKfuseBaseURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "localhost", "::1":
	default:
		return false
	}
	path := strings.TrimSuffix(u.Path, "/")
	return path == proxy.AnthropicPrefix || strings.HasPrefix(path, proxy.AnthropicPrefix+"/") ||
		path == proxy.OpenAIPrefix || strings.HasPrefix(path, proxy.OpenAIPrefix+"/")
}

func claudeSettingsAnthropicBase(path string) string {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		path = filepath.Join(home, ".claude", "settings.json")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 || len(data) > 1<<20 {
		return ""
	}
	var settings struct {
		Env map[string]string `json:"env"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		return ""
	}
	return strings.TrimSpace(settings.Env["ANTHROPIC_BASE_URL"])
}

func envWithOverrides(base []string, overrides ...[2]string) []string {
	drop := make(map[string]struct{}, len(overrides))
	for _, override := range overrides {
		drop[envKey(override[0])] = struct{}{}
	}

	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		key, _, found := strings.Cut(entry, "=")
		if !found {
			out = append(out, entry)
			continue
		}
		if _, replaced := drop[envKey(key)]; replaced {
			continue
		}
		out = append(out, entry)
	}
	for _, override := range overrides {
		out = append(out, override[0]+"="+override[1])
	}
	return out
}

func envKey(key string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(key)
	}
	return key
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}
