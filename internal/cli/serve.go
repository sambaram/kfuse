package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/daemon"
	"github.com/sambaram/kfuse/internal/extensions"
	"github.com/sambaram/kfuse/internal/proc"
	"github.com/sambaram/kfuse/internal/proxy"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/state"
)

// ServeOptions configures the standalone loopback proxy used by IDE agents.
type ServeOptions struct {
	BudgetUSD          float64
	DailyBudgetUSD     float64
	Mode               scanner.Mode
	Port               int
	Stderr             io.Writer
	AnthropicUpstream  string
	OpenAIUpstream     string
	GeminiUpstream     string
	OpenRouterUpstream string
	GrokUpstream       string
	DeepSeekUpstream   string
	CustomUpstreams    map[string]string
	Upstreams          map[string]string
	Allowlist          []string
	ExplicitUpstream   bool
	Guardrails         bool
	DenyShell          []string
	DenyPaths          []string
	WebhookURL         string
	WarnAt             float64
	MaxHourlyRate      float64
	BurnRateMultiplier float64
	BurnRateWindowSec  int
	IncidentBufferSize int
	CustomSecrets      []string
	DowngradeAt        float64
	FallbackModel      string
	// FallbackInputPer1M and FallbackOutputPer1M override the conservative
	// USD/MTok rate used for models missing from every pricing source.
	FallbackInputPer1M  float64
	FallbackOutputPer1M float64
	RulesDir            string
	// ModelPricing overrides or adds per-1M-token USD rates by model ID.
	ModelPricing map[string]budget.ModelPrice
	// Pricing cache controls. Empty path/URL/client use production defaults.
	PricingCachePath  string
	PricingURL        string
	PricingClient     *http.Client
	AutoUpdatePricing bool
	// Offline disables the background pricing refresh. The embedded and local
	// catalogs are still loaded.
	Offline       bool
	LoopThreshold int
	LoopWindowSec int
	LoopMode      string
	Extension     extensions.Hook
	AgentType     string
	// Cloud is an optional kfuse-cloud client created by `kfuse login`.
	Cloud *cloud.Client
	// CloudPolicyTimeout and CloudRefreshInterval override the production
	// timings, which keeps tests fast and deterministic.
	CloudPolicyTimeout   time.Duration
	CloudRefreshInterval time.Duration
	LogPath              string
	StatePath            string
	AuditPath            string
	VirtualKeys          bool
	FailOpen             bool
	FailOpenSet          bool
	// PIDPath overrides ~/.kfuse/daemon.pid (or the StatePath directory).
	PIDPath string
	// Ready, if non-nil, receives the bound address once the listener is up.
	// Tests use it to connect before cancelling the context.
	Ready func(addr net.Addr)
}

// ServeSummary is the post-session report for `kfuse serve`.
type ServeSummary struct {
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

// Serve runs the loopback proxy on a fixed port until ctx is cancelled. It is
// the background counterpart to Run: no child process is launched, so IDE
// extensions can point their custom base URL at kfuse continuously.
func Serve(ctx context.Context, opts ServeOptions) (ServeSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Mode == "" {
		opts.Mode = scanner.ModeRedact
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.AgentType == "" {
		opts.AgentType = "api"
	}
	// Reject invalid limits before binding or opening session files.
	if opts.BudgetUSD <= 0 || math.IsNaN(opts.BudgetUSD) || math.IsInf(opts.BudgetUSD, 0) {
		return ServeSummary{}, fmt.Errorf("budget must be a positive finite USD amount")
	}
	if opts.DailyBudgetUSD < 0 || math.IsNaN(opts.DailyBudgetUSD) || math.IsInf(opts.DailyBudgetUSD, 0) {
		return ServeSummary{}, fmt.Errorf("daily budget must be a non-negative finite USD amount")
	}
	if opts.DowngradeAt < 0 || opts.DowngradeAt > 1 || math.IsNaN(opts.DowngradeAt) || math.IsInf(opts.DowngradeAt, 0) {
		return ServeSummary{}, fmt.Errorf("downgrade ratio must be between 0 and 1")
	}
	if opts.Port < 0 || opts.Port > 65535 {
		return ServeSummary{}, fmt.Errorf("port must be between 0 and 65535")
	}

	inherited := applyInheritedUpstreams(Options{
		AnthropicUpstream: opts.AnthropicUpstream,
		OpenAIUpstream:    opts.OpenAIUpstream,
		ExplicitUpstream:  opts.ExplicitUpstream,
		Env:               os.Environ(),
	})
	opts.AnthropicUpstream = inherited.AnthropicUpstream
	opts.OpenAIUpstream = inherited.OpenAIUpstream

	if opts.Port > 0 {
		if err := daemon.EnsurePortForServe(opts.Port); err != nil {
			return ServeSummary{}, err
		}
	}
	listenAddr := fmt.Sprintf("127.0.0.1:%d", opts.Port)
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return ServeSummary{}, fmt.Errorf("listen on %s: %w", listenAddr, err)
	}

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
		Guardrails:           opts.Guardrails,
		DenyShell:            opts.DenyShell,
		DenyPaths:            opts.DenyPaths,
		WebhookURL:           opts.WebhookURL,
		WarnAt:               opts.WarnAt,
		MaxHourlyRate:        opts.MaxHourlyRate,
		BurnRateMultiplier:   opts.BurnRateMultiplier,
		BurnRateWindowSec:    opts.BurnRateWindowSec,
		IncidentBufferSize:   opts.IncidentBufferSize,
		CustomSecrets:        opts.CustomSecrets,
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
		Extension:            opts.Extension,
		AgentType:            opts.AgentType,
		Cloud:                opts.Cloud,
		CloudPolicyTimeout:   opts.CloudPolicyTimeout,
		CloudRefreshInterval: opts.CloudRefreshInterval,
		LogPath:              opts.LogPath,
		StatePath:            opts.StatePath,
		AuditPath:            opts.AuditPath,
		VirtualKeys:          opts.VirtualKeys,
		FailOpen:             opts.FailOpen,
		FailOpenSet:          opts.FailOpenSet,
	})
	if err != nil {
		_ = listener.Close()
		return ServeSummary{}, err
	}
	defer sess.shutdown("")

	pidPath := servePIDPath(opts)
	if pidPath != "" {
		if err := proc.Write(pidPath, os.Getpid()); err != nil {
			fmt.Fprintf(sess.live, "[KFUSE] warning: daemon PID file not written: %v\n", err)
		} else {
			defer func() { _ = proc.RemoveIfOwned(pidPath, os.Getpid()) }()
		}
	}

	pruneStatePath := opts.StatePath
	if pruneStatePath == "" {
		pruneStatePath = sess.statePath
	}
	pruneCtx, cancelPrune := context.WithCancel(ctx)
	defer cancelPrune()
	if pruneStatePath != "" {
		_, _ = state.PruneDeadSessions(pruneStatePath, time.Now(), nil)
		go pruneDeadSessionsPeriodically(pruneCtx, pruneStatePath)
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

	printServeBanner(sess, listener.Addr().String(), opts)
	if opts.Ready != nil {
		opts.Ready(listener.Addr())
	}

	var serveFailure error
	shutDownServer := true
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		// Serve returned on its own; the channel is already drained.
		shutDownServer = false
		_ = listener.Close()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveFailure = fmt.Errorf("proxy server: %w", err)
		}
	}
	if shutDownServer {
		serveFailure = shutdownServer(server, listener, serveErr)
	}

	stats := sess.handler.Stats()
	snapshot := sess.tracker.Snapshot()
	summary := ServeSummary{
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
	sess.shutdown(fmt.Sprintf("[KFUSE] serve stopped: spend=$%.6f tripped=%t secrets=%d requests=%d",
		snapshot.SpentUSD, snapshot.Tripped, stats.SecretsCaught, stats.Requests))
	printServeSummary(sess.ui, summary)
	return summary, serveFailure
}

// builtinRouteNames lists the routes every session registers. Any other route
// name (outside the custom/ namespace) is a configured upstreams: alias.
var builtinRouteNames = map[string]struct{}{
	"anthropic":  {},
	"openai":     {},
	"gemini":     {},
	"openrouter": {},
	"grok":       {},
	"deepseek":   {},
}

func isBuiltinRouteName(name string) bool {
	_, ok := builtinRouteNames[name]
	return ok
}

func printServeBanner(sess *session, addr string, opts ServeOptions) {
	base := "http://" + addr
	fmt.Fprintln(sess.ui, "\n[KFUSE] ================= KFUSE SERVE ===================")
	fmt.Fprintf(sess.ui, "[KFUSE] listening   : %s (loopback only)\n", base)
	fmt.Fprintf(sess.ui, "[KFUSE] Anthropic   : %s%s\n", base, proxy.AnthropicPrefix)
	fmt.Fprintf(sess.ui, "[KFUSE] OpenAI      : %s%s  (with /v1: %s%s/v1)\n",
		base, proxy.OpenAIPrefix, base, proxy.OpenAIPrefix)
	fmt.Fprintf(sess.ui, "[KFUSE] Gemini      : %s%s\n", base, proxy.GeminiPrefix)
	fmt.Fprintf(sess.ui, "[KFUSE] OpenRouter  : %s%s\n", base, proxy.OpenRouterPrefix)
	fmt.Fprintf(sess.ui, "[KFUSE] Grok        : %s%s\n", base, proxy.GrokPrefix)
	fmt.Fprintf(sess.ui, "[KFUSE] DeepSeek    : %s%s  (with /v1: %s%s/v1)\n",
		base, proxy.DeepSeekPrefix, base, proxy.DeepSeekPrefix)
	fmt.Fprintf(sess.ui, "[KFUSE] Upstream    : %s%s/<host>/<path>  (e.g. %s%s/api.groq.com/v1)\n",
		base, proxy.UpstreamPrefix, base, proxy.UpstreamPrefix)
	for _, route := range sess.handler.Routes() {
		switch {
		case strings.HasPrefix(route.Name, "custom/"):
			fmt.Fprintf(sess.ui, "[KFUSE] Custom      : %s%s -> %s\n", base, route.Prefix, route.Target)
		case !isBuiltinRouteName(route.Name):
			fmt.Fprintf(sess.ui, "[KFUSE] Alias       : %s%s -> %s\n", base, route.Prefix, route.Target)
		}
	}
	if opts.DailyBudgetUSD > 0 {
		fmt.Fprintf(sess.ui, "[KFUSE] budget      : $%.2f session, $%.2f daily (mode %s)\n",
			opts.BudgetUSD, opts.DailyBudgetUSD, opts.Mode)
	} else {
		fmt.Fprintf(sess.ui, "[KFUSE] budget      : $%.2f (mode %s)\n", opts.BudgetUSD, opts.Mode)
	}
	if opts.DowngradeAt > 0 && strings.TrimSpace(opts.FallbackModel) != "" {
		fmt.Fprintf(sess.ui, "[KFUSE] downgrade   : at %.0f%% -> %s\n",
			opts.DowngradeAt*100, opts.FallbackModel)
	}
	switch {
	case sess.alerts != nil:
		fmt.Fprintf(sess.ui, "[KFUSE] session log : %s\n", sess.logPath)
	case sess.logErr != "":
		fmt.Fprintf(sess.ui, "[KFUSE] session log : disabled (%s)\n", sess.logErr)
	}
	switch {
	case sess.state != nil:
		fmt.Fprintf(sess.ui, "[KFUSE] daily state : %s\n", sess.statePath)
	case sess.stateErr != "":
		fmt.Fprintf(sess.ui, "[KFUSE] daily state : disabled (%s)\n", sess.stateErr)
	}
	switch {
	case sess.audit != nil:
		fmt.Fprintf(sess.ui, "[KFUSE] audit log   : %s\n", sess.auditPath)
	case sess.auditErr != "":
		fmt.Fprintf(sess.ui, "[KFUSE] audit log   : disabled (%s)\n", sess.auditErr)
	}
	fmt.Fprintln(sess.ui, "[KFUSE] press Ctrl+C to stop")
	fmt.Fprintln(sess.ui, "[KFUSE] ===================================================")
}

func printServeSummary(w io.Writer, summary ServeSummary) {
	percent := 0.0
	if summary.BudgetUSD > 0 {
		percent = summary.SpentUSD / summary.BudgetUSD * 100
	}
	breaker := "OK"
	if summary.BudgetTripped {
		breaker = "TRIPPED - HTTP 429 hard stop active"
	}

	fmt.Fprintln(w, "\n[KFUSE] ================= SERVE SUMMARY ===================")
	fmt.Fprintf(w, "[KFUSE] requests       : %d\n", summary.Requests)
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

const staleSessionPruneInterval = 30 * time.Second

func servePIDPath(opts ServeOptions) string {
	if strings.TrimSpace(opts.PIDPath) != "" {
		return opts.PIDPath
	}
	if strings.TrimSpace(opts.StatePath) != "" {
		return proc.Path(filepath.Dir(opts.StatePath))
	}
	dir, err := state.DefaultDir()
	if err != nil {
		return ""
	}
	return proc.Path(dir)
}

func pruneDeadSessionsPeriodically(ctx context.Context, path string) {
	ticker := time.NewTicker(staleSessionPruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = state.PruneDeadSessions(path, time.Now(), nil)
		}
	}
}
