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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/extensions"
	"github.com/sambaram/kfuse/internal/netguard"
	"github.com/sambaram/kfuse/internal/proxy"
	"github.com/sambaram/kfuse/internal/receipt"
	"github.com/sambaram/kfuse/internal/sandbox"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/pkg/redactor"
)

// Options configures one kfuse session.
type Options struct {
	BudgetUSD      float64
	DailyBudgetUSD float64
	Mode           scanner.Mode
	Command        []string
	// UpstreamURL, when set, points the child at an already-running kfuse daemon
	// instead of starting a local loopback proxy.
	UpstreamURL        string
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
	Allowlist          []string
	WarnAt             float64
	MaxHourlyRate      float64
	BurnRateMultiplier float64
	BurnRateWindowSec  int
	IncidentBufferSize int
	IncidentDir        string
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
	// SandboxMode is "off", "warn", or "enforce" ("" behaves as off). The CLI
	// resolves "auto" before constructing the runner.
	SandboxMode string
	// SandboxWorkspace is the only writable root. Empty uses the process
	// working directory.
	SandboxWorkspace string
	// ScrubEnv removes credential environment variables from the child.
	ScrubEnv bool
	// EnvAllowlist names variables that survive scrubbing.
	EnvAllowlist []string
	// AllowedDomains is the egress allowlist for the child's forward proxy.
	// Empty uses the safe registry defaults.
	AllowedDomains []string
	// NoNet blocks every non-loopback destination.
	NoNet bool
	// Audit turns the network and sandbox guards into dry-run reporters.
	Audit bool
	// RedactOutput streams the child's stdout/stderr through the secret
	// redactor so harvested credentials never reach a terminal or log file.
	RedactOutput bool
	// CustomSecrets are extra regular expressions for output redaction.
	CustomSecrets []string
	// ExplicitUpstream means --upstream was passed. Inheritance from
	// ANTHROPIC_BASE_URL, OPENAI_BASE_URL, and Claude settings is skipped.
	ExplicitUpstream bool
	// ClaudeSettingsPath overrides ~/.claude/settings.json for tests.
	// Empty uses the home-directory file.
	ClaudeSettingsPath string
	// Receipt prints the compact end-of-session ASCII receipt.
	Receipt bool
	// Quiet suppresses kfuse's own startup banners and session summary while
	// keeping child stdio, enforcement, and sanitized logs unchanged.
	Quiet bool
	// WebhookURL receives sanitized rule alerts. Empty disables them.
	WebhookURL string
	// OnLimit is "block" or "ask".
	OnLimit string
	// VirtualKeys requires kfuse_vk_ authentication for strict-prod.
	VirtualKeys bool
	// FailOpen keeps unsigned team policy in Enforce. False is DENY_ALL.
	FailOpen bool
	// FailOpenSet reports that FailOpen was loaded from config or flags.
	FailOpenSet bool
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
	EgressBlocked    int64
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
	if strings.TrimSpace(opts.UpstreamURL) != "" {
		daemonBase, err := DaemonBaseURL(opts.UpstreamURL)
		if err != nil {
			return Summary{}, err
		}
		return r.runViaDaemon(ctx, opts, daemonBase)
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
	uiStderr := opts.Stderr
	if opts.Quiet {
		uiStderr = io.Discard
	}
	sess, err := newSession(sessionConfig{
		BudgetUSD:            opts.BudgetUSD,
		DailyBudgetUSD:       opts.DailyBudgetUSD,
		Mode:                 opts.Mode,
		Stderr:               uiStderr,
		AnthropicUpstream:    opts.AnthropicUpstream,
		OpenAIUpstream:       opts.OpenAIUpstream,
		GeminiUpstream:       opts.GeminiUpstream,
		OpenRouterUpstream:   opts.OpenRouterUpstream,
		GrokUpstream:         opts.GrokUpstream,
		DeepSeekUpstream:     opts.DeepSeekUpstream,
		CustomUpstreams:      opts.CustomUpstreams,
		Upstreams:            opts.Upstreams,
		Allowlist:            opts.Allowlist,
		WarnAt:               opts.WarnAt,
		MaxHourlyRate:        opts.MaxHourlyRate,
		BurnRateMultiplier:   opts.BurnRateMultiplier,
		BurnRateWindowSec:    opts.BurnRateWindowSec,
		IncidentBufferSize:   opts.IncidentBufferSize,
		IncidentDir:          opts.IncidentDir,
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
		Guardrails:           opts.Guardrails,
		DenyShell:            opts.DenyShell,
		DenyPaths:            opts.DenyPaths,
		WebhookURL:           opts.WebhookURL,
		OnLimit:              opts.OnLimit,
		Stdin:                opts.Stdin,
		Extension:            opts.Extension,
		AgentType:            opts.AgentType,
		VirtualKeys:          opts.VirtualKeys,
		FailOpen:             opts.FailOpen,
		FailOpenSet:          opts.FailOpenSet,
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
	if !opts.Quiet {
		sess.announceLog()
	}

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

	workspace := opts.SandboxWorkspace
	if workspace == "" {
		workspace, _ = os.Getwd()
	}
	egress, egressErr := netguard.Start(netguard.Policy{
		Allow: opts.AllowedDomains,
		NoNet: opts.NoNet,
		Audit: opts.Audit,
		OnViolation: func(v netguard.Violation) {
			alert := sandbox.Tripwire(v.Host, v.Reason, "")
			if opts.Audit {
				alert = sandbox.AuditNotice(v.Host, v.Reason, "")
			}
			fmt.Fprint(sess.ui, alert)
			if sess.live != nil {
				fmt.Fprintf(sess.live, "[KFUSE] egress blocked host=%s reason=%q\n", v.Host, v.Reason)
			}
		},
	})
	if egressErr != nil {
		fmt.Fprintf(sess.ui, "[KFUSE] egress proxy unavailable: %v\n", egressErr)
	} else {
		defer func() { _ = egress.Close() }()
	}
	childEnv := envWithOverrides(opts.Env,
		[2]string{"ANTHROPIC_BASE_URL", anthropicBase},
		[2]string{"OPENAI_BASE_URL", openAIBase},
	)
	if opts.VirtualKeys {
		if token := sess.virtualToken(); token != "" {
			childEnv = envWithOverrides(childEnv,
				[2]string{"ANTHROPIC_API_KEY", token},
				[2]string{"ANTHROPIC_AUTH_TOKEN", token},
				[2]string{"OPENAI_API_KEY", token},
				[2]string{"GEMINI_API_KEY", token},
				[2]string{"GOOGLE_API_KEY", token},
				[2]string{"OPENROUTER_API_KEY", token},
				[2]string{"DEEPSEEK_API_KEY", token},
				[2]string{"XAI_API_KEY", token},
				[2]string{"GROK_API_KEY", token},
			)
		}
	}
	if egress != nil {
		childEnv = mergeEnv(childEnv, egress.Env())
		if opts.NoNet {
			fmt.Fprintf(sess.ui, "[KFUSE] network lockdown: only loopback and the kfuse proxy are reachable (%s)\n", egress.URL())
		} else {
			fmt.Fprintf(sess.ui, "[KFUSE] egress allowlist active via %s\n", egress.URL())
		}
	}

	sandboxMode := opts.SandboxMode
	if sandboxMode == "" {
		sandboxMode = "off"
	}
	if opts.Audit && sandboxMode == "enforce" {
		sandboxMode = "warn"
	}
	parsedMode, modeErr := sandbox.ParseMode(sandboxMode)
	if modeErr != nil {
		parsedMode = sandbox.ModeOff
	}
	allowPort := 0
	if egress != nil {
		allowPort = listenerPort(egress.Addr())
	}
	sandboxCfg := sandbox.Config{
		Workspace:    workspace,
		Mode:         parsedMode,
		NoNet:        opts.NoNet,
		AllowTCPPort: allowPort,
		DenyPaths:    opts.DenyPaths,
		ScrubEnv:     opts.ScrubEnv,
		EnvAllowlist: opts.EnvAllowlist,
	}
	prepared := sandboxCfg.Prepare(opts.Command, childEnv)
	defer prepared.Cleaner()
	for _, note := range prepared.Notes {
		fmt.Fprintln(sess.ui, note)
	}

	childSummary, runErr, started := runPreparedChild(ctx, opts, sess.ui, prepared, egress)
	if !started {
		_ = shutdownServer(server, listener, serveErr)
		return Summary{}, runErr
	}
	exitCode := childSummary.ExitCode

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
		EgressBlocked:    childSummary.EgressBlocked,
		LogPath:          sess.logPath,
		LogErr:           sess.logErr,
		StatePath:        sess.statePath,
		StateErr:         sess.stateErr,
		AuditPath:        sess.auditPath,
		AuditErr:         sess.auditErr,
	}
	sess.shutdown(fmt.Sprintf("[KFUSE] session ended: exit=%d spend=$%.6f tripped=%t secrets=%d",
		exitCode, snapshot.SpentUSD, snapshot.Tripped, stats.SecretsCaught))
	if !opts.Quiet {
		printSummary(sess.ui, summary)
		if opts.Receipt {
			receipt.Render(sess.ui, receiptData)
		}
	}

	if serverErr != nil {
		return summary, serverErr
	}
	return summary, runErr
}

// DaemonBaseURL validates an active-daemon origin passed through --upstream-url
// and returns it without a trailing slash.
func DaemonBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("--upstream-url must be an http(s) origin")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("--upstream-url must be an http(s) origin")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("--upstream-url must not contain a query, fragment, or user info")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return "", fmt.Errorf("--upstream-url must be an origin without a path")
	}
	return parsed.Scheme + "://" + parsed.Host, nil
}

// runViaDaemon launches the child behind the active persistent daemon. It
// applies the same environment scrubbing, egress allowlist, output redaction,
// and kernel sandbox as a normal run without opening a second proxy session.
func (r *Runner) runViaDaemon(ctx context.Context, opts Options, daemonBase string) (Summary, error) {
	uiStderr := opts.Stderr
	if opts.Quiet {
		uiStderr = io.Discard
	}
	ui := &lockedWriter{w: uiStderr}
	workspace := opts.SandboxWorkspace
	if workspace == "" {
		workspace, _ = os.Getwd()
	}
	egress, egressErr := netguard.Start(netguard.Policy{
		Allow: opts.AllowedDomains,
		NoNet: opts.NoNet,
		Audit: opts.Audit,
		OnViolation: func(v netguard.Violation) {
			alert := sandbox.Tripwire(v.Host, v.Reason, "")
			if opts.Audit {
				alert = sandbox.AuditNotice(v.Host, v.Reason, "")
			}
			fmt.Fprint(ui, alert)
		},
	})
	if egressErr != nil {
		fmt.Fprintf(ui, "[KFUSE] egress proxy unavailable: %v\n", egressErr)
	} else {
		defer func() { _ = egress.Close() }()
	}

	childEnv := envWithOverrides(opts.Env,
		[2]string{"ANTHROPIC_BASE_URL", daemonBase + proxy.AnthropicPrefix},
		[2]string{"OPENAI_BASE_URL", daemonBase + proxy.OpenAIPrefix + "/v1"},
	)
	if egress != nil {
		childEnv = mergeEnv(childEnv, egress.Env())
		if opts.NoNet {
			fmt.Fprintf(ui, "[KFUSE] network lockdown: only loopback and the kfuse proxy are reachable (%s)\n", egress.URL())
		} else {
			fmt.Fprintf(ui, "[KFUSE] egress allowlist active via %s\n", egress.URL())
		}
	}
	fmt.Fprintf(ui, "[KFUSE] active daemon proxy: %s\n", daemonBase)

	sandboxMode := opts.SandboxMode
	if sandboxMode == "" {
		sandboxMode = "off"
	}
	if opts.Audit && sandboxMode == "enforce" {
		sandboxMode = "warn"
	}
	parsedMode, modeErr := sandbox.ParseMode(sandboxMode)
	if modeErr != nil {
		parsedMode = sandbox.ModeOff
	}
	allowPort := 0
	if egress != nil {
		allowPort = listenerPort(egress.Addr())
	} else if parsed, err := url.Parse(daemonBase); err == nil {
		if value, convErr := strconv.Atoi(parsed.Port()); convErr == nil {
			allowPort = value
		}
	}
	sandboxCfg := sandbox.Config{
		Workspace:    workspace,
		Mode:         parsedMode,
		NoNet:        opts.NoNet,
		AllowTCPPort: allowPort,
		DenyPaths:    opts.DenyPaths,
		ScrubEnv:     opts.ScrubEnv,
		EnvAllowlist: opts.EnvAllowlist,
	}
	prepared := sandboxCfg.Prepare(opts.Command, childEnv)
	defer prepared.Cleaner()
	for _, note := range prepared.Notes {
		fmt.Fprintln(ui, note)
	}
	summary, runErr, started := runPreparedChild(ctx, opts, ui, prepared, egress)
	if !started {
		return Summary{}, runErr
	}
	return summary, runErr
}

func runPreparedChild(ctx context.Context, opts Options, ui io.Writer, prepared sandbox.Prepared, egress *netguard.Proxy) (Summary, error, bool) {
	workspace := opts.SandboxWorkspace
	if workspace == "" {
		workspace, _ = os.Getwd()
	}
	stdoutWriter, stderrWriter := opts.Stdout, opts.Stderr
	var outputSinks []*redactor.StreamWriter
	if opts.RedactOutput {
		secrets := redactor.Harvest(workspace, opts.Env)
		outputRedactor := redactor.New(redactor.Options{Secrets: secrets, Patterns: opts.CustomSecrets})
		stdoutSink := redactor.NewStreamWriter(opts.Stdout, outputRedactor)
		stderrSink := redactor.NewStreamWriter(opts.Stderr, outputRedactor)
		stdoutWriter, stderrWriter = stdoutSink, stderrSink
		outputSinks = append(outputSinks, stdoutSink, stderrSink)
		fmt.Fprintf(ui, "[KFUSE] output redaction armed with %d harvested secret(s)\n", len(secrets))
	}
	closeSinks := func() {
		for _, sink := range outputSinks {
			_ = sink.Close()
		}
	}
	if err := ctx.Err(); err != nil {
		closeSinks()
		return Summary{}, err, false
	}
	newChild := func(attr *syscall.SysProcAttr) *exec.Cmd {
		attr = sandbox.SuspendForContainment(attr)
		cmd := exec.Command(prepared.Argv[0], prepared.Argv[1:]...)
		cmd.Env = prepared.Env
		cmd.SysProcAttr = attr
		cmd.Stdin = opts.Stdin
		cmd.Stdout = stdoutWriter
		cmd.Stderr = stderrWriter
		return cmd
	}
	child := newChild(prepared.SysProcAttr)
	startErr := child.Start()
	if startErr != nil && prepared.LowIntegrity {
		fmt.Fprintf(
			ui,
			"[KFUSE] low-integrity sandbox unavailable: %v; retrying with Windows Job Object containment only\n",
			startErr,
		)
		child = newChild(nil)
		startErr = child.Start()
	}
	if startErr != nil {
		closeSinks()
		return Summary{}, fmt.Errorf("start %s: %w", opts.Command[0], startErr), false
	}
	releaseJob := func() {}
	defer func() { releaseJob() }()
	if child.Process != nil {
		var jobErr error
		releaseJob, jobErr = sandbox.BindJob(child.Process.Pid)
		if jobErr != nil {
			fmt.Fprintf(ui, "[KFUSE] job object not applied: %v\n", jobErr)
		}
		if resumeErr := sandbox.ResumeContainment(child.Process.Pid); resumeErr != nil {
			_ = child.Process.Kill()
			_ = child.Wait()
			closeSinks()
			return Summary{}, fmt.Errorf("resume contained child: %w", resumeErr), false
		}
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
	closeSinks()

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
	return Summary{ExitCode: exitCode, EgressBlocked: egressBlocked(egress)}, runErr, true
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
	if summary.EgressBlocked > 0 {
		fmt.Fprintf(w, "[KFUSE] egress violations : %d destination(s) flagged\n", summary.EgressBlocked)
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

// mergeEnv overlays additions on base, replacing entries with the same key so a
// variable appears exactly once in the child environment.
func mergeEnv(base, additions []string) []string {
	drop := make(map[string]struct{}, len(additions))
	for _, entry := range additions {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		drop[envKey(key)] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(additions))
	for _, entry := range base {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			out = append(out, entry)
			continue
		}
		if _, replaced := drop[envKey(key)]; replaced {
			continue
		}
		out = append(out, entry)
	}
	return append(out, additions...)
}

// listenerPort extracts the numeric port from a host:port address.
func listenerPort(addr string) int {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	value, err := strconv.Atoi(port)
	if err != nil {
		return 0
	}
	return value
}

func egressBlocked(proxy *netguard.Proxy) int64 {
	if proxy == nil {
		return 0
	}
	return proxy.Blocked()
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
