package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/cli"
	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/sandbox"
	"github.com/sambaram/kfuse/internal/scanner"
)

// version is overridden at build time by GoReleaser.
var version = "0.5.0"

const topUsage = `kfuse - a local safety fuse for AI coding agents

Usage:
  kfuse -- <command> [args...]        zero-config run; no init step needed
  kfuse run [--budget USD] [--daily-budget USD] [--mode redact|block|shadow] [--shadow] -- <command> [args...]
  kfuse serve [--port PORT] [--budget USD] [--daily-budget USD] [--mode redact|block|shadow] [--shadow]
  kfuse init [--shell [zsh|bash|fish|powershell]] [--guard-files=false] [--local] [--preset NAME] [--list-presets]
  kfuse install [--port PORT] [--preset NAME]  install daemon, PATH shims, and shell auto-wiring
  kfuse uninstall                     remove daemon, shims, and shell auto-wiring
  kfuse guard [--dir PATH]            add secret-file guard rules to a project
  kfuse hook pretooluse               internal Claude Code PreToolUse hook
  kfuse topup <usd_amount>
  kfuse receipt [--share]
  kfuse doctor [--security] [--json]
  kfuse report --team [--days 14] [--format markdown|json]
  kfuse status
  kfuse share
  kfuse watch
  kfuse audit [--format json|csv] [--since YYYY-MM-DD] [--out FILE] [--summary]
  kfuse login --cloud-url URL --token TOKEN
  kfuse logout
  kfuse cloud init --team NAME --slack WEBHOOK_URL
  kfuse cloud join TOKEN [--policy-url RAW_YAML_URL]
  kfuse cloud status
  kfuse cloud leave
  kfuse update-pricing
  kfuse version
  kfuse help

Examples:
  kfuse -- claude
  kfuse run --budget 2.00 -- claude
  kfuse init --shell
  kfuse install
  kfuse serve --port 8787 --daily-budget 10.00
  kfuse topup 2.00
  kfuse receipt
  kfuse receipt --share
  kfuse status
  kfuse share
  kfuse watch
  kfuse audit --since 2026-12-01 --summary

Environment injected into a run child:
  ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic
  OPENAI_BASE_URL=http://127.0.0.1:<port>/openai

Endpoints for serve (default port 8787):
  http://127.0.0.1:8787/anthropic
  http://127.0.0.1:8787/openai
  http://127.0.0.1:8787/gemini
  http://127.0.0.1:8787/openrouter
  http://127.0.0.1:8787/grok
  http://127.0.0.1:8787/deepseek          (DeepSeek, OpenAI-compatible)
  http://127.0.0.1:8787/upstream/<host>/  (any OpenAI-compatible host)
  http://127.0.0.1:8787/custom/<name>
  http://127.0.0.1:8787/<alias>           (configured under upstreams)

Optional config (~/.kfuse/config.yaml):
  budget: 2.00
  daily_budget: 15.00              # explicit 0 disables the persistent daily cap
  mode: redact
  downgrade_at: 0.00               # 0-1 ratio; 0 disables auto-downgrade
  fallback_model: ""               # cheaper model used after the threshold
  port: 8787
  auto_update_pricing: true        # daily full-catalog refresh; false disables network
  offline: false                   # true skips the daily refresh, keeps local/embedded
  loop_threshold: 3                # identical payloads before a loop hard stop
  loop_window_sec: 60              # sliding window; 0 disables loop detection
  webhook_url: ""                 # Slack or Discord incoming webhook; empty disables
  on_limit: block                  # block, or ask for a $5 interactive top-up
  night_mode: false                # floor at $50, loop 2, guardrails, on_limit block
  guardrails: true                 # false lets completed tool calls through unchanged
  deny_shell:                      # empty uses context-aware destructive checks
    - docker rm
    - kubectl delete
  deny_paths:                      # empty uses workflow/.git/.kfuse.yaml defaults
    - .github/workflows/
    - .git/
    - .kfuse.yaml
  gemini_upstream: https://generativelanguage.googleapis.com
  openrouter_upstream: https://openrouter.ai
  grok_upstream: https://api.x.ai
  deepseek_upstream: https://api.deepseek.com
  custom_upstreams:                # /custom/<name>/... routes
    litellm: http://127.0.0.1:4000
  upstreams:                       # /<alias>/... OpenAI-compatible routes
    my-vllm: http://127.0.0.1:8000
  fallback_input_per_1m: 1.00      # unknown-model rate; set with output
  fallback_output_per_1m: 3.00
  allowlist: AKIAIOSFODNN7EXAMPLE   # substring, or "re:<pattern>"; repeatable

Project overrides (kfuse finds the nearest .kfuse.yaml in the current
directory or a parent, up to the git repository root):
  budget: 1.00
  daily_budget: 5.00
  loop_threshold: 5
  guardrails: true
  deny_shell:
    - docker rm
    - kubectl delete
  deny_paths:
    - .github/workflows/
    - .kfuse.yaml
  # Any global key may be set; unset keys keep their global value.
  # Generate a template with "kfuse init --local".

Precedence: CLI flags > environment > .kfuse.yaml > ~/.kfuse/config.yaml

Without any config file, kfuse runs with a $10.00 session budget in redact mode,
so "kfuse -- <command>" works before "kfuse init".

Environment overrides (explicit CLI flags still win):
  KFUSE_BUDGET, KFUSE_DAILY_BUDGET, KFUSE_MODE, KFUSE_PORT
  ANTHROPIC_UPSTREAM_URL, OPENAI_UPSTREAM_URL
      origin of an enterprise gateway (LiteLLM, Bedrock, Azure OpenAI, proxy);
      must be an http(s) origin without a path

Local state and audit:
  ~/.kfuse/proxy.url    canonical daemon origin written by "kfuse install"
  ~/.kfuse/daemon.pid   live daemon PID; healed from /health when stale
  ~/.kfuse/latest.log   sanitized live alerts
  ~/.kfuse/state.json   daily/session spend and finding counts
  ~/.kfuse/audit.jsonl  sanitized JSONL audit trail
  ~/.kfuse/pricing.json provider pricing cache (full catalog, refreshed daily)
  ~/.kfuse/cloud.json   optional cloud credentials from "kfuse login" or "kfuse cloud"
  ~/.kfuse/team-policy.yaml cached team YAML policy from "kfuse cloud join"
`

const runUsage = `Usage:
  kfuse run [--budget USD] [--daily-budget USD] [--mode redact|block|shadow] [--shadow] [--no-receipt] -- <command> [args...]

Flags:
  --budget USD        hard session spend limit (config default: 2.00;
                      $10.00 when no config file exists)
  --daily-budget USD  hard local-day spend limit across kfuse processes
                      (0 disables; config default: 15.00)
  --mode redact       replace secrets and allow the request (default)
  --mode block        refuse requests containing secrets with HTTP 403
  --mode shadow       passive dry-run; never blocks or rewrites requests
  --shadow            shorthand for --mode shadow
  --downgrade-at N    switch models at a 0.0-1.0 budget ratio (0 disables)
  --fallback-model M  cheaper model used after the downgrade threshold
  --receipt           force the end-of-session ASCII receipt
  --no-receipt        suppress the end-of-session ASCII receipt
  --sandbox MODE      kernel sandbox: auto (default), off, warn, enforce
  --no-net            block every non-loopback child destination
  --dry-run           report violations without blocking; --audit is an alias
  --net-allow LIST    comma-separated extra allowed domains
  --env-allow LIST    comma-separated env vars that survive scrubbing
  --no-env-scrub      keep credential env vars in the child (not recommended)
  --redact-output     stream child stdout/stderr through the secret redactor
  --upstream URL      send /anthropic and /openai to this base URL
                      (otherwise kfuse inherits ANTHROPIC_BASE_URL,
                      OPENAI_BASE_URL, or ~/.claude/settings.json)
  --upstream-url URL  route child API traffic through an active kfuse daemon
                      (used by PATH shims; normally ~/.kfuse/proxy.url)
  --offline           skip the daily background pricing refresh; the embedded
                      and ~/.kfuse/pricing.json catalogs are still used

Everything after -- is executed as the child agent command.
`

const serveUsage = `Usage:
  kfuse serve [--port PORT] [--budget USD] [--daily-budget USD] [--mode redact|block|shadow] [--shadow]

Starts the loopback proxy for IDE extensions such as Cline, Roo Code, and
Cursor. Point their custom base URL at:
  http://127.0.0.1:<port>/anthropic
  http://127.0.0.1:<port>/openai
  http://127.0.0.1:<port>/gemini
  http://127.0.0.1:<port>/openrouter
  http://127.0.0.1:<port>/grok
  http://127.0.0.1:<port>/deepseek
  http://127.0.0.1:<port>/upstream/<host>/...
  http://127.0.0.1:<port>/custom/<name>
  http://127.0.0.1:<port>/<alias>

Flags:
  --port PORT         loopback port (config default: 8787)
  --budget USD        hard session spend limit (config default: 2.00;
                      $10.00 when no config file exists)
  --daily-budget USD  hard local-day spend limit across kfuse processes
                      (0 disables; config default: 15.00)
  --mode redact       replace secrets and allow the request (default)
  --mode block        refuse requests containing secrets with HTTP 403
  --mode shadow       passive dry-run; never blocks or rewrites requests
  --shadow            shorthand for --mode shadow
  --downgrade-at N    switch models at a 0.0-1.0 budget ratio (0 disables)
  --fallback-model M  cheaper model used after the downgrade threshold
  --upstream URL      send /anthropic and /openai to this base URL
                      (otherwise kfuse inherits ANTHROPIC_BASE_URL,
                      OPENAI_BASE_URL, or ~/.claude/settings.json)
  --offline           skip the daily background pricing refresh; the embedded
                      and ~/.kfuse/pricing.json catalogs are still used

Press Ctrl+C to stop and print the session summary.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, topUsage)
		return 2
	}
	// The Linux sandbox helper re-executes kfuse to install Landlock between
	// fork and exec. It must be dispatched before any config or flag handling.
	if args[0] == sandbox.DefaultHelperArg {
		return sandbox.HelperMain(args[1:])
	}
	switch args[0] {
	case "--":
		// Zero-config shorthand: `kfuse -- <command>` is `kfuse run -- <command>`.
		// The preserved "--" stops flag parsing so the child command passes
		// through untouched.
		return runCommand(append([]string{"--"}, args[1:]...), stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, topUsage)
		return 0
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "kfuse %s\n", version)
		return 0
	case "run":
		return runCommand(args[1:], stdout, stderr)
	case "serve":
		return serveCommand(args[1:], stdout, stderr)
	case "init":
		return initCommand(args[1:], stdout, stderr)
	case "install":
		return installCommand(args[1:], stdout, stderr)
	case "uninstall":
		return uninstallCommand(args[1:], stdout, stderr)
	case "guard":
		return guardCommand(args[1:], stdout, stderr)
	case "hook":
		return hookCommand(args[1:], os.Stdin, stdout, stderr)
	case "topup":
		return topupCommand(args[1:], stdout, stderr)
	case "receipt":
		return receiptCommand(args[1:], stdout, stderr)
	case "doctor":
		return doctorCommand(args[1:], stdout, stderr)
	case "status":
		return statusCommand(args[1:], stdout, stderr)
	case "share":
		return shareCommand(args[1:], stdout, stderr)
	case "watch":
		return watchCommand(args[1:], stdout, stderr)
	case "audit":
		return auditCommand(args[1:], stdout, stderr)
	case "report":
		return reportCommand(args[1:], stdout, stderr)
	case "login":
		return loginCommand(args[1:], stdout, stderr)
	case "logout":
		return logoutCommand(args[1:], stdout, stderr)
	case "cloud":
		return cloudCommand(args[1:], stdout, stderr)
	case "update-pricing":
		return updatePricingCommand(args[1:], stdout, stderr)
	}
	// `kfuse --budget 5 -- claude` and `kfuse -- claude` are both shorthand for
	// `kfuse run ...`. Any leading flag belongs to the run command.
	if strings.HasPrefix(args[0], "-") {
		return runCommand(args, stdout, stderr)
	}
	fmt.Fprintf(stderr, "kfuse: unknown command %q\n\n", args[0])
	fmt.Fprint(stderr, topUsage)
	return 2
}

func runCommand(args []string, stdout, stderr io.Writer) int {
	// Keep --help useful even when the config file is malformed.
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, runUsage)
			return 0
		}
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: config: %v\n", err)
		return 1
	}

	fs := flag.NewFlagSet("kfuse run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, runUsage)
	}
	budget := fs.Float64("budget", cfg.BudgetUSD, "hard session spend limit in USD")
	dailyBudget := fs.Float64("daily-budget", cfg.DailyBudgetUSD, "hard daily spend limit in USD; 0 disables")
	modeText := fs.String("mode", cfg.Mode, "secret handling mode: redact, block, or shadow")
	shadow := fs.Bool("shadow", cfg.Mode == "shadow", "passive dry-run; never block or rewrite")
	downgradeAt := fs.Float64("downgrade-at", cfg.DowngradeAt, "budget ratio for automatic model downgrade; 0 disables")
	fallbackModel := fs.String("fallback-model", cfg.FallbackModel, "fallback model after the downgrade threshold")
	forceReceipt := fs.Bool("receipt", false, "force the end-of-session receipt")
	noReceipt := fs.Bool("no-receipt", false, "suppress the end-of-session receipt")
	sandboxMode := fs.String("sandbox", cfg.Sandbox, "kernel sandbox: auto, off, warn, or enforce")
	noNet := fs.Bool("no-net", cfg.NoNet, "block every non-loopback child destination")
	dryRun := fs.Bool("dry-run", false, "report violations without blocking")
	auditFlag := fs.Bool("audit", false, "alias for --dry-run")
	netAllow := fs.String("net-allow", "", "comma-separated extra allowed domains")
	noEnvScrub := fs.Bool("no-env-scrub", false, "keep credential env vars in the child")
	envAllow := fs.String("env-allow", "", "comma-separated env vars that survive scrubbing")
	redactOutput := fs.Bool("redact-output", false, "stream child stdout/stderr through the secret redactor")

	upstream := fs.String("upstream", "", "explicit base URL for the anthropic and openai routes")
	upstreamURLFlag := fs.String("upstream-url", "", "active kfuse daemon origin for shim-launched sessions")
	offline := fs.Bool("offline", cfg.Offline, "skip the daily background pricing refresh")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	command := fs.Args()
	quiet := cli.SuppressStartupBanners(command)

	upstreamURL := ""
	upstreamURLSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "upstream-url" {
			upstreamURLSet = true
		}
	})
	if upstreamURLSet {
		if strings.TrimSpace(*upstream) != "" {
			fmt.Fprintln(stderr, "kfuse: --upstream and --upstream-url cannot be combined")
			return 2
		}
		normalized, err := cli.DaemonBaseURL(*upstreamURLFlag)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: %v\n", err)
			return 2
		}
		upstreamURL = normalized
	}

	if *budget <= 0 || math.IsNaN(*budget) || math.IsInf(*budget, 0) {
		fmt.Fprintln(stderr, "kfuse: --budget must be a positive finite USD amount")
		return 2
	}
	if *dailyBudget < 0 || math.IsNaN(*dailyBudget) || math.IsInf(*dailyBudget, 0) {
		fmt.Fprintln(stderr, "kfuse: --daily-budget must be a non-negative finite USD amount (0 disables)")
		return 2
	}
	if *downgradeAt < 0 || *downgradeAt > 1 || math.IsNaN(*downgradeAt) || math.IsInf(*downgradeAt, 0) {
		fmt.Fprintln(stderr, "kfuse: --downgrade-at must be a ratio between 0 and 1")
		return 2
	}
	mode := scanner.ModeShadow
	if !*shadow {
		mode, err = scanner.ParseMode(*modeText)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: --%v\n", err)
			return 2
		}
	}
	anthropicUpstream := cfg.AnthropicUpstream
	openAIUpstream := cfg.OpenAIUpstream
	explicitUpstream := false
	if strings.TrimSpace(*upstream) != "" {
		normalized, err := cli.ExplicitUpstreamURL(*upstream)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: %v\n", err)
			return 2
		}
		anthropicUpstream = normalized
		openAIUpstream = normalized
		explicitUpstream = true
	}
	if *dryRun || *auditFlag || cfg.Audit {
		mode = scanner.ModeShadow
	}
	resolvedSandbox, sandboxNote, sandboxErr := sandbox.ResolveLaunchWithContainment(
		*sandboxMode, sandbox.Supported(), sandbox.ContainmentSupported(), *noNet)
	if sandboxErr != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", sandboxErr)
		return 2
	}
	if sandboxNote != "" && !quiet {
		fmt.Fprintln(stderr, sandboxNote)
	}
	if _, err := sandbox.ParseMode(resolvedSandbox); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 2
	}
	allowedDomains := append([]string(nil), cfg.AllowedDomains...)
	allowedDomains = append(allowedDomains, splitList(*netAllow)...)
	envAllowlist := append([]string(nil), cfg.EnvAllowlist...)
	envAllowlist = append(envAllowlist, splitList(*envAllow)...)

	if len(command) == 0 {
		fmt.Fprintln(stderr, "kfuse: no command supplied")
		fmt.Fprint(stderr, runUsage)
		return 2
	}

	runner := cli.NewRunner(cli.Options{
		BudgetUSD:           *budget,
		DailyBudgetUSD:      *dailyBudget,
		Mode:                mode,
		SandboxMode:         resolvedSandbox,
		ScrubEnv:            cfg.ScrubEnv && !*noEnvScrub,
		EnvAllowlist:        envAllowlist,
		AllowedDomains:      allowedDomains,
		NoNet:               *noNet,
		Audit:               *dryRun || *auditFlag || cfg.Audit,
		RedactOutput:        *redactOutput,
		Command:             command,
		UpstreamURL:         upstreamURL,
		Receipt:             (cfg.Receipt || *forceReceipt) && !*noReceipt,
		Quiet:               quiet,
		Stdin:               os.Stdin,
		Stdout:              stdout,
		Stderr:              stderr,
		Env:                 os.Environ(),
		AnthropicUpstream:   anthropicUpstream,
		OpenAIUpstream:      openAIUpstream,
		ExplicitUpstream:    explicitUpstream,
		GeminiUpstream:      cfg.GeminiUpstream,
		OpenRouterUpstream:  cfg.OpenRouterUpstream,
		GrokUpstream:        cfg.GrokUpstream,
		DeepSeekUpstream:    cfg.DeepSeekUpstream,
		CustomUpstreams:     cfg.CustomUpstreams,
		Upstreams:           cfg.Upstreams,
		Allowlist:           cfg.Allowlist,
		WarnAt:              cfg.WarnAt,
		MaxHourlyRate:       cfg.MaxHourlyRate,
		BurnRateMultiplier:  cfg.BurnRateMultiplier,
		BurnRateWindowSec:   cfg.BurnRateWindowSec,
		IncidentBufferSize:  cfg.IncidentBufferSize,
		CustomSecrets:       cfg.CustomSecrets,
		DowngradeAt:         *downgradeAt,
		FallbackModel:       *fallbackModel,
		FallbackInputPer1M:  cfg.FallbackInputPer1M,
		FallbackOutputPer1M: cfg.FallbackOutputPer1M,
		ModelPricing:        budgetPricingOverrides(cfg.ModelPricing),
		AutoUpdatePricing:   cfg.AutoUpdatePricing,
		Offline:             cfg.Offline || *offline,
		LoopThreshold:       cfg.LoopThreshold,
		LoopWindowSec:       cfg.LoopWindowSec,
		LoopMode:            cfg.LoopMode,
		Guardrails:          cfg.Guardrails,
		DenyShell:           cfg.DenyShell,
		DenyPaths:           cfg.DenyPaths,
		WebhookURL:          cfg.WebhookURL,
		OnLimit:             cfg.OnLimit,
		Cloud:               loadCloudClient(cloudLogWriter(stderr, quiet)),
		VirtualKeys:         cfg.VirtualKeys,
		FailOpen:            cfg.FailOpen,
		FailOpenSet:         true,
	})

	summary, err := runner.Run(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		if summary.ExitCode == 0 {
			return 1
		}
	}
	return summary.ExitCode
}

func cloudLogWriter(stderr io.Writer, quiet bool) io.Writer {
	if quiet {
		return io.Discard
	}
	return stderr
}

// splitList splits a comma-separated flag value, trimming whitespace and
// dropping empty entries.
func splitList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// budgetPricingOverrides converts config rates into the budget package's
// per-model price shape.
func budgetPricingOverrides(src map[string]config.ModelPricing) map[string]budget.ModelPrice {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]budget.ModelPrice, len(src))
	for model, price := range src {
		out[model] = budget.ModelPrice{
			Input:      price.Input,
			Output:     price.Output,
			CacheRead:  price.CacheRead,
			CacheWrite: price.CacheWrite,
		}
	}
	return out
}

func serveCommand(args []string, stdout, stderr io.Writer) int {
	// Keep --help useful even when the config file is malformed.
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, serveUsage)
			return 0
		}
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: config: %v\n", err)
		return 1
	}

	fs := flag.NewFlagSet("kfuse serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, serveUsage)
	}
	port := fs.Int("port", cfg.Port, "loopback port to listen on")
	budget := fs.Float64("budget", cfg.BudgetUSD, "hard session spend limit in USD")
	dailyBudget := fs.Float64("daily-budget", cfg.DailyBudgetUSD, "hard daily spend limit in USD; 0 disables")
	modeText := fs.String("mode", cfg.Mode, "secret handling mode: redact, block, or shadow")
	shadow := fs.Bool("shadow", cfg.Mode == "shadow", "passive dry-run; never block or rewrite")
	downgradeAt := fs.Float64("downgrade-at", cfg.DowngradeAt, "budget ratio for automatic model downgrade; 0 disables")
	fallbackModel := fs.String("fallback-model", cfg.FallbackModel, "fallback model after the downgrade threshold")
	upstream := fs.String("upstream", "", "explicit base URL for the anthropic and openai routes")
	offline := fs.Bool("offline", cfg.Offline, "skip the daily background pricing refresh")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	anthropicUpstream := cfg.AnthropicUpstream
	openAIUpstream := cfg.OpenAIUpstream
	explicitUpstream := false
	if strings.TrimSpace(*upstream) != "" {
		normalized, err := cli.ExplicitUpstreamURL(*upstream)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: %v\n", err)
			return 2
		}
		anthropicUpstream = normalized
		openAIUpstream = normalized
		explicitUpstream = true
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: serve takes no positional arguments")
		return 2
	}

	if *budget <= 0 || math.IsNaN(*budget) || math.IsInf(*budget, 0) {
		fmt.Fprintln(stderr, "kfuse: --budget must be a positive finite USD amount")
		return 2
	}
	if *dailyBudget < 0 || math.IsNaN(*dailyBudget) || math.IsInf(*dailyBudget, 0) {
		fmt.Fprintln(stderr, "kfuse: --daily-budget must be a non-negative finite USD amount (0 disables)")
		return 2
	}
	if *downgradeAt < 0 || *downgradeAt > 1 || math.IsNaN(*downgradeAt) || math.IsInf(*downgradeAt, 0) {
		fmt.Fprintln(stderr, "kfuse: --downgrade-at must be a ratio between 0 and 1")
		return 2
	}
	mode := scanner.ModeShadow
	if !*shadow {
		mode, err = scanner.ParseMode(*modeText)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: --%v\n", err)
			return 2
		}
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(stderr, "kfuse: --port must be between 1 and 65535")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if _, err := cli.Serve(ctx, cli.ServeOptions{
		BudgetUSD:           *budget,
		DailyBudgetUSD:      *dailyBudget,
		Mode:                mode,
		Port:                *port,
		Stderr:              stderr,
		AnthropicUpstream:   anthropicUpstream,
		OpenAIUpstream:      openAIUpstream,
		ExplicitUpstream:    explicitUpstream,
		GeminiUpstream:      cfg.GeminiUpstream,
		OpenRouterUpstream:  cfg.OpenRouterUpstream,
		GrokUpstream:        cfg.GrokUpstream,
		DeepSeekUpstream:    cfg.DeepSeekUpstream,
		CustomUpstreams:     cfg.CustomUpstreams,
		Upstreams:           cfg.Upstreams,
		Allowlist:           cfg.Allowlist,
		WarnAt:              cfg.WarnAt,
		MaxHourlyRate:       cfg.MaxHourlyRate,
		BurnRateMultiplier:  cfg.BurnRateMultiplier,
		BurnRateWindowSec:   cfg.BurnRateWindowSec,
		IncidentBufferSize:  cfg.IncidentBufferSize,
		CustomSecrets:       cfg.CustomSecrets,
		DowngradeAt:         *downgradeAt,
		FallbackModel:       *fallbackModel,
		FallbackInputPer1M:  cfg.FallbackInputPer1M,
		FallbackOutputPer1M: cfg.FallbackOutputPer1M,
		ModelPricing:        budgetPricingOverrides(cfg.ModelPricing),
		AutoUpdatePricing:   cfg.AutoUpdatePricing,
		Offline:             cfg.Offline || *offline,
		LoopThreshold:       cfg.LoopThreshold,
		LoopWindowSec:       cfg.LoopWindowSec,
		LoopMode:            cfg.LoopMode,
		Guardrails:          cfg.Guardrails,
		DenyShell:           cfg.DenyShell,
		DenyPaths:           cfg.DenyPaths,
		WebhookURL:          cfg.WebhookURL,
		Cloud:               loadCloudClient(stderr),
		VirtualKeys:         cfg.VirtualKeys,
		FailOpen:            cfg.FailOpen,
		FailOpenSet:         true,
	}); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return 0
}
