package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sambaram/kfuse"
	"github.com/sambaram/kfuse/internal/config"
)

const initUsage = `Usage:
  kfuse init [--shell [zsh|bash|fish|powershell]] [--guard-files=false] [--local]
             [--preset NAME] [--list-presets]

Creates ~/.kfuse/config.yaml (budget: 5.00, daily_budget: 15.00, mode: redact,
port: 8787, auto_update_pricing: true, loop_threshold: 3, loop_window_sec: 60,
guardrails enabled, model auto-downgrade disabled)
if it does not already exist, then prints setup snippets for
Claude Code, Cline, Cursor, Gemini, OpenRouter, and custom upstreams.
Init never prompts and never enables network reporting; kfuse runs fully local
until you explicitly run "kfuse login".

Guard files (enabled by default) merge secret-file deny/ignore rules into the
current workspace:
  .claude/settings.json  permissions.deny Read(.env*), Read(*.pem), Read(*id_rsa*)
  .cursorignore          .env*, *.pem, *id_rsa* when Cursor context exists
  .clineignore           .env*, *.pem, *id_rsa* when Cline context exists
Existing files are parsed and merged; they are never overwritten wholesale.
Pass --guard-files explicitly to create both ignore files without context.

Project configuration:
  --local creates a commented .kfuse.yaml template in the current directory.
  Values in it override ~/.kfuse/config.yaml for commands run in this
  repository; unset keys keep the global value and CLI flags still win.
  Only the local file is created; the global config and guard files are
  skipped.

Flags:
  --shell [SHELL]   append an automatic claude alias; auto-detects when omitted
  --guard-files     configure workspace guard files (default true)
  --no-guard-files  skip workspace guard files
  --local           create a project .kfuse.yaml here (skips global init)
  --preset NAME     write that embedded preset to .kfuse.yaml (skips global init)
  --list-presets    print embedded preset names and exit
  -h, --help        show this help

Presets: nextjs, python-ml, strict-prod.
`

const initDefaultBudget = "5.00"

const localConfigTemplate = `# kfuse project overrides
# Values here override ~/.kfuse/config.yaml for kfuse commands run in this
# directory or below, up to the git repository root. Unset keys keep the
# global value, and explicit CLI flags still win.
#
# budget: 1.00
# daily_budget: 5.00
# mode: redact
# loop_threshold: 3
# loop_window_sec: 60
# loop_mode: smart
# guardrails: true
# deny_shell:
#   - docker rm
#   - kubectl delete
# deny_paths:
#   - .github/workflows/
#   - .git/
#   - .kfuse.yaml
# One-time stderr warning at this fraction of budget. 0 disables.
warn_at: 0.5
# max_hourly_rate: 0
# burn_rate_multiplier: 0
# burn_rate_window_sec: 300
# incident_buffer_size: 15
# downgrade_at: 0
# fallback_model: ""
# webhook_url: ""
# on_limit: block
# night_mode: false
`

func initCommand(args []string, stdout, stderr io.Writer) int {
	// Keep --help useful even when the home directory cannot be resolved.
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, initUsage)
			return 0
		}
	}
	path, err := config.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	workspace, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: resolve workspace: %v\n", err)
		return 1
	}
	return initCommandAt(path, workspace, args, stdout, stderr)
}

// initCommandAt is the testable core of initCommand. path is the config file to
// create when it does not exist; workspace receives the agent guard rules.
func initCommandAt(path, workspace string, args []string, stdout, stderr io.Writer) int {
	normalizedArgs, err := normalizeInitArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 2
	}
	fs := flag.NewFlagSet("kfuse init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, initUsage)
	}
	shell := fs.String("shell", "", "zsh, bash, fish, powershell, or auto")
	guardFiles := fs.Bool("guard-files", true, "configure agent deny/ignore rules in the current workspace")
	noGuardFiles := fs.Bool("no-guard-files", false, "skip agent deny/ignore rule setup")
	local := fs.Bool("local", false, "create a project .kfuse.yaml instead of the global config")
	presetName := fs.String("preset", "", "embedded preset written to .kfuse.yaml")
	listPresets := fs.Bool("list-presets", false, "print embedded preset names")
	if err := fs.Parse(normalizedArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: init takes no positional arguments")
		return 2
	}
	if *listPresets {
		for _, name := range preset.List() {
			fmt.Fprintln(stdout, name)
		}
		return 0
	}
	if *presetName != "" {
		if *shell != "" {
			fmt.Fprintln(stderr, "kfuse: --preset cannot be combined with --shell")
			return 2
		}
		localPath := filepath.Join(workspace, config.ProjectFileName)
		created, err := writePresetConfig(localPath, *presetName)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: %v\n", err)
			return 1
		}
		if created {
			fmt.Fprintf(stdout, "Created %s from preset %s\n", localPath, *presetName)
		} else {
			fmt.Fprintf(stdout, "Project config already exists at %s (left unchanged)\n", localPath)
		}
		fmt.Fprintln(stdout, "Values there override ~/.kfuse/config.yaml for commands run in this repo;")
		fmt.Fprintln(stdout, "unset keys keep the global value and explicit CLI flags still win.")
		return 0
	}
	if *local {
		if *shell != "" {
			fmt.Fprintln(stderr, "kfuse: --local cannot be combined with --shell")
			return 2
		}
		localPath := filepath.Join(workspace, config.ProjectFileName)
		created, err := writeLocalConfig(localPath)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: %v\n", err)
			return 1
		}
		if created {
			fmt.Fprintf(stdout, "Created %s\n", localPath)
		} else {
			fmt.Fprintf(stdout, "Project config already exists at %s (left unchanged)\n", localPath)
		}
		fmt.Fprintln(stdout, "Values there override ~/.kfuse/config.yaml for commands run in this repo;")
		fmt.Fprintln(stdout, "unset keys keep the global value and explicit CLI flags still win.")
		return 0
	}
	selectedShell := ""
	if *shell != "" {
		var err error
		selectedShell, err = resolveShell(*shell, runtime.GOOS, os.Getenv("SHELL"), os.Getenv("PSModulePath"))
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: %v\n", err)
			return 2
		}
	}

	created, err := writeDefaultConfig(path)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}

	port := config.DefaultPort
	if created {
		fmt.Fprintf(stdout, "Created %s\n", path)
	} else {
		fmt.Fprintf(stdout, "Config already exists at %s (left unchanged)\n", path)
		if cfg, err := config.LoadFile(path); err != nil {
			fmt.Fprintf(stderr, "kfuse: warning: could not read existing config: %v\n", err)
		} else {
			port = cfg.Port
		}
	}

	if *guardFiles && !*noGuardFiles {
		outcomes, warnings := applyWorkspaceGuards(workspace, explicitGuardRequest(normalizedArgs))
		for _, warning := range warnings {
			fmt.Fprintf(stderr, "kfuse: warning: guard rules: %s\n", warning)
		}
		printGuardOutcomes(stdout, workspace, outcomes)
	}

	fmt.Fprintf(stdout, "\nStart the proxy in a separate terminal:\n  kfuse serve --port %d\n\n", port)
	printSetupSnippets(stdout, port, runtime.GOOS)
	if selectedShell != "" {
		if err := installShellAlias(selectedShell, stdout); err != nil {
			fmt.Fprintf(stderr, "kfuse: shell integration: %v\n", err)
			return 1
		}
	}
	return 0
}

// explicitGuardRequest reports whether the user passed --guard-files with a
// true value. An explicit request also creates Cursor/Cline ignore files when
// no workspace context exists.
func explicitGuardRequest(args []string) bool {
	for _, arg := range args {
		switch arg {
		case "--guard-files", "-guard-files", "--guard-files=true", "-guard-files=true":
			return true
		}
	}
	return false
}

func normalizeInitArgs(args []string) ([]string, error) {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg != "--shell" && arg != "-shell" {
			out = append(out, arg)
			continue
		}
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			out = append(out, "--shell="+args[i+1])
			i++
			continue
		}
		out = append(out, "--shell=auto")
	}
	return out, nil
}

func resolveShell(requested, goos, shellEnv, psModulePath string) (string, error) {
	requested = strings.ToLower(strings.TrimSpace(requested))
	if requested == "" || requested == "auto" {
		if goos == "windows" {
			return "powershell", nil
		}
		name := strings.ToLower(filepath.Base(shellEnv))
		switch name {
		case "zsh", "bash", "fish":
			return name, nil
		}
		if psModulePath != "" {
			return "powershell", nil
		}
		return "bash", nil
	}
	if requested == "pwsh" {
		requested = "powershell"
	}
	switch requested {
	case "zsh", "bash", "fish", "powershell":
		return requested, nil
	default:
		return "", fmt.Errorf("unsupported shell %q; use zsh, bash, fish, or powershell", requested)
	}
}

func installShellAlias(shell string, stdout io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	profile, block := shellAlias(home, shell, runtime.GOOS, os.Getenv("PSModulePath"))
	if profile == "" {
		return fmt.Errorf("unsupported shell %q", shell)
	}
	appended, err := appendShellBlock(profile, block)
	if err != nil {
		return err
	}
	if appended {
		fmt.Fprintf(stdout, "\nAdded automatic kfuse protection to %s\n", profile)
	} else {
		fmt.Fprintf(stdout, "\nAutomatic kfuse protection already exists in %s\n", profile)
	}
	fmt.Fprintf(stdout, "%s\n", block)
	fmt.Fprintf(stdout, "Open a new %s session, then continue using `claude` normally.\n", shell)
	return nil
}

func shellAlias(home, shell, goos, psModulePath string) (string, string) {
	const (
		startMarker = "# >>> kfuse automatic protection >>>"
		endMarker   = "# <<< kfuse automatic protection <<<"
	)
	var profile, body string
	switch shell {
	case "zsh":
		profile, body = filepath.Join(home, ".zshrc"),
			"alias claude='kfuse run -- claude'"
	case "bash":
		profile, body = filepath.Join(home, ".bashrc"),
			"alias claude='kfuse run -- claude'"
	case "fish":
		profile = filepath.Join(home, ".config", "fish", "config.fish")
		body = "function claude\n    kfuse run -- (command -s claude) $argv\nend"
	case "powershell":
		if goos == "windows" {
			profileDir := "PowerShell"
			if strings.Contains(strings.ToLower(psModulePath), `\windowspowershell\`) &&
				!strings.Contains(strings.ToLower(psModulePath), `\powershell\7\`) {
				profileDir = "WindowsPowerShell"
			}
			profile = filepath.Join(home, "Documents", profileDir, "Microsoft.PowerShell_profile.ps1")
		} else {
			profile = filepath.Join(home, ".config", "powershell", "profile.ps1")
		}
		body = strings.Join([]string{
			"$__kfuseClaude = Get-Command claude -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1",
			"function global:claude {",
			"    if (-not $__kfuseClaude) { throw 'Claude Code executable not found' }",
			"    & kfuse run -- $__kfuseClaude.Source @args",
			"}",
		}, "\n")
	default:
		return "", ""
	}
	return profile, startMarker + "\n" + body + "\n" + endMarker + "\n"
}

func appendShellBlock(path, block string) (bool, error) {
	existing, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if strings.Contains(string(existing), block) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return false, err
	}
	defer f.Close()
	if len(existing) > 0 && !strings.HasSuffix(string(existing), "\n") {
		if _, err := io.WriteString(f, "\n"); err != nil {
			return false, err
		}
	}
	if _, err := io.WriteString(f, block); err != nil {
		return false, err
	}
	return true, nil
}

// writeDefaultConfig creates path with mode 0600 if it does not exist. It
// reports whether a new file was created; an existing file is never touched.
func writeDefaultConfig(path string) (bool, error) {
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return false, fmt.Errorf("config path %s is a directory", path)
		}
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("check config %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, fmt.Errorf("create config directory: %w", err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("create config %s: %w", path, err)
	}

	content := fmt.Sprintf(`# kfuse configuration
# Created by "kfuse init". Command-line flags override these values.
budget: %s
warn_at: 0.5 # one-time stderr warning at this fraction of budget; 0 disables
# max_hourly_rate: 0
# burn_rate_multiplier: 0
# burn_rate_window_sec: 300
# incident_buffer_size: 15
daily_budget: 15.00
mode: redact
# mode: shadow runs every guard passively without blocking or rewriting.
port: %d

# Refresh the complete provider pricing catalog in the background once a day.
# The request is a read-only GET to the public kfuse catalog and carries no
# user data. Use "kfuse update-pricing" to refresh on demand. Set false to
# disable the background refresh entirely.
auto_update_pricing: true
# offline: true skips the daily background refresh while still using the
# embedded catalog and ~/.kfuse/pricing.json.
offline: false

# Print a compact end-of-session receipt from "kfuse run". The standalone
# "kfuse receipt" command works regardless of this setting.
receipt: true

# Loop breaker: smart compares normalized error hashes, content-free keeps
# command-only signatures, and exact uses full arguments.
# Set loop_threshold to 0 (or loop_window_sec to 0) to disable detection.
loop_threshold: 3
loop_window_sec: 60
loop_mode: smart

# Tool-call firewall. Completed shell/file tool blocks are replaced with a
# harmless assistant turn before they reach the agent executor.
guardrails: true
# Empty deny lists use context-aware shell checks plus Remove-Item -Recurse,
# rd/rmdir/del /s, .github/workflows/, .git/, and .kfuse.yaml.
# Recursive deletes are blocked outside the workspace and allowed in build or
# cache directories (dist, build, node_modules, .next, tmp, __pycache__,
# coverage). Add deny_shell phrases to block additional commands outright.
# deny_shell:
#   - docker rm
#   - kubectl delete
# deny_paths:
#   - secrets/

# Kernel sandbox. auto enforces Landlock on Linux and a Seatbelt profile on
# macOS, and degrades to a warning where no backend exists. off disables OS
# sandboxing; warn reports what would be blocked without blocking.
sandbox: auto
# Strip credential-like variables (*_KEY, *_SECRET, *_TOKEN, *_PASSWORD,
# AWS_*, GCP_*, AZURE_*, DATABASE_URL) from the child process environment.
# Standard provider API keys (ANTHROPIC_API_KEY, ANTHROPIC_AUTH_TOKEN,
# OPENAI_API_KEY, GEMINI_API_KEY, DEEPSEEK_API_KEY, OPENROUTER_API_KEY,
# XAI_API_KEY, GROK_API_KEY) survive by default so wrapped CLIs authenticate
# through kfuse. Add more names here, or prefix with "!" to scrub a default.
scrub_env: true
# env_allowlist:
#   - DEPLOY_TOKEN
# Egress allowlist enforced by the child's forward proxy. Empty uses the safe
# registry defaults (localhost, github.com, proxy.golang.org, npm, PyPI,
# api.anthropic.com, api.openai.com).
# allowed_domains:
#   - registry.example.com
# Block every non-loopback destination for the child.
no_net: false
# Extra secret patterns redacted at the tool boundary (regular expressions).
# custom_secrets:
#   - "corp-[0-9a-f]{32}"
# audit: true reports violations without blocking (same as --dry-run).
audit: false

# Auto-downgrade is off by default. Set downgrade_at to a ratio from 0 to 1
# and provide fallback_model to enable it.
downgrade_at: 0
fallback_model: ""

# Slack or Discord incoming webhook. Empty disables alerts. The URL is never
# logged. Alert bodies contain only a project label, hostname, rule ID, and
# USD spent/cap.
webhook_url: ""

# block hard-stops at the session cap. ask pauses an interactive
# "kfuse -- <command>" session and offers a $5.00 extension.
on_limit: block

# night_mode raises a positive session budget to at least $50, sets
# loop_threshold to 2, forces guardrails on, and forces on_limit to block,
# so an unattended session stops at the cap instead of waiting on a prompt.
night_mode: false

# Upstream origins (defaults shown). Override for a proxy, a regional
# endpoint, or a local gateway. They must be http(s) origins without a path.
# anthropic_upstream: https://api.anthropic.com
# openai_upstream: https://api.openai.com
# gemini_upstream: https://generativelanguage.googleapis.com
# openrouter_upstream: https://openrouter.ai
# grok_upstream: https://api.x.ai
# deepseek_upstream: https://api.deepseek.com

# Additional routes: /custom/<name>/... -> origin.
# custom_upstreams:
#   litellm: http://127.0.0.1:4000

# OpenAI-compatible aliases: /<alias>/... -> origin. Any alias may not shadow a
# built-in route (anthropic, openai, gemini, openrouter, grok, deepseek, custom,
# upstream). Works for vLLM, Ollama, LM Studio, LiteLLM, Groq, Together, and
# Mistral. A request to /upstream/<host>/... needs no configuration at all.
# upstreams:
#   my-vllm: http://127.0.0.1:8000
#   groq: https://api.groq.com

# Conservative USD per 1M token rate used when a model is missing from every
# pricing source. Set both keys together. Unknown models never bill $0.00.
# fallback_input_per_1m: 1.00
# fallback_output_per_1m: 3.00

# Credential-shaped values that are safe to send upstream. Each entry is a
# substring, or a regular expression when prefixed with "re:". Repeat the key
# as needed.
# allowlist: AKIAIOSFODNN7EXAMPLE

# Per-model USD per million token overrides. Rates omitted from a model
# default to zero.
# model_pricing:
#   gpt-5.4:
#     input: 1.25
#     output: 10.00
#     cache_read: 0.125
#     cache_write: 0

`, initDefaultBudget, config.DefaultPort)

	if _, err := io.WriteString(f, content); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return false, fmt.Errorf("write config %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("close config %s: %w", path, err)
	}
	return true, nil
}

// writePresetConfig creates a project .kfuse.yaml from an embedded preset.
// An existing file is left unchanged. Unknown presets return an error.
func writePresetConfig(path, name string) (bool, error) {
	body, err := preset.Read(name)
	if err != nil {
		return false, err
	}
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return false, fmt.Errorf("local config path %s is a directory", path)
		}
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("check local config %s: %w", path, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("create local config %s: %w", path, err)
	}
	if _, err := f.Write(body); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return false, fmt.Errorf("write local config %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("close local config %s: %w", path, err)
	}
	return true, nil
}

// writeLocalConfig creates a project-local .kfuse.yaml template when absent.
// Like the global config it is never overwritten.
func writeLocalConfig(path string) (bool, error) {
	if info, err := os.Stat(path); err == nil {
		if info.IsDir() {
			return false, fmt.Errorf("local config path %s is a directory", path)
		}
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("check local config %s: %w", path, err)
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, fmt.Errorf("create local config %s: %w", path, err)
	}
	if _, err := io.WriteString(f, localConfigTemplate); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return false, fmt.Errorf("write local config %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("close local config %s: %w", path, err)
	}
	return true, nil
}

// printSetupSnippets prints copy-pasteable configuration for common agents. The
// shell syntax follows the host OS; GUI settings are the same everywhere.
func printSetupSnippets(w io.Writer, port int, goos string) {
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	anthropic := base + "/anthropic"
	openai := base + "/openai"
	openaiV1 := openai + "/v1"

	fmt.Fprintln(w, "Claude Code")
	if goos == "windows" {
		fmt.Fprintf(w, "  $env:ANTHROPIC_BASE_URL = \"%s\"\n", anthropic)
		fmt.Fprintf(w, "  $env:OPENAI_BASE_URL    = \"%s\"\n", openai)
		fmt.Fprintln(w, "  claude")
	} else {
		fmt.Fprintf(w, "  export ANTHROPIC_BASE_URL=\"%s\"\n", anthropic)
		fmt.Fprintf(w, "  export OPENAI_BASE_URL=\"%s\"\n", openai)
		fmt.Fprintln(w, "  claude")
	}

	fmt.Fprintln(w, "\nCline (VS Code)")
	fmt.Fprintf(w, "  API Provider: Anthropic           Base URL: %s\n", anthropic)
	fmt.Fprintf(w, "  API Provider: OpenAI Compatible   Base URL: %s\n", openaiV1)

	fmt.Fprintln(w, "\nCursor")
	fmt.Fprintln(w, "  Settings -> Models -> Override OpenAI Base URL:")
	fmt.Fprintf(w, "  %s\n", openaiV1)
	fmt.Fprintln(w, "  Enter your normal provider API key; kfuse forwards auth headers unchanged.")
	fmt.Fprintln(w, "  Cursor does not expose an Anthropic base URL override.")

	fmt.Fprintln(w, "\nGemini / OpenRouter / DeepSeek / any OpenAI-compatible host")
	fmt.Fprintf(w, "  Gemini     : %s/gemini\n", base)
	fmt.Fprintf(w, "  OpenRouter : %s/openrouter\n", base)
	fmt.Fprintf(w, "  Grok       : %s/grok\n", base)
	fmt.Fprintf(w, "  DeepSeek   : %s/deepseek/v1\n", base)
	fmt.Fprintf(w, "  Upstream   : %s/upstream/<host>/v1  (e.g. %s/upstream/api.groq.com/v1)\n", base, base)
	fmt.Fprintf(w, "               %s/upstream/localhost:11434/v1  (Ollama, plain http)\n", base)
	fmt.Fprintf(w, "  Custom     : %s/custom/<name>  (configure custom_upstreams)\n", base)
	fmt.Fprintf(w, "  Alias      : %s/<alias>  (configure upstreams)\n", base)
}
