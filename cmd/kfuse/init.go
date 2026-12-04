package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/sambaram/kfuse/internal/config"
)

const initUsage = `Usage:
  kfuse init

Creates ~/.kfuse/config.yaml (budget: 5.00, daily_budget: 0, mode: redact,
port: 8787, loop_threshold: 3, loop_window_sec: 60) if it does not already
exist, then prints setup snippets for
Claude Code, Cline, Cursor, Gemini, OpenRouter, and custom upstreams.

Flags:
  -h, --help   show this help
`

const initDefaultBudget = "5.00"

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
	return initCommandAt(path, args, stdout, stderr)
}

// initCommandAt is the testable core of initCommand. path is the config file to
// create when it does not exist.
func initCommandAt(path string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kfuse init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, initUsage)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: init takes no positional arguments")
		return 2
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

	fmt.Fprintf(stdout, "\nStart the proxy in a separate terminal:\n  kfuse serve --port %d\n\n", port)
	printSetupSnippets(stdout, port, runtime.GOOS)
	return 0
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
daily_budget: 0.00
mode: redact
port: %d

# Semantic loop breaker: identical model + last user/tool_result payloads.
# Set loop_threshold to 0 (or loop_window_sec to 0) to disable detection.
loop_threshold: 3
loop_window_sec: 60

# Upstream origins (defaults shown). Override for a proxy, a regional
# endpoint, or a local gateway. They must be http(s) origins without a path.
# anthropic_upstream: https://api.anthropic.com
# openai_upstream: https://api.openai.com
# gemini_upstream: https://generativelanguage.googleapis.com
# openrouter_upstream: https://openrouter.ai
# grok_upstream: https://api.x.ai

# Additional routes: /custom/<name>/... -> origin.
# custom_upstreams:
#   litellm: http://127.0.0.1:4000

# Credential-shaped values that are safe to send upstream. Each entry is a
# substring, or a regular expression when prefixed with "re:". Repeat the key
# as needed.
# allowlist: AKIAIOSFODNN7EXAMPLE

# Optional enterprise policy sync and sanitized Slack/Discord alerts.
# control_plane_url: https://kfuse.example.com
# team_token: <org token>
# slack_webhook_url: https://hooks.slack.com/services/...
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

	fmt.Fprintln(w, "\nGemini / OpenRouter / custom upstreams")
	fmt.Fprintf(w, "  Gemini     : %s/gemini\n", base)
	fmt.Fprintf(w, "  OpenRouter : %s/openrouter\n", base)
	fmt.Fprintf(w, "  Grok       : %s/grok\n", base)
	fmt.Fprintf(w, "  Custom     : %s/custom/<name>  (configure custom_upstreams)\n", base)
}
