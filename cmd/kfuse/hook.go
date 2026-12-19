package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/guard"
	"github.com/sambaram/kfuse/internal/sandbox"
)

const hookUsage = `Usage:
  kfuse hook pretooluse

Internal Claude Code PreToolUse hook. Reads the hook JSON from stdin, evaluates
the configured shell and path guardrails, exits 0 to allow the tool call, or
exits 2 with a sanitized message on stderr to block it. Malformed input and
guard errors fail closed.
`

const maxHookInputBytes = 4 << 20

type preToolUsePayload struct {
	HookEventName string          `json:"hook_event_name"`
	Cwd           string          `json:"cwd"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
}

func hookCommand(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, hookUsage)
			return 0
		}
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, hookUsage)
		return 2
	}
	subcommand := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(args[0]), "-", ""), "_", ""))
	if subcommand != "pretooluse" {
		fmt.Fprintf(stderr, "kfuse: unknown hook %q\n\n", args[0])
		fmt.Fprint(stderr, hookUsage)
		return 2
	}
	if len(args) > 1 {
		fmt.Fprintln(stderr, "kfuse: hook pretooluse takes no arguments")
		return 2
	}
	return runPreToolUseHook(stdin, stderr)
}

func runPreToolUseHook(stdin io.Reader, stderr io.Writer) int {
	if stdin == nil {
		blockHook(stderr, "missing hook input")
		return 2
	}
	data, err := io.ReadAll(io.LimitReader(stdin, maxHookInputBytes+1))
	if err != nil {
		blockHook(stderr, "read hook input failed")
		return 2
	}
	if len(data) > maxHookInputBytes {
		blockHook(stderr, "hook input is too large")
		return 2
	}
	var payload preToolUsePayload
	if err := json.Unmarshal(data, &payload); err != nil {
		blockHook(stderr, "invalid hook JSON")
		return 2
	}
	toolName := strings.TrimSpace(payload.ToolName)
	if toolName == "" {
		blockHook(stderr, "missing tool_name")
		return 2
	}
	toolInput := strings.TrimSpace(string(payload.ToolInput))
	if len(toolInput) == 0 || toolInput[0] != '{' {
		blockHook(stderr, "missing or invalid tool_input")
		return 2
	}
	workspace := strings.TrimSpace(payload.Cwd)
	cfg, err := loadHookConfig(workspace)
	if err != nil {
		blockHook(stderr, fmt.Sprintf("config: %v", err))
		return 2
	}
	if workspace == "" {
		workspace, _ = os.Getwd()
	}
	denyPaths := cfg.DenyPaths
	if len(denyPaths) == 0 {
		denyPaths = append(guard.DefaultPaths(), sandbox.DefaultDenyPaths()...)
	}
	policy := guard.Policy{
		Enabled:       cfg.Guardrails,
		DenyShell:     cfg.DenyShell,
		DenyPaths:     denyPaths,
		WorkspaceRoot: workspace,
	}
	allowed, rule := policy.Evaluate(toolName, toolInput)
	if !allowed {
		if rule == "" {
			rule = "guardrail"
		}
		fmt.Fprintf(stderr, "kfuse hook: blocked tool call (%s); ask the user for approval before continuing\n", rule)
		return 2
	}
	return 0
}

func blockHook(stderr io.Writer, reason string) {
	fmt.Fprintf(stderr, "kfuse hook: %s; blocking fail-closed\n", reason)
}

// loadHookConfig loads defaults, the global config, the project overlay for the
// hook cwd, and environment/night-mode policy without changing process cwd.
func loadHookConfig(workspace string) (config.Config, error) {
	cfg := config.Default()
	if path, err := config.DefaultPath(); err == nil {
		cfg, err = config.LoadFileOnto(path, cfg)
		if err != nil {
			return cfg, err
		}
	}
	if strings.TrimSpace(workspace) != "" {
		if path := config.FindLocalPath(workspace); path != "" {
			var err error
			cfg, err = config.LoadFileOnto(path, cfg)
			if err != nil {
				return cfg, err
			}
		}
	}
	cfg, err := config.ApplyEnv(cfg)
	if err != nil {
		return cfg, err
	}
	cfg, err = config.ValidateBurnFuse(cfg)
	if err != nil {
		return cfg, err
	}
	return config.ApplyNightMode(cfg), nil
}
