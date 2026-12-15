// Package sandbox enforces the agent's execution boundary at the OS/kernel
// level rather than through shell-string matching. It scrubs credential
// environment variables on every platform and, where the kernel supports it,
// applies a filesystem and network sandbox to the child process:
//
//   - Linux: Landlock LSM (kernel 5.13+), applied by a re-exec helper that then
//     execs the real command.
//   - macOS: a generated Seatbelt profile run through /usr/bin/sandbox-exec.
//
// Unsupported platforms degrade to environment scrubbing with an explicit
// warning, never silently pretending to be sandboxed.
package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Mode controls whether the sandbox is advisory or enforced.
type Mode string

const (
	// ModeOff disables OS sandboxing (environment scrubbing remains active).
	ModeOff Mode = "off"
	// ModeWarn reports what would be blocked without enforcing it.
	ModeWarn Mode = "warn"
	// ModeEnforce applies the sandbox.
	ModeEnforce Mode = "enforce"
)

// DefaultHelperArg is the hidden CLI verb that re-applies Landlock in the
// child process before exec.
const DefaultHelperArg = "__sandbox-helper"

// SpecEnv carries the sandbox specification to the Linux helper process.
const SpecEnv = "KFUSE_SANDBOX_SPEC"

// Config describes one child sandbox.
type Config struct {
	// Workspace is the only writable project root.
	Workspace string
	Mode      Mode
	// NoNet denies child egress except to AllowTCPPort (the kfuse proxy).
	NoNet bool
	// AllowTCPPort is the loopback port of the kfuse proxy. When NoNet is set
	// and Landlock network rules are available, only this port may be reached.
	AllowTCPPort int
	// DenyPaths are workspace-relative entries the child must not access.
	DenyPaths []string
	// ScrubEnv removes credential-like variables from the child environment.
	ScrubEnv bool
	// EnvAllowlist names variables that survive scrubbing.
	EnvAllowlist []string
	// HelperArg overrides DefaultHelperArg.
	HelperArg string
}

// NewConfig returns a Config with scrubbing enabled and the mode parsed.
func NewConfig(workspace, mode string) (Config, error) {
	parsed, err := ParseMode(mode)
	if err != nil {
		return Config{}, err
	}
	return Config{Workspace: workspace, Mode: parsed, ScrubEnv: true}, nil
}

// ResolveLaunch picks the sandbox mode for one child. Auto enforces where a
// kernel backend exists. On a platform without one, auto warns and continues,
// while --no-net or an explicit enforce request refuses to start.
func ResolveLaunch(requested string, supported, noNet bool) (mode string, note string, err error) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" {
		req = "auto"
	}
	if req == "auto" {
		if supported {
			return string(ModeEnforce), "", nil
		}
		if noNet {
			return "", "", fmt.Errorf("refusing to start: --no-net needs a kernel sandbox and this platform has none")
		}
		return string(ModeOff), "[KFUSE] kernel sandbox unavailable on this platform; environment scrubbing and the egress allowlist still apply", nil
	}
	if !supported && req == string(ModeEnforce) {
		return "", "", fmt.Errorf("refusing to start: --sandbox enforce has no kernel backend on this platform")
	}
	return req, "", nil
}

// ParseMode validates a sandbox mode.
func ParseMode(raw string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(raw))) {
	case ModeOff:
		return ModeOff, nil
	case ModeWarn, "dry-run", "audit":
		return ModeWarn, nil
	case ModeEnforce:
		return ModeEnforce, nil
	default:
		return "", fmt.Errorf("sandbox mode must be off, warn, or enforce")
	}
}

// Prepared is the wrapped child command.
type Prepared struct {
	Argv    []string
	Env     []string
	Notes   []string
	Wrapped bool
	// Cleaner releases temporary resources (generated Seatbelt profiles).
	Cleaner func()
}

// Prepare scrubs env and, when enforcing, wraps argv in the platform sandbox.
// The returned argv is safe to pass to exec.CommandContext.
func (c Config) Prepare(argv, env []string) Prepared {
	prepared := Prepared{Argv: argv, Env: env, Cleaner: func() {}}
	if c.ScrubEnv {
		cleaned, removed := PrepareEnv(env, c.EnvAllowlist)
		prepared.Env = cleaned
		if len(removed) > 0 {
			prepared.Notes = append(prepared.Notes,
				fmt.Sprintf("[KFUSE] scrubbed %d credential env var(s): %s",
					len(removed), strings.Join(removed, ", ")))
		}
	}
	if c.Mode == ModeOff {
		return prepared
	}
	if c.Mode == ModeWarn {
		prepared.Notes = append(prepared.Notes,
			fmt.Sprintf("[KFUSE] sandbox dry-run: would restrict %s on %s/%s",
				c.Workspace, runtime.GOOS, runtime.GOARCH))
		return prepared
	}
	wrapped, wrappedEnv, notes, cleaner, err := wrapPlatform(c, argv, prepared.Env)
	prepared.Cleaner = cleaner
	if err != nil {
		prepared.Notes = append(prepared.Notes, "[KFUSE] sandbox unavailable: "+err.Error())
		return prepared
	}
	prepared.Argv = wrapped
	prepared.Env = wrappedEnv
	prepared.Notes = append(prepared.Notes, notes...)
	prepared.Wrapped = true
	return prepared
}

// Command returns an exec.Cmd for argv with the sandbox applied. Callers own
// stdio wiring and process start.
func (c Config) Command(ctx context.Context, argv, env []string) (*exec.Cmd, Prepared, error) {
	prepared := c.Prepare(argv, env)
	if len(prepared.Argv) == 0 {
		return nil, prepared, fmt.Errorf("sandbox: empty command")
	}
	cmd := exec.CommandContext(ctx, prepared.Argv[0], prepared.Argv[1:]...)
	cmd.Env = prepared.Env
	return cmd, prepared, nil
}

// Supported reports whether this platform has a real sandbox implementation.
func Supported() bool {
	return platformSupported()
}

// ExecutablePath returns the absolute kfuse binary used for the Linux helper.
func ExecutablePath() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	if resolved, err := os.Readlink(path); err == nil && resolved != "" {
		path = resolved
	}
	return path, nil
}
