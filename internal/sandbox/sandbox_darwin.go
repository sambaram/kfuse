//go:build darwin

package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

func platformSupported() bool { return true }

// wrapPlatform runs the child through /usr/bin/sandbox-exec with a generated
// Seatbelt profile. The profile is written to a 0600 temporary file and removed
// when the session ends.
func wrapPlatform(c Config, argv, env []string) ([]string, []string, []string, func(), *syscall.SysProcAttr, bool, error) {
	sandboxExec := "/usr/bin/sandbox-exec"
	if _, err := os.Stat(sandboxExec); err != nil {
		return nil, nil, nil, func() {}, nil, false, fmt.Errorf("sandbox-exec not found: %w", err)
	}
	spec := BuildSpec(c.Workspace, c.DenyPaths, c.NoNet, c.AllowTCPPort)
	profile := SeatbeltProfile(spec)

	dir, err := os.MkdirTemp("", "kfuse-seatbelt-*")
	if err != nil {
		return nil, nil, nil, func() {}, nil, false, fmt.Errorf("create profile dir: %w", err)
	}
	path := filepath.Join(dir, "profile.sb")
	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return nil, nil, nil, func() {}, nil, false, fmt.Errorf("write profile: %w", err)
	}
	cleaner := func() { _ = os.RemoveAll(dir) }
	// Preflight the generated profile: a syntax error would otherwise stop the
	// agent from starting. Falling back with a warning is safer than a broken
	// session, and the note tells the user the sandbox is not active.
	check := exec.Command(sandboxExec, "-f", path, "/usr/bin/true")
	if err := check.Run(); err != nil {
		cleaner()
		return nil, nil, nil, func() {}, nil, false, fmt.Errorf("sandbox-exec rejected the generated profile: %w", err)
	}

	wrapped := append([]string{sandboxExec, "-f", path, "--"}, argv...)
	return wrapped, env, []string{
		"[KFUSE] sandbox: Seatbelt profile applied to " + spec.Workspace,
	}, cleaner, nil, false, nil
}

// HelperMain is a no-op on macOS (the sandbox is applied by sandbox-exec).
func HelperMain([]string) int {
	fmt.Fprintln(os.Stderr, "kfuse sandbox helper: not used on this platform")
	return 125
}

// LandlockABI is meaningless on macOS and returns 0.
func LandlockABI() int { return 0 }
