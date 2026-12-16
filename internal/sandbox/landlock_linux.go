//go:build linux

package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	landlockCreateVersion   = 1
	landlockRulePathBeneath = 1
	landlockRuleNetPort     = 2

	landlockNetBindTCP    = 1 << 0
	landlockNetConnectTCP = 1 << 1

	// maxWorkspaceEntries bounds the per-entry rules used to exclude denied
	// files. Larger trees fall back to granting the whole workspace.
	maxWorkspaceEntries = 50000
)

func platformSupported() bool { return true }

// LandlockABI returns the kernel's Landlock ABI version, or 0 when Landlock is
// unavailable (kernel < 5.13, disabled, or unsupported architecture).
func LandlockABI() int {
	result, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, landlockCreateVersion)
	if errno != 0 {
		return 0
	}
	return int(result)
}

// wrapPlatform re-executes kfuse as a helper that applies Landlock and then
// execs the real agent, so the sandbox is installed between fork and exec.
func wrapPlatform(c Config, argv, env []string) ([]string, []string, []string, func(), *syscall.SysProcAttr, bool, error) {
	if len(argv) == 0 {
		return nil, nil, nil, func() {}, nil, false, errors.New("empty command")
	}
	self, err := ExecutablePath()
	if err != nil {
		return nil, nil, nil, func() {}, nil, false, fmt.Errorf("locate kfuse executable: %w", err)
	}
	helper := c.HelperArg
	if helper == "" {
		helper = DefaultHelperArg
	}
	spec := BuildSpec(c.Workspace, c.DenyPaths, c.NoNet, c.AllowTCPPort)
	env = append(append([]string(nil), env...), SpecEnv+"="+spec.MarshalEnv())
	wrapped := append([]string{self, helper, "--"}, argv...)
	note := fmt.Sprintf("[KFUSE] sandbox: Landlock ABI %d, workspace %s", LandlockABI(), spec.Workspace)
	if LandlockABI() == 0 {
		note = "[KFUSE] sandbox: Landlock unavailable; the helper warns and continues (set KFUSE_SANDBOX_REQUIRED=1 to fail closed)"
	}
	return wrapped, env, []string{note}, func() {}, nil, false, nil
}

// HelperMain applies the sandbox from KFUSE_SANDBOX_SPEC and execs the command
// that follows "--". It never returns on success.
func HelperMain(args []string) int {
	spec, err := decodeSpec(os.Getenv(SpecEnv))
	if err != nil {
		fmt.Fprintln(os.Stderr, "[KFUSE] sandbox helper: "+err.Error())
		return 125
	}
	command := args
	for i, arg := range args {
		if arg == "--" {
			command = args[i+1:]
			break
		}
	}
	if len(command) == 0 {
		fmt.Fprintln(os.Stderr, "[KFUSE] sandbox helper: no command supplied")
		return 125
	}
	// Resolve the program before installing Landlock: unix.Exec does not
	// search PATH, and resolving afterwards would need directory reads that
	// the ruleset may deny.
	target, err := exec.LookPath(command[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "[KFUSE] sandbox helper: %v\n", err)
		return 127
	}
	if err := Apply(spec); err != nil {
		fmt.Fprintln(os.Stderr, "[KFUSE] sandbox unavailable: "+err.Error())
		if os.Getenv("KFUSE_SANDBOX_REQUIRED") == "1" {
			return 125
		}
	} else if spec.NoNet {
		fmt.Fprintf(os.Stderr, "[KFUSE] sandbox active: Landlock ABI %d, network locked to port %d\n",
			LandlockABI(), spec.AllowPort)
	} else {
		fmt.Fprintf(os.Stderr, "[KFUSE] sandbox active: Landlock ABI %d\n", LandlockABI())
	}
	_ = os.Unsetenv(SpecEnv)
	if err := unix.Exec(target, command, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "[KFUSE] sandbox helper: exec %s: %v\n", target, err)
		return 127
	}
	return 0
}

func decodeSpec(raw string) (Spec, error) {
	if raw == "" {
		return Spec{}, errors.New("missing " + SpecEnv)
	}
	var spec Spec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		return Spec{}, fmt.Errorf("invalid sandbox spec: %w", err)
	}
	return spec, nil
}
