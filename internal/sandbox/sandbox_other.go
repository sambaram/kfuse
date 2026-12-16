//go:build !linux && !darwin && !windows

package sandbox

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
)

func platformSupported() bool { return false }

// wrapPlatform reports that this platform has no kernel sandbox backend. The
// caller keeps environment scrubbing and logs a warning; it never pretends the
// child is isolated.
func wrapPlatform(c Config, argv, env []string) ([]string, []string, []string, func(), *syscall.SysProcAttr, bool, error) {
	return nil, nil, nil, func() {}, nil, false, fmt.Errorf(
		"no kernel sandbox backend for %s/%s; environment scrubbing and the proxy allowlist still apply",
		runtime.GOOS, runtime.GOARCH)
}

// HelperMain is a no-op off Linux.
func HelperMain([]string) int {
	fmt.Fprintln(os.Stderr, "kfuse sandbox helper: not supported on this platform")
	return 125
}

// LandlockABI is meaningless outside Linux and returns 0.
func LandlockABI() int { return 0 }
