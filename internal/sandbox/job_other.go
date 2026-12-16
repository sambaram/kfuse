//go:build !windows

package sandbox

import "syscall"

// BindJob is a no-op where the process is not placed in a Windows job.
// Linux and macOS use the kernel sandbox instead.
func BindJob(int) (func(), error) {
	return func() {}, nil
}

func containmentSupported() bool { return false }

func suspendForContainment(attr *syscall.SysProcAttr) *syscall.SysProcAttr {
	return attr
}

func resumeContainment(int) error { return nil }
