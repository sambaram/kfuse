//go:build !windows

package sandbox

// BindJob is a no-op where the process is not placed in a Windows job.
// Linux and macOS use the kernel sandbox instead.
func BindJob(int) (func(), error) {
	return func() {}, nil
}
