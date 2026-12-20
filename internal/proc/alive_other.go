//go:build !unix && !windows

package proc

// Alive reports whether a process with pid exists on this OS. Process
// liveness checks are unsupported on this platform.
func Alive(pid int) bool {
	return false
}
