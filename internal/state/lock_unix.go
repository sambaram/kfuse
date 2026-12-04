//go:build !windows

package state

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

// lockFile acquires an exclusive advisory lock, retrying until deadline.
// The lock is released automatically when the process exits, including after
// a crash, so no stale-lock heuristic is needed.
func lockFile(f *os.File, deadline time.Time) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if err != syscall.EWOULDBLOCK && err != syscall.EAGAIN {
			return fmt.Errorf("lock state file: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for state lock")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func unlockFile(f *os.File) error {
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		return fmt.Errorf("unlock state file: %w", err)
	}
	return nil
}
