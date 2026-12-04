//go:build windows

package state

import (
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errorLockViolation      = syscall.Errno(33)
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

// lockFile acquires an exclusive advisory lock over byte zero of the lock
// file, retrying until deadline. Windows releases the lock when the process
// exits, including after a crash.
func lockFile(f *os.File, deadline time.Time) error {
	var overlapped syscall.Overlapped
	for {
		r1, _, err := procLockFileEx.Call(
			f.Fd(),
			uintptr(lockfileExclusiveLock|lockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&overlapped)),
		)
		if r1 != 0 {
			return nil
		}
		if err != errorLockViolation && err != syscall.ERROR_IO_PENDING {
			if err == nil {
				err = syscall.EINVAL
			}
			return fmt.Errorf("lock state file: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for state lock")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func unlockFile(f *os.File) error {
	var overlapped syscall.Overlapped
	r1, _, err := procUnlockFileEx.Call(
		f.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&overlapped)),
	)
	if r1 == 0 {
		if err == nil {
			err = syscall.EINVAL
		}
		return fmt.Errorf("unlock state file: %w", err)
	}
	return nil
}
