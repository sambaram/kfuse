//go:build unix

package vault

import "golang.org/x/sys/unix"

func lockBytes(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return unix.Mlock(b)
}

func unlockBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	_ = unix.Munlock(b)
}
