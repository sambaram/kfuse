//go:build !unix && !windows

package vault

func lockBytes([]byte) error { return nil }

func unlockBytes([]byte) {}
