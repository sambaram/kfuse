//go:build unix

package server

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestPolicyManagerReloadsOnSIGHUP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "org-policy.yaml")
	writeTestPolicy(t, path, "enforce_mode: redact\ntokens:\n  tok_one: one@company.com\n")
	manager, err := NewPolicyManager(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go manager.Watch(ctx, nil)

	// Wait for an mtime reload first so signal.Notify is known to be active.
	writeTestPolicy(t, path, "enforce_mode: block\ntokens:\n  tok_two: two@company.com\n")
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	waitForPolicyMode(t, manager, "block")

	writeTestPolicy(t, path, "enforce_mode: redact\ntokens:\n  tok_three: three@company.com\n")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitForPolicyMode(t, manager, "redact")
	if _, ok := manager.DeveloperForToken("tok_three"); !ok {
		t.Fatal("SIGHUP reload did not activate the new token")
	}
}

func waitForPolicyMode(t *testing.T, manager *PolicyManager, mode string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if manager.Snapshot().Mode == mode {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("policy mode did not become %q", mode)
}
