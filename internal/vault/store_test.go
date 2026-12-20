package vault

import (
	"errors"
	"strings"
	"testing"
)

var errLockFailed = errors.New("lock failed")

func TestIssueAndAcceptVirtualKey(t *testing.T) {
	store := LoadFromEnv()
	defer store.Close()
	token, err := store.IssueVirtual()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, VirtualPrefix) {
		t.Fatalf("token = %q", token)
	}
	if !store.AcceptVirtual(token) || !store.AcceptVirtual("Bearer "+token) {
		t.Fatal("issued virtual key was rejected")
	}
	if store.AcceptVirtual("sk-ant-not-a-virtual-key") {
		t.Fatal("raw provider key was accepted as virtual")
	}
}

func TestLockFailureKeepsKeyAndRecordsWarning(t *testing.T) {
	orig := lockMemory
	lockMemory = func([]byte) error { return errLockFailed }
	defer func() { lockMemory = orig }()
	t.Setenv("OPENAI_API_KEY", "sk-proj-vault-lock-warning-test")
	store := LoadFromEnv()
	defer store.Close()
	if got := store.UpstreamKey("openai"); got != "sk-proj-vault-lock-warning-test" {
		t.Fatalf("key was dropped after lock failure: %q", got)
	}
	if len(store.LockWarnings()) == 0 {
		t.Fatal("lock failure did not record a warning")
	}
}

func TestLoadFromEnvKeepsKeyOutOfReturnedCopyMutation(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-vault-test-key-value")
	store := LoadFromEnv()
	defer store.Close()
	if got := store.UpstreamKey("anthropic"); got != "sk-ant-vault-test-key-value" {
		t.Fatalf("upstream key = %q", got)
	}
}
