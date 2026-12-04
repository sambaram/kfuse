package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeTestPolicy(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "org-policy.yaml")
	writeTestPolicy(t, path, `
default_daily_budget: 42.50
enforce_mode: BLOCK
custom_patterns:
  - "re:^CORP-[A-Z0-9]{8}$"
  - internal-[a-z]+
allowlist:
  - public-example
  - "re:^fixture-[0-9]+$"
tokens:
  tok_alice: "alice@company.com"
  tok_bob: bob@company.com # inline comment
future_field:
  ignored: true
`)

	policy, err := LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if policy.DailyBudget != 42.50 || policy.Mode != "block" {
		t.Fatalf("policy = %+v", policy)
	}
	if len(policy.CustomPatterns) != 2 ||
		policy.CustomPatterns[0] != `^CORP-[A-Z0-9]{8}$` ||
		policy.CustomPatterns[1] != `internal-[a-z]+` {
		t.Fatalf("custom patterns = %v", policy.CustomPatterns)
	}
	if len(policy.Allowlist) != 2 {
		t.Fatalf("allowlist = %v", policy.Allowlist)
	}
	if policy.Tokens["tok_alice"] != "alice@company.com" || policy.Tokens["tok_bob"] != "bob@company.com" {
		t.Fatalf("tokens = %v", policy.Tokens)
	}

	view := policy.View()
	if view.DailyBudget != 42.50 || view.Mode != "block" ||
		len(view.CustomPatterns) != 2 || len(view.Allowlist) != 2 {
		t.Fatalf("view = %+v", view)
	}
}

func TestLoadPolicyRejectsInvalidKnownValues(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"negative budget", "default_daily_budget: -1\n"},
		{"bad mode", "enforce_mode: warn\n"},
		{"bad custom regex", "custom_patterns:\n  - \"[\"\n"},
		{"bad allowlist regex", "allowlist:\n  - \"re:[\"\n"},
		{"empty token", "tokens:\n  : alice\n"},
		{"token with whitespace", "tokens:\n  \"two words\": alice\n"},
		{"empty developer", "tokens:\n  tok_alice: \"\"\n"},
		{"duplicate token", "tokens:\n  tok: alice\n  tok: bob\n"},
		{"list outside block", "- orphan\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "org-policy.yaml")
			writeTestPolicy(t, path, test.content)
			if _, err := LoadPolicy(path); err == nil {
				t.Fatal("invalid policy was accepted")
			}
		})
	}
}

func TestPolicyManagerReloadKeepsLastGoodPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "org-policy.yaml")
	writeTestPolicy(t, path, "default_daily_budget: 10\nenforce_mode: redact\ntokens:\n  tok_old: old@company.com\n")
	manager, err := NewPolicyManager(path)
	if err != nil {
		t.Fatal(err)
	}

	writeTestPolicy(t, path, "default_daily_budget: 20\nenforce_mode: block\ntokens:\n  tok_new: new@company.com\n")
	if err := manager.Reload(); err != nil {
		t.Fatal(err)
	}
	if got := manager.Snapshot(); got.Mode != "block" || got.DailyBudget != 20 {
		t.Fatalf("reloaded policy = %+v", got)
	}

	writeTestPolicy(t, path, "enforce_mode: invalid\n")
	if err := manager.Reload(); err == nil {
		t.Fatal("invalid reload was accepted")
	}
	if got := manager.Snapshot(); got.Mode != "block" || got.DailyBudget != 20 {
		t.Fatalf("last good policy was lost: %+v", got)
	}
}

func TestPolicyManagerHotReloadsOnMtimeChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "org-policy.yaml")
	writeTestPolicy(t, path, "default_daily_budget: 10\nenforce_mode: redact\ntokens:\n  tok_alice: alice@company.com\n")
	manager, err := NewPolicyManager(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var errMu sync.Mutex
	var reloadErrors []error
	go manager.Watch(ctx, func(err error) {
		errMu.Lock()
		reloadErrors = append(reloadErrors, err)
		errMu.Unlock()
	})

	writeTestPolicy(t, path, "default_daily_budget: 15\nenforce_mode: block\ntokens:\n  tok_bob: bob@company.com\n")
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snapshot := manager.Snapshot()
		if snapshot.Mode == "block" && snapshot.DailyBudget == 15 {
			if _, ok := manager.DeveloperForToken("tok_bob"); !ok {
				t.Fatal("reloaded token map is missing tok_bob")
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	errMu.Lock()
	defer errMu.Unlock()
	t.Fatalf("policy did not hot reload; reload errors: %v", reloadErrors)
}

func TestPolicySnapshotAndViewAreIndependent(t *testing.T) {
	policy := Policy{
		Mode:           "redact",
		CustomPatterns: []string{"one"},
		Allowlist:      []string{"two"},
		Tokens:         map[string]string{"tok": "dev"},
	}
	snapshot := clonePolicy(policy)
	snapshot.CustomPatterns[0] = "changed"
	snapshot.Allowlist[0] = "changed"
	snapshot.Tokens["tok"] = "changed"
	if policy.CustomPatterns[0] != "one" || policy.Allowlist[0] != "two" || policy.Tokens["tok"] != "dev" {
		t.Fatal("clonePolicy exposed backing data")
	}
	view := policy.View()
	view.CustomPatterns[0] = "changed"
	if !strings.EqualFold(policy.CustomPatterns[0], "one") {
		t.Fatal("PolicyView exposed custom patterns")
	}
}
