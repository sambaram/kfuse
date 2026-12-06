package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/state"
)

func TestPrintReceiptReadsState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	store, err := state.New(state.Options{
		Path: path, LimitUSD: 2, SessionID: "abcdef1234567890", Now: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	ledger, err := state.NewLedger(store, state.LedgerOptions{Now: clock, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.AddSpend(0.4); err != nil {
		t.Fatal(err)
	}
	ledger.RecordLoopTrip("bash", 0.3)
	ledger.RecordSaved(0.1)
	ledger.RecordSecrets([]state.SecretFinding{{Type: "OPENAI_API_KEY", Count: 1}}, false)
	ledger.ObserveCharge("openai", "gpt-4o", 0.4)
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := printReceipt(&out, config.Config{BudgetUSD: 2, DailyBudgetUSD: 5}, path, now); code != 0 {
		t.Fatalf("printReceipt = %d", code)
	}
	text := out.String()
	for _, want := range []string{
		"KFUSE RECEIPT",
		"Session spend",
		"$0.40 / $2.00",
		"Daily spend",
		"$0.40 / $5.00",
		"Estimated saved",
		"~$0.40",
		"gpt-4o",
		"bash",
		"1 redacted / 0 blocked",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("receipt missing %q:\n%s", want, text)
		}
	}
}

func TestReceiptCommandUsesHomeState(t *testing.T) {
	home := setTempHome(t)
	configDir := filepath.Join(home, ".kfuse")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "config.yaml"), []byte("budget: 2.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(home, ".kfuse", "state.json")
	store, err := state.New(state.Options{Path: statePath, LimitUSD: 2, SessionID: "home"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSpend(0.25); err != nil {
		t.Fatal(err)
	}
	if err := store.EndSession(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"receipt"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(receipt) = %d, stderr: %s", code, stderr.String())
	}
	text := stdout.String()
	if !strings.Contains(text, "KFUSE RECEIPT") || !strings.Contains(text, "$0.25 / $2.00") {
		t.Fatalf("receipt output = %s", text)
	}
}
