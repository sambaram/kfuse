package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/state"
)

func seedShareState(t *testing.T) (string, time.Time) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.Local)
	clock := func() time.Time { return now }
	store, err := state.New(state.Options{Path: path, LimitUSD: 5, SessionID: "share-session", Now: clock})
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
	ledger.RecordSaved(12.34)
	ledger.RecordLoopTrip("bash", 0)
	ledger.RecordSecrets([]state.SecretFinding{{Type: "OPENAI_API_KEY", Count: 3}}, false)
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	return path, now
}

func TestPrintShareCard(t *testing.T) {
	setTempHome(t)
	path, now := seedShareState(t)
	var out bytes.Buffer
	if code := printShare(&out, config.Config{BudgetUSD: 5, Mode: "redact"}, path, now); code != 0 {
		t.Fatalf("printShare = %d", code)
	}
	text := out.String()
	for _, want := range []string{
		"KFUSE",
		"~$12.34 saved from 1 retry loop cut",
		"THREATS BLOCKED",
		"SECRETS REDACTED",
		"SESSION",
		"$0.00 / $5.00",
		"TOTAL SPEND",
		"brew install sambaram/tap/kfuse",
		"https://github.com/sambaram/kfuse",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("share output missing %q:\n%s", want, text)
		}
	}
	for _, forbidden := range []string{path, "OPENAI_API_KEY", "share-session", "bash"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("share output leaked %q:\n%s", forbidden, text)
		}
	}
}

func TestShareCommandUsesHomeState(t *testing.T) {
	home := setTempHome(t)
	path := filepath.Join(home, ".kfuse", "state.json")
	now := time.Now()
	store, err := state.New(state.Options{Path: path, LimitUSD: 2, SessionID: "home-share", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSaved(0.75); err != nil {
		t.Fatal(err)
	}
	if err := store.EndSession(); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"share"}, &stdout, &stderr); code != 0 {
		t.Fatalf("share = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "~$0.75 saved from") {
		t.Fatalf("share output = %s", stdout.String())
	}
}

func TestReceiptShareFlag(t *testing.T) {
	home := setTempHome(t)
	path := filepath.Join(home, ".kfuse", "state.json")
	now := time.Now()
	store, err := state.New(state.Options{Path: path, LimitUSD: 2, SessionID: "receipt-share", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"receipt", "--share"}, &stdout, &stderr); code != 0 {
		t.Fatalf("receipt --share = %d, stderr=%s", code, stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{
		"KFUSE",
		"SESSION",
		"$0.00 / $2.00",
		"TOTAL SPEND",
		"brew install sambaram/tap/kfuse",
		"https://github.com/sambaram/kfuse",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("receipt --share missing %q:\n%s", want, text)
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("receipt --share wrote logs to stderr: %s", stderr.String())
	}
	if lines := strings.Count(strings.TrimSpace(stripANSI(text)), "\n") + 1; lines > 18 {
		t.Fatalf("receipt --share is not compact: %d lines\n%s", lines, text)
	}
}

func stripANSI(text string) string {
	for {
		start := strings.Index(text, "\x1b[")
		if start < 0 {
			return text
		}
		end := strings.IndexByte(text[start:], 'm')
		if end < 0 {
			return text[:start]
		}
		text = text[:start] + text[start+end+1:]
	}
}
