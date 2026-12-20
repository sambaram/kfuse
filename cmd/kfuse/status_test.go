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

func TestPrintStatusSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	store, err := state.New(state.Options{
		Path:      path,
		LimitUSD:  2,
		SessionID: "abcdef1234567890",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSpend(0.4); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSecrets([]state.SecretFinding{{Type: "ANTHROPIC_API_KEY", Count: 2}}, false); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSecrets([]state.SecretFinding{{Type: "ANTHROPIC_API_KEY", Count: 1}}, true); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBudgetTrip(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := printStatus(&out, config.Config{DailyBudgetUSD: 2}, path, now); code != 0 {
		t.Fatalf("printStatus = %d", code)
	}
	text := out.String()
	for _, want := range []string{
		"STATUS  2026-12-04",
		"daily spend : $0.400000 / $2.00 (20.00%)",
		"active      : 1 session(s), $0.400000 / $2.00",
		"abcdef12 started",
		"last session: none today",
		"secret      : ANTHROPIC_API_KEY redacted=2 blocked=1",
		"budget trips: 1",
		"state file  : " + path,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("status missing %q:\n%s", want, text)
		}
	}
}

func TestPrintStatusOmitsDeadActiveSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	store, err := state.New(state.Options{
		Path:      path,
		LimitUSD:  2,
		SessionID: "ghost1234567890",
		PID:       999999999,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := printStatus(&out, config.Config{DailyBudgetUSD: 2}, path, now); code != 0 {
		t.Fatalf("printStatus = %d", code)
	}
	text := out.String()
	if !strings.Contains(text, "active      : none") {
		t.Fatalf("dead session counted as active:\n%s", text)
	}
	if strings.Contains(text, "ghost123") {
		t.Fatalf("dead session rendered:\n%s", text)
	}
}

func TestPrintStatusWithoutDailyCapOrState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")
	var out bytes.Buffer
	if code := printStatus(&out, config.Config{DailyBudgetUSD: 0}, path, time.Now()); code != 0 {
		t.Fatalf("printStatus = %d", code)
	}
	text := out.String()
	for _, want := range []string{
		"daily spend : $0.000000 (no daily cap)",
		"active      : none",
		"last session: none today",
		"secrets     : none recorded today",
		"budget trips: 0",
		"avoided     : $0.000000",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("status missing %q:\n%s", want, text)
		}
	}
}

func TestStatusCommandReadsHomeStateAndRejectsArguments(t *testing.T) {
	home := setTempHome(t)
	statePath := filepath.Join(home, ".kfuse", "state.json")
	store, err := state.New(state.Options{Path: statePath, LimitUSD: 3, SessionID: "home-session", Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSpend(0.5); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"status"}, &stdout, &stderr); code != 0 {
		t.Fatalf("status = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "$0.500000") {
		t.Fatalf("status did not read home state:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"status", "extra"}, &stdout, &stderr); code != 2 {
		t.Fatalf("status with argument = %d, want 2", code)
	}
}

func TestPrintStatusShowsTopUps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	store, err := state.New(state.Options{
		Path:      path,
		LimitUSD:  2,
		SessionID: "abcdef1234567890",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddSpend(0.4); err != nil {
		t.Fatal(err)
	}
	if _, err := store.TopUp(0.5); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := printStatus(&out, config.Config{DailyBudgetUSD: 2}, path, now); code != 0 {
		t.Fatalf("printStatus = %d", code)
	}
	text := out.String()
	for _, want := range []string{
		"daily spend : $0.400000 / $2.50 (16.00%) (+$0.50 top-up)",
		"active      : 1 session(s), $0.400000 / $2.50",
		"$0.400000 / $2.50 (+$0.50 top-up)",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("status missing %q:\n%s", want, text)
		}
	}
}

// The total avoided spend from pre-flight and loop stops must be visible in
// `kfuse status`, matching the receipt and share card.
func TestPrintStatusShowsAvoidedSpend(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	store, err := state.New(state.Options{
		Path:      path,
		LimitUSD:  2,
		SessionID: "avoided-session",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordLoopTrip("bash", 0.75); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSaved(0.25); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := printStatus(&out, config.Config{}, path, now); code != 0 {
		t.Fatalf("printStatus = %d", code)
	}
	if !strings.Contains(out.String(), "avoided     : $1.000000") {
		t.Fatalf("avoided spend missing:\n%s", out.String())
	}
}

func TestPrintStatusShowsShadowDryRunSavings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	store, err := state.New(state.Options{
		Path:      path,
		LimitUSD:  2,
		SessionID: "shadow-session",
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordShadowSecrets([]state.SecretFinding{{Type: "OPENAI_API_KEY", Count: 2}}); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordShadowTrip(); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordShadowSavings(0.42); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if code := printStatus(&out, config.Config{DailyBudgetUSD: 2}, path, now); code != 0 {
		t.Fatalf("printStatus = %d", code)
	}
	text := out.String()
	if !strings.Contains(text, "SHADOW") ||
		!strings.Contains(text, "would block 2 secret leak(s)") ||
		!strings.Contains(text, "would trip 1 time(s)") ||
		!strings.Contains(text, "estimated savings $0.420000") {
		t.Fatalf("shadow callout missing:\n%s", text)
	}
}
