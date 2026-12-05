package main

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/state"
)

func TestTopUpAppliesToActiveSessionsAndAudits(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")

	first, err := state.New(state.Options{Path: statePath, LimitUSD: 2, SessionID: "session-a"})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.AddSpend(0.25); err != nil {
		t.Fatal(err)
	}
	second, err := state.New(state.Options{Path: statePath, LimitUSD: 3, SessionID: "session-b"})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.BeginSession(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := topupCommandAt(statePath, auditPath, []string{"2.00"}, &stdout, &stderr); code != 0 {
		t.Fatalf("topup = %d, stderr: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"budget top-up: +$2.000000",
		"daily top-up : $2.000000 today",
		"sessions     : 2 updated",
		"state file   : " + statePath,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("topup output missing %q:\n%s", want, out)
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}

	snapshot, err := state.LoadAt(statePath, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snapshot.DailyTopUpUSD-2) > 1e-12 || math.Abs(snapshot.DailySpendUSD-0.25) > 1e-12 {
		t.Fatalf("daily state = %+v", snapshot)
	}
	if len(snapshot.ActiveSessions) != 2 {
		t.Fatalf("active sessions = %+v", snapshot.ActiveSessions)
	}
	for _, session := range snapshot.ActiveSessions {
		if math.Abs(session.TopUpUSD-2) > 1e-12 {
			t.Fatalf("session %s top-up = %v", session.ID, session.TopUpUSD)
		}
		if session.ID == "session-b" && session.SpendUSD != 0 {
			t.Fatalf("session-b spend changed: %+v", session)
		}
	}

	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("audit events = %+v", events)
	}
	event := events[0]
	if event.EventType != audit.EventBudgetTopUp || event.ActionTaken != "budget_topup" ||
		math.Abs(event.EstimatedCostUSD-2) > 1e-12 {
		t.Fatalf("audit event = %+v", event)
	}
	if event.Provider != "" || event.Model != "" || event.SecretType != "" {
		t.Fatalf("top-up audit carried unexpected metadata: %+v", event)
	}
}

func TestTopUpValidatesAmount(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	tests := [][]string{
		nil,
		{},
		{"0"},
		{"-1"},
		{"NaN"},
		{"Inf"},
		{"-Inf"},
		{"abc"},
		{"1.00", "2.00"},
		{"--bogus"},
	}
	for _, args := range tests {
		var stdout, stderr bytes.Buffer
		if code := topupCommandAt(statePath, auditPath, args, &stdout, &stderr); code != 2 {
			t.Fatalf("topup(%v) = %d, want 2 (stderr: %s)", args, code, stderr.String())
		}
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("invalid top-up created a state file")
	}
	if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
		t.Fatal("invalid top-up created an audit log")
	}
}

func TestTopUpCreatesStateWithoutActiveSessions(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	var stdout, stderr bytes.Buffer
	if code := topupCommandAt(statePath, auditPath, []string{"0.75"}, &stdout, &stderr); code != 0 {
		t.Fatalf("topup = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "sessions     : 0 updated") {
		t.Fatalf("missing zero-session output:\n%s", stdout.String())
	}
	snapshot, err := state.LoadAt(statePath, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snapshot.DailyTopUpUSD-0.75) > 1e-12 || len(snapshot.ActiveSessions) != 0 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
}

func TestTopUpAuditFailureStillAppliesAllowance(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	// A directory at the audit path makes Open fail after the locked state
	// write has already succeeded.
	auditPath := filepath.Join(dir, "audit-dir")
	if err := os.Mkdir(auditPath, 0o700); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := topupCommandAt(statePath, auditPath, []string{"1.25"}, &stdout, &stderr); code != 0 {
		t.Fatalf("topup = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "audit logging failed") {
		t.Fatalf("missing audit warning: %s", stderr.String())
	}
	snapshot, err := state.LoadAt(statePath, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snapshot.DailyTopUpUSD-1.25) > 1e-12 {
		t.Fatalf("top-up did not persist: %+v", snapshot)
	}
}

func TestTopUpCommandUsesHomePaths(t *testing.T) {
	home := setTempHome(t)
	statePath := filepath.Join(home, ".kfuse", "state.json")
	store, err := state.New(state.Options{Path: statePath, LimitUSD: 1, SessionID: "home"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"topup", "3.00"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(topup) = %d, stderr: %s", code, stderr.String())
	}
	snapshot, err := state.LoadAt(statePath, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snapshot.DailyTopUpUSD-3) > 1e-12 || len(snapshot.ActiveSessions) != 1 ||
		math.Abs(snapshot.ActiveSessions[0].TopUpUSD-3) > 1e-12 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	events, err := audit.Read(filepath.Join(home, ".kfuse", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != audit.EventBudgetTopUp {
		t.Fatalf("audit events = %+v", events)
	}
}

func TestTopUpConcurrentCommandsDoNotLoseUpdates(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	const workers = 4
	const each = 5

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		for j := 0; j < each; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var stdout, stderr bytes.Buffer
				if code := topupCommandAt(statePath, auditPath, []string{"0.01"}, &stdout, &stderr); code != 0 {
					t.Errorf("topup = %d: %s", code, stderr.String())
				}
			}()
		}
	}
	wg.Wait()
	snapshot, err := state.LoadAt(statePath, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	want := float64(workers*each) * 0.01
	if math.Abs(snapshot.DailyTopUpUSD-want) > 1e-9 {
		t.Fatalf("daily top-up = %.12f, want %.12f", snapshot.DailyTopUpUSD, want)
	}
}
