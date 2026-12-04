package cli

import (
	"io"
	"path/filepath"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/state"
)

func TestRecordSecretsCountsOccurrencesInStateAndAudit(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)

	logger, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.New(state.Options{Path: statePath, LimitUSD: 1, SessionID: "s", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	sess := &session{
		live:      io.Discard,
		state:     store,
		statePath: statePath,
		audit:     logger,
		auditPath: auditPath,
	}

	sess.RecordSecrets("gemini", []scanner.Finding{{Type: "ANTHROPIC_API_KEY", Count: 2}}, false)
	sess.RecordSecrets("gemini", []scanner.Finding{{Type: "AWS_ACCESS_KEY_ID", Count: 1}}, true)
	if err := store.EndSession(); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	snapshot, err := state.LoadAt(statePath, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.SecretRedacted["ANTHROPIC_API_KEY"] != 2 || snapshot.SecretBlocked["AWS_ACCESS_KEY_ID"] != 1 {
		t.Fatalf("state counts = %v / %v", snapshot.SecretRedacted, snapshot.SecretBlocked)
	}

	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, event := range events {
		if event.Provider != "gemini" {
			t.Fatalf("event provider = %q", event.Provider)
		}
		counts[event.EventType+"/"+event.SecretType]++
	}
	if counts[audit.EventSecretRedacted+"/ANTHROPIC_API_KEY"] != 2 {
		t.Fatalf("redacted events = %v", counts)
	}
	if counts[audit.EventSecretBlocked+"/AWS_ACCESS_KEY_ID"] != 1 {
		t.Fatalf("blocked events = %v", counts)
	}
}
