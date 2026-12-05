package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/audit"
)

func TestAuditCommandExportsAndSummarizes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := audit.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	events := []audit.Event{
		{Timestamp: "2026-12-01T09:00:00+07:00", EventType: audit.EventSessionSummary, EstimatedCostUSD: 0.10, ActionTaken: "session_end"},
		{Timestamp: "2026-12-02T09:00:00+07:00", EventType: audit.EventSecretRedacted, Provider: "anthropic", SecretType: "ANTHROPIC_API_KEY", ActionTaken: "redacted"},
		{Timestamp: "2026-12-03T09:00:00+07:00", EventType: audit.EventBudgetTrip, Provider: "openai", Model: "gpt-5.4", EstimatedCostUSD: 0.20, ActionTaken: "hard_stop"},
		{Timestamp: "2026-12-04T09:00:00+07:00", EventType: audit.EventSessionSummary, EstimatedCostUSD: 0.25, ActionTaken: "session_end"},
	}
	for _, event := range events {
		if err := logger.Log(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := auditCommandAt(path, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("audit = %d, stderr: %s", code, stderr.String())
	}
	if got := strings.Count(stdout.String(), "\n"); got != len(events) {
		t.Fatalf("JSONL lines = %d, want %d:\n%s", got, len(events), stdout.String())
	}
	if strings.Contains(stdout.String(), "sk-ant") {
		t.Fatal("JSONL export leaked a credential value")
	}

	stdout.Reset()
	if code := auditCommandAt(path, []string{"--format", "csv"}, &stdout, &stderr); code != 0 {
		t.Fatalf("audit csv = %d, stderr: %s", code, stderr.String())
	}
	csvText := stdout.String()
	if !strings.HasPrefix(csvText, "timestamp,event_type,provider,model,estimated_cost_usd,secret_type,action_taken,fallback_model,remaining_budget_usd\n") {
		t.Fatalf("CSV header missing:\n%s", csvText)
	}
	if !strings.Contains(csvText, "secret_redacted") || strings.Count(csvText, "\n") != len(events)+1 {
		t.Fatalf("CSV rows wrong:\n%s", csvText)
	}

	stdout.Reset()
	if code := auditCommandAt(path, []string{"--since", "2026-12-03"}, &stdout, &stderr); code != 0 {
		t.Fatalf("audit since = %d, stderr: %s", code, stderr.String())
	}
	if got := strings.Count(stdout.String(), "\n"); got != 2 {
		t.Fatalf("--since lines = %d, want 2:\n%s", got, stdout.String())
	}

	stdout.Reset()
	if code := auditCommandAt(path, []string{"--summary"}, &stdout, &stderr); code != 0 {
		t.Fatalf("audit summary = %d, stderr: %s", code, stderr.String())
	}
	summary := stdout.String()
	for _, want := range []string{
		"events        : 4",
		"sessions      : 2",
		"session spend : $0.350000",
		"secret redact : ANTHROPIC_API_KEY=1",
		"secret block  : none",
		"budget trips  : 1",
	} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}

	outPath := filepath.Join(t.TempDir(), "export.jsonl")
	stderr.Reset()
	if code := auditCommandAt(path, []string{"--out", outPath}, io.Discard, &stderr); code != 0 {
		t.Fatalf("audit --out = %d, stderr: %s", code, stderr.String())
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "\n"); got != len(events) {
		t.Fatalf("--out lines = %d, want %d", got, len(events))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("export mode = %o, want 600", perm)
		}
	}
}

func TestAuditCommandRejectsInvalidFlags(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.jsonl")
	for _, args := range [][]string{
		{"--format", "yaml"},
		{"--since", "12/03/2026"},
		{"extra"},
	} {
		var stdout, stderr bytes.Buffer
		if code := auditCommandAt(path, args, &stdout, &stderr); code != 2 {
			t.Fatalf("audit %v = %d, want 2", args, code)
		}
	}
}

func TestAuditCommandMissingFileAndSummary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.jsonl")
	var stdout, stderr bytes.Buffer
	if code := auditCommandAt(path, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("audit missing file = %d, stderr: %s", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("missing file exported %q", stdout.String())
	}

	stdout.Reset()
	if code := auditCommandAt(path, []string{"--summary"}, &stdout, &stderr); code != 0 {
		t.Fatalf("audit missing summary = %d, stderr: %s", code, stderr.String())
	}
	for _, want := range []string{"events        : 0", "window        : none", "secret redact : none"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("summary missing %q:\n%s", want, stdout.String())
		}
	}
}
