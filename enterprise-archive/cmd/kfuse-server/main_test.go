package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/enterprise/internal/server"
)

func seedReportEvents(t *testing.T, dataDir string) {
	t.Helper()
	store, err := server.OpenEventStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	events := []server.Event{
		{
			Timestamp:        "2026-12-03T09:00:00Z",
			EventType:        server.EventSessionSummary,
			Model:            "old",
			EstimatedCostUSD: 9,
			Developer:        "alice@company.com",
		},
		{
			Timestamp:        "2026-12-04T09:00:00Z",
			EventType:        server.EventSessionSummary,
			Model:            "claude",
			EstimatedCostUSD: 1.25,
			Developer:        "alice@company.com",
		},
		{
			Timestamp:   "2026-12-04T09:10:00Z",
			EventType:   server.EventSecretBlocked,
			SecretType:  "AWS",
			Developer:   "alice@company.com",
			ActionTaken: "blocked",
		},
		{
			Timestamp:        "2026-12-04T09:20:00Z",
			EventType:        server.EventBudgetTrip,
			EstimatedCostUSD: 1.25,
			Developer:        "alice@company.com",
			ActionTaken:      "hard_stop",
		},
		{
			Timestamp:        "2026-12-04T10:00:00Z",
			EventType:        server.EventSessionSummary,
			Model:            "gpt",
			EstimatedCostUSD: 0.50,
			Developer:        "bob@company.com",
		},
	}
	for _, event := range events {
		if err := store.Append(event); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReportCommandAggregationAndFormats(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	seedReportEvents(t, dataDir)

	var stdout, stderr bytes.Buffer
	if err := runReport([]string{"--data-dir", dataDir, "--since", "2026-12-04", "--format", "json"}, &stdout, &stderr); err != nil {
		t.Fatalf("report failed: %v: %s", err, stderr.String())
	}
	var report server.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Since != "2026-12-04" || len(report.Developers) != 2 {
		t.Fatalf("report = %+v", report)
	}
	if report.Developers[0].Developer != "alice@company.com" ||
		report.Developers[0].SpendUSD != 1.25 ||
		report.Developers[0].SecretLeakBlocks != 1 ||
		report.Developers[0].LoopTrips != 1 {
		t.Fatalf("alice row = %+v", report.Developers[0])
	}
	if report.Developers[1].Developer != "bob@company.com" || report.Developers[1].SpendUSD != 0.50 {
		t.Fatalf("bob row = %+v", report.Developers[1])
	}

	stdout.Reset()
	stderr.Reset()
	if err := runReport([]string{"--data-dir", dataDir, "--format", "table"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "alice@company.com") || !strings.Contains(stdout.String(), "bob@company.com") {
		t.Fatalf("table output:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if err := runReport([]string{"--data-dir", dataDir, "--format", "csv"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stdout.String(), "developer,spend_usd,secret_blocks,loop_trips,models\n") {
		t.Fatalf("CSV output:\n%s", stdout.String())
	}
}

func TestReportCommandRejectsInvalidOptions(t *testing.T) {
	dataDir := t.TempDir()
	for _, args := range [][]string{
		{"--data-dir", dataDir, "--since", "12-04-2026"},
		{"--data-dir", dataDir, "--format", "xml"},
		{"--data-dir", dataDir, "extra"},
	} {
		if err := runReport(args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatalf("invalid report arguments accepted: %v", args)
		}
	}
}

func TestRunRoutesReportSubcommand(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	seedReportEvents(t, dataDir)
	var stdout, stderr bytes.Buffer
	code := run([]string{"report", "--data-dir", dataDir, "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run exit = %d: %s", code, stderr.String())
	}
	var report server.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Developers) != 2 || report.Developers[0].Developer != "alice@company.com" {
		t.Fatalf("report = %+v", report)
	}
}

func TestResolveAdminKey(t *testing.T) {
	t.Setenv("KFUSE_ADMIN_KEY", "from-env")
	if got := resolveAdminKey(""); got != "from-env" {
		t.Fatalf("env admin key = %q", got)
	}
	if got := resolveAdminKey("from-flag"); got != "from-flag" {
		t.Fatalf("flag admin key = %q", got)
	}
}
