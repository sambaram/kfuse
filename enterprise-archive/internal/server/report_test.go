package server

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBuildReportGroupsAndFilters(t *testing.T) {
	events := []Event{
		{Timestamp: "2026-12-03T09:00:00Z", EventType: EventSessionSummary, Model: "old-model", EstimatedCostUSD: 9, Developer: "alice@company.com"},
		{Timestamp: "2026-12-04T09:00:00Z", EventType: EventSessionSummary, Model: "claude", EstimatedCostUSD: 1.25, Developer: "alice@company.com"},
		{Timestamp: "2026-12-04T09:10:00Z", EventType: EventSecretBlocked, SecretType: "AWS", Developer: "alice@company.com"},
		{Timestamp: "2026-12-04T09:20:00Z", EventType: EventBudgetTrip, Model: "claude", EstimatedCostUSD: 1.25, Developer: "alice@company.com"},
		{Timestamp: "2026-12-04T10:00:00Z", EventType: EventSessionSummary, Model: "gpt", EstimatedCostUSD: 0.50, Developer: "bob@company.com"},
	}
	cutoff := time.Date(2026, 12, 4, 0, 0, 0, 0, time.Local)
	report, err := BuildReport(events, &cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if report.Since != "2026-12-04" || len(report.Developers) != 2 {
		t.Fatalf("report = %+v", report)
	}
	if report.Developers[0].Developer != "alice@company.com" ||
		report.Developers[0].SpendUSD != 1.25 ||
		report.Developers[0].SecretLeakBlocks != 1 ||
		report.Developers[0].LoopTrips != 1 {
		t.Fatalf("alice report = %+v", report.Developers[0])
	}
	if len(report.Developers[0].ModelBreakdown) != 1 ||
		report.Developers[0].ModelBreakdown[0].Model != "claude" ||
		report.Developers[0].ModelBreakdown[0].SpendUSD != 1.25 {
		t.Fatalf("alice models = %+v", report.Developers[0].ModelBreakdown)
	}
	if report.Developers[1].Developer != "bob@company.com" || report.Developers[1].SpendUSD != 0.50 {
		t.Fatalf("bob report = %+v", report.Developers[1])
	}
}

func TestAggregateSummaryTodayAndAllTime(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	events := []Event{
		{Timestamp: "2026-12-03T10:00:00Z", EventType: EventSessionSummary, Model: "old", EstimatedCostUSD: 3, Developer: "dev"},
		{Timestamp: "2026-12-04T10:00:00Z", EventType: EventSessionSummary, Model: "new", EstimatedCostUSD: 2, Developer: "dev"},
		{Timestamp: "2026-12-04T10:01:00Z", EventType: EventSecretBlocked, Developer: "dev"},
		{Timestamp: "2026-12-04T10:02:00Z", EventType: EventBudgetTrip, EstimatedCostUSD: 2, Developer: "dev"},
	}
	summary := AggregateSummary(events, now)
	if summary.Today.SpendUSD != 2 || summary.AllTime.SpendUSD != 5 {
		t.Fatalf("summary spend = %+v", summary)
	}
	if summary.Today.SecretLeakBlocks != 1 || summary.Today.LoopTrips != 1 ||
		summary.AllTime.SecretLeakBlocks != 1 || summary.AllTime.LoopTrips != 1 {
		t.Fatalf("summary incidents = %+v", summary)
	}
	if len(summary.Today.TopModels) != 1 || summary.Today.TopModels[0].Model != "new" {
		t.Fatalf("today models = %+v", summary.Today.TopModels)
	}
}

func TestWriteReportFormats(t *testing.T) {
	report := Report{
		Since: "2026-12-04",
		Developers: []DeveloperReport{{
			Developer:        "alice@company.com",
			SpendUSD:         1.25,
			ModelBreakdown:   []ModelSpend{{Model: "claude", SpendUSD: 1.25, Events: 1}},
			SecretLeakBlocks: 2,
			LoopTrips:        1,
		}},
	}

	var table bytes.Buffer
	if err := WriteReport(&table, report, "table"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"DEVELOPER", "alice@company.com", "1.250000", "claude=$1.250000"} {
		if !strings.Contains(table.String(), want) {
			t.Fatalf("table missing %q:\n%s", want, table.String())
		}
	}

	var csvOut bytes.Buffer
	if err := WriteReport(&csvOut, report, "csv"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(csvOut.String(), "developer,spend_usd,secret_blocks,loop_trips,models") {
		t.Fatalf("CSV missing header:\n%s", csvOut.String())
	}

	var jsonOut bytes.Buffer
	if err := WriteReport(&jsonOut, report, "json"); err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal(jsonOut.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Developers) != 1 || decoded.Developers[0].SecretLeakBlocks != 2 {
		t.Fatalf("decoded report = %+v", decoded)
	}
	if err := WriteReport(&bytes.Buffer{}, report, "xml"); err == nil {
		t.Fatal("unsupported format was accepted")
	}
}
