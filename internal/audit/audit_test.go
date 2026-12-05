package audit

import (
	"bytes"
	"encoding/csv"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLoggerAppendReadAndExport(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	events := []Event{
		{
			Timestamp:        "2026-12-04T10:00:00+07:00",
			EventType:        EventSecretRedacted,
			Provider:         "anthropic",
			Model:            "claude-opus-5-5",
			EstimatedCostUSD: 0,
			SecretType:       "ANTHROPIC_API_KEY",
			ActionTaken:      "redacted",
		},
		{
			Timestamp:        "2026-12-04T11:00:00+07:00",
			EventType:        EventBudgetTrip,
			Provider:         "openai",
			Model:            "gpt-5.4",
			EstimatedCostUSD: 0.42,
			ActionTaken:      "hard_stop",
		},
		{
			Timestamp:        "2026-12-04T12:00:00+07:00",
			EventType:        EventSessionSummary,
			EstimatedCostUSD: 0.42,
			ActionTaken:      "session_end",
		},
	}
	for _, event := range events {
		if err := logger.Log(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	read, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != len(events) || read[1] != events[1] {
		t.Fatalf("read events = %+v", read)
	}

	var jsonl bytes.Buffer
	if err := WriteJSONL(&jsonl, read); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(jsonl.String(), "\n"); got != len(events) {
		t.Fatalf("JSONL line count = %d", got)
	}

	var csvOut bytes.Buffer
	if err := WriteCSV(&csvOut, read); err != nil {
		t.Fatal(err)
	}
	records, err := csv.NewReader(strings.NewReader(csvOut.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != len(events)+1 {
		t.Fatalf("CSV rows = %d", len(records))
	}
	if records[0][1] != "event_type" || len(records[0]) != len(CSVHeader) {
		t.Fatalf("CSV header = %v", records[0])
	}
	if records[2][1] != EventBudgetTrip || records[2][4] != "0.420000" {
		t.Fatalf("CSV budget row = %v", records[2])
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("audit mode = %o, want 600", perm)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"body", "prompt", "messages", "content"} {
		if strings.Contains(string(data), `"`+forbidden+`"`) {
			t.Fatalf("audit log contains forbidden field %q: %s", forbidden, data)
		}
	}
}

func TestLoggerRejectsUnknownEventType(t *testing.T) {
	logger, err := Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	if err := logger.Log(Event{EventType: "not_a_real_event"}); err == nil {
		t.Fatal("unknown event type was accepted")
	}
}

func TestDowngradeAndShadowEventMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	events := []Event{
		{
			EventType:     EventModelDowngrade,
			Provider:      "anthropic",
			Model:         "claude-opus-5-5",
			FallbackModel: "claude-haiku-4-5",
			RemainingUSD:  0.42,
			ActionTaken:   "downgraded",
		},
		{
			EventType:   EventShadowBlock,
			Provider:    "openai",
			SecretType:  "OPENAI_API_KEY",
			ActionTaken: "would_block",
		},
		{
			EventType:   EventShadowTrip,
			Provider:    "openai",
			Model:       "gpt-5.4",
			ActionTaken: "budget",
		},
	}
	for _, event := range events {
		if err := logger.Log(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	read, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(read) != 3 || read[0].FallbackModel != "claude-haiku-4-5" ||
		read[0].RemainingUSD != 0.42 || read[1].SecretType != "OPENAI_API_KEY" {
		t.Fatalf("metadata events = %+v", read)
	}
	summary := Summarize(read)
	if summary.Downgrades != 1 || summary.ShadowTrips != 1 ||
		summary.ShadowBlocks["OPENAI_API_KEY"] != 1 {
		t.Fatalf("summary = %+v", summary)
	}
}

func TestReadIgnoresTrailingPartialLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	complete := `{"timestamp":"2026-12-04T10:00:00+07:00","event_type":"session_summary","provider":"","model":"","estimated_cost_usd":0.1,"secret_type":"","action_taken":"session_end"}` + "\n"
	partial := `{"timestamp":"2026-12-04T11:00:00+07:00","event_type":"secret_`
	if err := os.WriteFile(path, []byte(complete+partial), 0o600); err != nil {
		t.Fatal(err)
	}
	events, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %+v, want one complete record", events)
	}
}

func TestReadRejectsCorruptCompleteLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte("not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err == nil {
		t.Fatal("corrupt complete line was ignored")
	}
}

func TestFilterSinceAndSummarize(t *testing.T) {
	events := []Event{
		{Timestamp: "2026-12-01T09:00:00+07:00", EventType: EventSessionSummary, EstimatedCostUSD: 0.10},
		{Timestamp: "2026-12-02T09:00:00+07:00", EventType: EventSecretRedacted, SecretType: "ANTHROPIC_API_KEY"},
		{Timestamp: "2026-12-03T09:00:00+07:00", EventType: EventSecretRedacted, SecretType: "ANTHROPIC_API_KEY"},
		{Timestamp: "2026-12-03T10:00:00+07:00", EventType: EventSecretBlocked, SecretType: "AWS_ACCESS_KEY_ID"},
		{Timestamp: "2026-12-04T09:00:00+07:00", EventType: EventBudgetTrip},
		{Timestamp: "2026-12-04T10:00:00+07:00", EventType: EventSessionSummary, EstimatedCostUSD: 0.25},
	}
	cutoff, err := time.Parse(time.RFC3339, "2026-12-03T00:00:00+07:00")
	if err != nil {
		t.Fatal(err)
	}
	filtered, err := FilterSince(events, &cutoff)
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered) != 4 {
		t.Fatalf("filtered events = %d, want 4", len(filtered))
	}
	summary := Summarize(filtered)
	if summary.Events != 4 || summary.Sessions != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.SpendUSD != 0.25 {
		t.Fatalf("summary spend = %v", summary.SpendUSD)
	}
	if summary.Redacted["ANTHROPIC_API_KEY"] != 1 || summary.Blocked["AWS_ACCESS_KEY_ID"] != 1 {
		t.Fatalf("summary secrets = %+v / %+v", summary.Redacted, summary.Blocked)
	}
	if summary.BudgetTrips != 1 {
		t.Fatalf("summary trips = %d", summary.BudgetTrips)
	}

	bad := []Event{{Timestamp: "not-a-time", EventType: EventBudgetTrip}}
	if _, err := FilterSince(bad, &cutoff); err == nil {
		t.Fatal("invalid timestamp was accepted")
	}
}

func TestConcurrentLoggerWritesRemainWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	const writers = 50
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			if err := logger.Log(Event{
				EventType:   EventSecretRedacted,
				Provider:    "openai",
				SecretType:  "OPENAI_API_KEY",
				ActionTaken: "redacted",
			}); err != nil {
				t.Errorf("Log: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	events, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != writers {
		t.Fatalf("events = %d, want %d", len(events), writers)
	}
}

func TestMissingAuditFileIsEmpty(t *testing.T) {
	events, err := Read(filepath.Join(t.TempDir(), "missing.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("events = %+v", events)
	}
}

func TestLoopTripEventIsAllowedAndSummarized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := logger.Log(Event{
		EventType:   EventLoopTrip,
		Provider:    "anthropic",
		Model:       "claude-opus-5",
		ActionTaken: "hard_stop",
	}); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}
	events, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != EventLoopTrip {
		t.Fatalf("events = %+v", events)
	}
	summary := Summarize(events)
	if summary.LoopTrips != 1 || summary.BudgetTrips != 0 {
		t.Fatalf("summary = %+v", summary)
	}
}

func TestBudgetTopUpEventIsAllowedAndSummarized(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, amount := range []float64{2, 0.5} {
		if err := logger.Log(Event{
			EventType:        EventBudgetTopUp,
			EstimatedCostUSD: amount,
			ActionTaken:      "budget_topup",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	events, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].EventType != EventBudgetTopUp {
		t.Fatalf("events = %+v", events)
	}
	summary := Summarize(events)
	if summary.BudgetTopUps != 2 || math.Abs(summary.TopUpUSD-2.5) > 1e-12 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.SpendUSD != 0 || summary.Sessions != 0 {
		t.Fatalf("top-ups were counted as session spend: %+v", summary)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"body", "prompt", "messages", "content", "secret_value"} {
		if strings.Contains(string(data), `"`+forbidden+`"`) {
			t.Fatalf("top-up audit contains forbidden field %q: %s", forbidden, data)
		}
	}
}
