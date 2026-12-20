package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
)

func TestTeamReportAggregatesVirtualKeysAndInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit-queue.jsonl")
	queue, err := audit.OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, record := range []audit.Record{
		{Timestamp: now, EventType: audit.EventREQUEST, Agent: "cursor", Model: "gpt-test", Metadata: map[string]string{"auth": "virtual_key"}},
		{Timestamp: now, EventType: audit.EventREQUEST, Agent: "cursor", Model: "gpt-test", Metadata: map[string]string{"auth": "virtual_key"}},
		{Timestamp: now, EventType: audit.EventREQUEST, Agent: "claude-code", Model: "claude-test", Metadata: map[string]string{"auth": "raw_key"}},
	} {
		if err := queue.Append(record); err != nil {
			t.Fatal(err)
		}
	}
	report, err := buildTeamReport(path, 14, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if report.VirtualKeyRequests != 2 || report.RawKeyRequests != 1 {
		t.Fatalf("request counts = virtual %d raw %d", report.VirtualKeyRequests, report.RawKeyRequests)
	}
	if report.ZeroKeyExposureScore != 66 {
		t.Fatalf("score = %d, want 66", report.ZeroKeyExposureScore)
	}
	if len(report.ShadowAI) != 2 {
		t.Fatalf("shadow ai = %v", report.ShadowAI)
	}
	if report.AuditChain != "VERIFIED" {
		t.Fatalf("audit chain = %s", report.AuditChain)
	}
}
