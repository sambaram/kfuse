package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLeaseEndpointAuthenticatesAndClampsGrant(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	httpServer, _, _ := newTestAPI(t, now)
	client := httpServer.Client()
	endpoint := httpServer.URL + "/v1/lease"

	response, _ := doJSONRequest(t, client, http.MethodPost, endpoint, "", nil)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", response.StatusCode)
	}
	response, _ = doJSONRequest(t, client, http.MethodPost, endpoint, "unknown", nil)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown token status = %d", response.StatusCode)
	}

	response, payload := doJSONRequest(t, client, http.MethodPost, endpoint, "tok_alice",
		map[string]any{"requested_usd": 5})
	if response.StatusCode != http.StatusOK {
		t.Fatalf("lease status = %d: %s", response.StatusCode, payload)
	}
	var lease leaseResponse
	if err := json.Unmarshal(payload, &lease); err != nil {
		t.Fatal(err)
	}
	if lease.LeaseID == "" || lease.GrantedUSD != 5 {
		t.Fatalf("lease = %+v", lease)
	}
	expires, err := time.Parse(time.RFC3339, lease.ExpiresAt)
	if err != nil || !expires.After(now) {
		t.Fatalf("expiry = %q / %v", lease.ExpiresAt, err)
	}
	if strings.Contains(string(payload), "tok_alice") || strings.Contains(string(payload), "alice@company.com") {
		t.Fatalf("lease response leaked identity: %s", payload)
	}

	response, payload = doJSONRequest(t, client, http.MethodPost, endpoint, "tok_bob", nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("default lease status = %d: %s", response.StatusCode, payload)
	}
	var defaultLease leaseResponse
	if err := json.Unmarshal(payload, &defaultLease); err != nil {
		t.Fatal(err)
	}
	if defaultLease.GrantedUSD != 25 {
		t.Fatalf("default grant = %v, want policy daily budget", defaultLease.GrantedUSD)
	}
}

func TestBatchEventIngestion(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	httpServer, store, _ := newTestAPI(t, now)
	client := httpServer.Client()
	endpoint := httpServer.URL + "/v1/events"

	payload := map[string]any{"events": []SubmittedEvent{
		{Timestamp: "2026-12-04T09:00:00Z", EventType: EventSessionSummary, Model: "gpt-5", EstimatedCostUSD: 0.4, ActionTaken: "session_end"},
		{Timestamp: "2026-12-04T09:10:00Z", EventType: EventLoopTrip, Model: "gpt-5", EstimatedCostUSD: 0.1, ActionTaken: "hard_stop"},
	}}
	response, body := doJSONRequest(t, client, http.MethodPost, endpoint, "tok_alice", payload)
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("batch status = %d: %s", response.StatusCode, body)
	}
	stored, err := store.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 || stored[0].Developer != "alice@company.com" || stored[1].EventType != EventLoopTrip {
		t.Fatalf("stored = %+v", stored)
	}

	response, body = doJSONRequest(t, client, http.MethodPost, endpoint, "tok_bob", []SubmittedEvent{
		{EventType: EventSecretBlocked, SecretType: "OPENAI_API_KEY", ActionTaken: "blocked"},
	})
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("array status = %d: %s", response.StatusCode, body)
	}
	stored, err = store.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 3 || stored[2].Developer != "bob@company.com" {
		t.Fatalf("stored = %+v", stored)
	}
}

func TestPolicyLeaseFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "org-policy.yaml")
	if err := os.WriteFile(path, []byte("lease_grant_usd: 7.5\nlease_ttl_sec: 120\ntokens:\n  tok: dev\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	manager, err := NewPolicyManager(path)
	if err != nil {
		t.Fatal(err)
	}
	policy := manager.Snapshot()
	if policy.LeaseGrantUSD != 7.5 || policy.LeaseTTL != 2*time.Minute {
		t.Fatalf("policy lease = %+v", policy)
	}
	view := policy.View()
	if view.LeaseGrantUSD != 7.5 || view.LeaseTTLSeconds != 120 {
		t.Fatalf("policy view = %+v", view)
	}
}
