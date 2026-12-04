package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const testPolicyYAML = `
default_daily_budget: 25
enforce_mode: block
custom_patterns:
  - "^CORP-[A-Z0-9]{8}$"
allowlist:
  - "re:^fixture-[0-9]+$"
tokens:
  tok_alice: "alice@company.com"
  tok_bob: "bob@company.com"
`

func newTestAPI(t *testing.T, now time.Time) (*httptest.Server, *EventStore, *PolicyManager) {
	t.Helper()
	root := t.TempDir()
	policyPath := filepath.Join(root, "org-policy.yaml")
	writeTestPolicy(t, policyPath, testPolicyYAML)
	policies, err := NewPolicyManager(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenEventStore(filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewHTTPHandler(HTTPConfig{
		Policies: policies,
		Store:    store,
		AdminKey: "admin-secret",
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(handler)
	t.Cleanup(func() {
		httpServer.Close()
		_ = store.Close()
	})
	return httpServer, store, policies
}

func doJSONRequest(t *testing.T, client *http.Client, method, url, token string, value any) (*http.Response, []byte) {
	t.Helper()
	var body io.Reader
	if value != nil {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	if value != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response, payload
}

func TestPolicyEndpointAuthenticationAndView(t *testing.T) {
	httpServer, _, _ := newTestAPI(t, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	client := httpServer.Client()

	response, _ := doJSONRequest(t, client, http.MethodGet, httpServer.URL+"/v1/policy", "", nil)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d", response.StatusCode)
	}
	response, _ = doJSONRequest(t, client, http.MethodGet, httpServer.URL+"/v1/policy", "unknown", nil)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown token status = %d", response.StatusCode)
	}

	response, payload := doJSONRequest(t, client, http.MethodGet, httpServer.URL+"/v1/policy", "tok_alice", nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("known token status = %d: %s", response.StatusCode, payload)
	}
	if strings.Contains(string(payload), "tok_alice") || strings.Contains(string(payload), "alice@company.com") {
		t.Fatalf("policy response leaked token assignments: %s", payload)
	}
	var policy PolicyView
	if err := json.Unmarshal(payload, &policy); err != nil {
		t.Fatal(err)
	}
	if policy.DailyBudget != 25 || policy.Mode != "block" ||
		len(policy.CustomPatterns) != 1 || len(policy.Allowlist) != 1 {
		t.Fatalf("policy view = %+v", policy)
	}
}

func TestEventIngestionAndAdminSummary(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	httpServer, store, _ := newTestAPI(t, now)
	client := httpServer.Client()

	events := []struct {
		token string
		event SubmittedEvent
	}{
		{"tok_alice", SubmittedEvent{Timestamp: "2026-12-04T09:00:00Z", EventType: EventSessionSummary, Model: "claude-sonnet", EstimatedCostUSD: 1.20, ActionTaken: "session_end"}},
		{"tok_alice", SubmittedEvent{Timestamp: "2026-12-04T09:10:00Z", EventType: EventSecretBlocked, Provider: "anthropic", SecretType: "ANTHROPIC_API_KEY", ActionTaken: "blocked"}},
		{"tok_alice", SubmittedEvent{Timestamp: "2026-12-04T09:20:00Z", EventType: EventBudgetTrip, Provider: "anthropic", Model: "claude-sonnet", EstimatedCostUSD: 1.20, ActionTaken: "hard_stop"}},
		{"tok_bob", SubmittedEvent{Timestamp: "2026-12-04T10:00:00Z", EventType: EventSessionSummary, Model: "gpt-5", EstimatedCostUSD: 0.50, ActionTaken: "session_end"}},
		{"tok_bob", SubmittedEvent{Timestamp: "2026-12-03T10:00:00Z", EventType: EventSessionSummary, Model: "gemini-pro", EstimatedCostUSD: 0.40, ActionTaken: "session_end"}},
	}
	for _, item := range events {
		response, payload := doJSONRequest(t, client, http.MethodPost, httpServer.URL+"/v1/events", item.token, item.event)
		if response.StatusCode != http.StatusCreated {
			t.Fatalf("POST status = %d: %s", response.StatusCode, payload)
		}
	}

	stored, err := store.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != len(events) {
		t.Fatalf("stored %d events, want %d", len(stored), len(events))
	}
	if stored[0].Developer != "alice@company.com" || stored[3].Developer != "bob@company.com" {
		t.Fatalf("developer tags = %q / %q", stored[0].Developer, stored[3].Developer)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(store.Path())
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("audit mode = %o, want 600", info.Mode().Perm())
		}
	}

	response, payload := doJSONRequest(t, client, http.MethodGet, httpServer.URL+"/v1/summary", "tok_alice", nil)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("team token summary status = %d", response.StatusCode)
	}
	response, payload = doJSONRequest(t, client, http.MethodGet, httpServer.URL+"/v1/summary", "admin-secret", nil)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("admin summary status = %d: %s", response.StatusCode, payload)
	}
	var summary Summary
	if err := json.Unmarshal(payload, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Today.SpendUSD != 1.70 || summary.AllTime.SpendUSD != 2.10 {
		t.Fatalf("summary spend = today %.2f all-time %.2f", summary.Today.SpendUSD, summary.AllTime.SpendUSD)
	}
	if summary.Today.SecretLeakBlocks != 1 || summary.Today.LoopTrips != 1 {
		t.Fatalf("today security = %+v", summary.Today)
	}
	if len(summary.Today.TopModels) != 2 || summary.Today.TopModels[0].Model != "claude-sonnet" {
		t.Fatalf("today top models = %+v", summary.Today.TopModels)
	}
}

func TestEventValidationAndSizeLimit(t *testing.T) {
	httpServer, _, _ := newTestAPI(t, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	client := httpServer.Client()
	endpoint := httpServer.URL + "/v1/events"

	valid := SubmittedEvent{EventType: EventSessionSummary, ActionTaken: "session_end"}
	response, _ := doJSONRequest(t, client, http.MethodPost, endpoint, "unknown", valid)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown token status = %d", response.StatusCode)
	}
	response, _ = doJSONRequest(t, client, http.MethodPost, endpoint, "admin-secret", valid)
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin token used as team token status = %d", response.StatusCode)
	}

	badValues := []map[string]any{
		{"event_type": EventSessionSummary, "action_taken": "session_end", "developer": "forged"},
		{"event_type": "unknown", "action_taken": "session_end"},
		{"event_type": EventSessionSummary, "timestamp": "not-a-time", "action_taken": "session_end"},
		{"event_type": EventSessionSummary, "estimated_cost_usd": -1, "action_taken": "session_end"},
	}
	for _, value := range badValues {
		response, payload := doJSONRequest(t, client, http.MethodPost, endpoint, "tok_alice", value)
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid event %v status = %d: %s", value, response.StatusCode, payload)
		}
	}

	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(strings.Repeat("x", MaxEventPayloadBytes+1)))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer tok_alice")
	request.Header.Set("Content-Type", "application/json")
	response, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized payload status = %d", response.StatusCode)
	}
}

func TestConcurrentEventIngestion(t *testing.T) {
	httpServer, store, _ := newTestAPI(t, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	client := httpServer.Client()

	const total = 80
	var wg sync.WaitGroup
	errs := make(chan error, total)
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			token := "tok_alice"
			if i%2 == 1 {
				token = "tok_bob"
			}
			payload, err := json.Marshal(SubmittedEvent{
				Timestamp:   "2026-12-04T10:00:00Z",
				EventType:   EventSecretRedacted,
				SecretType:  fmt.Sprintf("TYPE_%d", i%3),
				ActionTaken: "redacted",
			})
			if err != nil {
				errs <- err
				return
			}
			request, err := http.NewRequest(http.MethodPost, httpServer.URL+"/v1/events", bytes.NewReader(payload))
			if err != nil {
				errs <- err
				return
			}
			request.Header.Set("Authorization", "Bearer "+token)
			request.Header.Set("Content-Type", "application/json")
			response, err := client.Do(request)
			if err != nil {
				errs <- err
				return
			}
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			if readErr != nil {
				errs <- readErr
				return
			}
			if response.StatusCode != http.StatusCreated {
				errs <- fmt.Errorf("status %d: %s", response.StatusCode, body)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if t.Failed() {
		return
	}
	events, err := store.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != total {
		t.Fatalf("stored %d events, want %d", len(events), total)
	}
	alice, bob := 0, 0
	for _, event := range events {
		switch event.Developer {
		case "alice@company.com":
			alice++
		case "bob@company.com":
			bob++
		default:
			t.Fatalf("unexpected developer %q", event.Developer)
		}
	}
	if alice != total/2 || bob != total/2 {
		t.Fatalf("developer counts = alice:%d bob:%d", alice, bob)
	}
}

func TestPolicyHotReloadAffectsHTTPWithoutRestart(t *testing.T) {
	root := t.TempDir()
	policyPath := filepath.Join(root, "org-policy.yaml")
	writeTestPolicy(t, policyPath, "enforce_mode: redact\ntokens:\n  tok_old: old@company.com\n")
	policies, err := NewPolicyManager(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := OpenEventStore(filepath.Join(root, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	handler, err := NewHTTPHandler(HTTPConfig{Policies: policies, Store: store, AdminKey: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	httpServer := httptest.NewServer(handler)
	defer httpServer.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go policies.Watch(ctx, nil)
	writeTestPolicy(t, policyPath, "enforce_mode: block\ntokens:\n  tok_new: new@company.com\n")
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(policyPath, future, future); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		response, payload := doJSONRequest(t, httpServer.Client(), http.MethodGet, httpServer.URL+"/v1/policy", "tok_new", nil)
		if response.StatusCode == http.StatusOK {
			var view PolicyView
			if err := json.Unmarshal(payload, &view); err != nil {
				t.Fatal(err)
			}
			if view.Mode != "block" {
				t.Fatalf("reloaded policy view = %+v", view)
			}
			response, _ = doJSONRequest(t, httpServer.Client(), http.MethodGet, httpServer.URL+"/v1/policy", "tok_old", nil)
			if response.StatusCode != http.StatusUnauthorized {
				t.Fatalf("retired token status = %d", response.StatusCode)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("HTTP policy did not hot reload")
}
