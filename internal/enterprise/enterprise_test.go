package enterprise

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
)

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func fixedNow() time.Time { return testNow }

func TestWebhookPayloadContainsOnlySanitizedMetadata(t *testing.T) {
	var (
		mu   sync.Mutex
		got  []byte
		path string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = body
		path = r.URL.Path
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, err := New(Options{
		SlackWebhookURL: server.URL + "/services/SECRET-WEBHOOK-PATH",
		Client:          server.Client(),
		Now:             fixedNow,
		Hostname:        "build-01",
		User:            "dev",
	})
	if err != nil {
		t.Fatal(err)
	}
	client.Notify(audit.Event{
		EventType:        audit.EventSecretBlocked,
		Provider:         "grok",
		Model:            "grok-3",
		SecretType:       "ANTHROPIC_API_KEY",
		EstimatedCostUSD: 0.25,
	})
	client.Close()

	mu.Lock()
	body := append([]byte(nil), got...)
	gotPath := path
	mu.Unlock()
	if gotPath != "/services/SECRET-WEBHOOK-PATH" {
		t.Fatalf("webhook path = %q", gotPath)
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{
		"text": true, "event_type": true, "provider": true, "model": true,
		"secret_type": true, "estimated_cost_usd": true, "hostname": true,
		"user": true, "timestamp": true,
	}
	for key := range payload {
		if !allowed[key] {
			t.Fatalf("unexpected webhook field %q in %s", key, body)
		}
	}
	for key, want := range map[string]any{
		"event_type":         "secret_blocked",
		"provider":           "grok",
		"model":              "grok-3",
		"secret_type":        "ANTHROPIC_API_KEY",
		"estimated_cost_usd": 0.25,
		"hostname":           "build-01",
		"user":               "dev",
		"timestamp":          testNow.Format(time.RFC3339),
	} {
		if payload[key] != want {
			t.Fatalf("%s = %v, want %v", key, payload[key], want)
		}
	}
	text, _ := payload["text"].(string)
	if !strings.Contains(text, "secret_blocked") || !strings.Contains(text, "grok-3") {
		t.Fatalf("text = %q", text)
	}
	if strings.Contains(string(body), "SECRET-WEBHOOK-PATH") {
		t.Fatal("webhook URL leaked into the payload")
	}
	for _, forbidden := range []string{"request_body", "prompt", "password", "raw"} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("payload contains forbidden field %q: %s", forbidden, body)
		}
	}
}

func TestDiscordWebhookUsesContent(t *testing.T) {
	client := &Client{discord: true, hostname: "host", user: "dev"}
	payload := client.webhookPayload(audit.Event{
		EventType:  audit.EventLoopTrip,
		Provider:   "openai",
		Model:      "gpt-5.4",
		SecretType: "",
		Timestamp:  testNow.Format(time.RFC3339),
	})
	if payload.Text != "" || payload.Content == "" {
		t.Fatalf("discord payload = %+v", payload)
	}
	if !strings.Contains(payload.Content, "loop_trip") {
		t.Fatalf("discord content = %q", payload.Content)
	}
}

func TestControlPlaneEventUsesBearerTokenAndSanitizedFields(t *testing.T) {
	var (
		mu     sync.Mutex
		auth   string
		body   []byte
		path   string
		method string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		auth = r.Header.Get("Authorization")
		body = raw
		path = r.URL.Path
		method = r.Method
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()

	client, err := New(Options{
		ControlPlaneURL: server.URL,
		TeamToken:       "team-token-value",
		Client:          server.Client(),
		Now:             fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	client.Notify(audit.Event{
		EventType:        audit.EventBudgetTrip,
		Provider:         "openrouter",
		Model:            "openrouter/auto",
		EstimatedCostUSD: 4.5,
		ActionTaken:      "hard_stop",
	})
	client.Close()

	mu.Lock()
	gotAuth, gotBody := auth, append([]byte(nil), body...)
	gotPath, gotMethod := path, method
	mu.Unlock()
	if gotMethod != http.MethodPost || gotPath != "/v1/events" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	if gotAuth != "Bearer team-token-value" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if strings.Contains(string(gotBody), "team-token-value") {
		t.Fatal("team token leaked into the event body")
	}

	var event audit.Event
	if err := json.Unmarshal(gotBody, &event); err != nil {
		t.Fatal(err)
	}
	if event.EventType != audit.EventBudgetTrip || event.Provider != "openrouter" ||
		event.EstimatedCostUSD != 4.5 || event.Timestamp != testNow.Format(time.RFC3339) {
		t.Fatalf("event = %+v", event)
	}
}

func TestFetchPolicyUsesBearerAndParsesOverrides(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/policy" || r.Method != http.MethodGet {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer team-token-value" {
			t.Errorf("Authorization = %q", got)
		}
		_, _ = io.WriteString(w, `{
			"daily_budget": 12.5,
			"mode": "block",
			"custom_patterns": ["acme_[A-Za-z0-9]{16,}"],
			"allowlist": ["ORG_FIXTURE_TOKEN"]
		}`)
	}))
	defer server.Close()

	client, err := New(Options{
		ControlPlaneURL: server.URL,
		TeamToken:       "team-token-value",
		Client:          server.Client(),
		Now:             fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	policy, err := client.FetchPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if policy.DailyBudgetUSD == nil || *policy.DailyBudgetUSD != 12.5 {
		t.Fatalf("daily budget = %v", policy.DailyBudgetUSD)
	}
	if policy.Mode != "block" {
		t.Fatalf("mode = %q", policy.Mode)
	}
	if len(policy.CustomPatterns) != 1 || policy.CustomPatterns[0] != "acme_[A-Za-z0-9]{16,}" {
		t.Fatalf("patterns = %v", policy.CustomPatterns)
	}
	if len(policy.Allowlist) != 1 || policy.Allowlist[0] != "ORG_FIXTURE_TOKEN" {
		t.Fatalf("allowlist = %v", policy.Allowlist)
	}
}

func TestPolicySyncFailsOpenAndDoesNotApply(t *testing.T) {
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	client, err := New(Options{
		ControlPlaneURL: server.URL,
		TeamToken:       "team-token-value",
		Client:          server.Client(),
		SyncInterval:    10 * time.Millisecond,
		Now:             fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var applied int32
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		client.RunPolicySync(ctx, func(Policy) error {
			atomic.AddInt32(&applied, 1)
			return nil
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("policy sync did not stop after context cancellation")
	}
	if atomic.LoadInt32(&applied) != 0 {
		t.Fatal("failing control plane must not apply a policy")
	}
	if atomic.LoadInt32(&requests) == 0 {
		t.Fatal("policy sync never contacted the control plane")
	}
}

func TestPolicySyncAppliesValidPolicy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"daily_budget": 7.0, "mode": "block", "custom_patterns": [], "allowlist": []}`)
	}))
	defer server.Close()

	client, err := New(Options{
		ControlPlaneURL: server.URL,
		TeamToken:       "team-token-value",
		Client:          server.Client(),
		SyncInterval:    10 * time.Millisecond,
		Now:             fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	got := make(chan Policy, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		client.RunPolicySync(ctx, func(policy Policy) error {
			select {
			case got <- policy:
			default:
			}
			return nil
		})
		close(done)
	}()
	select {
	case policy := <-got:
		if policy.DailyBudgetUSD == nil || *policy.DailyBudgetUSD != 7.0 || policy.Mode != "block" {
			t.Fatalf("policy = %+v", policy)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("policy was not applied")
	}
	cancel()
	<-done
}

func TestPolicyValidationRejectsUnsafeValues(t *testing.T) {
	negative := -1.0
	tests := []struct {
		name   string
		policy Policy
	}{
		{"negative budget", Policy{DailyBudgetUSD: &negative}},
		{"invalid mode", Policy{Mode: "audit"}},
		{"empty allowlist", Policy{Allowlist: []string{""}}},
		{"invalid allowlist regex", Policy{Allowlist: []string{"re:("}}},
		{"empty pattern", Policy{CustomPatterns: []string{"  "}}},
		{"invalid pattern", Policy{CustomPatterns: []string{"(["}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.policy.Validate(); err == nil {
				t.Fatalf("policy %+v validated", test.policy)
			}
		})
	}
	if err := (Policy{}).Validate(); err != nil {
		t.Fatalf("empty policy must be valid: %v", err)
	}
}

func TestNotifyDoesNotBlockOnSlowWebhook(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, err := New(Options{
		SlackWebhookURL: server.URL,
		Client:          server.Client(),
		Now:             fixedNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	client.Notify(audit.Event{EventType: audit.EventSecretRedacted, SecretType: "ANTHROPIC_API_KEY"})
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Fatalf("Notify blocked for %v", elapsed)
	}
	client.Close()
}

func TestDisabledClientIsNil(t *testing.T) {
	client, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if client != nil {
		t.Fatal("expected nil client when enterprise features are unconfigured")
	}
	client.Notify(audit.Event{})
	client.Close()
}
