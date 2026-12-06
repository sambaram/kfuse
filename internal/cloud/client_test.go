package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchPolicy(t *testing.T) {
	var gotAuth, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{"version":3,"daily_budget_usd":25,"mode":"block","allowlist":["re:^fixture-"],"custom_patterns":["^CORP-"]}`))
	}))
	defer server.Close()

	client, err := NewClient(Credentials{CloudURL: server.URL, Token: "tok_test"}, server.Client())
	if err != nil {
		t.Fatalf("NewClient() error: %v", err)
	}
	policy, err := client.FetchPolicy(context.Background())
	if err != nil {
		t.Fatalf("FetchPolicy() error: %v", err)
	}
	if gotAuth != "Bearer tok_test" || gotPath != "/api/v1/policy" {
		t.Fatalf("request = auth %q path %q", gotAuth, gotPath)
	}
	if policy.Version != 3 || policy.DailyBudgetUSD == nil || *policy.DailyBudgetUSD != 25 || policy.Mode != "block" {
		t.Fatalf("policy = %+v", policy)
	}
	if len(policy.Allowlist) != 1 || len(policy.CustomPatterns) != 1 {
		t.Fatalf("policy lists = %+v", policy)
	}
}

func TestFetchPolicyErrorMapping(t *testing.T) {
	cases := []struct {
		status int
		want   error
	}{
		{http.StatusUnauthorized, ErrUnauthorized},
		{http.StatusForbidden, ErrUnauthorized},
		{http.StatusNotFound, ErrNoPolicy},
	}
	for _, tc := range cases {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
		}))
		client, err := NewClient(Credentials{CloudURL: server.URL, Token: "tok"}, server.Client())
		if err != nil {
			t.Fatalf("NewClient() error: %v", err)
		}
		if _, err := client.FetchPolicy(context.Background()); !errors.Is(err, tc.want) {
			t.Fatalf("status %d -> %v, want %v", tc.status, err, tc.want)
		}
		server.Close()
	}
}

func TestVerifyTreatsMissingPolicyAsSuccess(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()

	client, err := NewClient(Credentials{CloudURL: server.URL, Token: "tok"}, server.Client())
	if err != nil {
		t.Fatalf("NewClient() error: %v", err)
	}
	if err := client.Verify(context.Background()); err != nil {
		t.Fatalf("Verify() error: %v", err)
	}
}

func TestSendEventsIsMetadataOnly(t *testing.T) {
	var body struct {
		Events []Event `json:"events"`
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/events" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer tok_test" {
			t.Errorf("authorization = %q", got)
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	client, err := NewClient(Credentials{CloudURL: server.URL, Token: "tok_test"}, server.Client())
	if err != nil {
		t.Fatalf("NewClient() error: %v", err)
	}
	event := Event{EventType: "loop_trip", Model: "claude-sonnet-4-5", EstimatedCostUSD: 1.42}
	if err := client.SendEvents(context.Background(), []Event{event}); err != nil {
		t.Fatalf("SendEvents() error: %v", err)
	}
	if len(body.Events) != 1 || body.Events[0].EventType != "loop_trip" {
		t.Fatalf("uploaded events = %+v", body.Events)
	}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"prompt", "request_body", "source_code", "file_path", "hostname", "secret_value"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("event wire format contains %q: %s", forbidden, raw)
		}
	}
}

func TestUnreachableControlPlaneDoesNotLeakURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	endpoint := server.URL
	server.Close()

	client, err := NewClient(Credentials{CloudURL: endpoint, Token: "tok"}, nil)
	if err != nil {
		t.Fatalf("NewClient() error: %v", err)
	}
	_, err = client.FetchPolicy(context.Background())
	if err == nil {
		t.Fatal("FetchPolicy() succeeded against a closed server")
	}
	if strings.Contains(err.Error(), endpoint) {
		t.Fatalf("error leaked the control-plane URL: %v", err)
	}
}
