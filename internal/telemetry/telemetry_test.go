package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSendUsesOnlyAggregateFields(t *testing.T) {
	var received map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/impact" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &received); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	client, err := NewClient(Options{Endpoint: server.URL + "/v1/impact", Client: server.Client(), AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Send(context.Background(), Impact{
		EstimatedSavedUSD: 4.25,
		LoopsBroken:       3,
		SecretsPrevented:  2,
		AgentType:         `C:\tools\claude.exe`,
	}); err != nil {
		t.Fatal(err)
	}

	wantKeys := []string{"agent_type", "estimated_saved_usd", "loops_broken", "secrets_prevented"}
	if len(received) != len(wantKeys) {
		t.Fatalf("telemetry payload keys = %v", received)
	}
	for _, key := range wantKeys {
		if _, ok := received[key]; !ok {
			t.Fatalf("missing key %q in %v", key, received)
		}
	}
	if received["agent_type"] != "claude" {
		t.Fatalf("agent_type = %v", received["agent_type"])
	}
	for _, forbidden := range []string{"ip", "host", "hostname", "user", "path", "prompt", "secret", "model", "project"} {
		if _, ok := received[forbidden]; ok {
			t.Fatalf("payload contains forbidden key %q", forbidden)
		}
	}
}

func TestSendAsyncDoesNotBlockCaller(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
			w.WriteHeader(http.StatusNoContent)
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	client, err := NewClient(Options{Endpoint: server.URL, Client: server.Client(), AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	done := SendAsync(client, Impact{AgentType: "cline"})
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("SendAsync blocked caller")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSendTimesOutWithinStrictBound(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer server.Close()
	client, err := NewClient(Options{Endpoint: server.URL, Client: server.Client(), AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err = <-SendAsync(client, Impact{AgentType: "cursor"})
	if err == nil {
		t.Fatal("expected timeout")
	}
	if elapsed := time.Since(start); elapsed > Timeout+500*time.Millisecond {
		t.Fatalf("timeout took %s, want <= %s", elapsed, Timeout+500*time.Millisecond)
	}
}

func TestTelemetryEndpointSecurity(t *testing.T) {
	tests := []struct {
		name      string
		endpoint  string
		allowHTTP bool
		wantError bool
	}{
		{"https", "https://telemetry.example.test/v1/impact", false, false},
		{"http rejected", "http://telemetry.example.test/v1/impact", false, true},
		{"http test allowed", "http://telemetry.example.test/v1/impact", true, false},
		{"user info", "https://user@telemetry.example.test/v1/impact", false, true},
		{"fragment", "https://telemetry.example.test/v1/impact#x", false, true},
		{"relative", "/v1/impact", false, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewClient(Options{Endpoint: test.endpoint, AllowHTTP: test.allowHTTP})
			if (err != nil) != test.wantError {
				t.Fatalf("error = %v, wantError=%t", err, test.wantError)
			}
		})
	}
}

func TestNormalizeAgentType(t *testing.T) {
	tests := map[string]string{
		"claude":                   "claude",
		`C:\tools\claude.exe`:      "claude",
		"/usr/local/bin/cursor":    "cursor",
		"cline-cli":                "cline",
		"some-unknown-agent":       "other",
		"secret/path/project-name": "other",
	}
	for input, want := range tests {
		if got := NormalizeAgentType(input); got != want {
			t.Fatalf("NormalizeAgentType(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestInvalidImpactRejectedWithoutSending(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer server.Close()
	client, err := NewClient(Options{Endpoint: server.URL, Client: server.Client(), AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Send(context.Background(), Impact{LoopsBroken: -1}); err == nil ||
		!strings.Contains(err.Error(), "non-negative") {
		t.Fatalf("error = %v", err)
	}
	if calls != 0 {
		t.Fatal("invalid impact was sent")
	}
}
