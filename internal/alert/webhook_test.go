package alert

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPayloadJSONCarriesSlackAndDiscordFields(t *testing.T) {
	tests := []struct {
		name   string
		event  Event
		want   string
		forbid []string
	}{
		{
			name: "budget",
			event: Event{
				Project:  "demo",
				Hostname: "build-box",
				RuleID:   "budget",
				SpentUSD: 2,
				CapUSD:   2,
			},
			want:   "kfuse demo on build-box: budget ($2.00 / $2.00)",
			forbid: []string{"rm -rf", "/home", `C:\`, "prompt", "sk-", "api_key"},
		},
		{
			name: "daily budget",
			event: Event{
				Project:  "api",
				Hostname: "laptop",
				RuleID:   "daily_budget",
				SpentUSD: 10.5,
				CapUSD:   10,
			},
			want: "kfuse api on laptop: daily_budget ($10.50 / $10.00)",
		},
		{
			name: "retry loop",
			event: Event{
				Project:  "web",
				Hostname: "ci",
				RuleID:   "retry_loop",
				SpentUSD: 1.25,
				CapUSD:   5,
			},
			want: "kfuse web on ci: retry_loop ($1.25 / $5.00)",
		},
		{
			name: "destructive shell",
			event: Event{
				Project:  "shop",
				Hostname: "dev",
				RuleID:   "destructive_shell",
				SpentUSD: 0.4,
				CapUSD:   5,
			},
			want:   "kfuse shop on dev: destructive_shell ($0.40 / $5.00)",
			forbid: []string{"rm ", ".github", "git push"},
		},
		{
			name: "protected path",
			event: Event{
				Project:  "shop",
				Hostname: "dev",
				RuleID:   "protected_path",
				SpentUSD: 0,
				CapUSD:   50,
			},
			want: "kfuse shop on dev: protected_path ($0.00 / $50.00)",
		},
		{
			name: "negative amounts clamp",
			event: Event{
				Project:  "shop",
				Hostname: "dev",
				RuleID:   "budget",
				SpentUSD: -3,
				CapUSD:   -1,
			},
			want: "kfuse shop on dev: budget ($0.00 / $0.00)",
		},
		{
			name:  "empty labels fall back",
			event: Event{RuleID: "budget"},
			want:  "kfuse unknown on unknown: budget ($0.00 / $0.00)",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body, err := PayloadJSON(test.event)
			if err != nil {
				t.Fatal(err)
			}
			var decoded payload
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatal(err)
			}
			if decoded.Text != test.want || decoded.Content != test.want {
				t.Fatalf("text=%q content=%q want %q", decoded.Text, decoded.Content, test.want)
			}
			if decoded.Text != decoded.Content {
				t.Fatal("slack and discord fields diverged")
			}
			for _, forbidden := range test.forbid {
				if strings.Contains(decoded.Text, forbidden) {
					t.Fatalf("payload contains %q: %s", forbidden, decoded.Text)
				}
			}
		})
	}
}

func TestSendAsyncPostsJSON(t *testing.T) {
	got := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content-type = %q", ct)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		got <- body
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	SendAsync(server.URL, Event{
		Project:  "demo",
		Hostname: "box",
		RuleID:   "budget",
		SpentUSD: 2,
		CapUSD:   2,
	})
	select {
	case body := <-got:
		if !strings.Contains(string(body), `"text"`) || !strings.Contains(string(body), `"content"`) {
			t.Fatalf("body = %s", body)
		}
		if strings.Contains(string(body), server.URL) {
			t.Fatalf("payload echoed the webhook URL: %s", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("webhook was not called")
	}
}

func TestSendAsyncEmptyURLDoesNothing(t *testing.T) {
	SendAsync("  ", Event{RuleID: "budget"})
}

func TestLocalContextIsNotAPath(t *testing.T) {
	project, host := LocalContext()
	if project == "" || host == "" {
		t.Fatalf("project=%q host=%q", project, host)
	}
	if strings.ContainsAny(project, `/\`) {
		t.Fatalf("project label looks like a path: %q", project)
	}
}
