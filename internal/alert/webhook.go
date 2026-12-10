// Package alert sends sanitized guardrail notices to a Slack or Discord
// incoming webhook. Payloads contain a project label, hostname, rule ID, and
// USD figures only. Commands, paths, prompts, and secret values never enter
// this package, and the webhook URL itself is never logged.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const timeout = 5 * time.Second

// Event is the only data a webhook may carry.
type Event struct {
	Project  string
	Hostname string
	RuleID   string
	SpentUSD float64
	CapUSD   float64
}

type payload struct {
	Text    string `json:"text"`
	Content string `json:"content"`
}

// Message is the human-readable line shared by Slack and Discord.
func Message(event Event) string {
	project := cleanToken(event.Project, "unknown")
	host := cleanToken(event.Hostname, "unknown")
	rule := cleanToken(event.RuleID, "guardrail")
	spent := event.SpentUSD
	if spent < 0 {
		spent = 0
	}
	capUSD := event.CapUSD
	if capUSD < 0 {
		capUSD = 0
	}
	return fmt.Sprintf("kfuse %s on %s: %s ($%.2f / $%.2f)", project, host, rule, spent, capUSD)
}

// PayloadJSON returns one body Slack reads as "text" and Discord reads as
// "content". Both fields carry the same sanitized line.
func PayloadJSON(event Event) ([]byte, error) {
	line := Message(event)
	return json.Marshal(payload{Text: line, Content: line})
}

// SendAsync posts the event in the background. An empty URL is a no-op.
// The request is abandoned after 5 seconds and the URL is never written to a log.
func SendAsync(webhookURL string, event Event) {
	webhookURL = strings.TrimSpace(webhookURL)
	if webhookURL == "" {
		return
	}
	body, err := PayloadJSON(event)
	if err != nil {
		return
	}
	go post(webhookURL, body)
}

func post(webhookURL string, body []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kfuse")
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

// LocalContext returns a project label and hostname safe to put in an alert.
// The project label is the working directory's base name, never a path.
func LocalContext() (project, hostname string) {
	project = "unknown"
	if wd, err := os.Getwd(); err == nil {
		base := filepath.Base(wd)
		if base != "" && base != "." && base != string(filepath.Separator) {
			project = base
		}
	}
	hostname = "unknown"
	if host, err := os.Hostname(); err == nil {
		if host = strings.TrimSpace(host); host != "" {
			hostname = host
		}
	}
	return project, hostname
}

func cleanToken(value, fallback string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return fallback
	}
	return strings.Join(strings.Fields(value), " ")
}
