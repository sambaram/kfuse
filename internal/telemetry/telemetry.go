// Package telemetry sends explicitly opted-in, non-identifying impact totals.
// Payloads contain aggregate counters and a coarse agent family only.
package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultEndpoint is the community impact collector. Telemetry is disabled
	// unless the user explicitly enables it during init.
	DefaultEndpoint = "https://telemetry.kfuse.dev/v1/impact"
	// Timeout bounds the complete request, including connect and response I/O.
	Timeout = time.Second
)

// Impact contains aggregate outcomes only. It deliberately has no timestamp,
// identity, host, project, model, prompt, path, or secret fields.
type Impact struct {
	EstimatedSavedUSD float64 `json:"estimated_saved_usd"`
	LoopsBroken       int     `json:"loops_broken"`
	SecretsPrevented  int     `json:"secrets_prevented"`
	AgentType         string  `json:"agent_type"`
}

// Options configures a Client.
type Options struct {
	Endpoint string
	Client   *http.Client
	// AllowHTTP is for local tests only. Production endpoints must use HTTPS.
	AllowHTTP bool
}

// Client posts impact totals with a strict timeout.
type Client struct {
	endpoint string
	client   *http.Client
}

// NewClient validates the endpoint and constructs a bounded client.
func NewClient(opts Options) (*Client, error) {
	endpoint := strings.TrimSpace(opts.Endpoint)
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return nil, fmt.Errorf("telemetry endpoint must be an absolute URL without user info or fragment")
	}
	if parsed.Scheme != "https" && !(opts.AllowHTTP && parsed.Scheme == "http") {
		return nil, fmt.Errorf("telemetry endpoint must use HTTPS")
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: Timeout}
	}
	return &Client{endpoint: endpoint, client: client}, nil
}

// Send posts one aggregate payload. The caller controls asynchronous delivery
// through SendAsync.
func (c *Client) Send(ctx context.Context, impact Impact) error {
	if c == nil {
		return nil
	}
	if err := validateImpact(&impact); err != nil {
		return err
	}
	body, err := json.Marshal(impact)
	if err != nil {
		return fmt.Errorf("encode telemetry payload: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create telemetry request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kfuse-impact/1")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("send telemetry: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telemetry endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// SendAsync starts one bounded telemetry request and reports its result on the
// returned channel. It never blocks the caller.
func SendAsync(client *Client, impact Impact) <-chan error {
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), Timeout)
		defer cancel()
		done <- client.Send(ctx, impact)
		close(done)
	}()
	return done
}

func validateImpact(impact *Impact) error {
	if impact.EstimatedSavedUSD < 0 || math.IsNaN(impact.EstimatedSavedUSD) || math.IsInf(impact.EstimatedSavedUSD, 0) {
		return fmt.Errorf("estimated_saved_usd must be a non-negative finite number")
	}
	if impact.LoopsBroken < 0 || impact.SecretsPrevented < 0 {
		return fmt.Errorf("telemetry counters must be non-negative")
	}
	impact.AgentType = normalizeAgentType(impact.AgentType)
	return nil
}

// NormalizeAgentType maps a command basename or UI label to a coarse public
// family. Unknown values become "other"; original command lines never leave
// the machine.
func NormalizeAgentType(raw string) string {
	return normalizeAgentType(raw)
}

func normalizeAgentType(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return "other"
	}
	value = value[strings.LastIndexAny(value, `/\`)+1:]
	value = strings.TrimSuffix(value, ".exe")
	aliases := map[string]string{
		"claude":      "claude",
		"claude-code": "claude",
		"cline":       "cline",
		"cursor":      "cursor",
		"codex":       "codex",
		"windsurf":    "windsurf",
		"continue":    "continue",
		"aider":       "aider",
		"gemini":      "gemini",
		"api":         "api",
	}
	if agent, ok := aliases[value]; ok {
		return agent
	}
	keys := make([]string, 0, len(aliases))
	for key := range aliases {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if strings.Contains(value, key) {
			return aliases[key]
		}
	}
	return "other"
}
