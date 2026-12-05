// Package enterprise implements optional team features for kfuse: sanitized
// Slack/Discord hard-stop alerts, background remote policy sync, and sanitized
// event uploads to an organization control plane. Every payload is metadata
// only; request bodies, prompts, and secret values never enter this package.
package enterprise

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
)

const (
	// DefaultSyncInterval is how often the control plane policy is refreshed.
	DefaultSyncInterval = 30 * time.Second
	// RequestTimeout bounds every webhook, event, and policy HTTP request.
	RequestTimeout = 3 * time.Second

	maxPolicyBytes = 1 << 20
	// DefaultBatchInterval is how often sanitized events are flushed to the
	// control plane.
	DefaultBatchInterval = 5 * time.Second
	defaultEventBuffer   = 512
)

// Options configures the optional enterprise client.
type Options struct {
	ControlPlaneURL string
	TeamToken       string
	SlackWebhookURL string
	Warn            io.Writer
	// Client is a test seam. nil uses a 3s-timeout http.Client.
	Client *http.Client
	// Now, Hostname, and User are test seams and identity overrides.
	Now           func() time.Time
	Hostname      string
	User          string
	SyncInterval  time.Duration
	BatchInterval time.Duration
	// EventBufferSize bounds the drop-oldest sanitized event ring. Zero uses
	// the default 512 entries.
	EventBufferSize int
}

// Policy is the org policy fetched from GET /v1/policy. CustomPatterns are
// regular expressions supplied by the control plane; they are compiled by the
// scanner at apply time.
type Policy struct {
	DailyBudgetUSD *float64 `json:"daily_budget"`
	Mode           string   `json:"mode"`
	CustomPatterns []string `json:"custom_patterns"`
	Allowlist      []string `json:"allowlist"`
}

// Validate rejects a policy that could weaken or crash enforcement.
func (p Policy) Validate() error {
	if p.DailyBudgetUSD != nil {
		v := *p.DailyBudgetUSD
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("remote policy daily_budget must be a non-negative finite number")
		}
	}
	if p.Mode != "" && p.Mode != "redact" && p.Mode != "block" {
		return fmt.Errorf("remote policy mode must be redact or block")
	}
	for _, entry := range p.Allowlist {
		if strings.TrimSpace(entry) == "" {
			return fmt.Errorf("remote policy allowlist entry must not be empty")
		}
		if strings.HasPrefix(entry, "re:") {
			if _, err := regexp.Compile(strings.TrimPrefix(entry, "re:")); err != nil {
				// Never echo the expression: it comes from an external system.
				return fmt.Errorf("remote policy allowlist contains an invalid regular expression")
			}
		}
	}
	for _, pattern := range p.CustomPatterns {
		if strings.TrimSpace(pattern) == "" {
			return fmt.Errorf("remote policy custom pattern must not be empty")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			return fmt.Errorf("remote policy contains an invalid custom pattern")
		}
	}
	return nil
}

// Client posts sanitized events and refreshes remote policy. A nil client is
// disabled and every method is a no-op.
type Client struct {
	controlPlaneURL string
	teamToken       string
	slackWebhookURL string
	discord         bool
	httpClient      *http.Client
	warn            io.Writer
	now             func() time.Time
	hostname        string
	user            string
	syncInterval    time.Duration

	batchInterval time.Duration
	bufferMu      sync.Mutex
	buffer        []audit.Event
	maxBuffer     int
	closed        bool
	stop          chan struct{}
	done          chan struct{}
	closeOnce     sync.Once

	warnDropOnce  sync.Once
	warnEventOnce sync.Once
	warnSyncOnce  sync.Once
}

// New builds a client. With neither a control plane nor a webhook configured it
// returns (nil, nil) so callers can keep the local-only path zero-cost.
func New(opts Options) (*Client, error) {
	if opts.ControlPlaneURL == "" && opts.SlackWebhookURL == "" {
		return nil, nil
	}
	if (opts.ControlPlaneURL == "") != (opts.TeamToken == "") {
		return nil, fmt.Errorf("control_plane_url and team_token must be set together")
	}
	if opts.ControlPlaneURL != "" {
		if err := validateControlPlaneURL(opts.ControlPlaneURL); err != nil {
			return nil, err
		}
	}
	if opts.SlackWebhookURL != "" {
		if err := validateWebhookURL(opts.SlackWebhookURL); err != nil {
			return nil, err
		}
	}
	if opts.Warn == nil {
		opts.Warn = io.Discard
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: RequestTimeout}
	}
	if opts.SyncInterval <= 0 {
		opts.SyncInterval = DefaultSyncInterval
	}
	if opts.BatchInterval <= 0 {
		opts.BatchInterval = DefaultBatchInterval
	}
	hostname := opts.Hostname
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	user := opts.User
	if user == "" {
		user = os.Getenv("USER")
		if user == "" {
			user = os.Getenv("USERNAME")
		}
	}

	maxBuffer := opts.EventBufferSize
	if maxBuffer <= 0 {
		maxBuffer = defaultEventBuffer
	}
	client := &Client{
		controlPlaneURL: strings.TrimRight(opts.ControlPlaneURL, "/"),
		teamToken:       opts.TeamToken,
		slackWebhookURL: opts.SlackWebhookURL,
		discord:         isDiscordWebhook(opts.SlackWebhookURL),
		httpClient:      opts.Client,
		warn:            opts.Warn,
		now:             opts.Now,
		hostname:        hostname,
		user:            user,
		syncInterval:    opts.SyncInterval,
		batchInterval:   opts.BatchInterval,
		buffer:          make([]audit.Event, 0, maxBuffer),
		maxBuffer:       maxBuffer,
		stop:            make(chan struct{}),
		done:            make(chan struct{}),
	}
	go client.worker()
	return client, nil
}

func validateControlPlaneURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("control_plane_url must be an absolute http(s) URL")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("control_plane_url must be an origin URL without a path, query, fragment, or user info")
	}
	return nil
}

func validateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("slack_webhook_url must be an absolute http(s) URL")
	}
	if u.User != nil {
		return fmt.Errorf("slack_webhook_url must not contain user info")
	}
	if u.Fragment != "" {
		return fmt.Errorf("slack_webhook_url must not contain a fragment")
	}
	return nil
}

func isDiscordWebhook(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return strings.Contains(host, "discord.com") || strings.Contains(host, "discordapp.com")
}

// Notify enqueues one sanitized audit event without blocking the proxy. When
// the queue is full the event is dropped with a one-time warning.
func (c *Client) Notify(event audit.Event) {
	if c == nil {
		return
	}
	if event.Timestamp == "" {
		event.Timestamp = c.now().Format(time.RFC3339)
	}

	c.bufferMu.Lock()
	defer c.bufferMu.Unlock()
	if c.closed {
		return
	}
	if len(c.buffer) >= c.maxBuffer {
		copy(c.buffer, c.buffer[1:])
		c.buffer = c.buffer[:len(c.buffer)-1]
		c.warnDropOnce.Do(func() {
			fmt.Fprintln(c.warn, "[KFUSE] warning: enterprise event buffer full; dropping oldest sanitized events")
		})
	}
	c.buffer = append(c.buffer, event)
}

func (c *Client) worker() {
	defer close(c.done)
	ticker := time.NewTicker(c.batchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			c.flush()
			return
		case <-ticker.C:
			c.flush()
		}
	}
}

func (c *Client) flush() {
	c.bufferMu.Lock()
	if len(c.buffer) == 0 {
		c.bufferMu.Unlock()
		return
	}
	batch := append([]audit.Event(nil), c.buffer...)
	c.buffer = c.buffer[:0]
	c.bufferMu.Unlock()

	if c.controlPlaneURL != "" {
		c.postEventBatch(batch)
	}
	if c.slackWebhookURL != "" {
		for _, event := range batch {
			if webhookEvent(event.EventType) {
				c.postWebhook(event)
			}
		}
	}
}

func webhookEvent(eventType string) bool {
	switch eventType {
	case audit.EventSecretRedacted, audit.EventSecretBlocked,
		audit.EventBudgetTrip, audit.EventLoopTrip:
		return true
	default:
		return false
	}
}

type webhookPayload struct {
	Text             string  `json:"text,omitempty"`
	Content          string  `json:"content,omitempty"`
	EventType        string  `json:"event_type"`
	Provider         string  `json:"provider"`
	Model            string  `json:"model"`
	SecretType       string  `json:"secret_type"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
	Hostname         string  `json:"hostname"`
	User             string  `json:"user"`
	Timestamp        string  `json:"timestamp"`
}

func (c *Client) webhookPayload(event audit.Event) webhookPayload {
	line := fmt.Sprintf("[kfuse] %s provider=%s model=%s secret_type=%s cost=$%.6f host=%s user=%s at %s",
		event.EventType, dash(event.Provider), dash(event.Model), dash(event.SecretType),
		event.EstimatedCostUSD, dash(c.hostname), dash(c.user), event.Timestamp)
	payload := webhookPayload{
		EventType:        event.EventType,
		Provider:         event.Provider,
		Model:            event.Model,
		SecretType:       event.SecretType,
		EstimatedCostUSD: event.EstimatedCostUSD,
		Hostname:         c.hostname,
		User:             c.user,
		Timestamp:        event.Timestamp,
	}
	if c.discord {
		payload.Content = line
	} else {
		payload.Text = line
	}
	return payload
}

func dash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

func (c *Client) postWebhook(event audit.Event) {
	body, err := json.Marshal(c.webhookPayload(event))
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, c.slackWebhookURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		// The webhook path embeds a secret, so never log the URL or error.
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
}

func (c *Client) postEventBatch(batch []audit.Event) {
	if len(batch) == 0 {
		return
	}
	var payload any = batch
	if len(batch) == 1 {
		// Preserve compatibility with single-event control planes.
		payload = batch[0]
	} else {
		payload = map[string]any{"events": batch}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	endpoint := c.controlPlaneURL + "/v1/events"
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+c.teamToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.warnEventOnce.Do(func() {
			fmt.Fprintln(c.warn, "[KFUSE] warning: control plane event batch failed")
		})
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.warnEventOnce.Do(func() {
			fmt.Fprintf(c.warn, "[KFUSE] warning: control plane rejected an event batch (HTTP %d)\n", resp.StatusCode)
		})
	}
}

// FetchPolicy retrieves and validates the current organization policy. Errors
// are safe to log and never contain the team token.
func (c *Client) FetchPolicy(ctx context.Context) (Policy, error) {
	if c == nil || c.controlPlaneURL == "" {
		return Policy{}, fmt.Errorf("control plane is not configured")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.controlPlaneURL+"/v1/policy", nil)
	if err != nil {
		return Policy{}, fmt.Errorf("policy sync request could not be created")
	}
	req.Header.Set("Authorization", "Bearer "+c.teamToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Policy{}, fmt.Errorf("policy sync request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Policy{}, fmt.Errorf("policy sync failed: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBytes+1))
	if err != nil {
		return Policy{}, fmt.Errorf("policy sync response could not be read")
	}
	if len(body) > maxPolicyBytes {
		return Policy{}, fmt.Errorf("policy sync response is too large")
	}
	var policy Policy
	if err := json.Unmarshal(body, &policy); err != nil {
		return Policy{}, fmt.Errorf("policy sync response is not valid JSON")
	}
	if err := policy.Validate(); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

// RunPolicySync fetches the policy immediately and then every SyncInterval
// until ctx is cancelled. Fetch or apply failures leave the previous/local
// policy active (fail-open) and are reported at most once.
func (c *Client) RunPolicySync(ctx context.Context, apply func(Policy) error) {
	if c == nil || c.controlPlaneURL == "" || apply == nil {
		return
	}
	interval := c.syncInterval
	if interval <= 0 {
		interval = DefaultSyncInterval
	}

	syncOnce := func() {
		policy, err := c.FetchPolicy(ctx)
		if err != nil {
			if ctx.Err() == nil {
				c.warnSync(err)
			}
			return
		}
		if err := apply(policy); err != nil {
			c.warnSync(err)
		}
	}

	syncOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			syncOnce()
		}
	}
}

func (c *Client) warnSync(err error) {
	c.warnSyncOnce.Do(func() {
		fmt.Fprintf(c.warn, "[KFUSE] warning: remote policy not applied: %v\n", err)
	})
}

// Close stops accepting events and drains the queue for a bounded time. It is
// safe to call more than once.
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		c.bufferMu.Lock()
		c.closed = true
		close(c.stop)
		c.bufferMu.Unlock()
	})
	select {
	case <-c.done:
	case <-time.After(RequestTimeout + time.Second):
	}
}
