// Package cloud connects the local kfuse CLI to an optional private
// kfuse-cloud control plane.
//
// The boundary is deliberately narrow. Nothing is sent until the user runs
// `kfuse login`, and only two endpoints are ever called after that:
//
//	GET  /api/v1/policy   organization policy, applied as a local floor
//	POST /api/v1/events   sanitized metadata only
//
// Device tokens are issued by the organization (the control plane owns
// enrollment). Uploads never contain prompts, request or response bodies,
// source code, file paths, project names, hostnames, user identity, or secret
// values.
package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// FileName is the credentials file inside ~/.kfuse.
	FileName = "cloud.json"

	// DefaultTimeout bounds one control-plane request.
	DefaultTimeout = 5 * time.Second
	// StartupPolicyTimeout bounds the policy fetch that runs once at session
	// start. A slow or unreachable control plane must not delay the proxy.
	StartupPolicyTimeout = 3 * time.Second
	// PolicyRefreshInterval is how often a running session re-reads policy.
	PolicyRefreshInterval = 30 * time.Second
	// FlushInterval is how often buffered events are uploaded.
	FlushInterval = 5 * time.Second
	// MaxBatchEvents bounds one upload batch.
	MaxBatchEvents = 128
	// MaxQueuedEvents bounds the in-memory drop-oldest buffer.
	MaxQueuedEvents = 512

	dirPerm  = 0o700
	filePerm = 0o600

	policyPath = "/api/v1/policy"
	eventsPath = "/api/v1/events"
)

// ErrNotConfigured reports that no cloud credentials are stored.
var ErrNotConfigured = errors.New("cloud: control plane is not configured")

// ErrUnauthorized reports that the control plane rejected the device token.
var ErrUnauthorized = errors.New("cloud: control plane rejected the device token")

// ErrNoPolicy reports that the organization has no policy yet.
var ErrNoPolicy = errors.New("cloud: no organization policy is configured")

// Credentials are the persisted login state. They live in ~/.kfuse/cloud.json
// with mode 0600 and are never printed. Token is the legacy kfuse-cloud device
// token; TeamToken is the stateless thin-cloud kf_v1 token issued by
// `kfuse cloud init` or shared via `kfuse cloud join`.
type Credentials struct {
	CloudURL  string `json:"cloud_url"`
	Token     string `json:"token,omitempty"`
	TeamToken string `json:"team_token,omitempty"`
	PolicyURL string `json:"policy_url,omitempty"`
	SavedAt   string `json:"saved_at,omitempty"`
}

// DefaultPath returns ~/.kfuse/cloud.json.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", FileName), nil
}

// LoadDefault loads the credentials from the default location.
func LoadDefault() (Credentials, error) {
	path, err := DefaultPath()
	if err != nil {
		return Credentials{}, err
	}
	return Load(path)
}

// Load reads persisted credentials. A missing file is ErrNotConfigured.
func Load(path string) (Credentials, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Credentials{}, ErrNotConfigured
		}
		return Credentials{}, fmt.Errorf("read cloud credentials: %w", err)
	}
	var creds Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return Credentials{}, fmt.Errorf("parse cloud credentials: %w", err)
	}
	if err := ValidateCredentials(creds); err != nil {
		return Credentials{}, err
	}
	return creds, nil
}

// Save validates and atomically writes credentials with mode 0600.
func Save(path string, creds Credentials) error {
	if err := ValidateCredentials(creds); err != nil {
		return err
	}
	creds.CloudURL = strings.TrimRight(strings.TrimSpace(creds.CloudURL), "/")
	creds.Token = strings.TrimSpace(creds.Token)
	creds.TeamToken = strings.TrimSpace(creds.TeamToken)
	creds.PolicyURL = strings.TrimSpace(creds.PolicyURL)
	if creds.SavedAt == "" {
		creds.SavedAt = time.Now().UTC().Format(time.RFC3339)
	}
	payload, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("encode cloud credentials: %w", err)
	}
	payload = append(payload, '\n')
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, FileName+".tmp*")
	if err != nil {
		return fmt.Errorf("create cloud credentials: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure cloud credentials: %w", err)
	}
	if _, err := tmp.Write(payload); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write cloud credentials: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write cloud credentials: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install cloud credentials: %w", err)
	}
	return nil
}

// Clear removes the credentials file. A missing file is not an error.
func Clear(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove cloud credentials: %w", err)
	}
	return nil
}

// ValidateCredentials checks the URL shape and token presence. Error messages
// never echo the token.
func ValidateCredentials(creds Credentials) error {
	if strings.TrimSpace(creds.Token) == "" && strings.TrimSpace(creds.TeamToken) == "" {
		return errors.New("cloud: device token or team token is required")
	}
	u, err := url.Parse(strings.TrimSpace(creds.CloudURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("cloud: cloud URL must be an absolute http(s) URL")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("cloud: cloud URL must not contain a query, fragment, or user info")
	}
	if policyURL := strings.TrimSpace(creds.PolicyURL); policyURL != "" {
		u, err := url.Parse(policyURL)
		if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return errors.New("cloud: policy URL must be an absolute http(s) URL")
		}
		if u.User != nil {
			return errors.New("cloud: policy URL must not contain user info")
		}
	}
	return nil
}

// Policy is the sanitized organization policy returned by the control plane.
type Policy struct {
	Version        int      `json:"version"`
	DailyBudgetUSD *float64 `json:"daily_budget_usd,omitempty"`
	Mode           string   `json:"mode,omitempty"`
	Allowlist      []string `json:"allowlist,omitempty"`
	CustomPatterns []string `json:"custom_patterns,omitempty"`
	// PricingOverrides carries centrally managed per-model rates (USD per
	// million tokens) that override embedded and cached pricing. The shape
	// mirrors pricing.json: provider -> model -> rate.
	PricingOverrides map[string]map[string]ModelRate `json:"pricing_overrides,omitempty"`
	LeaseTTLSeconds  int                             `json:"lease_ttl_seconds,omitempty"`
}

// ModelRate is one provider model's USD-per-million-token rates. Field names
// match the pricing.json catalog so a control plane can push the same shape.
type ModelRate struct {
	Input      float64 `json:"input"`
	Output     float64 `json:"output"`
	CacheRead  float64 `json:"cache_read"`
	CacheWrite float64 `json:"cache_write"`
}

// Settings is the local enforcement configuration a policy may tighten.
type Settings struct {
	DailyBudgetUSD float64
	Mode           string
}

// Lock applies the organization policy on top of local settings. Local flags
// and config files may make enforcement stricter, never weaker: a remote daily
// cap always applies, and the stricter secret-handling mode wins.
func (p Policy) Lock(local Settings) Settings {
	effective := local
	if p.DailyBudgetUSD != nil {
		remote := *p.DailyBudgetUSD
		switch {
		case remote < 0:
			// Ignore an invalid remote cap; keep local enforcement.
		case local.DailyBudgetUSD <= 0:
			effective.DailyBudgetUSD = remote
		case remote < local.DailyBudgetUSD:
			effective.DailyBudgetUSD = remote
		}
	}
	if severity(p.Mode) > severity(local.Mode) {
		effective.Mode = strings.ToLower(strings.TrimSpace(p.Mode))
	}
	return effective
}

// severity ranks enforcement strength so the stricter mode always wins.
func severity(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "block":
		return 3
	case "redact":
		return 2
	case "shadow":
		return 1
	default:
		return 0
	}
}

// Client talks to one control plane with one device token.
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// NewClient validates the credentials and returns a client. A nil http client
// uses the production timeout.
func NewClient(creds Credentials, httpClient *http.Client) (*Client, error) {
	if err := ValidateCredentials(creds); err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultTimeout}
	}
	token := strings.TrimSpace(creds.Token)
	if token == "" {
		token = strings.TrimSpace(creds.TeamToken)
	}
	return &Client{
		baseURL: strings.TrimRight(strings.TrimSpace(creds.CloudURL), "/"),
		token:   token,
		http:    httpClient,
	}, nil
}

// Verify confirms that the control plane accepts the device token. A missing
// organization policy still counts as a successful login.
func (c *Client) Verify(ctx context.Context) error {
	_, err := c.FetchPolicy(ctx)
	if errors.Is(err, ErrNoPolicy) {
		return nil
	}
	return err
}

// FetchPolicy reads the organization policy.
func (c *Client) FetchPolicy(ctx context.Context) (Policy, error) {
	body, err := c.do(ctx, http.MethodGet, policyPath, nil)
	if err != nil {
		return Policy{}, err
	}
	var policy Policy
	if err := json.Unmarshal(body, &policy); err != nil {
		return Policy{}, fmt.Errorf("cloud: decode policy: %w", err)
	}
	return policy, nil
}

// SendEvents uploads one sanitized batch. Callers must pass metadata only.
func (c *Client) SendEvents(ctx context.Context, batch []Event) error {
	if len(batch) == 0 {
		return nil
	}
	if len(batch) > MaxBatchEvents {
		batch = batch[:MaxBatchEvents]
	}
	_, err := c.do(ctx, http.MethodPost, eventsPath, map[string]any{"events": batch})
	return err
}

func (c *Client) do(ctx context.Context, method, path string, payload any) ([]byte, error) {
	var reader io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("cloud: encode request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, reader)
	if err != nil {
		return nil, errors.New("cloud: could not build the control-plane request")
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// Transport errors can embed the request URL; keep the message stable.
		return nil, errors.New("cloud: control plane unreachable")
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, ErrUnauthorized
	case resp.StatusCode == http.StatusNotFound && path == policyPath:
		return nil, ErrNoPolicy
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if readErr != nil {
			return nil, fmt.Errorf("cloud: read control-plane response: %w", readErr)
		}
		return body, nil
	default:
		return nil, fmt.Errorf("cloud: control plane returned status %d", resp.StatusCode)
	}
}
