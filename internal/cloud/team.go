package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultCloudURL is the stateless thin cloud relay endpoint.
	DefaultCloudURL = "https://api.kfuse.dev"
	// CloudURLEnv overrides DefaultCloudURL for local development and tests.
	CloudURLEnv = "KFUSE_CLOUD_URL"

	// TeamTokenPrefix identifies a stateless thin-cloud team token.
	TeamTokenPrefix = "kf_v1."

	// TeamPolicyFileName is the locally cached copy of the remote team YAML.
	TeamPolicyFileName = "team-policy.yaml"
	// TeamPolicyTimeout is the strict startup bound on fetching remote policy.
	TeamPolicyTimeout = 1500 * time.Millisecond
	// AlertTimeout is the fire-and-forget HTTP bound for Slack alerts.
	AlertTimeout = 2 * time.Second

	initPath  = "/v1/init"
	alertPath = "/v1/alert"

	maxTeamPolicyBytes   = 1 << 20
	maxInitResponseBytes = 64 << 10
)

// ErrNoTeamPolicy reports that cloud.json has no policy_url configured.
var ErrNoTeamPolicy = errors.New("cloud: no team policy URL is configured")

// ErrNoCachedTeamPolicy reports that no cached team policy exists yet.
var ErrNoCachedTeamPolicy = errors.New("cloud: no cached team policy")

// InitResponse is the response from POST /v1/init.
type InitResponse struct {
	TeamToken string `json:"team_token"`
	JoinCmd   string `json:"join_cmd"`
}

type initTeamRequest struct {
	TeamName     string `json:"team_name"`
	SlackWebhook string `json:"slack_webhook"`
}

// ResolveCloudURL returns KFUSE_CLOUD_URL when set, otherwise the default
// thin-cloud relay endpoint. Trailing slashes are removed.
func ResolveCloudURL() string {
	if raw := strings.TrimSpace(os.Getenv(CloudURLEnv)); raw != "" {
		return strings.TrimRight(raw, "/")
	}
	return DefaultCloudURL
}

// ValidateCloudBaseURL checks that raw is an absolute http(s) base URL.
func ValidateCloudBaseURL(raw string) error {
	return validateCloudBaseURL(raw)
}

func validateCloudBaseURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("cloud: cloud URL must be an absolute http(s) URL")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return errors.New("cloud: cloud URL must not contain a query, fragment, or user info")
	}
	return nil
}

// ValidatePolicyURL checks that raw is an absolute http(s) URL suitable for a
// raw YAML policy file.
func ValidatePolicyURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("cloud: policy URL must be an absolute http(s) URL")
	}
	if u.User != nil {
		return errors.New("cloud: policy URL must not contain user info")
	}
	return nil
}

// ValidateWebhookURL checks a Slack incoming webhook URL without echoing it.
func ValidateWebhookURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("cloud: slack webhook URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("cloud: slack webhook URL must be an absolute http(s) URL")
	}
	if u.User != nil {
		return errors.New("cloud: slack webhook URL must not contain user info")
	}
	return nil
}

// InitTeam calls POST /v1/init on the thin cloud relay and returns the
// self-contained team token and join command. Error messages never echo the
// Slack webhook or token.
func InitTeam(ctx context.Context, cloudURL, teamName, slackWebhook string, httpClient *http.Client) (InitResponse, error) {
	cloudURL = strings.TrimRight(strings.TrimSpace(cloudURL), "/")
	if cloudURL == "" {
		cloudURL = DefaultCloudURL
	}
	if err := validateCloudBaseURL(cloudURL); err != nil {
		return InitResponse{}, err
	}
	teamName = strings.TrimSpace(teamName)
	if teamName == "" {
		return InitResponse{}, errors.New("cloud: team name is required")
	}
	slackWebhook = strings.TrimSpace(slackWebhook)
	if err := ValidateWebhookURL(slackWebhook); err != nil {
		return InitResponse{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: DefaultTimeout}
	}
	payload, err := json.Marshal(initTeamRequest{TeamName: teamName, SlackWebhook: slackWebhook})
	if err != nil {
		return InitResponse{}, errors.New("cloud: encode init request failed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cloudURL+initPath, bytes.NewReader(payload))
	if err != nil {
		return InitResponse{}, errors.New("cloud: could not build the relay request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "kfuse")
	resp, err := httpClient.Do(req)
	if err != nil {
		return InitResponse{}, errors.New("cloud: relay unreachable")
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxInitResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return InitResponse{}, fmt.Errorf("cloud: relay returned status %d", resp.StatusCode)
	}
	if readErr != nil {
		return InitResponse{}, errors.New("cloud: read relay response failed")
	}
	var out InitResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return InitResponse{}, errors.New("cloud: decode relay response failed")
	}
	out.TeamToken = strings.TrimSpace(out.TeamToken)
	if out.TeamToken == "" {
		return InitResponse{}, errors.New("cloud: relay did not return a team token")
	}
	if strings.TrimSpace(out.JoinCmd) == "" {
		out.JoinCmd = "kfuse cloud join " + out.TeamToken
	}
	return out, nil
}

// FetchTeamPolicy downloads raw team policy YAML with a strict 1.5s timeout.
func FetchTeamPolicy(policyURL string, httpClient *http.Client) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), TeamPolicyTimeout)
	defer cancel()
	return fetchTeamPolicyContext(ctx, policyURL, httpClient)
}

func fetchTeamPolicyContext(ctx context.Context, policyURL string, httpClient *http.Client) ([]byte, error) {
	policyURL = strings.TrimSpace(policyURL)
	if err := ValidatePolicyURL(policyURL); err != nil {
		return nil, err
	}
	if policyURL == "" {
		return nil, ErrNoTeamPolicy
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: TeamPolicyTimeout}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, policyURL, nil)
	if err != nil {
		return nil, errors.New("cloud: could not build the team policy request")
	}
	req.Header.Set("Accept", "application/x-yaml, text/yaml, text/plain, */*")
	req.Header.Set("User-Agent", "kfuse")
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, errors.New("cloud: team policy unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cloud: team policy returned status %d", resp.StatusCode)
	}
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, maxTeamPolicyBytes+1))
	if readErr != nil {
		return nil, errors.New("cloud: read team policy failed")
	}
	if len(data) > maxTeamPolicyBytes {
		return nil, errors.New("cloud: team policy exceeds size limit")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("cloud: team policy is empty")
	}
	return data, nil
}

// DefaultTeamPolicyCachePath returns ~/.kfuse/team-policy.yaml.
func DefaultTeamPolicyCachePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", TeamPolicyFileName), nil
}

// SaveTeamPolicyCache atomically writes the cached team YAML with mode 0600.
func SaveTeamPolicyCache(path string, data []byte) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return errors.New("cloud: team policy is empty")
	}
	if path == "" {
		resolved, err := DefaultTeamPolicyCachePath()
		if err != nil {
			return err
		}
		path = resolved
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, TeamPolicyFileName+".tmp*")
	if err != nil {
		return fmt.Errorf("create cached team policy: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure cached team policy: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write cached team policy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("write cached team policy: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install cached team policy: %w", err)
	}
	return nil
}

// LoadTeamPolicyCache reads the cached team YAML. A missing file is
// ErrNoCachedTeamPolicy.
func LoadTeamPolicyCache(path string) ([]byte, error) {
	if path == "" {
		resolved, err := DefaultTeamPolicyCachePath()
		if err != nil {
			return nil, err
		}
		path = resolved
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoCachedTeamPolicy
		}
		return nil, fmt.Errorf("read cached team policy: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("cloud: cached team policy is empty")
	}
	return data, nil
}

// TeamPolicySync is the result of syncing the configured team policy.
type TeamPolicySync struct {
	Content   []byte
	PolicyURL string
	FromCache bool
}

// SyncTeamPolicy reads ~/.kfuse/cloud.json and, when policy_url is set, fetches
// the remote YAML with a strict 1.5s timeout, caches it to
// ~/.kfuse/team-policy.yaml, and falls back to the cached file when offline.
func SyncTeamPolicy(httpClient *http.Client) (TeamPolicySync, error) {
	creds, err := LoadDefault()
	if err != nil {
		return TeamPolicySync{}, err
	}
	policyURL := strings.TrimSpace(creds.PolicyURL)
	if policyURL == "" {
		return TeamPolicySync{}, ErrNoTeamPolicy
	}
	ctx, cancel := context.WithTimeout(context.Background(), TeamPolicyTimeout)
	defer cancel()
	content, fetchErr := fetchTeamPolicyContext(ctx, policyURL, httpClient)
	if fetchErr == nil {
		if cachePath, pathErr := DefaultTeamPolicyCachePath(); pathErr == nil {
			_ = SaveTeamPolicyCache(cachePath, content)
		}
		return TeamPolicySync{Content: content, PolicyURL: policyURL}, nil
	}
	cached, cacheErr := LoadTeamPolicyCache("")
	if cacheErr == nil {
		return TeamPolicySync{Content: cached, PolicyURL: policyURL, FromCache: true}, nil
	}
	return TeamPolicySync{}, fetchErr
}

// alertMetadata is the only data SendAlertAsync puts on the wire. It has no
// field capable of carrying a prompt, request body, source file, or secret.
type alertMetadata struct {
	Device    string  `json:"device"`
	EventType string  `json:"event_type"`
	Rule      string  `json:"rule"`
	SavedUSD  float64 `json:"saved_usd"`
}

var alertHTTPClient = &http.Client{
	Timeout: AlertTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// SendAlertAsync relays a metadata-only alert to the thin cloud so the team's
// Slack channel sees blocked threats, redacted secrets, retry loops, and spend
// caps in real time. It spawns a fire-and-forget goroutine and adds no latency
// to the caller; when ~/.kfuse/cloud.json is absent it does nothing.
func SendAlertAsync(eventType, rule string, savedUSD float64) {
	go sendAlert(eventType, rule, savedUSD)
}

func sendAlert(eventType, rule string, savedUSD float64) {
	creds, err := LoadDefault()
	if err != nil {
		return
	}
	token := strings.TrimSpace(creds.TeamToken)
	if token == "" {
		return
	}
	baseURL := strings.TrimRight(strings.TrimSpace(creds.CloudURL), "/")
	if baseURL == "" {
		return
	}
	if math.IsNaN(savedUSD) || math.IsInf(savedUSD, 0) || savedUSD < 0 {
		savedUSD = 0
	}
	device := "unknown"
	if host, hostErr := os.Hostname(); hostErr == nil {
		if trimmed := strings.TrimSpace(host); trimmed != "" {
			device = trimmed
		}
	}
	payload, err := json.Marshal(alertMetadata{
		Device:    device,
		EventType: strings.TrimSpace(eventType),
		Rule:      strings.TrimSpace(rule),
		SavedUSD:  savedUSD,
	})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), AlertTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+alertPath, bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "kfuse")
	resp, err := alertHTTPClient.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}
