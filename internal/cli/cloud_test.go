package cli

import (
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/scanner"
)

func newCloudPolicySession(t *testing.T, status int, upstreamPolicy string, budget, daily float64, mode scanner.Mode) *session {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/policy" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer tok_test" {
			t.Errorf("authorization = %q", got)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(upstreamPolicy))
	}))
	t.Cleanup(server.Close)

	client, err := cloud.NewClient(cloud.Credentials{CloudURL: server.URL, Token: "tok_test"}, server.Client())
	if err != nil {
		t.Fatalf("cloud.NewClient: %v", err)
	}
	dir := t.TempDir()
	sess, err := newSession(sessionConfig{
		BudgetUSD:            budget,
		DailyBudgetUSD:       daily,
		Mode:                 mode,
		Stderr:               io.Discard,
		AnthropicUpstream:    "http://127.0.0.1:9",
		OpenAIUpstream:       "http://127.0.0.1:9",
		GeminiUpstream:       "http://127.0.0.1:9",
		OpenRouterUpstream:   "http://127.0.0.1:9",
		GrokUpstream:         "http://127.0.0.1:9",
		AutoUpdatePricing:    false,
		LoopThreshold:        3,
		LoopWindowSec:        60,
		LoopMode:             "smart",
		Cloud:                client,
		CloudPolicyTimeout:   time.Second,
		CloudRefreshInterval: time.Hour,
		CloudPolicyCachePath: filepath.Join(dir, "cloud-policy.json"),
		LogPath:              filepath.Join(dir, "latest.log"),
		StatePath:            filepath.Join(dir, "state.json"),
		AuditPath:            filepath.Join(dir, "audit.jsonl"),
	})
	if err != nil {
		t.Fatalf("newSession: %v", err)
	}
	t.Cleanup(func() { sess.shutdown("") })
	return sess
}

func TestCloudPolicyLockTightensLocalSettings(t *testing.T) {
	// A looser local daily cap and a weaker local mode must both be tightened.
	sess := newCloudPolicySession(t, http.StatusOK,
		`{"version":2,"daily_budget_usd":1.5,"mode":"block","allowlist":["re:^fixture-"]}`,
		10, 100, scanner.ModeShadow)

	if got := sess.scanner.Mode(); got != scanner.ModeBlock {
		t.Fatalf("scanner mode = %s, want block", got)
	}
	if got := sess.tracker.Snapshot().DailyLimitUSD; got != 1.5 {
		t.Fatalf("daily limit = %v, want 1.5", got)
	}
}

func TestCloudPolicyLockKeepsStricterLocalSettings(t *testing.T) {
	// A stricter local cap and mode must survive an org policy.
	sess := newCloudPolicySession(t, http.StatusOK,
		`{"version":1,"daily_budget_usd":25,"mode":"redact"}`,
		10, 5, scanner.ModeBlock)

	if got := sess.scanner.Mode(); got != scanner.ModeBlock {
		t.Fatalf("scanner mode = %s, want block", got)
	}
	if got := sess.tracker.Snapshot().DailyLimitUSD; got != 5 {
		t.Fatalf("daily limit = %v, want 5", got)
	}
}

func TestCloudPolicyFailureLeavesLocalEnforcement(t *testing.T) {
	// An unreachable or failing control plane must fail open to local limits.
	sess := newCloudPolicySession(t, http.StatusInternalServerError,
		`{"error":{"code":"internal","message":"boom"}}`,
		10, 4, scanner.ModeRedact)

	if got := sess.scanner.Mode(); got != scanner.ModeRedact {
		t.Fatalf("scanner mode = %s, want redact", got)
	}
	if got := sess.tracker.Snapshot().DailyLimitUSD; got != 4 {
		t.Fatalf("daily limit = %v, want 4", got)
	}
}

// Pricing pushed through GET /api/v1/policy must override embedded rates.
func TestCloudPolicyAppliesPricingOverrides(t *testing.T) {
	sess := newCloudPolicySession(t, http.StatusOK,
		`{"version":2,"mode":"redact","pricing_overrides":{"anthropic":{"claude-3-haiku":{"input":100}}}}`,
		10, 0, scanner.ModeRedact)

	sess.tracker.Charge(budget.ProviderAnthropic, "claude-3-haiku", budget.Usage{Input: 1_000_000})
	if got := sess.tracker.SpentUSD(); math.Abs(got-100) > 1e-9 {
		t.Fatalf("cloud override spend = %v, want 100", got)
	}
}

// When the control plane is unreachable, the last known-good policy (including
// pushed pricing_overrides) must still apply.
func TestCloudPolicyOfflineUsesCachedPricing(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "cloud-policy.json")
	if err := cloud.SavePolicyCache(cachePath, cloud.Policy{
		Version: 3,
		Mode:    "redact",
		PricingOverrides: map[string]map[string]cloud.ModelRate{
			"anthropic": {"claude-3-haiku": {Input: 100}},
		},
	}); err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	client, err := cloud.NewClient(cloud.Credentials{CloudURL: server.URL, Token: "tok_test"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}

	sess, err := newSession(sessionConfig{
		BudgetUSD:            10,
		Mode:                 scanner.ModeRedact,
		Stderr:               io.Discard,
		AnthropicUpstream:    "http://127.0.0.1:9",
		OpenAIUpstream:       "http://127.0.0.1:9",
		GeminiUpstream:       "http://127.0.0.1:9",
		OpenRouterUpstream:   "http://127.0.0.1:9",
		GrokUpstream:         "http://127.0.0.1:9",
		AutoUpdatePricing:    false,
		LoopThreshold:        3,
		LoopWindowSec:        60,
		LoopMode:             "smart",
		Cloud:                client,
		CloudPolicyTimeout:   time.Second,
		CloudRefreshInterval: time.Hour,
		CloudPolicyCachePath: cachePath,
		LogPath:              filepath.Join(dir, "latest.log"),
		StatePath:            filepath.Join(dir, "state.json"),
		AuditPath:            filepath.Join(dir, "audit.jsonl"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.shutdown("") })

	sess.tracker.Charge(budget.ProviderAnthropic, "claude-3-haiku", budget.Usage{Input: 1_000_000})
	if got := sess.tracker.SpentUSD(); math.Abs(got-100) > 1e-9 {
		t.Fatalf("offline cached pricing spend = %v, want 100", got)
	}
}
