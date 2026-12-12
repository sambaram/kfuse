package cli

import (
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/pricing"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/state"
)

func TestConfigurePricingDisabledSkipsBackgroundFetch(t *testing.T) {
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	tracker, err := budget.NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	sess := &session{live: io.Discard, tracker: tracker}
	sess.configurePricing(sessionConfig{
		PricingCachePath:  filepath.Join(t.TempDir(), "pricing.json"),
		PricingURL:        server.URL,
		PricingClient:     server.Client(),
		AutoUpdatePricing: false,
	})
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("auto_update_pricing=false still made %d request(s)", got)
	}
}

func TestConfigurePricingOfflineSkipsBackgroundFetch(t *testing.T) {
	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	tracker, err := budget.NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	sess := &session{live: io.Discard, tracker: tracker}
	sess.configurePricing(sessionConfig{
		PricingCachePath:  filepath.Join(t.TempDir(), "pricing.json"),
		PricingURL:        server.URL,
		PricingClient:     server.Client(),
		AutoUpdatePricing: true,
		Offline:           true,
	})
	time.Sleep(100 * time.Millisecond)
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("offline mode still made %d request(s)", got)
	}
}

// The daily catalog refresh is independent of a kfuse-cloud login.
func TestConfigurePricingRefreshesWithoutCloudLogin(t *testing.T) {
	var hits int32
	catalog, err := pricing.Encode(pricing.Catalog{
		Version: pricing.Version,
		Providers: map[string]map[string]pricing.Rate{
			"openai": {"gpt-catalog-test": {Input: 4, Output: 8}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write(catalog)
	}))
	defer server.Close()

	tracker, err := budget.NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	sess := &session{live: io.Discard, tracker: tracker}
	sess.configurePricing(sessionConfig{
		PricingCachePath:  filepath.Join(t.TempDir(), "pricing.json"),
		PricingURL:        server.URL,
		PricingClient:     server.Client(),
		AutoUpdatePricing: true,
	})
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&hits) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&hits); got == 0 {
		t.Fatal("auto_update_pricing did not refresh without a cloud login")
	}
}

func TestConfigurePricingLoadsEmbeddedCatalogWhenCacheMissing(t *testing.T) {
	embedded, err := pricing.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	rate, ok := embedded.Providers["openai"]["gpt-6.3-astra"]
	if !ok {
		t.Skip("embedded catalog has no gpt-6.3-astra fixture")
	}
	tracker, err := budget.NewTracker(1000)
	if err != nil {
		t.Fatal(err)
	}
	sess := &session{live: io.Discard, tracker: tracker}
	sess.configurePricing(sessionConfig{
		PricingCachePath:  filepath.Join(t.TempDir(), "missing.json"),
		AutoUpdatePricing: false,
	})
	tracker.Charge(budget.ProviderOpenAI, "gpt-6.3-astra", budget.Usage{Input: 1_000_000})
	got := tracker.SpentUSD()
	if got <= 0 || math.Abs(got-rate.Input) > 1e-9 {
		t.Fatalf("embedded spend = %v, want %v", got, rate.Input)
	}
}

func TestApplyPricingCatalogSetsTrackerRates(t *testing.T) {
	tracker, err := budget.NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	sess := &session{tracker: tracker}
	if err := sess.applyPricingCatalog(pricing.Catalog{
		Version: pricing.Version,
		Providers: map[string]map[string]pricing.Rate{
			"openai": {"gpt-test": {Input: 2, Output: 4}},
		},
		Fallbacks: map[string]pricing.Rate{
			"gemini": {Input: 3, Output: 6},
		},
	}); err != nil {
		t.Fatal(err)
	}
	tracker.Charge(budget.ProviderOpenAI, "gpt-test", budget.Usage{Input: 1_000_000})
	tracker.Charge(budget.ProviderGemini, "unknown-model", budget.Usage{Input: 1_000_000})
	if got := tracker.Snapshot().SpentUSD; got != 5 {
		t.Fatalf("converted catalog spend = %v, want 5", got)
	}
}

// A local ~/.kfuse/pricing.json loaded at startup must override embedded rates.
func TestLocalPricingFileOverridesEmbedded(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "pricing.json")
	body, err := pricing.Encode(pricing.Catalog{
		Version: pricing.Version,
		Providers: map[string]map[string]pricing.Rate{
			"anthropic": {"claude-3-haiku": {Input: 50, Output: 100}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cachePath, body, 0o600); err != nil {
		t.Fatal(err)
	}

	tracker, err := budget.NewTracker(1000)
	if err != nil {
		t.Fatal(err)
	}
	sess := &session{live: io.Discard, tracker: tracker}
	sess.configurePricing(sessionConfig{
		PricingCachePath:  cachePath,
		AutoUpdatePricing: false,
	})

	tracker.Charge(budget.ProviderAnthropic, "claude-3-haiku", budget.Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-50) > 1e-9 {
		t.Fatalf("local pricing override spend = %v, want 50", got)
	}
}

func TestRecordSecretsCountsOccurrencesInStateAndAudit(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)

	logger, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.New(state.Options{Path: statePath, LimitUSD: 1, SessionID: "s", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	sess := &session{
		live:      io.Discard,
		state:     store,
		statePath: statePath,
		audit:     logger,
		auditPath: auditPath,
	}

	sess.RecordSecrets("gemini", []scanner.Finding{{Type: "ANTHROPIC_API_KEY", Count: 2}}, false)
	sess.RecordSecrets("gemini", []scanner.Finding{{Type: "AWS_ACCESS_KEY_ID", Count: 1}}, true)
	if err := store.EndSession(); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	snapshot, err := state.LoadAt(statePath, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.SecretRedacted["ANTHROPIC_API_KEY"] != 2 || snapshot.SecretBlocked["AWS_ACCESS_KEY_ID"] != 1 {
		t.Fatalf("state counts = %v / %v", snapshot.SecretRedacted, snapshot.SecretBlocked)
	}

	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, event := range events {
		if event.Provider != "gemini" {
			t.Fatalf("event provider = %q", event.Provider)
		}
		counts[event.EventType+"/"+event.SecretType]++
	}
	if counts[audit.EventSecretRedacted+"/ANTHROPIC_API_KEY"] != 2 {
		t.Fatalf("redacted events = %v", counts)
	}
	if counts[audit.EventSecretBlocked+"/AWS_ACCESS_KEY_ID"] != 1 {
		t.Fatalf("blocked events = %v", counts)
	}
}

func TestRecordGuardrailStoresMetadataOnly(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	logger, err := audit.Open(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.New(state.Options{
		Path: statePath, LimitUSD: 1, SessionID: "guardrail", Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	sess := &session{
		live:      io.Discard,
		state:     store,
		statePath: statePath,
		audit:     logger,
		auditPath: auditPath,
	}
	sess.RecordGuardrail("anthropic", "claude-test", "destructive_shell", false)
	sess.RecordGuardrail("openai", "gpt-test", "protected_path", true)
	if err := store.EndSession(); err != nil {
		t.Fatal(err)
	}
	if err := logger.Close(); err != nil {
		t.Fatal(err)
	}

	snapshot, err := state.LoadAt(statePath, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.GuardrailBlocks != 1 {
		t.Fatalf("guardrail blocks = %d, want 1", snapshot.GuardrailBlocks)
	}
	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 ||
		events[0].EventType != audit.EventGuardrailBlocked || events[0].ActionTaken != "destructive_shell" ||
		events[1].EventType != audit.EventShadowBlock || events[1].ActionTaken != "protected_path" {
		t.Fatalf("guardrail events = %+v", events)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"rm -rf", ".github", ".kfuse.yaml", "prompt", "sk-"} {
		if strings.Contains(string(data), forbidden) {
			t.Fatalf("guardrail audit leaked %q:\n%s", forbidden, data)
		}
	}
}
