package budget

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

const testEpsilon = 1e-9

func mustTracker(t *testing.T, limit float64) *Tracker {
	t.Helper()
	tracker, err := NewTracker(limit)
	if err != nil {
		t.Fatalf("NewTracker: %v", err)
	}
	return tracker
}

// An unknown model must be priced from the highest rate the loaded catalog
// offers for its provider, and must never collapse to $0.
func TestUnknownModelUsesProviderMaxFallback(t *testing.T) {
	tracker := mustTracker(t, 1000)
	warn := &bytes.Buffer{}
	tracker.SetWarn(warn)
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {
			"brand-new-expensive": {Input: 200, Output: 400},
		},
	}, nil); err != nil {
		t.Fatal(err)
	}

	tracker.Charge(ProviderAnthropic, "claude-from-the-future", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-200) > testEpsilon {
		t.Fatalf("unknown model spend = %v, want 200 (provider max input)", got)
	}

	// A second charge must not emit a second warning for the same model.
	tracker.Charge(ProviderAnthropic, "claude-from-the-future", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-400) > testEpsilon {
		t.Fatalf("second unknown charge spend = %v, want 400", got)
	}
	if count := strings.Count(warn.String(), "Unknown model 'claude-from-the-future'"); count != 1 {
		t.Fatalf("warning count = %d, want 1:\n%s", count, warn.String())
	}
	if !strings.Contains(warn.String(), "using conservative fallback pricing") {
		t.Fatalf("warning text missing: %q", warn.String())
	}
}

// A fully unknown provider falls back to the catalog-wide maximum, still floored
// by the embedded conservative rate, and never $0.
func TestUnknownProviderUsesGlobalMaxFallback(t *testing.T) {
	tracker := mustTracker(t, 10_000)
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"a": {Input: 50, Output: 100}},
		ProviderOpenAI:    {"b": {Input: 80, Output: 160}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	tracker.Charge(Provider("mystery-gateway"), "mystery-model", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); got <= 0 || math.Abs(got-80) > testEpsilon {
		t.Fatalf("unknown provider spend = %v, want 80 (global max input)", got)
	}
}

func TestKnownModelEmitsNoWarning(t *testing.T) {
	tracker := mustTracker(t, 10)
	warn := &bytes.Buffer{}
	tracker.SetWarn(warn)
	tracker.Charge(ProviderAnthropic, "claude-3-haiku", Usage{Input: 1_000_000})
	if warn.Len() != 0 {
		t.Fatalf("known model emitted a warning: %q", warn.String())
	}
}

func TestCloudPricingOverridesPrecedence(t *testing.T) {
	// A cloud override wins over the embedded/builtin exact rate.
	cloudOnly := mustTracker(t, 1000)
	if err := cloudOnly.SetCloudPricingOverrides(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"claude-3-haiku": {Input: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	cloudOnly.Charge(ProviderAnthropic, "claude-3-haiku", Usage{Input: 1_000_000})
	if got := cloudOnly.SpentUSD(); math.Abs(got-100) > testEpsilon {
		t.Fatalf("cloud override spend = %v, want 100", got)
	}

	// An explicit local config override still wins over the cloud override.
	localWins := mustTracker(t, 1000)
	if err := localWins.SetCloudPricingOverrides(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"claude-3-haiku": {Input: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := localWins.SetPricingOverrides(map[string]ModelPrice{"claude-3-haiku": {Input: 5}}); err != nil {
		t.Fatal(err)
	}
	localWins.Charge(ProviderAnthropic, "claude-3-haiku", Usage{Input: 1_000_000})
	if got := localWins.SpentUSD(); math.Abs(got-5) > testEpsilon {
		t.Fatalf("local override spend = %v, want 5", got)
	}

	// Clearing cloud overrides restores the builtin rate.
	cleared := mustTracker(t, 1000)
	if err := cleared.SetCloudPricingOverrides(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"claude-3-haiku": {Input: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := cleared.SetCloudPricingOverrides(nil); err != nil {
		t.Fatal(err)
	}
	cleared.Charge(ProviderAnthropic, "claude-3-haiku", Usage{Input: 1_000_000})
	if got := cleared.SpentUSD(); math.Abs(got-0.25) > testEpsilon {
		t.Fatalf("cleared cloud override spend = %v, want 0.25", got)
	}
}

func TestSetCloudPricingOverridesRejectsInvalid(t *testing.T) {
	tracker := mustTracker(t, 10)
	if err := tracker.SetCloudPricingOverrides(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"x": {Input: -1}},
	}); err == nil {
		t.Fatal("negative cloud rate must be rejected")
	}
}

func TestEstimateAvoidedUSDUsesCatalogOrMidTierFallback(t *testing.T) {
	tracker := mustTracker(t, 100)
	// claude-sonnet-4 is $3 / $15 per million tokens. gpt-4o is $2.50 / $10.
	if got := tracker.EstimateAvoidedUSD(ProviderAnthropic, "claude-sonnet-4", 1_000_000, 1_000_000); math.Abs(got-18) > testEpsilon {
		t.Fatalf("matched sonnet = %v, want 18", got)
	}
	if got := tracker.EstimateAvoidedUSD(ProviderOpenAI, "gpt-4o", 1_000_000, 1_000_000); math.Abs(got-12.5) > testEpsilon {
		t.Fatalf("matched gpt-4o = %v, want 12.5", got)
	}

	// Unknown models use the mid-tier savings rate, not $0 and not the
	// higher charging ceiling ($15/$75 anthropic, $30/$180 openai).
	if got := tracker.EstimateAvoidedUSD(ProviderAnthropic, "brand-new-model", 1_000_000, 1_000_000); math.Abs(got-18) > testEpsilon {
		t.Fatalf("anthropic savings fallback = %v, want sonnet 18", got)
	}
	if got := tracker.EstimateInputUSD(ProviderAnthropic, "brand-new-model", 1_000_000); math.Abs(got-15) > testEpsilon {
		t.Fatalf("charging fallback changed: %v, want 15", got)
	}
	if got := tracker.EstimateAvoidedUSD(ProviderOpenAI, "brand-new-model", 1_000_000, 1_000_000); math.Abs(got-12.5) > testEpsilon {
		t.Fatalf("openai savings fallback = %v, want gpt-4o 12.5", got)
	}
	if tracker.EstimateAvoidedUSD(ProviderAnthropic, "claude-sonnet-4", 0, 0) != 0 {
		t.Fatal("zero tokens priced above zero")
	}

	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"custom-sonnet": {Input: 4, Output: 20}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if got := tracker.EstimateAvoidedUSD(ProviderAnthropic, "custom-sonnet", 1_000_000, 1_000_000); math.Abs(got-24) > testEpsilon {
		t.Fatalf("catalog rate = %v, want 24", got)
	}
	if got := tracker.EstimateAvoidedUSD(ProviderAnthropic, "still-unknown", 1_000_000, 0); math.Abs(got-3) > testEpsilon {
		t.Fatalf("catalog miss = %v, want sonnet input 3", got)
	}
}
