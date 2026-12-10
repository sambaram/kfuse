package budget

import (
	"bytes"
	"math"
	"strings"
	"testing"
)

// An explicit fallback rate replaces the built-in conservative floor for a
// model no pricing source knows, and never bills $0.
func TestFallbackPricingOverridePricesUnknownModel(t *testing.T) {
	tracker := mustTracker(t, 100)
	warn := &bytes.Buffer{}
	tracker.SetWarn(warn)
	if err := tracker.SetFallbackPricing(ModelPrice{Input: 1.5, Output: 4.5}); err != nil {
		t.Fatal(err)
	}

	tracker.Charge(ProviderOpenAI, "some-local-model", Usage{Input: 1_000_000, Output: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-6) > testEpsilon {
		t.Fatalf("spend = %v, want 6", got)
	}
	if count := strings.Count(warn.String(), "some-local-model"); count != 1 {
		t.Fatalf("warning count = %d, want 1:\n%s", count, warn.String())
	}
	if !strings.Contains(warn.String(), "input $1.5") || !strings.Contains(warn.String(), "output $4.5") {
		t.Fatalf("warning must state the applied rates: %q", warn.String())
	}
}

// Exact model rates always win over a configured fallback.
func TestFallbackPricingOverrideKeepsExactRates(t *testing.T) {
	tracker := mustTracker(t, 100)
	if err := tracker.SetFallbackPricing(ModelPrice{Input: 10, Output: 10}); err != nil {
		t.Fatal(err)
	}
	tracker.Charge(ProviderOpenAI, "deepseek-chat", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-0.28) > testEpsilon {
		t.Fatalf("deepseek-chat spend = %v, want 0.28", got)
	}
}

func TestSetFallbackPricingValidation(t *testing.T) {
	tracker := mustTracker(t, 10)
	if err := tracker.SetFallbackPricing(ModelPrice{}); err != nil {
		t.Fatalf("zero rate must clear the override: %v", err)
	}
	if err := tracker.SetFallbackPricing(ModelPrice{Input: 1}); err == nil {
		t.Fatal("a one-sided fallback must be rejected")
	}
	if err := tracker.SetFallbackPricing(ModelPrice{Input: -1, Output: 1}); err == nil {
		t.Fatal("a negative fallback must be rejected")
	}
	if err := tracker.SetFallbackPricing(ModelPrice{Input: math.Inf(1), Output: 1}); err == nil {
		t.Fatal("a non-finite fallback must be rejected")
	}
}

// Clearing an override restores the built-in conservative floor, so an unknown
// model is still charged.
func TestClearedFallbackPricingKeepsConservativeFloor(t *testing.T) {
	tracker := mustTracker(t, 100)
	if err := tracker.SetFallbackPricing(ModelPrice{Input: 1, Output: 3}); err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetFallbackPricing(ModelPrice{}); err != nil {
		t.Fatal(err)
	}
	tracker.Charge(ProviderOpenAI, "brand-new-model", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); got <= 0 {
		t.Fatalf("unknown model billed %v, want a conservative fallback", got)
	}
}

// DeepSeek reports prompt cache hits directly. A hit is charged at the cache
// read rate and must not be charged twice at the input rate.
func TestDeepSeekPromptCacheHitIsPricedOnce(t *testing.T) {
	tracker := mustTracker(t, 100)
	body := []byte(`{"model":"deepseek-chat","usage":{"prompt_tokens":2000000,"completion_tokens":0,"prompt_cache_hit_tokens":1000000,"prompt_cache_miss_tokens":1000000}}`)
	if tripped := tracker.ChargeJSONResponseWithModel(ProviderOpenAI, "", body); tripped {
		t.Fatal("unexpected budget trip")
	}
	// 1M cache-miss input at $0.28 plus 1M cache-hit input at $0.028.
	want := 0.28 + 0.028
	if got := tracker.SpentUSD(); math.Abs(got-want) > testEpsilon {
		t.Fatalf("spend = %v, want %v", got, want)
	}
}

func TestDeepSeekReasonerIsPricedExactly(t *testing.T) {
	price, exact := PriceFor(ProviderOpenAI, "deepseek-reasoner")
	if !exact {
		t.Fatal("deepseek-reasoner must be in the embedded price table")
	}
	if price.CacheRead <= 0 {
		t.Fatalf("deepseek-reasoner cache-read rate = %v, want a positive prompt cache rate", price.CacheRead)
	}
}
