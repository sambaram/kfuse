package budget

import (
	"math"
	"testing"
)

func TestNormalizeModelCoversProviderFormats(t *testing.T) {
	tests := []struct {
		provider Provider
		model    string
		want     string
	}{
		{ProviderOpenRouter, "anthropic/claude-sonnet-4.5:thinking", "claude-sonnet-4-5"},
		{ProviderOpenRouter, "openai/gpt-6.3-astra:free", "gpt-6.3-astra"},
		{ProviderOpenRouter, "deepseek/deepseek-chat", "deepseek-chat"},
		{ProviderOpenRouter, "qwen/qwen4-35b-a3b:tee", "qwen4-35b-a3b"},
		{ProviderOpenRouter, "minimax/minimax-m2.7", "minimax-m2.7"},
		{ProviderOpenRouter, "x-ai/grok-4.20", "grok-4.20"},
		{ProviderCustom, "meta-llama/llama-3.3-70b-instruct", "llama-3.3-70b-instruct"},
		{ProviderOpenAI, "openai/gpt-4o-2024-08-06", "gpt-4o"},
		{ProviderAnthropic, "us.anthropic.claude-3-5-sonnet-20241022-v2:0", "claude-3-5-sonnet"},
		{ProviderAnthropic, "eu.anthropic.claude-sonnet-4-5-20250929-v1:0", "claude-sonnet-4-5"},
		{ProviderAnthropic, "publishers/anthropic/models/claude-3-5-sonnet@20240620", "claude-3-5-sonnet"},
		{ProviderGemini, "publishers/google/models/gemini-2.5-pro", "gemini-2.5-pro"},
		{ProviderOpenAI, "gpt-5.4-2026-11-09", "gpt-5.4"},
	}
	for _, test := range tests {
		if got := normalizeModel(test.provider, test.model); got != test.want {
			t.Fatalf("normalizeModel(%q, %q) = %q, want %q", test.provider, test.model, got, test.want)
		}
	}
}

func TestFamilyPricingCoversBrandNewVersions(t *testing.T) {
	tracker := mustTracker(t, 1000)
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {
			"claude-fable-5-2": {Input: 8, Output: 40, CacheRead: 0.20, CacheWrite: 10},
			"claude-fable-5-1": {Input: 10, Output: 50, CacheRead: 0.25, CacheWrite: 12.5},
		},
		ProviderOpenAI: {
			"gpt-6-astra": {Input: 10, Output: 50, CacheRead: 1, CacheWrite: 12.5},
			"gpt-6-sol":   {Input: 2, Output: 10, CacheRead: 0.2, CacheWrite: 2.5},
		},
	}, nil); err != nil {
		t.Fatal(err)
	}

	// claude-fable-5.3 -> longest family prefix claude-fable-5. The most
	// conservative family member is claude-fable-5-1 (10/50).
	price, known := tracker.matchedPrice(ProviderAnthropic, "claude-fable-5.3")
	if !known || price.Input != 10 || price.Output != 50 || price.CacheRead != 0.25 {
		t.Fatalf("claude family price = %+v known=%v", price, known)
	}
	// gpt-6.4 -> gpt-6 family; the most conservative member is gpt-6-astra
	// (10/50) instead of the cheaper gpt-6-sol.
	price, known = tracker.matchedPrice(ProviderOpenAI, "gpt-6.4")
	if !known || price.Input != 10 || price.Output != 50 || price.CacheRead != 1 {
		t.Fatalf("gpt family price = %+v known=%v", price, known)
	}
	// Brand-new version through an OpenRouter vendor prefix.
	price, known = tracker.matchedPrice(ProviderOpenRouter, "openai/gpt-6.4")
	if !known || price.Input != 10 || price.Output != 50 {
		t.Fatalf("openrouter family price = %+v known=%v", price, known)
	}
}

func TestFamilyCacheRatesPriceHitsAndWrites(t *testing.T) {
	tracker := mustTracker(t, 1000)
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderOpenAI: {
			"gpt-6-astra": {Input: 10, Output: 50, CacheRead: 1, CacheWrite: 12.5},
		},
	}, nil); err != nil {
		t.Fatal(err)
	}
	tracker.Charge(ProviderOpenAI, "gpt-6.4", Usage{CacheRead: 1_000_000, CacheWrite: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-13.5) > testEpsilon {
		t.Fatalf("family cache spend = %v, want 13.5", got)
	}
}

func TestZeroPricedModelNeverBillsZero(t *testing.T) {
	tracker := mustTracker(t, 1000)
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderOpenAI: {
			"gpt-6-free": {Input: 0, Output: 0},
			"gpt-6-sol":  {Input: 2, Output: 10},
		},
	}, nil); err != nil {
		t.Fatal(err)
	}
	// The exact free entry is skipped; the gpt-6 family rate applies instead.
	tracker.Charge(ProviderOpenAI, "gpt-6-free", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-2) > testEpsilon {
		t.Fatalf("free entry spend = %v, want family rate 2", got)
	}

	unknown := mustTracker(t, 1000)
	if err := unknown.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderOpenAI: {"priced-model": {Input: 5, Output: 10}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	unknown.Charge(ProviderOpenAI, "unrelated-model", Usage{Input: 1_000_000})
	if got := unknown.SpentUSD(); got <= 0 {
		t.Fatalf("unknown model billed %v, want a positive fallback", got)
	}
}

func TestMultiVendorAliasFindsQwenAndMiniMaxRates(t *testing.T) {
	tracker := mustTracker(t, 1000)
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderQwen:    {"qwen4-35b-a3b": {Input: 2, Output: 6}},
		ProviderMiniMax: {"minimax-m2.7": {Input: 0.6, Output: 1.8}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	// Local vLLM/Ollama-style aliases use ProviderOpenAI; exact vendor IDs
	// still resolve through the multi-vendor catalog search.
	tracker.Charge(ProviderOpenAI, "qwen/qwen4-35b-a3b:tee", Usage{Input: 1_000_000})
	tracker.Charge(ProviderOpenAI, "minimax/minimax-m2.7", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-2.6) > testEpsilon {
		t.Fatalf("multi-vendor spend = %v, want 2.6", got)
	}

	// A brand-new Qwen version inherits the qwen4-35b family.
	tracker.Charge(ProviderOpenAI, "qwen4-35b-a3b-next", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-4.6) > testEpsilon {
		t.Fatalf("qwen family spend = %v, want 4.6", got)
	}
}

func TestBrandFamilyCoversFutureVendorVersions(t *testing.T) {
	tracker := mustTracker(t, 1000)
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderOpenAI: {
			"deepseek-chat":     {Input: 0.28, Output: 0.42},
			"deepseek-reasoner": {Input: 0.28, Output: 0.42},
		},
		ProviderQwen:    {"qwen4-35b-a3b": {Input: 2, Output: 6}},
		ProviderMiniMax: {"minimax-m2.7": {Input: 0.6, Output: 1.8}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	price, known := tracker.matchedPrice(ProviderOpenAI, "deepseek-v5-pro")
	if !known || price.Input != 0.28 || price.Output != 0.42 {
		t.Fatalf("deepseek brand price = %+v known=%v", price, known)
	}
	price, known = tracker.matchedPrice(ProviderOpenAI, "qwen5-max")
	if !known || price.Input != 2 || price.Output != 6 {
		t.Fatalf("qwen brand price = %+v known=%v", price, known)
	}
	price, known = tracker.matchedPrice(ProviderOpenAI, "minimax-m5")
	if !known || price.Input != 0.6 || price.Output != 1.8 {
		t.Fatalf("minimax brand price = %+v known=%v", price, known)
	}
}

func TestReportedUsageCostBeatsFamilyAndFallback(t *testing.T) {
	tracker := mustTracker(t, 1000)
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderOpenAI: {"gpt-6-astra": {Input: 10, Output: 50}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"openai/gpt-6.4","usage":{"prompt_tokens":1000,"completion_tokens":100,"cost":0.1234}}`)
	tracker.ChargeJSONResponse(ProviderOpenRouter, body)
	if got := tracker.SpentUSD(); math.Abs(got-0.1234) > testEpsilon {
		t.Fatalf("reported cost spend = %v, want 0.1234", got)
	}
}
