package budget

import (
	"encoding/json"
	"math"
	"testing"
)

// Claude Code hardcodes an Anthropic model name in its payload. When that
// request is routed to DeepSeek, the upstream response names the model that was
// actually served and DeepSeek's published card must price it.
func TestStreamParserPricesUpstreamModelWithRoutePricing(t *testing.T) {
	tracker := mustTracker(t, 100)

	parser := NewStreamParserForPricing(ProviderOpenAI, ProviderDeepSeek, tracker, "claude-sonnet-4-6")
	stream := "data: {\"model\":\"deepseek-chat\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" +
		// The usage chunk omits model; the parser must retain the served ID.
		"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":2000000,\"completion_tokens\":1000000," +
		"\"prompt_cache_hit_tokens\":1000000}}\n\n"
	if parser.Feed([]byte(stream)) {
		t.Fatal("budget tripped unexpectedly")
	}

	// 1M cache-miss input at $0.28, 1M cache-hit input at $0.028, 1M output at
	// $0.42. An Anthropic alias must never add Claude rates.
	want := 0.28 + 0.028 + 0.42
	if got := tracker.SpentUSD(); math.Abs(got-want) > testEpsilon {
		t.Fatalf("spent = %.12f, want %.12f (DeepSeek card)", got, want)
	}
	if parser.Model() != "deepseek-chat" {
		t.Fatalf("parser model = %q, want the upstream served model", parser.Model())
	}
	snapshot := tracker.Snapshot()
	if snapshot.LastModel != "deepseek-chat" {
		t.Fatalf("last model = %q, want deepseek-chat", snapshot.LastModel)
	}
	if snapshot.LastProvider != ProviderOpenAI {
		t.Fatalf("last provider = %q, want %q (wire provider)", snapshot.LastProvider, ProviderOpenAI)
	}
}

// A custom ANTHROPIC_BASE_URL pointed at DeepSeek returns Anthropic-shaped
// usage. The wire parser stays Anthropic while DeepSeek rates do the billing.
func TestAnthropicShapeOnDeepSeekBaseURLBillsDeepSeekRates(t *testing.T) {
	tracker := mustTracker(t, 100)
	parser := NewStreamParserForPricing(ProviderAnthropic, ProviderDeepSeek, tracker, "claude-sonnet-4-6")

	start := "data: {\"type\":\"message_start\",\"message\":{\"model\":\"deepseek-chat\",\"usage\":" +
		"{\"input_tokens\":1000000,\"cache_read_input_tokens\":1000000,\"output_tokens\":0}}}\n\n"
	delta := "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":1000000," +
		"\"cache_read_input_tokens\":1000000}}\n\n"
	if parser.Feed([]byte(start + delta)) {
		t.Fatal("budget tripped unexpectedly")
	}

	want := (1_000_000*0.28 + 1_000_000*0.028 + 1_000_000*0.42) / 1e6
	if got := tracker.SpentUSD(); math.Abs(got-want) > testEpsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
}

// OpenAI and DeepSeek report cached prompt tokens as a subset of prompt_tokens.
// They must be split out once: uncached input at the input rate, cached input at
// the cache-read rate.
func TestNormalizeOpenAIUsageSplitsCachedTokensOnce(t *testing.T) {
	tests := []struct {
		name     string
		payload  string
		provider Provider
		want     Usage
	}{
		{
			name:     "openai prompt_tokens_details",
			provider: ProviderOpenAI,
			payload:  `{"prompt_tokens":1000,"completion_tokens":100,"prompt_tokens_details":{"cached_tokens":400}}`,
			want:     Usage{Input: 600, CacheRead: 400, Output: 100},
		},
		{
			name:     "deepseek prompt_cache_hit_tokens",
			provider: ProviderDeepSeek,
			payload:  `{"prompt_tokens":2000000,"completion_tokens":1000,"prompt_cache_hit_tokens":1000000,"prompt_cache_miss_tokens":1000000}`,
			want:     Usage{Input: 1000000, CacheRead: 1000000, Output: 1000},
		},
		{
			name:     "reasoning tokens included in completion",
			provider: ProviderDeepSeek,
			payload:  `{"prompt_tokens":1000,"completion_tokens":100,"completion_tokens_details":{"reasoning_tokens":80}}`,
			want:     Usage{Input: 1000, Output: 100},
		},
		{
			name:     "reasoning tokens reported outside completion",
			provider: ProviderOpenAI,
			payload:  `{"input_tokens":10,"output_tokens":0,"completion_tokens_details":{"reasoning_tokens":25}}`,
			want:     Usage{Input: 10, Reasoning: 25},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var fields usageFields
			if err := json.Unmarshal([]byte(test.payload), &fields); err != nil {
				t.Fatal(err)
			}
			got, ok := normalizeUsage(test.provider, &fields)
			if !ok {
				t.Fatal("usage was dropped")
			}
			if got != test.want {
				t.Fatalf("usage = %+v, want %+v", got, test.want)
			}
		})
	}
}

// A $0.005 budget must survive turn one when the route is DeepSeek: pre-flight
// reserves actual input plus a small output buffer, not the max_tokens ceiling
// and not Claude rates for a hardcoded alias.
func TestPreflightLowBudgetUsesRouteRates(t *testing.T) {
	const limit = 0.005
	const inputTokens = 2000

	tracker := mustTracker(t, limit)
	deepseekCost := tracker.EstimatePreflightUSD(ProviderDeepSeek, "claude-sonnet-4-6", inputTokens)
	if deepseekCost <= 0 || deepseekCost >= limit {
		t.Fatalf("deepseek preflight estimate = %v, want a positive cost below the budget", deepseekCost)
	}
	// The same alias priced as Anthropic (the old behavior) exceeds the budget,
	// which is exactly the false trip this fix removes.
	if anthropicCost := tracker.EstimatePreflightUSD(ProviderAnthropic, "claude-sonnet-4-6", inputTokens); anthropicCost <= limit {
		t.Fatalf("anthropic preflight estimate = %v, want it to exceed %v", anthropicCost, limit)
	}

	reserved, allowed := tracker.PreflightPrice(ProviderDeepSeek, "claude-sonnet-4-6", inputTokens)
	if !allowed {
		t.Fatal("pre-flight rejected a healthy low budget on turn one")
	}
	if math.Abs(reserved-deepseekCost) > testEpsilon {
		t.Fatalf("reservation = %v, want %v", reserved, deepseekCost)
	}
	if tracker.Tripped() {
		t.Fatal("pre-flight tripped the breaker")
	}
	tracker.ReleasePreflight(reserved)
	if status := tracker.BudgetStatus(); status.ReservedUSD != 0 {
		t.Fatalf("reservation survived release: %+v", status)
	}
}

// Cached tokens are never billed twice: the JSON path prices the uncached
// remainder at the input rate and the cached subset at the cache-read rate.
func TestDeepSeekCachedUsageIsBilledAtPublishedRates(t *testing.T) {
	tracker := mustTracker(t, 100)
	body := []byte(`{"model":"deepseek-chat","usage":{"prompt_tokens":2000000,"completion_tokens":1000000,` +
		`"prompt_cache_hit_tokens":1000000,"prompt_cache_miss_tokens":1000000}}`)
	if tracker.ChargeJSONResponseWithPricing(ProviderOpenAI, ProviderDeepSeek, "claude-sonnet-4-6", body) {
		t.Fatal("budget tripped unexpectedly")
	}
	want := 0.28 + 0.028 + 0.42
	if got := tracker.SpentUSD(); math.Abs(got-want) > testEpsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
}

func TestProviderForHostRecognizesVendorHosts(t *testing.T) {
	tests := []struct {
		host string
		want Provider
		ok   bool
	}{
		{"api.deepseek.com", ProviderDeepSeek, true},
		{"api.deepseek.com:443", ProviderDeepSeek, true},
		{"api.anthropic.com", ProviderAnthropic, true},
		{"openrouter.ai", ProviderOpenRouter, true},
		{"api.openai.com", ProviderOpenAI, true},
		{"generativelanguage.googleapis.com", ProviderGemini, true},
		{"api.x.ai", ProviderGrok, true},
		{"dashscope.aliyuncs.com", ProviderQwen, true},
		{"api.minimax.io", ProviderMiniMax, true},
		{"127.0.0.1:8787", "", false},
		{"localhost:8787", "", false},
		{"my-litellm.internal", "", false},
		{"", "", false},
	}
	for _, test := range tests {
		got, ok := ProviderForHost(test.host)
		if ok != test.ok || got != test.want {
			t.Fatalf("ProviderForHost(%q) = %q/%t, want %q/%t", test.host, got, ok, test.want, test.ok)
		}
	}
}

// A locally served model from another vendor is priced at its own exact rate,
// but an unknown model keeps the route's conservative floor.
func TestServedModelCrossesVendorOnlyWithAnExactRate(t *testing.T) {
	price, exact := PriceForServed(ProviderAnthropic, "deepseek-chat")
	if !exact || price.Input != 0.28 || price.Output != 0.42 || price.CacheRead != 0.028 {
		t.Fatalf("served deepseek price = %+v exact=%t", price, exact)
	}
	fallback, exact := PriceForServed(ProviderAnthropic, "claude-from-the-future")
	if exact {
		t.Fatalf("unknown served model resolved exactly: %+v", fallback)
	}
	if fallback.Input != 15 || fallback.Output != 75 {
		t.Fatalf("unknown served model fallback = %+v, want the Anthropic floor", fallback)
	}
}

// A max_tokens ceiling is never reserved: the pre-flight cost depends only on
// input tokens plus the fixed output buffer.
func TestPreflightIgnoresDeclaredMaxTokens(t *testing.T) {
	tracker := mustTracker(t, 100)
	price, _ := PriceFor(ProviderDeepSeek, "deepseek-chat")
	want := (float64(1024)*price.Input + float64(preflightOutputBufferTokens)*price.Output) / 1e6
	if got := tracker.EstimatePreflightUSD(ProviderDeepSeek, "deepseek-chat", 1024); math.Abs(got-want) > testEpsilon {
		t.Fatalf("preflight estimate = %v, want %v", got, want)
	}
	// A tiny budget that fits the input but not the output buffer still admits
	// the request, and the reservation shrinks to the real input cost.
	tiny := mustTracker(t, (float64(1024)*price.Input)/1e6+1e-9)
	reserved, allowed := tiny.PreflightPrice(ProviderDeepSeek, "deepseek-chat", 1024)
	if !allowed {
		t.Fatal("output buffer alone rejected a healthy request")
	}
	inputCost := tiny.EstimateInputUSD(ProviderDeepSeek, "deepseek-chat", 1024)
	if math.Abs(reserved-inputCost) > testEpsilon {
		t.Fatalf("reservation = %v, want the input-only cost %v", reserved, inputCost)
	}
}

