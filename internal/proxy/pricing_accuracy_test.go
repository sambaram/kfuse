package proxy

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/scanner"
)

// Claude Code hardcodes claude-sonnet-4-6 in its payload even when the request
// is routed to /deepseek. The upstream names the served model, so the charge
// must come from DeepSeek's card ($0.28 input, $0.42 output, $0.028 cache hit)
// and never from Claude's.
func TestClaudeAliasOnDeepSeekRouteBillsServedModel(t *testing.T) {
	const responseBody = `{"id":"1","model":"deepseek-chat","usage":{"prompt_tokens":2000000,` +
		`"completion_tokens":1000000,"prompt_cache_hit_tokens":1000000}}`
	forwarded := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		forwarded <- string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	requestBody := `{"model":"claude-sonnet-4-6","max_tokens":32000,"messages":[{"role":"user","content":"hi"}]}`
	req, err := http.NewRequest(http.MethodPost, f.front.URL+"/deepseek/v1/chat/completions",
		strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
	}
	_, _ = io.Copy(io.Discard, resp.Body)

	// The client payload is forwarded untouched; only billing is re-resolved.
	if got := <-forwarded; !strings.Contains(got, `"model":"claude-sonnet-4-6"`) {
		t.Fatalf("forwarded model changed: %s", got)
	}

	// 1M cache-miss input $0.28 + 1M cache-hit input $0.028 + 1M output $0.42.
	want := 0.28 + 0.028 + 0.42
	if spend := f.tracker.SpentUSD(); math.Abs(spend-want) > 1e-9 {
		t.Fatalf("spend = %v, want %v (DeepSeek card)", spend, want)
	}
	snapshot := f.tracker.Snapshot()
	if snapshot.LastModel != "deepseek-chat" {
		t.Fatalf("last model = %q, want the served model", snapshot.LastModel)
	}
	if snapshot.LastProvider != budget.ProviderOpenAI {
		t.Fatalf("last provider = %q, want openai", snapshot.LastProvider)
	}
	if warnings := f.warnings.String(); strings.Contains(warnings, "Unknown model") {
		t.Fatalf("served deepseek-chat must be priced exactly: %s", warnings)
	}
}

// A gateway that echoes the client's Anthropic alias back in the response must
// still be billed from the route's vendor card, never at Claude rates.
func TestDeepSeekRouteEchoedAliasStaysOnDeepSeekRates(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"1","model":"claude-sonnet-4-6","usage":`+
			`{"prompt_tokens":1000000,"completion_tokens":0}}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	resp, err := f.client().Post(f.front.URL+"/deepseek/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if spend := f.tracker.SpentUSD(); math.Abs(spend-0.28) > 1e-9 {
		t.Fatalf("spend = %v, want 0.28 (DeepSeek input), not Claude rates", spend)
	}
}

// A $0.005 budget with a large max_tokens ceiling must not trip pre-flight on
// turn one when the route is DeepSeek: only actual input plus a 256-token
// buffer is reserved, priced from DeepSeek's card rather than Claude's.
func TestLowBudgetDoesNotFalseTripOnDeepSeekFirstTurn(t *testing.T) {
	tracker, err := budget.NewTracker(0.005)
	if err != nil {
		t.Fatal(err)
	}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"1","model":"deepseek-chat","usage":`+
			`{"prompt_tokens":100,"completion_tokens":10}}`)
	})
	f := newTrackerFixture(t, scanner.ModeRedact, tracker, upstream, nil, nil)

	// ~1770 estimated input tokens: $0.006 at Claude input rates (a false trip)
	// versus $0.0005 at DeepSeek's, and a declared 64k output ceiling is never
	// reserved.
	padding := strings.Repeat("a", 7000)
	requestBody := fmt.Sprintf(`{"model":"claude-sonnet-4-6","max_tokens":64000,`+
		`"messages":[{"role":"user","content":%q}]}`, padding)
	resp, err := f.client().Post(f.front.URL+"/deepseek/v1/chat/completions", "application/json",
		strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200 (no false pre-flight trip); body=%s", resp.StatusCode, body)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	if tracker.Tripped() {
		t.Fatal("pre-flight tripped a healthy $0.005 budget")
	}
	if spend := tracker.SpentUSD(); spend <= 0 || spend >= 0.005 {
		t.Fatalf("spend = %v, want a positive amount below the budget", spend)
	}
}

// Route pricing follows the configured upstream host, so a custom
// ANTHROPIC_BASE_URL pointed at api.deepseek.com bills DeepSeek rates. The
// built-in /deepseek route keeps OpenAI wire semantics with DeepSeek pricing,
// and configured aliases inherit the vendor of their target host.
func TestRoutePricingFollowsConfiguredVendorHost(t *testing.T) {
	router, err := NewRouterWithConfig(RouterConfig{AnthropicTarget: "https://api.deepseek.com/anthropic"})
	if err != nil {
		t.Fatal(err)
	}
	anthropicRoute, _, err := router.Match("/anthropic/v1/messages")
	if err != nil {
		t.Fatal(err)
	}
	if anthropicRoute.Provider != budget.ProviderAnthropic {
		t.Fatalf("anthropic wire provider = %q", anthropicRoute.Provider)
	}
	if got := anthropicRoute.PriceProvider(); got != budget.ProviderDeepSeek {
		t.Fatalf("anthropic route pricing = %q, want deepseek", got)
	}

	deepSeekRoute, _, err := router.Match("/deepseek/v1/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	if deepSeekRoute.Provider != budget.ProviderOpenAI {
		t.Fatalf("deepseek wire provider = %q, want openai", deepSeekRoute.Provider)
	}
	if got := deepSeekRoute.PriceProvider(); got != budget.ProviderDeepSeek {
		t.Fatalf("deepseek route pricing = %q, want deepseek", got)
	}

	aliased, err := NewRouterWithConfig(RouterConfig{
		CustomUpstreams: map[string]string{"deep-gateway": "https://api.deepseek.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	customRoute, _, err := aliased.Match("/custom/deep-gateway/v1/messages")
	if err != nil {
		t.Fatal(err)
	}
	if customRoute.Provider != budget.ProviderCustom {
		t.Fatalf("custom wire provider = %q", customRoute.Provider)
	}
	if got := customRoute.PriceProvider(); got != budget.ProviderDeepSeek {
		t.Fatalf("custom route pricing = %q, want deepseek", got)
	}
}

// Streaming DeepSeek responses name the model in the first chunk only; the
// parser must remember it for the final usage chunk.
func TestDeepSeekStreamingUsesFirstChunkModel(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for _, chunk := range []string{
			`data: {"id":"1","model":"deepseek-chat","choices":[{"delta":{"content":"hi"}}]}` + "\n\n",
			`data: {"id":"1","choices":[],"usage":{"prompt_tokens":1000000,"completion_tokens":1000000}}` + "\n\n",
			"data: [DONE]\n\n",
		} {
			_, _ = io.WriteString(w, chunk)
		}
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	resp, err := f.client().Post(f.front.URL+"/deepseek/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"claude-sonnet-4-6","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if spend := f.tracker.SpentUSD(); math.Abs(spend-0.70) > 1e-9 {
		t.Fatalf("spend = %v, want 0.70 (DeepSeek input+output)", spend)
	}
	if model := f.tracker.Snapshot().LastModel; model != "deepseek-chat" {
		t.Fatalf("last model = %q, want deepseek-chat", model)
	}
}

