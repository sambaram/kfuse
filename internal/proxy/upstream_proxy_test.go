package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/guard"
	"github.com/sambaram/kfuse/internal/scanner"
)

// upstreamHost returns the host:port a dynamic /upstream path uses to reach the
// fixture's local upstream.
func upstreamHost(t *testing.T, f *fixture) string {
	t.Helper()
	return strings.TrimPrefix(f.upstream.URL, "http://")
}

func TestDynamicUpstreamForwardsPathQueryAndAuth(t *testing.T) {
	type observed struct {
		path, query, auth, host string
	}
	seen := make(chan observed, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- observed{
			path:  r.URL.Path,
			query: r.URL.RawQuery,
			auth:  r.Header.Get("Authorization"),
			host:  r.Host,
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cmpl-1","model":"gpt-4o-mini","usage":{"prompt_tokens":1000000,"completion_tokens":0}}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	host := upstreamHost(t, f)

	payload := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}],"stream":false}`
	req, err := http.NewRequest(http.MethodPost,
		f.front.URL+"/upstream/"+host+"/v1/chat/completions?trace=abc", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer compatible-token")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d body = %s", resp.StatusCode, body)
	}

	got := <-seen
	if got.path != "/v1/chat/completions" {
		t.Fatalf("upstream path = %q", got.path)
	}
	if got.query != "trace=abc" {
		t.Fatalf("upstream query = %q, want trace=abc", got.query)
	}
	if got.auth != "Bearer compatible-token" {
		t.Fatalf("upstream Authorization = %q", got.auth)
	}
	if got.host != host {
		t.Fatalf("upstream Host = %q, want %q", got.host, host)
	}
	// gpt-4o-mini input is $0.15 per 1M tokens.
	if spend := f.tracker.SpentUSD(); math.Abs(spend-0.15) > 1e-9 {
		t.Fatalf("spend = %v, want 0.15", spend)
	}
}

func TestDynamicUpstreamNeverReceivesEnvironmentAPIKey(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "env-openai-key")
	var mu sync.Mutex
	var auths []string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	host := upstreamHost(t, f)
	payload := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`

	req, err := http.NewRequest(http.MethodPost,
		f.front.URL+"/upstream/"+host+"/v1/chat/completions", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dynamic status = %d", resp.StatusCode)
	}

	resp, err = f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("built-in status = %d", resp.StatusCode)
	}

	mu.Lock()
	got := append([]string(nil), auths...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("upstream authorizations = %v", got)
	}
	if got[0] != "" {
		t.Fatalf("dynamic upstream received environment credential %q", got[0])
	}
	if got[1] != "Bearer env-openai-key" {
		t.Fatalf("built-in upstream authorization = %q", got[1])
	}
}

func TestDynamicUpstreamBlocksMetadataEndpoint(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("blocked target reached upstream: %s", r.URL.Path)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Get(f.front.URL + "/upstream/169.254.169.254/latest/meta-data")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	var payload errorPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Error.Type != "kfuse_upstream_blocked" {
		t.Fatalf("error type = %q", payload.Error.Type)
	}
	if !strings.Contains(payload.Error.Message, "not permitted") {
		t.Fatalf("error message = %q", payload.Error.Message)
	}
	if spend := f.tracker.SpentUSD(); spend != 0 {
		t.Fatalf("blocked target billed %v", spend)
	}
}

func TestDynamicUpstreamRejectsMalformedHost(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("malformed target reached upstream: %s", r.URL.Path)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Get(f.front.URL + "/upstream/localhost:abc/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	var payload errorPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Error.Type != "kfuse_upstream_invalid" {
		t.Fatalf("error type = %q", payload.Error.Type)
	}
}

func TestDynamicUpstreamStreamsAndChargesUsage(t *testing.T) {
	bodies := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies <- string(body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		for _, chunk := range []string{
			`data: {"id":"1","model":"gpt-4o-mini","choices":[{"delta":{"content":"hi"}}]}` + "\n\n",
			`data: {"id":"1","model":"gpt-4o-mini","choices":[],"usage":{"prompt_tokens":1000000,"completion_tokens":0}}` + "\n\n",
			"data: [DONE]\n\n",
		} {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	host := upstreamHost(t, f)

	payload := `{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hello"}]}`
	req, err := http.NewRequest(http.MethodPost,
		f.front.URL+"/upstream/"+host+"/v1/chat/completions", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d body = %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), `"content":"hi"`) {
		t.Fatalf("streamed text delta was not forwarded: %s", body)
	}
	forwarded := <-bodies
	if !strings.Contains(forwarded, `"include_usage":true`) {
		t.Fatalf("stream_options not injected for the dynamic route: %s", forwarded)
	}
	if spend := f.tracker.SpentUSD(); math.Abs(spend-0.15) > 1e-9 {
		t.Fatalf("spend = %v, want 0.15", spend)
	}
}

func TestDynamicUpstreamRedactsSecrets(t *testing.T) {
	seen := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	host := upstreamHost(t, f)

	secret := "sk-ant-api03-AbCdEf0123456789"
	payload := fmt.Sprintf(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"key=%s"}]}`, secret)
	req, err := http.NewRequest(http.MethodPost,
		f.front.URL+"/upstream/"+host+"/v1/chat/completions", strings.NewReader(payload))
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
		t.Fatalf("status = %d body = %s", resp.StatusCode, body)
	}
	forwarded := <-seen
	if strings.Contains(forwarded, secret) {
		t.Fatalf("credential was forwarded to the dynamic upstream")
	}
	if !strings.Contains(forwarded, scanner.RedactionMarker) {
		t.Fatalf("redaction marker missing: %s", forwarded)
	}
	if stats := f.proxy.Stats(); stats.SecretsCaught != 1 || stats.RedactedRequests != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestConfiguredAliasRouteUsesOpenAIPipeline(t *testing.T) {
	seen := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"1","model":"gpt-4o-mini","usage":{"prompt_tokens":1000000,"completion_tokens":0}}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	req, err := http.NewRequest(http.MethodPost, f.front.URL+"/my-vllm/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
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
		t.Fatalf("status = %d body = %s", resp.StatusCode, body)
	}
	if path := <-seen; path != "/v1/chat/completions" {
		t.Fatalf("alias upstream path = %q", path)
	}
	if spend := f.tracker.SpentUSD(); math.Abs(spend-0.15) > 1e-9 {
		t.Fatalf("spend = %v, want 0.15", spend)
	}
}

func TestDeepSeekRouteChargesDeepSeekPricing(t *testing.T) {
	seen := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		// One million prompt tokens plus one million completion tokens.
		_, _ = io.WriteString(w, `{"id":"1","model":"deepseek-chat","usage":{"prompt_tokens":1000000,"completion_tokens":1000000}}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	req, err := http.NewRequest(http.MethodPost, f.front.URL+"/deepseek/v1/chat/completions",
		strings.NewReader(`{"model":"deepseek-chat","messages":[{"role":"user","content":"hi"}]}`))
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
		t.Fatalf("status = %d body = %s", resp.StatusCode, body)
	}
	if path := <-seen; path != "/v1/chat/completions" {
		t.Fatalf("deepseek upstream path = %q", path)
	}
	// deepseek-chat is $0.28 input and $0.42 output per 1M tokens.
	if spend := f.tracker.SpentUSD(); math.Abs(spend-0.70) > 1e-9 {
		t.Fatalf("spend = %v, want 0.70", spend)
	}
	if warnings := f.warnings.String(); strings.Contains(warnings, "Unknown model") {
		t.Fatalf("deepseek-chat must be priced exactly: %s", warnings)
	}
}

// The tool_calls firewall applies to dynamic OpenAI-compatible targets too.
func TestDynamicUpstreamToolCallFirewallBlocksDeniedCommand(t *testing.T) {
	payload := "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"Bash\",\"arguments\":\"{\\\"command\\\":\\\"rm -rf ../../data\\\"}\"}}]},\"finish_reason\":null}]}\n\n" +
		"data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-4o-mini\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n" +
		"data: [DONE]\n\n"
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	})
	tracker, err := budget.NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	f := newTrackerFixtureWithConfig(t, scanner.ModeRedact, tracker, upstream, nil, nil,
		func(cfg *Config) {
			cfg.Policy = guard.Policy{Enabled: true}
		})
	host := upstreamHost(t, f)
	resp, err := f.client().Post(f.front.URL+"/upstream/"+host+"/v1/chat/completions",
		"application/json", strings.NewReader(`{"model":"gpt-4o-mini","stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("guarded stream aborted: %v", err)
	}
	text := string(body)
	if !strings.Contains(text, "kfuse blocked this tool call") {
		t.Fatalf("missing guardrail denial:\n%s", text)
	}
	if strings.Contains(text, "rm -rf") || strings.Contains(text, `"finish_reason":"tool_calls"`) {
		t.Fatalf("denied tool leaked:\n%s", text)
	}
	if !strings.Contains(f.warnings.String(), "guardrail blocked (destructive_command)") {
		t.Fatalf("missing guardrail warning:\n%s", f.warnings.String())
	}
}

// Retry-loop detection also covers dynamic OpenAI-compatible targets: the
// repeated payload is stopped locally before another paid call goes upstream.
func TestDynamicUpstreamRetryLoopTripsLocally(t *testing.T) {
	var hits int64
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"1","model":"gpt-4o-mini","usage":{"prompt_tokens":10,"completion_tokens":1}}`)
	})
	loop := guard.New(guard.Config{Threshold: 2, Window: time.Minute})
	f := newConfiguredFixture(t, scanner.ModeRedact, 10, upstream, nil, loop)
	host := upstreamHost(t, f)
	payload := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"same failing edit"}]}`

	statuses := make([]int, 0, 2)
	for i := 0; i < 2; i++ {
		resp, err := f.client().Post(f.front.URL+"/upstream/"+host+"/v1/chat/completions",
			"application/json", strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		statuses = append(statuses, resp.StatusCode)
	}
	if statuses[0] != http.StatusOK || statuses[1] != http.StatusTooManyRequests {
		t.Fatalf("statuses = %v, want [200 429]", statuses)
	}
	if got := atomic.LoadInt64(&hits); got != 1 {
		t.Fatalf("upstream hits = %d, want 1 (the loop stop must not contact upstream)", got)
	}
}
