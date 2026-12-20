package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/state"
)

type serveResult struct {
	summary ServeSummary
	err     error
}

func startServe(t *testing.T, opts ServeOptions) (net.Addr, <-chan serveResult, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan net.Addr, 1)
	opts.Ready = func(addr net.Addr) { ready <- addr }
	done := make(chan serveResult, 1)
	go func() {
		summary, err := Serve(ctx, opts)
		done <- serveResult{summary: summary, err: err}
	}()

	select {
	case addr := <-ready:
		return addr, done, cancel
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("Serve did not become ready")
		return nil, nil, nil
	}
}

func TestServeProxiesOnLoopbackAndStops(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.URL.Path != "/v1/messages" {
			t.Errorf("upstream path = %q, want /v1/messages", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	var stderr bytes.Buffer
	logPath := filepath.Join(t.TempDir(), "latest.log")
	statePath := filepath.Join(t.TempDir(), "state.json")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	addr, done, cancel := startServe(t, ServeOptions{
		BudgetUSD:         10,
		Mode:              scanner.ModeRedact,
		Port:              0,
		Stderr:            &stderr,
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		DeepSeekUpstream:  upstream.URL,
		Upstreams:         map[string]string{"my-vllm": upstream.URL},
		LogPath:           logPath,
		StatePath:         statePath,
		AuditPath:         auditPath,
	})
	defer cancel()

	if !strings.HasPrefix(addr.String(), "127.0.0.1:") {
		t.Fatalf("address = %q, want loopback only", addr)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	body := `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hello"}]}`
	resp, err := client.Post("http://"+addr.String()+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	cancel()
	var got serveResult
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
	if got.err != nil {
		t.Fatalf("Serve: %v (stderr: %s)", got.err, stderr.String())
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits)
	}
	if got.summary.Requests != 1 || got.summary.SecretsCaught != 0 {
		t.Fatalf("summary = %+v", got.summary)
	}
	if got.summary.LogPath != logPath || got.summary.LogErr != "" {
		t.Fatalf("summary log fields = %q, %q", got.summary.LogPath, got.summary.LogErr)
	}
	if got.summary.StatePath != statePath || got.summary.AuditPath != auditPath {
		t.Fatalf("summary persistence = %q, %q", got.summary.StatePath, got.summary.AuditPath)
	}

	out := stderr.String()
	if !strings.Contains(out, "KFUSE SERVE") {
		t.Fatalf("missing startup banner:\n%s", out)
	}
	if !strings.Contains(out, "http://"+addr.String()+"/anthropic") {
		t.Fatalf("banner missing Anthropic endpoint:\n%s", out)
	}
	if !strings.Contains(out, "http://"+addr.String()+"/openai") {
		t.Fatalf("banner missing OpenAI endpoint:\n%s", out)
	}
	if !strings.Contains(out, "http://"+addr.String()+"/gemini") {
		t.Fatalf("banner missing Gemini endpoint:\n%s", out)
	}
	if !strings.Contains(out, "http://"+addr.String()+"/openrouter") {
		t.Fatalf("banner missing OpenRouter endpoint:\n%s", out)
	}
	if !strings.Contains(out, "http://"+addr.String()+"/deepseek") {
		t.Fatalf("banner missing DeepSeek endpoint:\n%s", out)
	}
	if !strings.Contains(out, "http://"+addr.String()+"/upstream/") {
		t.Fatalf("banner missing dynamic upstream endpoint:\n%s", out)
	}
	if !strings.Contains(out, "Alias       : http://"+addr.String()+"/my-vllm") {
		t.Fatalf("banner missing configured alias:\n%s", out)
	}
	if !strings.Contains(out, "budget      : $10.00") {
		t.Fatalf("banner missing budget:\n%s", out)
	}
	if !strings.Contains(out, "session log : "+logPath) {
		t.Fatalf("banner missing session log:\n%s", out)
	}
	if !strings.Contains(out, "SERVE SUMMARY") {
		t.Fatalf("missing shutdown summary:\n%s", out)
	}
	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("session log missing: %v", err)
	}
}

func TestServeBlockModeRejectsSecretBeforeUpstream(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	var stderr bytes.Buffer
	addr, done, cancel := startServe(t, ServeOptions{
		BudgetUSD:         10,
		Mode:              scanner.ModeBlock,
		Port:              0,
		Stderr:            &stderr,
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		LogPath:           filepath.Join(t.TempDir(), "latest.log"),
		StatePath:         filepath.Join(t.TempDir(), "state.json"),
		AuditPath:         filepath.Join(t.TempDir(), "audit.jsonl"),
	})
	defer cancel()

	client := &http.Client{Timeout: 5 * time.Second}
	body := `{"messages":[{"role":"user","content":"sk-ant-api03-AbCdEf0123456789"}]}`
	resp, err := client.Post("http://"+addr.String()+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	responseBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if strings.Contains(string(responseBody), "sk-ant-api03-AbCdEf0123456789") {
		t.Fatal("error response leaked the secret")
	}

	cancel()
	var got serveResult
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
	if got.err != nil {
		t.Fatalf("Serve: %v", got.err)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("blocked request reached upstream")
	}
	if got.summary.BlockedRequests != 1 || got.summary.SecretsCaught != 1 {
		t.Fatalf("summary = %+v", got.summary)
	}
}

func TestServeRejectsInvalidPort(t *testing.T) {
	for _, port := range []int{-1, 70000} {
		if _, err := Serve(context.Background(), ServeOptions{
			Port:   port,
			Stderr: io.Discard,
		}); err == nil {
			t.Fatalf("Serve accepted port %d", port)
		}
	}
}

func TestServeDailyBudgetRejectsBeforeUpstream(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	statePath := filepath.Join(t.TempDir(), "state.json")
	seed, err := state.New(state.Options{Path: statePath, LimitUSD: 10, SessionID: "seed", Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.AddSpend(1.0); err != nil {
		t.Fatal(err)
	}
	if err := seed.EndSession(); err != nil {
		t.Fatal(err)
	}

	logPath := filepath.Join(t.TempDir(), "latest.log")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	var stderr bytes.Buffer
	addr, done, cancel := startServe(t, ServeOptions{
		BudgetUSD:         10,
		DailyBudgetUSD:    1.0,
		Mode:              scanner.ModeRedact,
		Port:              0,
		Stderr:            &stderr,
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		LogPath:           logPath,
		StatePath:         statePath,
		AuditPath:         auditPath,
	})
	defer cancel()

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("http://" + addr.String() + "/anthropic/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	responseBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	if !strings.Contains(string(responseBody), "[KFUSE HARD STOP]") {
		t.Fatalf("429 body = %q", responseBody)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("daily-exhausted request reached upstream")
	}

	cancel()
	var got serveResult
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
	if got.err != nil {
		t.Fatalf("Serve: %v", got.err)
	}
	if !got.summary.BudgetTripped || got.summary.DailyBudgetUSD != 1.0 || got.summary.DailySpendUSD < 1.0 {
		t.Fatalf("summary = %+v", got.summary)
	}
	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "daily_budget") {
		t.Fatalf("missing daily trip banner:\n%s", logData)
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditData), `"event_type":"budget_trip"`) {
		t.Fatalf("missing budget_trip audit event:\n%s", auditData)
	}
	statsData, err := os.ReadFile(filepath.Join(filepath.Dir(statePath), "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(statsData), `"blocked_runs": 1`) {
		t.Fatalf("blocked_runs not bumped for local 429:\n%s", statsData)
	}
}

func TestServeLoopTripWritesLocal429ToLogAuditAndStats(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "latest.log")
	statePath := filepath.Join(dir, "state.json")
	auditPath := filepath.Join(dir, "audit.jsonl")
	addr, done, cancel := startServe(t, ServeOptions{
		BudgetUSD:         10,
		Mode:              scanner.ModeRedact,
		Port:              0,
		Stderr:            io.Discard,
		AnthropicUpstream: upstream.URL,
		LoopThreshold:     2,
		LoopWindowSec:     60,
		LoopMode:          "smart",
		LogPath:           logPath,
		StatePath:         statePath,
		AuditPath:         auditPath,
	})
	defer cancel()

	client := &http.Client{Timeout: 5 * time.Second}
	body := `{"model":"claude-sonnet-5","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"pytest"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","is_error":true,"content":"AssertionError: expected 1 got 2"}]}]}`
	post := func() (*http.Response, string) {
		t.Helper()
		resp, err := client.Post("http://"+addr.String()+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(data)
	}
	if resp, _ := post(); resp.StatusCode != http.StatusOK {
		t.Fatalf("first status = %d, want 200", resp.StatusCode)
	}
	resp, payload := post()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want local loop 429", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Kfuse-Blocked"); got != "kfuse_loop_breaker" {
		t.Fatalf("blocked header = %q, want kfuse_loop_breaker", got)
	}
	if got := resp.Header.Get("request-id"); got != "" {
		t.Fatalf("local 429 carried provider request-id %q", got)
	}
	if !strings.Contains(payload, "local kfuse guardrail") {
		t.Fatalf("local 429 body = %q, want local guardrail message", payload)
	}

	cancel()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("Serve: %v", got.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "INFINITE AGENT LOOP") {
		t.Fatalf("missing loop trip banner:\n%s", logData)
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditData), `"event_type":"loop_trip"`) {
		t.Fatalf("missing loop_trip audit event:\n%s", auditData)
	}
	statsData, err := os.ReadFile(filepath.Join(dir, "stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(statsData), `"loops_cut": 1`) {
		t.Fatalf("loops_cut not bumped for local 429:\n%s", statsData)
	}
}

func TestServeHotTopUpReopensBudget(t *testing.T) {
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"model":"gpt-4o","choices":[],"usage":{"prompt_tokens":1000000,"completion_tokens":0}}`)
	}))
	defer upstream.Close()

	statePath := filepath.Join(t.TempDir(), "state.json")
	addr, done, cancel := startServe(t, ServeOptions{
		BudgetUSD:         0.01,
		Mode:              scanner.ModeRedact,
		Port:              0,
		Stderr:            io.Discard,
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		LogPath:           filepath.Join(t.TempDir(), "latest.log"),
		StatePath:         statePath,
		AuditPath:         filepath.Join(t.TempDir(), "audit.jsonl"),
	})
	defer cancel()

	client := &http.Client{Timeout: 5 * time.Second}
	post := func() int {
		t.Helper()
		resp, err := client.Post("http://"+addr.String()+"/openai/v1/chat/completions", "application/json",
			strings.NewReader(`{"model":"gpt-4o","messages":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	if status := post(); status != http.StatusOK {
		t.Fatalf("first status = %d, want 200", status)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("upstream hits = %d, want 1", got)
	}
	if status := post(); status != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", status)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("tripped request reached upstream: %d hits", got)
	}

	operator, err := state.New(state.Options{Path: statePath})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := operator.TopUp(10); err != nil {
		t.Fatal(err)
	}

	if status := post(); status != http.StatusOK {
		t.Fatalf("post-top-up status = %d, want 200", status)
	}
	if got := atomic.LoadInt32(&hits); got != 2 {
		t.Fatalf("top-up did not reach upstream: %d hits", got)
	}

	cancel()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("Serve: %v", got.err)
		}
		if got.summary.Requests != 3 || got.summary.BudgetRejected != 1 {
			t.Fatalf("summary = %+v", got.summary)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
}

func TestServePortConflictReturnsCleanErrorWithoutBanner(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	port := held.Addr().(*net.TCPAddr).Port
	logPath := filepath.Join(t.TempDir(), "latest.log")
	staleLog := []byte("previous session alerts\n")
	if err := os.WriteFile(logPath, staleLog, 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	summary, err := Serve(context.Background(), ServeOptions{
		BudgetUSD: 1,
		Mode:      scanner.ModeRedact,
		Port:      port,
		Stderr:    &stderr,
		LogPath:   logPath,
		StatePath: filepath.Join(t.TempDir(), "state.json"),
		AuditPath: filepath.Join(t.TempDir(), "audit.jsonl"),
	})
	if err == nil {
		t.Fatal("expected a port-conflict error")
	}
	if !strings.Contains(err.Error(), "non-kfuse process") || !strings.Contains(err.Error(), "pid") {
		t.Fatalf("port-conflict error is not actionable: %v", err)
	}
	if summary != (ServeSummary{}) {
		t.Fatalf("unexpected summary on failed listen: %+v", summary)
	}
	if stderr.Len() != 0 {
		t.Fatalf("failed listen wrote a startup banner or partial TUI: %s", stderr.String())
	}
	logContents, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(logContents, staleLog) {
		t.Fatalf("failed listen changed the previous session log: %q", logContents)
	}
}
