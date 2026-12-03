package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/scanner"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

type fixture struct {
	front    *httptest.Server
	proxy    *Server
	tracker  *budget.Tracker
	warnings *lockedBuffer
}

func newFixture(t *testing.T, mode scanner.Mode, limit float64, upstream http.Handler) *fixture {
	t.Helper()
	upstreamServer := httptest.NewServer(upstream)

	tracker, err := budget.NewTracker(limit)
	if err != nil {
		t.Fatal(err)
	}
	warnings := &lockedBuffer{}
	scannerInstance, err := scanner.New(mode, warnings)
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{
		AnthropicTarget: upstreamServer.URL,
		OpenAITarget:    upstreamServer.URL,
		Tracker:         tracker,
		Scanner:         scannerInstance,
		Stderr:          warnings,
	})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(server)
	t.Cleanup(func() {
		front.Close()
		upstreamServer.Close()
	})
	return &fixture{front: front, proxy: server, tracker: tracker, warnings: warnings}
}

func (f *fixture) client() *http.Client {
	client := *f.front.Client()
	client.Timeout = 5 * time.Second
	return &client
}

func TestRoutesStripPrefixAndNormalizeOpenAIV1(t *testing.T) {
	var seen []string
	var mu sync.Mutex
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"path":%q,"query":%q}`, r.URL.Path, r.URL.RawQuery)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	client := f.client()

	tests := []struct {
		localPath string
		wantPath  string
	}{
		{"/anthropic/v1/messages?beta=1", "/v1/messages"},
		{"/openai/v1/chat/completions", "/v1/chat/completions"},
		{"/openai/chat/completions", "/v1/chat/completions"},
		{"/openai/custom/path", "/custom/path"},
	}
	for _, test := range tests {
		resp, err := client.Get(f.front.URL + test.localPath)
		if err != nil {
			t.Fatal(err)
		}
		var payload struct {
			Path  string `json:"path"`
			Query string `json:"query"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
			resp.Body.Close()
			t.Fatal(err)
		}
		resp.Body.Close()
		if payload.Path != test.wantPath {
			t.Fatalf("%s forwarded path = %q, want %q", test.localPath, payload.Path, test.wantPath)
		}
	}
	if len(seen) != len(tests) {
		t.Fatalf("upstream saw %d requests, want %d", len(seen), len(tests))
	}
}

func TestUnknownRouteReturns404(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unknown route should not reach upstream")
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Get(f.front.URL + "/not-a-route")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestRedactionUpdatesBodyAndContentLength(t *testing.T) {
	type observed struct {
		path                string
		body                string
		contentLength       int64
		contentLengthHeader string
		contentEncoding     string
		acceptEncoding      string
	}
	seen := make(chan observed, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- observed{
			path:                r.URL.Path,
			body:                string(body),
			contentLength:       r.ContentLength,
			contentLengthHeader: r.Header.Get("Content-Length"),
			contentEncoding:     r.Header.Get("Content-Encoding"),
			acceptEncoding:      r.Header.Get("Accept-Encoding"),
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	secret := "sk-ant-api03-AbCdEf0123456789"
	payload := map[string]any{
		"model":    "claude-opus-5-5",
		"messages": []any{map[string]any{"role": "user", "content": "key=" + secret}},
	}
	body, _ := json.Marshal(payload)

	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	got := <-seen
	if got.path != "/v1/messages" {
		t.Fatalf("path = %q", got.path)
	}
	if strings.Contains(got.body, secret) || !strings.Contains(got.body, "[KFUSE_REDACTED:ANTHROPIC_API_KEY]") {
		t.Fatalf("upstream body not redacted: %s", got.body)
	}
	if got.contentLength != int64(len(got.body)) {
		t.Fatalf("ContentLength = %d, actual body = %d", got.contentLength, len(got.body))
	}
	if got.contentLengthHeader != fmt.Sprint(len(got.body)) {
		t.Fatalf("Content-Length header = %q, actual body = %d", got.contentLengthHeader, len(got.body))
	}
	if got.contentEncoding != "" {
		t.Fatalf("Content-Encoding = %q, want empty", got.contentEncoding)
	}
	if got.acceptEncoding != "identity" {
		t.Fatalf("Accept-Encoding = %q, want identity", got.acceptEncoding)
	}
	if !strings.Contains(f.warnings.String(), "SECRET DETECTED") {
		t.Fatal("missing scanner warning")
	}
	stats := f.proxy.Stats()
	if stats.SecretsCaught != 1 || stats.RedactedRequests != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestChunkedRedactedRequestUpdatesBodyAndContentLength(t *testing.T) {
	type observed struct {
		body          string
		contentLength int64
		header        string
		chunked       bool
	}
	seen := make(chan observed, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- observed{
			body:          string(body),
			contentLength: r.ContentLength,
			header:        r.Header.Get("Content-Length"),
			chunked:       len(r.TransferEncoding) > 0 || r.Header.Get("Transfer-Encoding") != "",
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := fmt.Appendf(nil, `{"content":%q}`, "key="+secret)

	req, err := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", struct{ io.Reader }{bytes.NewReader(body)})
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	got := <-seen
	if strings.Contains(got.body, secret) || !strings.Contains(got.body, "[KFUSE_REDACTED:ANTHROPIC_API_KEY]") {
		t.Fatalf("upstream body not correctly redacted: %s", got.body)
	}
	if got.contentLength != int64(len(got.body)) || got.header != fmt.Sprint(len(got.body)) {
		t.Fatalf("content lengths = body %d, ContentLength %d, header %q", len(got.body), got.contentLength, got.header)
	}
	if got.chunked {
		t.Fatalf("redacted request retained chunked transfer encoding")
	}
}

func TestURLQuerySecretIsBlockedOrRedactedBeforeForwarding(t *testing.T) {
	token := "R9fK2mQ7xV4cN8sL1pZ6wT3y"
	for _, mode := range []scanner.Mode{scanner.ModeRedact, scanner.ModeBlock} {
		t.Run(string(mode), func(t *testing.T) {
			seen := make(chan string, 1)
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.URL.RawQuery
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ok":true}`)
			})
			f := newFixture(t, mode, 10, upstream)
			resp, err := f.client().Get(f.front.URL + "/anthropic/v1/models?access_token=" + token + "&limit=10")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()

			if mode == scanner.ModeBlock {
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("status = %d, want 403", resp.StatusCode)
				}
				select {
				case query := <-seen:
					t.Fatalf("blocked query reached upstream: %s", query)
				default:
				}
				return
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			query := <-seen
			if strings.Contains(query, token) {
				t.Fatalf("query secret reached upstream: %s", query)
			}
			if !strings.Contains(query, "%5BKFUSE_REDACTED%3AURL_QUERY_SECRET%5D") {
				t.Fatalf("query marker missing: %s", query)
			}
			if !strings.Contains(query, "limit=10") {
				t.Fatalf("benign query parameter changed: %s", query)
			}
		})
	}
}

func TestDefaultAllowlistFixtureIsForwardedUnchanged(t *testing.T) {
	seen := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	body := []byte(`{"messages":[{"role":"user","content":"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"}]}`)

	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	got := <-seen
	if strings.Contains(got, "[KFUSE_REDACTED") {
		t.Fatalf("documentation example was redacted: %s", got)
	}
	if got != string(body) {
		t.Fatalf("body changed:\n got %s\nwant %s", got, body)
	}
	if stats := f.proxy.Stats(); stats.SecretsCaught != 0 || stats.RedactedRequests != 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestBlockModeRejectsBeforeUpstream(t *testing.T) {
	var hits int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	})
	f := newFixture(t, scanner.ModeBlock, 10, upstream)
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := fmt.Appendf(nil, `{"messages":[{"role":"user","content":%q}]}`, secret)

	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	responseBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if strings.Contains(string(responseBody), secret) {
		t.Fatal("error response leaked the secret")
	}
	if !strings.Contains(string(responseBody), "ANTHROPIC_API_KEY") {
		t.Fatalf("error response lacks blocked type: %s", responseBody)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("blocked request reached upstream")
	}
	if !strings.Contains(f.warnings.String(), "BLOCKED") {
		t.Fatal("missing block warning")
	}
	stats := f.proxy.Stats()
	if stats.SecretsCaught != 1 || stats.BlockedRequests != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestProviderSSEPayloadsPassThroughByteForByte(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		payload string
	}{
		{
			name: "anthropic text and tool input deltas",
			path: "/anthropic/v1/messages",
			payload: "event: message_start\r\n" +
				"data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\r\n\r\n" +
				"event: content_block_delta\r\n" +
				"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"line 1\\nline 2 \\\"quoted\\\"\"}}\r\n\r\n" +
				"event: content_block_delta\r\n" +
				"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"src/ma\"}}\r\n\r\n" +
				"event: content_block_delta\r\n" +
				"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"in.go\\\"}\"}}\r\n\r\n" +
				"event: message_stop\r\n" +
				"data: {\"type\":\"message_stop\"}\r\n\r\n",
		},
		{
			name: "openai tool call deltas",
			path: "/openai/v1/chat/completions",
			payload: "data: {\"id\":\"chatcmpl_audit\",\"object\":\"chat.completion.chunk\",\"model\":\"gpt-5.4\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"src/ma\"}}]},\"finish_reason\":null}]}\n\n" +
				"data: {\"id\":\"chatcmpl_audit\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"in.go\\\"}\"}}]},\"finish_reason\":null}]}\n\n" +
				"data: {\"id\":\"chatcmpl_audit\",\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":2}}\n\n" +
				"data: [DONE]\n\n",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, test.payload)
			})
			f := newFixture(t, scanner.ModeRedact, 10, upstream)
			resp, err := f.client().Post(f.front.URL+test.path, "application/json", strings.NewReader(`{"stream":true}`))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != test.payload {
				t.Fatalf("SSE payload changed:\n got %q\nwant %q", got, test.payload)
			}
			if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
				t.Fatalf("Content-Type = %q", resp.Header.Get("Content-Type"))
			}
		})
	}
}

func TestSSEChunksAreFlushedWithoutWaitingForCompletion(t *testing.T) {
	release := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("upstream test server does not support flushing")
			return
		}
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\"}\n\n")
		flusher.Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
		_, _ = io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		flusher.Flush()
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	client := f.client()
	body := strings.NewReader(`{"stream":true}`)
	req, _ := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", body)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	type readResult struct {
		line string
		err  error
	}
	read := make(chan readResult, 1)
	go func() {
		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		read <- readResult{line: line, err: err}
	}()

	select {
	case result := <-read:
		close(release)
		if result.err != nil {
			t.Fatal(result.err)
		}
		if !strings.Contains(result.line, "message_start") {
			t.Fatalf("first line = %q", result.line)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("proxy buffered the SSE stream; first event did not arrive")
	}
}

func TestOpenAIToolCallSSEIsFlushedImmediately(t *testing.T) {
	release := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("upstream test server does not support flushing")
			return
		}
		_, _ = io.WriteString(w, "data: {\"model\":\"gpt-5.4\",\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n")
		flusher.Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	read := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		if err == nil && !strings.Contains(line, "tool_calls") {
			err = fmt.Errorf("first line = %q, want tool_calls delta", line)
		}
		read <- err
	}()
	select {
	case err := <-read:
		close(release)
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("proxy buffered the OpenAI tool-call stream; first delta did not arrive")
	}
}

func TestBudgetBreakerTerminatesStreamAndRejectsNextRequest(t *testing.T) {
	var hits int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w,
			"data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":1000000,\"output_tokens\":1}}}\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
	})
	f := newFixture(t, scanner.ModeRedact, 0.001, upstream)
	client := f.client()

	body := strings.NewReader(`{"stream":true}`)
	req, _ := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", body)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if resp != nil {
		defer resp.Body.Close()
	}
	streamErr := err
	if resp != nil && streamErr == nil {
		_, streamErr = io.Copy(io.Discard, resp.Body)
	}
	if streamErr == nil {
		t.Fatal("expected the active SSE stream to be terminated")
	}
	if !f.tracker.Tripped() {
		t.Fatal("tracker did not trip after oversized usage event")
	}
	if !strings.Contains(f.warnings.String(), "BUDGET EXHAUSTED") {
		t.Fatalf("missing budget banner: %s", f.warnings.String())
	}

	second := strings.NewReader(`{"stream":true}`)
	req2, _ := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", second)
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	responseBody, _ := io.ReadAll(resp2.Body)
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp2.StatusCode)
	}
	if strings.TrimSpace(string(responseBody)) != hardStopJSON {
		t.Fatalf("429 body = %q, want %q", responseBody, hardStopJSON)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("upstream hits = %d, want 1 (second request must be rejected locally)", hits)
	}
	if f.proxy.Stats().BudgetRejected != 1 {
		t.Fatalf("stats = %+v", f.proxy.Stats())
	}
}

func TestConcurrentStreamsAtBudgetBoundaryDoNotOverspendOrDeadlock(t *testing.T) {
	const boundary = (4_000_000*0.25 + 1*1.25) / 1_000_000
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("upstream test server does not support flushing")
			return
		}
		_, _ = io.WriteString(w, ": ready\n\n")
		flusher.Flush()
		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w,
			"data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-3-haiku\",\"usage\":{\"input_tokens\":4000000,\"output_tokens\":1}}}\n\n")
		flusher.Flush()
	})
	f := newFixture(t, scanner.ModeRedact, boundary, upstream)

	type response struct {
		resp *http.Response
		err  error
	}
	responses := make(chan response, 2)
	for i := 0; i < 2; i++ {
		go func() {
			resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(`{"stream":true}`))
			responses <- response{resp: resp, err: err}
		}()
	}

	opened := make([]*http.Response, 0, 2)
	for len(opened) < 2 {
		select {
		case result := <-responses:
			if result.err != nil {
				t.Fatal(result.err)
			}
			opened = append(opened, result.resp)
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent SSE requests did not open before the deadline")
		}
	}
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("upstream did not observe both concurrent streams")
		}
	}
	close(release)

	readDone := make(chan error, 2)
	for _, resp := range opened {
		resp := resp
		go func() {
			defer resp.Body.Close()
			_, err := io.Copy(io.Discard, resp.Body)
			readDone <- err
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-readDone:
		case <-time.After(5 * time.Second):
			t.Fatal("an active SSE stream deadlocked after the budget trip")
		}
	}

	snapshot := f.tracker.Snapshot()
	if !snapshot.Tripped {
		t.Fatal("breaker did not trip at the exact boundary")
	}
	if math.Abs(snapshot.SpentUSD-boundary) > 1e-12 {
		t.Fatalf("spent = %.12f, want exactly %.12f", snapshot.SpentUSD, boundary)
	}
	if snapshot.ChargedEvents != 1 {
		t.Fatalf("charged events = %d, want 1", snapshot.ChargedEvents)
	}
}
