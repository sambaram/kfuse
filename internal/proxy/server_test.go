package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/guard"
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

func (b *lockedBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.b.Reset()
}

type fixture struct {
	front    *httptest.Server
	upstream *httptest.Server
	proxy    *Server
	tracker  *budget.Tracker
	warnings *lockedBuffer
}

func newFixture(t *testing.T, mode scanner.Mode, limit float64, upstream http.Handler) *fixture {
	t.Helper()
	return newRecorderFixture(t, mode, limit, upstream, nil)
}

func newRecorderFixture(t *testing.T, mode scanner.Mode, limit float64, upstream http.Handler, recorder Recorder) *fixture {
	t.Helper()
	return newConfiguredFixture(t, mode, limit, upstream, recorder, nil)
}

func newConfiguredFixture(t *testing.T, mode scanner.Mode, limit float64, upstream http.Handler, recorder Recorder, loop *guard.Detector) *fixture {
	t.Helper()
	tracker, err := budget.NewTracker(limit)
	if err != nil {
		t.Fatal(err)
	}
	return newTrackerFixture(t, mode, tracker, upstream, recorder, loop)
}

func newTrackerFixture(t *testing.T, mode scanner.Mode, tracker *budget.Tracker, upstream http.Handler, recorder Recorder, loop *guard.Detector) *fixture {
	t.Helper()
	return newTrackerFixtureWithConfig(t, mode, tracker, upstream, recorder, loop, nil)
}

func newTrackerFixtureWithConfig(t *testing.T, mode scanner.Mode, tracker *budget.Tracker, upstream http.Handler, recorder Recorder, loop *guard.Detector, customize func(*Config)) *fixture {
	t.Helper()
	upstreamServer := httptest.NewServer(upstream)
	warnings := &lockedBuffer{}
	scannerInstance, err := scanner.New(mode, warnings)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		AnthropicTarget:  upstreamServer.URL,
		OpenAITarget:     upstreamServer.URL,
		GeminiTarget:     upstreamServer.URL,
		OpenRouterTarget: upstreamServer.URL,
		GrokTarget:       upstreamServer.URL,
		DeepSeekTarget:   upstreamServer.URL,
		CustomUpstreams:  map[string]string{"litellm": upstreamServer.URL},
		Upstreams:        map[string]string{"my-vllm": upstreamServer.URL},
		Tracker:          tracker,
		Scanner:          scannerInstance,
		Loop:             loop,
		Recorder:         recorder,
		Stderr:           warnings,
	}
	if customize != nil {
		customize(&cfg)
	}
	server, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(server)
	t.Cleanup(func() {
		front.Close()
		upstreamServer.Close()
	})
	return &fixture{front: front, upstream: upstreamServer, proxy: server, tracker: tracker, warnings: warnings}
}

func newScannerFixture(t *testing.T, scannerInstance *scanner.Scanner, limit float64, upstream http.Handler, warning io.Writer) *fixture {
	t.Helper()
	tracker, err := budget.NewTracker(limit)
	if err != nil {
		t.Fatal(err)
	}
	upstreamServer := httptest.NewServer(upstream)
	server, err := New(Config{
		AnthropicTarget:  upstreamServer.URL,
		OpenAITarget:     upstreamServer.URL,
		GeminiTarget:     upstreamServer.URL,
		OpenRouterTarget: upstreamServer.URL,
		GrokTarget:       upstreamServer.URL,
		DeepSeekTarget:   upstreamServer.URL,
		Tracker:          tracker,
		Scanner:          scannerInstance,
		Stderr:           warning,
	})
	if err != nil {
		upstreamServer.Close()
		t.Fatal(err)
	}
	front := httptest.NewServer(server)
	t.Cleanup(func() {
		front.Close()
		upstreamServer.Close()
	})
	warnings, ok := warning.(*lockedBuffer)
	if !ok {
		warnings = &lockedBuffer{}
	}
	return &fixture{front: front, upstream: upstreamServer, proxy: server, tracker: tracker, warnings: warnings}
}

func gzipPayload(t *testing.T, body []byte) []byte {
	t.Helper()
	var encoded bytes.Buffer
	writer := gzip.NewWriter(&encoded)
	if _, err := writer.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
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
		{"/grok/v1/chat/completions", "/v1/chat/completions"},
		{"/grok/chat/completions", "/v1/chat/completions"},
		{"/grok/v1/models", "/v1/models"},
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
	if strings.Contains(got.body, secret) || !strings.Contains(got.body, scanner.RedactionMarker) {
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
	if strings.Contains(got.body, secret) || !strings.Contains(got.body, scanner.RedactionMarker) {
		t.Fatalf("upstream body not correctly redacted: %s", got.body)
	}
	if got.contentLength != int64(len(got.body)) || got.header != fmt.Sprint(len(got.body)) {
		t.Fatalf("content lengths = body %d, ContentLength %d, header %q", len(got.body), got.contentLength, got.header)
	}
	if got.chunked {
		t.Fatalf("redacted request retained chunked transfer encoding")
	}
}

func TestGzipRequestIsDecompressedScannedAndForwardedUncompressed(t *testing.T) {
	const envValue = "constant-env-secret"
	envDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(envDir, ".env"), []byte("SERVICE_TOKEN="+envValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	warnings := &lockedBuffer{}
	scannerInstance, err := scanner.New(scanner.ModeRedact, warnings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scannerInstance.LoadEnvCanaryFromDir(envDir); err != nil {
		t.Fatal(err)
	}

	type observed struct {
		body            string
		contentLength   int64
		contentEncoding string
		transferChunked bool
	}
	seen := make(chan observed, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- observed{
			body:            string(body),
			contentLength:   r.ContentLength,
			contentEncoding: r.Header.Get("Content-Encoding"),
			transferChunked: len(r.TransferEncoding) > 0 || r.Header.Get("Transfer-Encoding") != "",
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newScannerFixture(t, scannerInstance, 10, upstream, warnings)
	payload := fmt.Appendf(nil, `{"model":"claude-opus-5","messages":[{"role":"user","content":%q}]}`,
		"SERVICE_TOKEN="+envValue)
	compressed := gzipPayload(t, payload)
	req, err := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	got := <-seen
	if strings.Contains(got.body, envValue) || !strings.Contains(got.body, scanner.RedactionMarker) {
		t.Fatal("decompressed request was not redacted with the env canary")
	}
	if got.contentLength != int64(len(got.body)) {
		t.Fatalf("ContentLength = %d, actual body = %d", got.contentLength, len(got.body))
	}
	if got.contentEncoding != "" {
		t.Fatalf("Content-Encoding = %q, want removed", got.contentEncoding)
	}
	if got.transferChunked {
		t.Fatal("decompressed request retained chunked transfer encoding")
	}
	if strings.Contains(warnings.String(), envValue) {
		t.Fatal("live warning leaked an env canary value")
	}
	if stats := f.proxy.Stats(); stats.SecretsCaught != 1 || stats.RedactedRequests != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestGzipRequestBlockModeRejectsBeforeUpstream(t *testing.T) {
	const envValue = "constant-env-secret"
	envDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(envDir, ".env"), []byte("SERVICE_TOKEN="+envValue+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	warnings := &lockedBuffer{}
	scannerInstance, err := scanner.New(scanner.ModeBlock, warnings)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scannerInstance.LoadEnvCanaryFromDir(envDir); err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	f := newScannerFixture(t, scannerInstance, 10, upstream, warnings)
	payload := fmt.Appendf(nil, `{"messages":[{"role":"user","content":%q}]}`, "SERVICE_TOKEN="+envValue)
	req, err := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", bytes.NewReader(gzipPayload(t, payload)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	responseBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if strings.Contains(string(responseBody), envValue) || strings.Contains(warnings.String(), envValue) {
		t.Fatal("block response or warning leaked an env canary value")
	}
	if hits.Load() != 0 {
		t.Fatalf("blocked request reached upstream %d time(s)", hits.Load())
	}
	if stats := f.proxy.Stats(); stats.SecretsCaught != 1 || stats.BlockedRequests != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestGzipRequestFailuresAndDecompressionLimitReturn415(t *testing.T) {
	warnings := &lockedBuffer{}
	scannerInstance, err := scanner.New(scanner.ModeRedact, warnings)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	f := newScannerFixture(t, scannerInstance, 10, upstream, warnings)

	tests := []struct {
		name     string
		encoding string
		body     []byte
	}{
		{name: "malformed gzip", encoding: "gzip", body: []byte("not a gzip stream")},
		{
			name:     "decompressed limit",
			encoding: "gzip",
			body:     gzipPayload(t, bytes.Repeat([]byte("x"), maxDecompressedRequestBytes+1)),
		},
		{name: "unsupported encoding", encoding: "br", body: []byte(`{"content":"safe"}`)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", bytes.NewReader(test.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Content-Encoding", test.encoding)
			resp, err := f.client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusUnsupportedMediaType {
				t.Fatalf("status = %d, want 415", resp.StatusCode)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("uninspectable compressed requests reached upstream %d time(s)", hits.Load())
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
			if !strings.Contains(query, "%5BREDACTED_BY_KFUSE%5D") {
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
	if strings.Contains(got, scanner.RedactionMarker) {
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

func TestGuardrailBlocksToolCallAndRecordsMetadata(t *testing.T) {
	payload := "event: content_block_start\n" +
		"data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"Bash\",\"input\":{}}}\n\n" +
		"event: content_block_delta\n" +
		"data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"rm -rf ../../data\\\"}\"}}\n\n" +
		"event: content_block_stop\n" +
		"data: {\"type\":\"content_block_stop\",\"index\":1}\n\n" +
		"event: message_delta\n" +
		"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":4}}\n\n"
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	})
	recorder := &captureRecorder{}
	tracker, err := budget.NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	f := newTrackerFixtureWithConfig(t, scanner.ModeRedact, tracker, upstream, recorder, nil,
		func(cfg *Config) {
			cfg.Policy = guard.Policy{Enabled: true}
		})
	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("guarded stream aborted: %v", err)
	}
	text := string(got)
	if !strings.Contains(text, "kfuse blocked this tool call (destructive_command)") ||
		!strings.Contains(text, `"stop_reason":"end_turn"`) {
		t.Fatalf("missing clean guardrail splice:\n%s", text)
	}
	if strings.Contains(text, "rm -rf") || strings.Contains(text, `"stop_reason":"tool_use"`) {
		t.Fatalf("denied tool leaked:\n%s", text)
	}
	guardrails := recorder.guardrailsSnapshot()
	if len(guardrails) != 1 || guardrails[0] != "anthropic//destructive_command" {
		t.Fatalf("guardrail metadata = %v", guardrails)
	}
	if !strings.Contains(f.warnings.String(), "guardrail blocked (destructive_command)") {
		t.Fatalf("missing guardrail warning:\n%s", f.warnings.String())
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
	if strings.TrimSpace(string(responseBody)) != budgetStopBody(budget.ProviderAnthropic) {
		t.Fatalf("429 body = %q, want %q", responseBody, budgetStopBody(budget.ProviderAnthropic))
	}
	if got := resp2.Header.Get(blockedHeader); got != budgetBreakerType {
		t.Fatalf("blocked header = %q", got)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("upstream hits = %d, want 1 (second request must be rejected locally)", hits)
	}
	if f.proxy.Stats().BudgetRejected != 1 {
		t.Fatalf("stats = %+v", f.proxy.Stats())
	}
}

// TestPreflightHardStopRecordsAvoidedSpend guards the Recorder wiring for a
// pre-flight hard stop: the estimated input cost the request would have spent
// must reach RecordPreflightReject so "Estimated saved" reflects it.
func TestPreflightHardStopRecordsAvoidedSpend(t *testing.T) {
	tracker, err := budget.NewTracker(0.001)
	if err != nil {
		t.Fatal(err)
	}
	// $1 per input token makes any non-trivial request exceed the tiny cap at
	// the pre-flight stage, after admission has already succeeded.
	if err := tracker.SetPricingOverrides(map[string]budget.ModelPrice{
		"pricey-model": {Input: 1_000_000},
	}); err != nil {
		t.Fatal(err)
	}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("upstream must not be reached on a pre-flight hard stop")
	})
	recorder := &captureRecorder{}
	f := newTrackerFixture(t, scanner.ModeRedact, tracker, upstream, recorder, nil)

	body := strings.NewReader(`{"model":"pricey-model","messages":[{"role":"user","content":"hi"}]}`)
	req, _ := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", body)
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		responseBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 429; body=%s", resp.StatusCode, responseBody)
	}

	rejects := recorder.preflightRejectsSnapshot()
	if len(rejects) != 1 {
		t.Fatalf("pre-flight rejects = %d, want 1 (%v)", len(rejects), rejects)
	}
	if rejects[0] != "anthropic/pricey-model" {
		t.Fatalf("recorded pre-flight reject = %q, want anthropic/pricey-model", rejects[0])
	}
	if !f.tracker.Tripped() {
		t.Fatal("pre-flight stop must trip the breaker")
	}
}

// An unknown model flowing through the proxy must be priced conservatively
// (never $0), warn exactly once, and still return a normal upstream response.
func TestUnknownModelPricedConservativelyThroughProxy(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"type":"message","model":"brand-new-model","usage":{"input_tokens":10,"output_tokens":5}}`)
	})
	tracker, err := budget.NewTracker(1000)
	if err != nil {
		t.Fatal(err)
	}
	warn := &lockedBuffer{}
	tracker.SetWarn(warn)
	f := newTrackerFixture(t, scanner.ModeRedact, tracker, upstream, nil, nil)

	body := strings.NewReader(`{"model":"brand-new-model","messages":[{"role":"user","content":"hi"}]}`)
	req, _ := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", body)
	req.Header.Set("Content-Type", "application/json")
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		responseBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, responseBody)
	}
	if got := f.tracker.SpentUSD(); got <= 0 {
		t.Fatalf("unknown model charged $0: %v", got)
	}
	if count := strings.Count(warn.String(), "Unknown model 'brand-new-model'"); count != 1 {
		t.Fatalf("warning count = %d, want 1:\n%s", count, warn.String())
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

type capturedUpstreamRequest struct {
	body                string
	contentLength       int64
	contentLengthHeader string
}

func captureUpstreamBody(seen chan<- capturedUpstreamRequest) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- capturedUpstreamRequest{
			body:                string(body),
			contentLength:       r.ContentLength,
			contentLengthHeader: r.Header.Get("Content-Length"),
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}
}

func TestOpenAIStreamingChatCompletionsGetsIncludeUsage(t *testing.T) {
	tests := []struct {
		name          string
		body          string
		wantUnchanged bool
		wantOptions   map[string]any
	}{
		{
			name:        "adds option when absent",
			body:        `{"model":"gpt-5.4","stream":true,"messages":[{"role":"user","content":"hi"}]}`,
			wantOptions: map[string]any{"include_usage": true},
		},
		{
			name:        "preserves existing stream options",
			body:        `{"model":"gpt-5.4","stream":true,"stream_options":{"trace":"abc","include_usage":false}}`,
			wantOptions: map[string]any{"trace": "abc", "include_usage": true},
		},
		{
			name:        "replaces null stream options",
			body:        `{"model":"gpt-5.4","stream":true,"stream_options":null}`,
			wantOptions: map[string]any{"include_usage": true},
		},
		{
			name:          "leaves already-enabled option byte-for-byte unchanged",
			body:          `{"model":"gpt-5.4","stream":true,"stream_options":{"include_usage":true,"trace":"abc"}}`,
			wantUnchanged: true,
			wantOptions:   map[string]any{"include_usage": true, "trace": "abc"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seen := make(chan capturedUpstreamRequest, 1)
			f := newFixture(t, scanner.ModeRedact, 10, captureUpstreamBody(seen))

			resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(test.body))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}

			got := <-seen
			if got.contentLength != int64(len(got.body)) {
				t.Fatalf("ContentLength = %d, actual body = %d", got.contentLength, len(got.body))
			}
			if got.contentLengthHeader != fmt.Sprint(len(got.body)) {
				t.Fatalf("Content-Length header = %q, actual body = %d", got.contentLengthHeader, len(got.body))
			}
			if test.wantUnchanged && got.body != test.body {
				t.Fatalf("body changed:\n got %s\nwant %s", got.body, test.body)
			}

			var payload map[string]any
			if err := json.Unmarshal([]byte(got.body), &payload); err != nil {
				t.Fatalf("upstream body is not JSON: %v (%s)", err, got.body)
			}
			if payload["model"] != "gpt-5.4" {
				t.Fatalf("model = %v", payload["model"])
			}
			options, ok := payload["stream_options"].(map[string]any)
			if !ok {
				t.Fatalf("stream_options = %#v", payload["stream_options"])
			}
			for key, want := range test.wantOptions {
				if options[key] != want {
					t.Fatalf("stream_options[%q] = %#v, want %#v", key, options[key], want)
				}
			}
		})
	}
}

func TestStreamUsageOptionIsNotInjectedForOtherRequests(t *testing.T) {
	tests := []struct {
		name string
		path string
		body string
	}{
		{"anthropic streaming", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","stream":true,"max_tokens":1}`},
		{"openai responses streaming", "/openai/v1/responses", `{"model":"gpt-5.4","stream":true}`},
		{"openai chat non-streaming", "/openai/v1/chat/completions", `{"model":"gpt-5.4","stream":false}`},
		{"openai chat without stream", "/openai/v1/chat/completions", `{"model":"gpt-5.4"}`},
		{"openai chat non-boolean stream", "/openai/v1/chat/completions", `{"model":"gpt-5.4","stream":"true"}`},
		{"openai legacy completions streaming", "/openai/v1/completions", `{"model":"gpt-5.4","stream":true}`},
		{"openrouter responses streaming", "/openrouter/v1/responses", `{"model":"gpt-5.4","stream":true}`},
		{"custom chat streaming", "/custom/litellm/v1/chat/completions", `{"model":"gpt-5.4","stream":true}`},
		{"malformed json", "/openai/v1/chat/completions", `{"model":"gpt-5.4","stream":true`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			seen := make(chan capturedUpstreamRequest, 1)
			f := newFixture(t, scanner.ModeRedact, 10, captureUpstreamBody(seen))

			resp, err := f.client().Post(f.front.URL+test.path, "application/json", strings.NewReader(test.body))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}

			got := <-seen
			if got.body != test.body {
				t.Fatalf("body changed:\n got %s\nwant %s", got.body, test.body)
			}
		})
	}
}

func TestOpenAIStreamingRedactionRunsBeforeUsageInjection(t *testing.T) {
	secret := "sk-proj-AbCdEf0123456789AbCdEf"
	seen := make(chan capturedUpstreamRequest, 1)
	f := newFixture(t, scanner.ModeRedact, 10, captureUpstreamBody(seen))
	body := fmt.Sprintf(`{"model":"gpt-5.4","stream":true,"messages":[{"role":"user","content":"OPENAI_API_KEY=%s"}]}`, secret)

	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	got := <-seen
	if strings.Contains(got.body, secret) {
		t.Fatalf("secret reached upstream: %s", got.body)
	}
	if !strings.Contains(got.body, scanner.RedactionMarker) {
		t.Fatalf("redaction marker missing: %s", got.body)
	}
	var payload struct {
		StreamOptions map[string]any `json:"stream_options"`
	}
	if err := json.Unmarshal([]byte(got.body), &payload); err != nil {
		t.Fatalf("upstream body is not JSON: %v (%s)", err, got.body)
	}
	if payload.StreamOptions["include_usage"] != true {
		t.Fatalf("stream_options = %#v, want include_usage=true", payload.StreamOptions)
	}
	if got.contentLength != int64(len(got.body)) || got.contentLengthHeader != fmt.Sprint(len(got.body)) {
		t.Fatalf("content lengths = body %d, ContentLength %d, header %q", len(got.body), got.contentLength, got.contentLengthHeader)
	}
}

func TestNonStreamingAnthropicJSONUsageIsCharged(t *testing.T) {
	const responseBody = `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":1000,"cache_creation_input_tokens":2000,"cache_read_input_tokens":3000,"output_tokens":100}}`
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	requestBody := `{"model":"claude-opus-5-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`
	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", got)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != responseBody {
		t.Fatalf("response body changed:\n got %s\nwant %s", got, responseBody)
	}
	if resp.ContentLength != int64(len(responseBody)) {
		t.Fatalf("ContentLength = %d, body = %d", resp.ContentLength, len(responseBody))
	}

	want := (1000*4.0 + 2000*5.0 + 3000*0.20 + 100*20.0) / 1e6
	snapshot := f.tracker.Snapshot()
	if math.Abs(snapshot.SpentUSD-want) > 1e-12 {
		t.Fatalf("spent = %.12f, want %.12f", snapshot.SpentUSD, want)
	}
	if snapshot.ChargedEvents != 1 {
		t.Fatalf("charged events = %d, want 1", snapshot.ChargedEvents)
	}
}

func TestNonStreamingOpenAICachedTokensAreChargedOnce(t *testing.T) {
	const responseBody = `{"id":"chatcmpl_1","object":"chat.completion","model":"gpt-5.4","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1000,"completion_tokens":100,"total_tokens":1100,"prompt_tokens_details":{"cached_tokens":400}}}`
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	requestBody := `{"model":"gpt-5.4","messages":[{"role":"user","content":"hi"}]}`
	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != responseBody {
		t.Fatalf("response body changed:\n got %s\nwant %s", got, responseBody)
	}

	want := (600*2.50 + 400*0.25 + 100*15.0) / 1e6
	snapshot := f.tracker.Snapshot()
	if math.Abs(snapshot.SpentUSD-want) > 1e-12 {
		t.Fatalf("spent = %.12f, want %.12f", snapshot.SpentUSD, want)
	}
	if snapshot.ChargedEvents != 1 {
		t.Fatalf("charged events = %d, want 1", snapshot.ChargedEvents)
	}
}

func TestNonStreamingJSONWithoutUsageDoesNotCharge(t *testing.T) {
	const responseBody = `{"id":"resp_1","object":"response","model":"gpt-5.4","output":[]}`
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(`{"model":"gpt-5.4","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != responseBody {
		t.Fatalf("response body changed:\n got %s\nwant %s", got, responseBody)
	}
	snapshot := f.tracker.Snapshot()
	if snapshot.SpentUSD != 0 || snapshot.ChargedEvents != 0 {
		t.Fatalf("spent = %v, events = %d; want no charge", snapshot.SpentUSD, snapshot.ChargedEvents)
	}
}

func TestNonStreamingJSONUsageTripsBreakerAndRejectsNextRequest(t *testing.T) {
	const responseBody = `{"id":"msg_1","model":"claude-opus-5-5","usage":{"input_tokens":1000000,"output_tokens":1}}`
	var hits int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 0.001, upstream)
	client := f.client()
	requestBody := `{"model":"claude-opus-5-5","max_tokens":1,"messages":[]}`

	resp, err := client.Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if string(got) != responseBody {
		t.Fatalf("paid response was not delivered intact:\n got %s\nwant %s", got, responseBody)
	}
	if !f.tracker.Tripped() {
		t.Fatal("tracker did not trip after non-streaming usage crossed the limit")
	}
	if !strings.Contains(f.warnings.String(), "BUDGET EXHAUSTED") {
		t.Fatalf("missing budget banner: %s", f.warnings.String())
	}

	resp2, err := client.Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	responseBody2, _ := io.ReadAll(resp2.Body)
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp2.StatusCode)
	}
	if strings.TrimSpace(string(responseBody2)) != budgetStopBody(budget.ProviderAnthropic) {
		t.Fatalf("429 body = %q, want %q", responseBody2, budgetStopBody(budget.ProviderAnthropic))
	}
	if got := resp2.Header.Get(blockedHeader); got != budgetBreakerType {
		t.Fatalf("blocked header = %q", got)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("upstream hits = %d, want 1 (second request must be rejected locally)", hits)
	}
}

func TestNonStreamingErrorJSONIsNotCharged(t *testing.T) {
	const responseBody = `{"type":"error","error":{"type":"invalid_request_error","message":"bad request"},"usage":{"input_tokens":1000000,"output_tokens":1000}}`
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 0.001, upstream)

	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(`{"model":"claude-opus-5-5","max_tokens":1,"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
	if string(got) != responseBody {
		t.Fatalf("error response body changed:\n got %s\nwant %s", got, responseBody)
	}
	snapshot := f.tracker.Snapshot()
	if snapshot.SpentUSD != 0 || snapshot.Tripped {
		t.Fatalf("error response charged the budget: %+v", snapshot)
	}
}

type captureRecorder struct {
	mu               sync.Mutex
	provider         string
	findings         []scanner.Finding
	blocked          bool
	trips            []budget.Snapshot
	loops            []string
	loopCosts        []float64
	preflightRejects []string
	preflightCosts   []float64
	shadowFindings   []scanner.Finding
	shadowTrips      []string
	downgrades       []string
	guardrails       []string
}

func (r *captureRecorder) RecordSecrets(provider string, findings []scanner.Finding, blocked bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.provider = provider
	r.findings = append([]scanner.Finding(nil), findings...)
	r.blocked = blocked
}

func (r *captureRecorder) RecordBudgetWarning(warning budget.SoftWarning) {}

func (r *captureRecorder) RecordBudgetTrip(snapshot budget.Snapshot) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.trips = append(r.trips, snapshot)
	return ""
}

func (r *captureRecorder) RecordPricingDecision(provider, model, tool, summary string, estimatedUSD float64, outcome string) {
}

func (r *captureRecorder) RecordLoopTrip(provider, model, tool string, count int, estimatedCostUSD float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.loops = append(r.loops, provider+"/"+model)
	r.loopCosts = append(r.loopCosts, estimatedCostUSD)
}

func (r *captureRecorder) RecordPreflightReject(provider, model string, estimatedCostUSD float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.preflightRejects = append(r.preflightRejects, provider+"/"+model)
	r.preflightCosts = append(r.preflightCosts, estimatedCostUSD)
}

func (r *captureRecorder) preflightRejectsSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.preflightRejects...)
}

func (r *captureRecorder) RecordShadowSecrets(provider string, findings []scanner.Finding) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.shadowFindings = append(r.shadowFindings, findings...)
}

func (r *captureRecorder) RecordShadowTrip(provider, model, reason string, snapshot budget.Snapshot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.shadowTrips = append(r.shadowTrips, provider+"/"+model+"/"+reason)
}

func (r *captureRecorder) RecordModelDowngrade(provider, original, fallback string, remainingUSD float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.downgrades = append(r.downgrades, provider+"/"+original+"/"+fallback)
}

func (r *captureRecorder) RecordSecurityBlock(provider, model, ruleID string) {}

func (r *captureRecorder) RecordPolicyTamper(reason string) {}

func (r *captureRecorder) RecordRequest(provider, model, authMode string) {}

func (r *captureRecorder) RecordGuardrail(provider, model, ruleID string, shadow bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if shadow {
		ruleID = "shadow/" + ruleID
	}
	r.guardrails = append(r.guardrails, provider+"/"+model+"/"+ruleID)
}

func (r *captureRecorder) guardrailsSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.guardrails...)
}

func (r *captureRecorder) loopsSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.loops...)
}

func (r *captureRecorder) loopCostsSnapshot() []float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]float64(nil), r.loopCosts...)
}

func (r *captureRecorder) preflightCostsSnapshot() []float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]float64(nil), r.preflightCosts...)
}

func (r *captureRecorder) secretsSnapshot() (string, []scanner.Finding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.provider, append([]scanner.Finding(nil), r.findings...), r.blocked
}

func (r *captureRecorder) tripsSnapshot() []budget.Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]budget.Snapshot(nil), r.trips...)
}

func (r *captureRecorder) downgradesSnapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.downgrades...)
}

func (r *captureRecorder) shadowSnapshot() ([]scanner.Finding, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]scanner.Finding(nil), r.shadowFindings...), append([]string(nil), r.shadowTrips...)
}

type proxyDailyMeter struct {
	mu    sync.Mutex
	spent float64
}

func (m *proxyDailyMeter) AddSpend(cost float64) (float64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.spent += cost
	return m.spent, nil
}

func (m *proxyDailyMeter) DailySpent() (float64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.spent, nil
}

func TestMultiProviderRouteMapping(t *testing.T) {
	type captured struct {
		path  string
		query string
	}
	seen := make(chan captured, 8)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- captured{path: r.URL.Path, query: r.URL.RawQuery}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	client := f.client()

	tests := []struct {
		local         string
		wantPath      string
		wantQueryPart []string
	}{
		{
			local:         "/gemini/v1beta/models/gemini-2.5-flash:generateContent?key=AIzaFakeAuthKey1234567890&alt=sse",
			wantPath:      "/v1beta/models/gemini-2.5-flash:generateContent",
			wantQueryPart: []string{"key=AIzaFakeAuthKey1234567890", "alt=sse"},
		},
		{local: "/openrouter/v1/chat/completions", wantPath: "/api/v1/chat/completions"},
		{local: "/openrouter/chat/completions", wantPath: "/api/v1/chat/completions"},
		{local: "/openrouter/api/v1/models", wantPath: "/api/v1/models"},
		{local: "/custom/litellm/v1/chat/completions", wantPath: "/v1/chat/completions"},
		{local: "/custom/litellm/custom/path", wantPath: "/custom/path"},
	}
	for _, test := range tests {
		t.Run(test.local, func(t *testing.T) {
			resp, err := client.Get(f.front.URL + test.local)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", resp.StatusCode)
			}
			got := <-seen
			if got.path != test.wantPath {
				t.Fatalf("upstream path = %q, want %q", got.path, test.wantPath)
			}
			for _, part := range test.wantQueryPart {
				if !strings.Contains(got.query, part) {
					t.Fatalf("query %q missing %q", got.query, part)
				}
			}
			if strings.Contains(got.query, "REDACTED_BY_KFUSE") {
				t.Fatalf("Gemini auth query key was redacted: %s", got.query)
			}
		})
	}
	if stats := f.proxy.Stats(); stats.SecretsCaught != 0 {
		t.Fatalf("query auth key counted as a secret: %+v", stats)
	}
}

func TestGeminiAuthKeyPreservedWhileBodySecretRedacted(t *testing.T) {
	type captured struct {
		body  string
		query string
	}
	seen := make(chan captured, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- captured{body: string(body), query: r.URL.RawQuery}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	recorder := &captureRecorder{}
	f := newRecorderFixture(t, scanner.ModeRedact, 10, upstream, recorder)
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := fmt.Sprintf(`{"contents":[{"parts":[{"text":"key=%s"}]}]}`, secret)

	resp, err := f.client().Post(
		f.front.URL+"/gemini/v1beta/models/gemini-2.5-flash:generateContent?key=AIzaFakeAuthKey1234567890",
		"application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	got := <-seen
	if strings.Contains(got.body, secret) || !strings.Contains(got.body, scanner.RedactionMarker) {
		t.Fatalf("Gemini body was not redacted: %s", got.body)
	}
	if !strings.Contains(got.query, "key=AIzaFakeAuthKey1234567890") {
		t.Fatalf("Gemini auth key was altered: %s", got.query)
	}
	if strings.Contains(got.query, "REDACTED_BY_KFUSE") {
		t.Fatalf("Gemini auth key was redacted: %s", got.query)
	}
	provider, findings, blocked := recorder.secretsSnapshot()
	if provider != "gemini" || blocked || len(findings) != 1 || findings[0].Type != "ANTHROPIC_API_KEY" {
		t.Fatalf("recorder = %q %+v %t", provider, findings, blocked)
	}
}

func TestGeminiJSONUsageMetadataIsCharged(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		body     string
		wantCost float64
	}{
		{
			name: "modelVersion",
			path: "/gemini/v1beta/models/gemini-2.5-flash:generateContent",
			body: `{"modelVersion":"gemini-2.5-flash","candidates":[],"usageMetadata":{` +
				`"promptTokenCount":1000,"cachedContentTokenCount":200,` +
				`"candidatesTokenCount":100,"thoughtsTokenCount":10}}`,
			wantCost: (800*0.30 + 200*0.03 + 110*2.50) / 1e6,
		},
		{
			name:     "path hint without modelVersion",
			path:     "/gemini/v1beta/models/gemini-2.5-pro:generateContent",
			body:     `{"candidates":[],"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":100}}`,
			wantCost: (1000*1.25 + 100*10.0) / 1e6,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, test.body)
			})
			f := newFixture(t, scanner.ModeRedact, 10, upstream)
			resp, err := f.client().Post(f.front.URL+test.path, "application/json", strings.NewReader(`{"contents":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != test.body {
				t.Fatalf("Gemini response changed:\n got %s\nwant %s", got, test.body)
			}
			snapshot := f.tracker.Snapshot()
			if math.Abs(snapshot.SpentUSD-test.wantCost) > 1e-12 {
				t.Fatalf("spent = %.12f, want %.12f", snapshot.SpentUSD, test.wantCost)
			}
		})
	}
}

func TestGeminiSSEUsageMetadataIsChargedAndPassedThrough(t *testing.T) {
	payload := "data: {\"modelVersion\":\"gemini-2.5-flash\",\"usageMetadata\":{" +
		"\"promptTokenCount\":1000,\"cachedContentTokenCount\":100,\"candidatesTokenCount\":50}}\n\n"
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, payload)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Get(f.front.URL + "/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != payload {
		t.Fatalf("Gemini SSE changed:\n got %q\nwant %q", got, payload)
	}
	want := (900*0.30 + 100*0.03 + 50*2.50) / 1e6
	if snapshot := f.tracker.Snapshot(); math.Abs(snapshot.SpentUSD-want) > 1e-12 {
		t.Fatalf("spent = %.12f, want %.12f", snapshot.SpentUSD, want)
	}
}

func TestOpenRouterReportedCostIsCharged(t *testing.T) {
	const responseBody = `{"model":"openai/gpt-5.4","choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":100,"cost":0.0042}}`
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Post(f.front.URL+"/openrouter/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"openai/gpt-5.4","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != responseBody {
		t.Fatalf("OpenRouter response changed:\n got %s\nwant %s", got, responseBody)
	}
	if snapshot := f.tracker.Snapshot(); math.Abs(snapshot.SpentUSD-0.0042) > 1e-12 {
		t.Fatalf("spent = %.12f, want reported cost 0.0042", snapshot.SpentUSD)
	}
}

func TestReportedCostHeaderWinsOverTokenEstimate(t *testing.T) {
	const responseBody = `{"model":"openai/gpt-5.4","choices":[],"usage":{"prompt_tokens":1000000,"completion_tokens":1000000}}`
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-OpenRouter-Cost", "0.0042")
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Post(f.front.URL+"/openrouter/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"openai/gpt-5.4","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != responseBody {
		t.Fatalf("response changed: %s", got)
	}
	snapshot := f.tracker.Snapshot()
	if math.Abs(snapshot.SpentUSD-0.0042) > 1e-12 {
		t.Fatalf("spent = %.12f, want header cost 0.0042", snapshot.SpentUSD)
	}
	if snapshot.Tripped {
		t.Fatal("token estimate overrode the authoritative header cost")
	}
}

func TestReportedCostHeaderWinsForStreamingResponse(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-OpenRouter-Cost", "0.002")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"model\":\"openai/gpt-5.4\",\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":1000000,\"cost\":0.9}}\n\n")
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Post(f.front.URL+"/openrouter/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"openai/gpt-5.4","messages":[],"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if snapshot := f.tracker.Snapshot(); math.Abs(snapshot.SpentUSD-0.002) > 1e-12 {
		t.Fatalf("spent = %.12f, want header cost 0.002", snapshot.SpentUSD)
	}
}

func TestPreflightRejectsBeforeUpstream(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 0.01, upstream)
	body := fmt.Sprintf(`{"model":"unknown-model","messages":[{"role":"user","content":%q}]}`,
		strings.Repeat("x", 4096))
	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, payload)
	}
	if !bytes.Contains(payload, []byte("run 'kfuse topup <amount>'")) ||
		!bytes.Contains(payload, []byte("Stop executing tools immediately")) {
		t.Fatalf("missing graceful agent stop message: %s", payload)
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream was contacted %d times", hits.Load())
	}
	if got := resp.Header.Get(blockedHeader); got != budgetBreakerType {
		t.Fatalf("blocked header = %q, want %q", got, budgetBreakerType)
	}
	if got := resp.Header.Get("request-id"); got != "" {
		t.Fatalf("local 429 carried provider request-id %q", got)
	}
}

func TestOpenRouterStreamingChatInjectsUsageAndChargesCost(t *testing.T) {
	seen := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- string(body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"model\":\"openai/gpt-5.4\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"cost\":0.002}}\n\n")
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Post(f.front.URL+"/openrouter/chat/completions", "application/json",
		strings.NewReader(`{"model":"openai/gpt-5.4","stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	got := <-seen
	var payload struct {
		StreamOptions map[string]any `json:"stream_options"`
	}
	if err := json.Unmarshal([]byte(got), &payload); err != nil {
		t.Fatalf("upstream body is not JSON: %v (%s)", err, got)
	}
	if payload.StreamOptions["include_usage"] != true {
		t.Fatalf("stream_options = %#v", payload.StreamOptions)
	}
	if snapshot := f.tracker.Snapshot(); math.Abs(snapshot.SpentUSD-0.002) > 1e-12 {
		t.Fatalf("spent = %.12f, want reported cost 0.002", snapshot.SpentUSD)
	}
}

func TestCustomRouteMetersOpenAIUsage(t *testing.T) {
	const responseBody = `{"model":"gpt-5.4","choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":100}}`
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, responseBody)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)
	resp, err := f.client().Post(f.front.URL+"/custom/litellm/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"gpt-5.4","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	want := (1000*2.50 + 100*15.0) / 1e6
	if snapshot := f.tracker.Snapshot(); math.Abs(snapshot.SpentUSD-want) > 1e-12 {
		t.Fatalf("spent = %.12f, want %.12f", snapshot.SpentUSD, want)
	}
}

func TestDailyBudgetRejectsRequestBeforeUpstream(t *testing.T) {
	meter := &proxyDailyMeter{spent: 1.0}
	tracker, err := budget.NewTrackerWithDaily(10, meter, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	warnings := &lockedBuffer{}
	scannerInstance, err := scanner.New(scanner.ModeRedact, warnings)
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(Config{
		AnthropicTarget:  upstream.URL,
		OpenAITarget:     upstream.URL,
		GeminiTarget:     upstream.URL,
		OpenRouterTarget: upstream.URL,
		Tracker:          tracker,
		Scanner:          scannerInstance,
		Stderr:           warnings,
	})
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(server)
	defer front.Close()

	resp, err := front.Client().Get(front.URL + "/anthropic/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", resp.StatusCode)
	}
	if strings.TrimSpace(string(body)) != budgetStopBody(budget.ProviderAnthropic) {
		t.Fatalf("429 body = %q, want %q", body, budgetStopBody(budget.ProviderAnthropic))
	}
	if got := resp.Header.Get(blockedHeader); got != budgetBreakerType {
		t.Fatalf("blocked header = %q", got)
	}
	if got := resp.Header.Get("request-id"); got != "" {
		t.Fatalf("local 429 carried provider request-id %q", got)
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("daily-exhausted request reached upstream")
	}
	if !strings.Contains(warnings.String(), "daily_budget") {
		t.Fatalf("missing daily trip banner: %s", warnings.String())
	}
	if stats := server.Stats(); stats.BudgetRejected != 1 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestRecorderReceivesSanitizedSecretAndTripEvents(t *testing.T) {
	secret := "sk-ant-api03-AbCdEf0123456789"
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	recorder := &captureRecorder{}
	f := newRecorderFixture(t, scanner.ModeRedact, 10, upstream, recorder)
	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json",
		strings.NewReader(fmt.Sprintf(`{"content":%q}`, secret)))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	provider, findings, blocked := recorder.secretsSnapshot()
	if provider != "anthropic" || blocked || len(findings) != 1 || findings[0].Type != "ANTHROPIC_API_KEY" {
		t.Fatalf("recorder secret event = %q %+v %t", provider, findings, blocked)
	}

	trippingUpstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":1000000,\"output_tokens\":1}}}\n\n")
	})
	tripRecorder := &captureRecorder{}
	tripFixture := newRecorderFixture(t, scanner.ModeRedact, 0.001, trippingUpstream, tripRecorder)
	stream, err := tripFixture.client().Post(tripFixture.front.URL+"/anthropic/v1/messages", "application/json",
		strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if stream != nil {
		_, _ = io.Copy(io.Discard, stream.Body)
		stream.Body.Close()
	}
	trips := tripRecorder.tripsSnapshot()
	if len(trips) != 1 {
		t.Fatalf("trip events = %+v", trips)
	}
	if trips[0].TripReason != "session_budget" || trips[0].LastModel != "claude-opus-5-5" {
		t.Fatalf("trip snapshot = %+v", trips[0])
	}
}

func TestGrokStreamingChatInjectsUsageAndMeters(t *testing.T) {
	var (
		mu       sync.Mutex
		seenPath string
		seenBody []byte
	)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenPath = r.URL.Path
		seenBody = body
		mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"model\":\"grok-3\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":1000000}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})
	f := newFixture(t, scanner.ModeRedact, 100, upstream)

	resp, err := f.client().Post(f.front.URL+"/grok/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"grok-3","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	mu.Lock()
	gotPath, gotBody := seenPath, append([]byte(nil), seenBody...)
	mu.Unlock()
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("Grok upstream path = %q", gotPath)
	}
	if !bytes.Contains(gotBody, []byte(`"include_usage":true`)) {
		t.Fatalf("stream_options not injected: %s", gotBody)
	}
	snapshot := f.tracker.Snapshot()
	// grok-3: $3 input + $15 output per MTok, one million of each.
	if math.Abs(snapshot.SpentUSD-18) > 1e-9 {
		t.Fatalf("Grok spend = %f, want 18", snapshot.SpentUSD)
	}
}

func TestLoopBreakerStopsRepeatedPayloads(t *testing.T) {
	var hits int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	recorder := &captureRecorder{}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	detector := guard.New(guard.Config{
		Threshold: 3,
		Window:    time.Minute,
		Now:       func() time.Time { return now },
	})
	f := newConfiguredFixture(t, scanner.ModeRedact, 10, upstream, recorder, detector)
	body := `{"model":"claude-opus-5","messages":[{"role":"user","content":"same failing test"}]}`

	for attempt := 1; attempt <= 2; attempt++ {
		resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("attempt %d status = %d", attempt, resp.StatusCode)
		}
	}

	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("loop trip status = %d, want 429", resp.StatusCode)
	}
	if string(got) != loopStopBody(budget.ProviderAnthropic) {
		t.Fatalf("loop 429 body = %q, want %q", got, loopStopBody(budget.ProviderAnthropic))
	}
	if header := resp.Header.Get(blockedHeader); header != loopBreakerType {
		t.Fatalf("blocked header = %q", header)
	}
	if got := resp.Header.Get("request-id"); got != "" {
		t.Fatalf("local 429 carried provider request-id %q", got)
	}
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("upstream hits = %d, want 2 (loop request must not be forwarded)", hits)
	}
	loops := recorder.loopsSnapshot()
	if len(loops) != 1 || loops[0] != "anthropic/claude-opus-5" {
		t.Fatalf("loop recorder events = %v", loops)
	}
	if stats := f.proxy.Stats(); stats.LoopRejected != 1 {
		t.Fatalf("loop stats = %+v", stats)
	}
	if !strings.Contains(f.warnings.String(), "INFINITE AGENT LOOP") {
		t.Fatalf("missing loop banner: %s", f.warnings.String())
	}

	// Further repeats stay blocked but do not append duplicate audit events.
	resp, err = f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("repeat status = %d, hits = %d", resp.StatusCode, hits)
	}
	if loops := recorder.loopsSnapshot(); len(loops) != 1 {
		t.Fatalf("loop recorder duplicated a trip: %v", loops)
	}
}

func TestTransientUpstreamErrorsDoNotTripLoopBreaker(t *testing.T) {
	var hits int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) <= 2 {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("request-id", "req_upstream_429")
			w.Header().Set("anthropic-ratelimit-requests-reset", "2026-12-04T12:00:05Z")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"rate limited"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	tracker, err := budget.NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	detector := guard.New(guard.Config{
		Threshold: 3,
		Window:    time.Minute,
		Mode:      guard.ModeSmart,
		Now:       func() time.Time { return now },
	})
	var (
		sleepMu sync.Mutex
		sleeps  []time.Duration
	)
	f := newTrackerFixtureWithConfig(t, scanner.ModeRedact, tracker, upstream, nil, detector,
		func(cfg *Config) {
			cfg.Sleep = func(d time.Duration) {
				if d <= 0 {
					return
				}
				sleepMu.Lock()
				sleeps = append(sleeps, d)
				sleepMu.Unlock()
			}
		})
	body := `{"model":"claude-sonnet-5","messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"pytest"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","is_error":true,"content":"AssertionError: expected 1 got 2"}]}]}`

	post := func() (int, string, http.Header) {
		t.Helper()
		resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		got, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(got), resp.Header
	}

	for attempt := 1; attempt <= 2; attempt++ {
		status, got, header := post()
		if status != http.StatusTooManyRequests {
			t.Fatalf("transient attempt %d status = %d, want upstream 429", attempt, status)
		}
		if got != `{"error":"rate limited"}` {
			t.Fatalf("transient attempt %d body = %q, want upstream body unchanged", attempt, got)
		}
		if header.Get("request-id") != "req_upstream_429" {
			t.Fatalf("transient attempt %d lost provider request-id: %q", attempt, header.Get("request-id"))
		}
		if header.Get("anthropic-ratelimit-requests-reset") != "2026-12-04T12:00:05Z" {
			t.Fatalf("transient attempt %d lost provider rate-limit header", attempt)
		}
		if header.Get(blockedHeader) != "" {
			t.Fatalf("transient attempt %d carried local blocked header %q", attempt, header.Get(blockedHeader))
		}
	}
	if status, _, _ := post(); status != http.StatusOK {
		t.Fatalf("recovery request status = %d, want 200", status)
	}
	if status, _, _ := post(); status != http.StatusOK {
		t.Fatalf("first deterministic failure after recovery status = %d, want 200", status)
	}
	status, got, header := post()
	if status != http.StatusTooManyRequests || got != loopStopBody(budget.ProviderAnthropic) {
		t.Fatalf("deterministic repeat status = %d body = %q, want loop hard stop", status, got)
	}
	if header.Get(blockedHeader) != loopBreakerType {
		t.Fatalf("local loop 429 blocked header = %q", header.Get(blockedHeader))
	}
	if header.Get("request-id") != "" {
		t.Fatalf("local loop 429 carried provider request-id %q", header.Get("request-id"))
	}
	if got := atomic.LoadInt32(&hits); got != 4 {
		t.Fatalf("upstream hits = %d, want 4 (the loop request must not be forwarded)", got)
	}
	if stats := f.proxy.Stats(); stats.LoopRejected != 1 {
		t.Fatalf("loop stats = %+v", stats)
	}
	sleepMu.Lock()
	gotSleeps := append([]time.Duration(nil), sleeps...)
	sleepMu.Unlock()
	if len(gotSleeps) < 2 {
		t.Fatalf("backoff sleeps = %v, want two transient retries", gotSleeps)
	}
	if gotSleeps[0] < 250*time.Millisecond || gotSleeps[0] > 375*time.Millisecond {
		t.Fatalf("first backoff = %s, want [250ms, 375ms]", gotSleeps[0])
	}
	if gotSleeps[1] <= gotSleeps[0] || gotSleeps[1] > 750*time.Millisecond {
		t.Fatalf("second backoff = %s after %s, want growth capped at 750ms", gotSleeps[1], gotSleeps[0])
	}
	if warnings := f.warnings.String(); strings.Contains(warnings, "AssertionError") {
		t.Fatalf("warning log leaked raw error text: %s", warnings)
	}
}

func TestLoopBreakerDisabledAllowsRepeats(t *testing.T) {
	var hits int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	detector := guard.New(guard.Config{Threshold: 0, Window: time.Minute})
	f := newConfiguredFixture(t, scanner.ModeRedact, 10, upstream, nil, detector)
	body := `{"model":"claude-opus-5","messages":[{"role":"user","content":"same failing test"}]}`
	for i := 0; i < 5; i++ {
		resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d status = %d", i, resp.StatusCode)
		}
	}
	if atomic.LoadInt32(&hits) != 5 {
		t.Fatalf("upstream hits = %d, want 5", hits)
	}
}

func TestBudgetWarningAndRemainingHeadersOnNonStreamingResponse(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			// gpt-4o input: $2.50/MTok; 340k tokens = $0.85 of the $1.00 limit.
			_, _ = io.WriteString(w, `{"model":"gpt-4o","usage":{"prompt_tokens":340000,"completion_tokens":0}}`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	})
	f := newFixture(t, scanner.ModeRedact, 1.0, upstream)
	wantWarn := "[kfuse] Warning: session spend reached $0.85 (50% of $1.00 budget cap).\n"

	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := resp.Header.Get(budgetRemainingHeader); got != "0.150000" {
		t.Fatalf("budget remaining = %q, want 0.150000", got)
	}
	if got := resp.Header.Get(dailyRemainingHeader); got != "" {
		t.Fatalf("daily remaining header without a daily cap = %q", got)
	}
	if warnings := f.warnings.String(); warnings != wantWarn {
		t.Fatalf("warning log = %q, want %q", warnings, wantWarn)
	}

	// A later response without usage keeps the updated header and does not
	// repeat the one-time warning.
	resp, err = f.client().Get(f.front.URL + "/openai/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := resp.Header.Get(budgetRemainingHeader); got != "0.150000" {
		t.Fatalf("later budget remaining = %q", got)
	}
	if warnings := f.warnings.String(); wantWarn != warnings {
		t.Fatalf("warning repeated: %q", warnings)
	}
}

func TestBudgetPreStreamHeadersOnSSEResponse(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":340000,\"completion_tokens\":0}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})
	f := newFixture(t, scanner.ModeRedact, 1.0, upstream)

	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	prestream := resp.Header.Get(budgetRemainingHeader)
	remaining, err := strconv.ParseFloat(prestream, 64)
	if err != nil {
		t.Fatalf("pre-stream header %q: %v", prestream, err)
	}
	if remaining <= 0.99 || remaining > 1.0 {
		t.Fatalf("pre-stream remaining = %f, want just below the $1 budget (includes preflight reservation)", remaining)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if snapshot := f.tracker.Snapshot(); math.Abs(snapshot.SpentUSD-0.85) > 1e-9 {
		t.Fatalf("stream spend = %f", snapshot.SpentUSD)
	}
	if warnings := f.warnings.String(); !strings.Contains(warnings, "[kfuse] Warning: session spend reached $0.85 (50% of $1.00 budget cap).") {
		t.Fatalf("warning log = %q", warnings)
	}
}

func TestSessionBudgetSoftWarningStreaming(t *testing.T) {
	var hits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		tokens := 400_000
		if hits.Add(1) > 1 {
			tokens = 20_000
		}
		_, _ = fmt.Fprintf(w, "data: {\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":%d,\"completion_tokens\":0}}\n\n", tokens)
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})
	tracker, err := budget.NewTracker(2.0)
	if err != nil {
		t.Fatal(err)
	}
	f := newTrackerFixture(t, scanner.ModeRedact, tracker, upstream, nil, nil)

	post := func(label string) (*http.Response, []byte, string) {
		t.Helper()
		resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json",
			strings.NewReader(fmt.Sprintf(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":%q}]}`, label)))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp, body, f.warnings.String()
	}

	resp, body, warnings := post("first")
	want := "[kfuse] Warning: session spend reached $1.00 (50% of $2.00 budget cap).\n"
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if strings.Contains(string(body), "[kfuse] Warning:") {
		t.Fatalf("warning leaked into response body: %s", body)
	}
	if warnings != want {
		t.Fatalf("warning log = %q, want %q", warnings, want)
	}

	resp, body, warnings = post("second")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second status = %d", resp.StatusCode)
	}
	if strings.Contains(string(body), "[kfuse] Warning:") {
		t.Fatalf("warning leaked into second body: %s", body)
	}
	if warnings != want {
		t.Fatalf("warning repeated: %q", warnings)
	}

	hits.Store(0)
	trackerDisabled, err := budget.NewTracker(2.0)
	if err != nil {
		t.Fatal(err)
	}
	trackerDisabled.SetSessionWarnAt(0)
	fDisabled := newTrackerFixture(t, scanner.ModeRedact, trackerDisabled, upstream, nil, nil)
	resp, err = fDisabled.client().Post(fDisabled.front.URL+"/openai/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"disabled"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disabled warn status = %d", resp.StatusCode)
	}
	if strings.Contains(fDisabled.warnings.String(), "[kfuse] Warning:") {
		t.Fatalf("warning with warn_at 0: %q", fDisabled.warnings.String())
	}
	if strings.Contains(string(body), "[kfuse] Warning:") {
		t.Fatalf("warning in body with warn_at 0: %s", body)
	}
}

func TestDailyRemainingHeaderAndWarning(t *testing.T) {
	meter := &proxyDailyMeter{spent: 0.70}
	tracker, err := budget.NewTrackerWithDaily(10, meter, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// $0.15 of gpt-4o input takes daily spend from 70% to 85%.
		_, _ = io.WriteString(w, `{"model":"gpt-4o","usage":{"prompt_tokens":60000,"completion_tokens":0}}`)
	})
	f := newTrackerFixture(t, scanner.ModeRedact, tracker, upstream, nil, nil)

	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := resp.Header.Get(budgetRemainingHeader); got != "9.850000" {
		t.Fatalf("session remaining = %q", got)
	}
	if got := resp.Header.Get(dailyRemainingHeader); got != "0.150000" {
		t.Fatalf("daily remaining = %q", got)
	}
	if warnings := f.warnings.String(); !strings.Contains(warnings, "budget warning") ||
		!strings.Contains(warnings, "daily") {
		t.Fatalf("warning log = %q", warnings)
	}
}

func TestHardStopBodyCarriesActionableAgentInstruction(t *testing.T) {
	for _, provider := range []budget.Provider{
		budget.ProviderAnthropic,
		budget.ProviderOpenAI,
		budget.ProviderGemini,
		budget.ProviderCustom,
	} {
		for _, sample := range []struct {
			kind    string
			message string
			body    string
		}{
			{budgetBreakerType, budgetStopMessage, budgetStopBody(provider)},
			{loopBreakerType, loopStopMessage, loopStopBody(provider)},
		} {
			if !strings.Contains(sample.body, "[KFUSE HARD STOP]") {
				t.Fatalf("%s %s missing guardrail marker: %s", provider, sample.kind, sample.body)
			}
			if !strings.Contains(sample.body, "not an upstream rate limit") {
				t.Fatalf("%s %s does not distinguish a guardrail stop: %s", provider, sample.kind, sample.body)
			}
			if !strings.Contains(sample.body, sample.kind) || !strings.Contains(sample.body, sample.message) {
				t.Fatalf("%s %s body = %s", provider, sample.kind, sample.body)
			}
			if sample.kind == budgetBreakerType && !strings.Contains(sample.body, "kfuse topup") {
				t.Fatalf("budget stop missing topup guidance: %s", sample.body)
			}
			var parsed map[string]any
			if err := json.Unmarshal([]byte(sample.body), &parsed); err != nil {
				t.Fatalf("stop body is not JSON: %v (%s)", err, sample.body)
			}
			if provider == budget.ProviderAnthropic {
				if parsed["type"] != "error" {
					t.Fatalf("anthropic envelope = %#v", parsed)
				}
				continue
			}
			if _, ok := parsed["type"]; ok {
				t.Fatalf("non-anthropic body used an anthropic envelope: %s", sample.body)
			}
			errObj, _ := parsed["error"].(map[string]any)
			if errObj["type"] != sample.kind || errObj["message"] != sample.message {
				t.Fatalf("openai error = %#v", errObj)
			}
		}
	}
}

func TestModelAutoDowngradeRewritesJSONAndSetsHeader(t *testing.T) {
	seen := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	tracker, err := budget.NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	if tracker.ChargeUSD(budget.ProviderOpenAI, "gpt-5.4", 81) {
		t.Fatal("pre-test charge tripped the tracker")
	}
	recorder := &captureRecorder{}
	f := newTrackerFixtureWithConfig(t, scanner.ModeRedact, tracker, upstream, recorder, nil,
		func(cfg *Config) {
			cfg.DowngradeAt = 0.80
			cfg.FallbackModel = "gpt-4o-mini"
		})

	requestBody := `{"model":"gpt-5.4","messages":[{"role":"user","content":"keep going"}]}`
	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get(modelDowngradedHeader); got != "gpt-4o-mini" {
		t.Fatalf("%s = %q", modelDowngradedHeader, got)
	}
	got := <-seen
	var payload struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal([]byte(got), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Model != "gpt-4o-mini" {
		t.Fatalf("upstream model = %q", payload.Model)
	}
	downgrades := recorder.downgradesSnapshot()
	if len(downgrades) != 1 || downgrades[0] != "openai/gpt-5.4/gpt-4o-mini" {
		t.Fatalf("downgrade events = %v", downgrades)
	}
}

func TestRewriteJSONModelTable(t *testing.T) {
	tests := []struct {
		name     string
		body     string
		fallback string
		want     string
		original string
		changed  bool
	}{
		{
			name:     "replaces top-level model",
			body:     `{"model":"gpt-5.4","messages":[]}`,
			fallback: "gpt-4o-mini",
			want:     `{"messages":[],"model":"gpt-4o-mini"}`,
			original: "gpt-5.4",
			changed:  true,
		},
		{
			name:     "already fallback",
			body:     `{"model":"gpt-4o-mini"}`,
			fallback: "gpt-4o-mini",
			want:     `{"model":"gpt-4o-mini"}`,
		},
		{
			name:     "missing model",
			body:     `{"messages":[]}`,
			fallback: "gpt-4o-mini",
			want:     `{"messages":[]}`,
		},
		{
			name:     "malformed JSON",
			body:     `{"model":`,
			fallback: "gpt-4o-mini",
			want:     `{"model":`,
		},
		{
			name:     "empty fallback",
			body:     `{"model":"gpt-5.4"}`,
			fallback: " ",
			want:     `{"model":"gpt-5.4"}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, original, changed := rewriteJSONModel([]byte(test.body), test.fallback)
			if string(got) != test.want || original != test.original || changed != test.changed {
				t.Fatalf("rewrite = %s, original=%q, changed=%t; want %s, %q, %t",
					got, original, changed, test.want, test.original, test.changed)
			}
		})
	}
}

func TestShadowModePassesThroughSecretLoopBudgetAndStreamMutation(t *testing.T) {
	seen := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- string(body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"model\":\"gpt-5.4\",\"choices\":[],\"usage\":{\"prompt_tokens\":1000000,\"completion_tokens\":0}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	})
	tracker, err := budget.NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	if tracker.ChargeUSD(budget.ProviderOpenAI, "gpt-5.4", 0.6) {
		t.Fatal("pre-test charge tripped the tracker")
	}
	tracker.SetShadow(true)
	loop := guard.New(guard.Config{Threshold: 1, Window: time.Minute})
	recorder := &captureRecorder{}
	f := newTrackerFixtureWithConfig(t, scanner.ModeShadow, tracker, upstream, recorder, loop,
		func(cfg *Config) {
			cfg.DowngradeAt = 0.5
			cfg.FallbackModel = "gpt-4o-mini"
		})

	requestBody := `{"model":"gpt-5.4","stream":true,"messages":[{"role":"user","content":"OPENAI_API_KEY=sk-proj-AbCdEf0123456789AbCdEf"}]}`
	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(requestBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	gotResponse, readErr := io.ReadAll(resp.Body)
	if readErr != nil {
		t.Fatalf("shadow stream aborted: %v", readErr)
	}
	if !strings.Contains(string(gotResponse), "[DONE]") {
		t.Fatalf("shadow stream incomplete: %s", gotResponse)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get(modelDowngradedHeader); got != "" {
		t.Fatalf("shadow mode set downgrade header %q", got)
	}
	if got := <-seen; got != requestBody {
		t.Fatalf("shadow request was mutated:\n got %s\nwant %s", got, requestBody)
	}
	stats := f.proxy.Stats()
	if stats.ShadowWouldBlock == 0 || stats.ShadowWouldTrip == 0 || stats.ShadowSavedUSD <= 0 {
		t.Fatalf("shadow stats = %+v", stats)
	}
	if !tracker.WouldTrip() || tracker.Tripped() {
		t.Fatalf("tracker shadow state: tripped=%t wouldTrip=%t", tracker.Tripped(), tracker.WouldTrip())
	}
	findings, trips := recorder.shadowSnapshot()
	if len(findings) != 1 || findings[0].Type != scanner.TypeOpenAI || len(trips) == 0 {
		t.Fatalf("shadow recorder findings=%+v trips=%v", findings, trips)
	}
}

func TestEstimateOutputTokensUsesDeclaredLimit(t *testing.T) {
	declared := []byte(`{"model":"gpt-4o","max_tokens":128,"messages":[]}`)
	if got := estimateOutputTokens(declared); got != 128 {
		t.Fatalf("declared output tokens = %d, want 128", got)
	}
	capped := []byte(`{"max_tokens":999999}`)
	if got := estimateOutputTokens(capped); got != maxAvoidedOutputTokens {
		t.Fatalf("capped output tokens = %d, want %d", got, maxAvoidedOutputTokens)
	}
	if estimateOutputTokens(nil) != 0 {
		t.Fatal("empty body estimated an output")
	}
	plain := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`)
	if got := estimateOutputTokens(plain); got != defaultAvoidedOutputTokens {
		t.Fatalf("default output tokens = %d, want %d", got, defaultAvoidedOutputTokens)
	}
}

// Upstream 401s record no usage. The loop stop must still price the payload
// (input bytes/4 plus a default output) so Estimated saved is not $0.
func TestLoopStopAfterUnchargedErrorsRecordsAvoidedSpend(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`)
	})
	recorder := &captureRecorder{}
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	detector := guard.New(guard.Config{
		Threshold: 3,
		Window:    time.Minute,
		Now:       func() time.Time { return now },
	})
	f := newConfiguredFixture(t, scanner.ModeRedact, 10, upstream, recorder, detector)
	body := `{"model":"claude-sonnet-4","messages":[{"role":"user","content":"same failing edit"}]}`
	payload := []byte(body)
	input := estimateInputTokens(payload)
	output := estimateOutputTokens(payload)
	want := (float64(input)*3 + float64(output)*15) / 1_000_000
	if priced := f.tracker.EstimateAvoidedUSD(budget.ProviderAnthropic, "claude-sonnet-4", input, output); math.Abs(priced-want) > 1e-12 || want <= 0 {
		t.Fatalf("priced = %v, manual = %v", priced, want)
	}

	post := func() *http.Response {
		t.Helper()
		resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	for attempt := 1; attempt <= 2; attempt++ {
		resp := post()
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", attempt, resp.StatusCode)
		}
	}
	if got := f.tracker.SpentUSD(); got != 0 {
		t.Fatalf("uncharged 401s recorded spend %v", got)
	}

	resp := post()
	gotBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("loop status = %d body %s", resp.StatusCode, gotBody)
	}
	if string(gotBody) != loopStopBody(budget.ProviderAnthropic) {
		t.Fatalf("loop body = %s", gotBody)
	}
	if got := resp.Header.Get(blockedHeader); got != loopBreakerType {
		t.Fatalf("blocked header = %q", got)
	}
	costs := recorder.loopCostsSnapshot()
	if len(costs) != 1 || math.Abs(costs[0]-want) > 1e-12 {
		t.Fatalf("loop saved = %v, want %v", costs, want)
	}

	resp = post()
	repeatBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || string(repeatBody) != loopStopBody(budget.ProviderAnthropic) {
		t.Fatalf("repeat status = %d body = %s", resp.StatusCode, repeatBody)
	}
	if loops := recorder.loopsSnapshot(); len(loops) != 1 {
		t.Fatalf("loop events = %v", loops)
	}
	repeats := recorder.preflightCostsSnapshot()
	if len(repeats) != 1 || math.Abs(repeats[0]-want) > 1e-12 {
		t.Fatalf("repeat saved = %v, want %v", repeats, want)
	}
	if f.tracker.SpentUSD() != 0 {
		t.Fatal("loop stop charged the session")
	}
}

func TestBudgetStopRecordsPayloadSavingsAndOpenAIError(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("blocked request reached upstream")
	})
	tracker, err := budget.NewTracker(0.5)
	if err != nil {
		t.Fatal(err)
	}
	// A prior upstream failure can leave actual spend at the cap with no
	// useful per-request cost. The next blocked payload is still priced.
	if !tracker.ChargeUSD(budget.ProviderOpenAI, "gpt-4o", 0.5) {
		t.Fatal("precharge did not trip the breaker")
	}
	recorder := &captureRecorder{}
	f := newTrackerFixture(t, scanner.ModeRedact, tracker, upstream, recorder, nil)
	body := `{"model":"mystery-model","messages":[{"role":"user","content":"keep going anyway"}]}`
	payload := []byte(body)
	input := estimateInputTokens(payload)
	output := estimateOutputTokens(payload)
	want := (float64(input)*2.50 + float64(output)*10) / 1_000_000
	charging := (float64(input)*30 + float64(output)*180) / 1_000_000
	if math.Abs(want-charging) < 1e-12 || want <= 0 {
		t.Fatalf("savings rate collapsed onto the charging ceiling: want %v charging %v", want, charging)
	}

	resp, err := f.client().Post(f.front.URL+"/openai/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	gotBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("status = %d body %s", resp.StatusCode, gotBody)
	}
	if string(gotBody) != budgetStopBody(budget.ProviderOpenAI) {
		t.Fatalf("budget body = %s", gotBody)
	}
	if got := resp.Header.Get(blockedHeader); got != budgetBreakerType {
		t.Fatalf("blocked header = %q", got)
	}
	var parsed struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		} `json:"error"`
	}
	if err := json.Unmarshal(gotBody, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Error.Type != budgetBreakerType || !strings.Contains(parsed.Error.Message, "not an upstream rate limit") {
		t.Fatalf("openai error = %+v", parsed.Error)
	}
	costs := recorder.preflightCostsSnapshot()
	if len(costs) != 1 || math.Abs(costs[0]-want) > 1e-12 {
		t.Fatalf("budget saved = %v, want %v", costs, want)
	}
}

func TestInheritedUpstreamPathAndAuthHeaders(t *testing.T) {
	const bearer = "Bearer kfuse-test-token"
	const apiKey = "kfuse-test-api-key"
	var gotPath, gotAuth, gotKey string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotKey = r.Header.Get("X-Api-Key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	tracker, err := budget.NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	f := newTrackerFixtureWithConfig(t, scanner.ModeRedact, tracker, upstream, nil, nil, func(cfg *Config) {
		cfg.AnthropicTarget = strings.TrimRight(cfg.AnthropicTarget, "/") + "/anthropic"
	})

	req, err := http.NewRequest(http.MethodPost, f.front.URL+"/anthropic/v1/messages", strings.NewReader(`{"model":"claude","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", bearer)
	req.Header.Set("X-Api-Key", apiKey)
	resp, err := f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("anthropic status = %d", resp.StatusCode)
	}
	if gotPath != "/anthropic/v1/messages" {
		t.Fatalf("anthropic upstream path = %q", gotPath)
	}
	if gotAuth != bearer || gotKey != apiKey {
		t.Fatal("client auth headers were not forwarded unchanged")
	}

	t.Setenv("OPENAI_API_KEY", "kfuse-test-openai-key")
	req, err = http.NewRequest(http.MethodPost, f.front.URL+"/openai/v1/chat/completions", strings.NewReader(`{"model":"gpt-test","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = f.client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("openai status = %d", resp.StatusCode)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("openai upstream path = %q", gotPath)
	}
	if gotAuth != "Bearer kfuse-test-openai-key" || gotKey != "" {
		t.Fatal("openai request did not receive the environment bearer token")
	}
}

// TestProxyRedactsSecretsInToolResults covers the indirect-leak path: an agent
// ran Read, Grep, or Bash, and the tool output is sent back to the provider in
// the next request. Every credential in those tool_result strings must be
// replaced before the body leaves the machine.
func TestProxyRedactsSecretsInToolResults(t *testing.T) {
	seen := make(chan string, 1)
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		seen <- string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	secrets := []string{
		"sk-ant-api03-AbCdEf0123456789",
		"sk_live_AbCdEf0123456789ghIJkl",
		"sk_test_AbCdEf0123456789ghIJkl",
		"sk-proj-AbCdEf0123456789_ghIJkl",
		"re_AbCdEf0123456789ghIJklMNop",
		"ghp_1234567890abcdefghijklmnopqrstuvwxyz",
		"AKIAZZ7QW3XY4PQR8TST",
	}
	payload := map[string]any{
		"model":      "claude-sonnet-4-5",
		"max_tokens": 64,
		"messages": []any{
			map[string]any{
				"role": "assistant",
				"content": []any{
					map[string]any{"type": "tool_use", "id": "t1", "name": "Read", "input": map[string]any{"file_path": "README.md"}},
					map[string]any{"type": "tool_use", "id": "t2", "name": "Grep", "input": map[string]any{"pattern": "key"}},
					map[string]any{"type": "tool_use", "id": "t3", "name": "Bash", "input": map[string]any{"command": "printenv"}},
				},
			},
			map[string]any{
				"role": "user",
				"content": []any{
					map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "API_KEY=" + secrets[0]},
					map[string]any{"type": "tool_result", "tool_use_id": "t2", "content": "config.go:1: stripe(" + secrets[1] + ") replicate(" + secrets[2] + ")"},
					map[string]any{
						"type":        "tool_result",
						"tool_use_id": "t3",
						"content": "OPENAI_API_KEY=" + secrets[3] + "\nREPLICATE_API_TOKEN=" + secrets[4] +
							"\nGITHUB_TOKEN=" + secrets[5] + "\nAWS_ACCESS_KEY_ID=" + secrets[6],
					},
				},
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		responseBody, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d: %s", resp.StatusCode, responseBody)
	}
	_, _ = io.Copy(io.Discard, resp.Body)

	forwarded := <-seen
	for _, secret := range secrets {
		if strings.Contains(forwarded, secret) {
			t.Fatalf("tool_result secret reached upstream: %s", secret)
		}
	}
	if got := strings.Count(forwarded, scanner.RedactionMarker); got < len(secrets) {
		t.Fatalf("redaction markers = %d, want at least %d: %s", got, len(secrets), forwarded)
	}
	if stats := f.proxy.Stats(); stats.RedactedRequests != 1 || stats.SecretsCaught < int64(len(secrets)) {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestCompletionEndpointsRejectNonJSONContentType(t *testing.T) {
	var hits int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	f := newFixture(t, scanner.ModeRedact, 10, upstream)

	for _, path := range []string{
		"/anthropic/v1/messages",
		"/openai/v1/chat/completions",
		"/custom/litellm/v1/chat/completions",
	} {
		resp, err := f.client().Post(f.front.URL+path, "text/plain", strings.NewReader(`{"model":"gpt-4o-mini","messages":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		var payload errorPayload
		decodeErr := json.NewDecoder(resp.Body).Decode(&payload)
		resp.Body.Close()
		if decodeErr != nil {
			t.Fatalf("%s: decode: %v", path, decodeErr)
		}
		if resp.StatusCode != http.StatusUnsupportedMediaType || payload.Error.Type != "kfuse_unsupported_content_type" {
			t.Fatalf("%s: status=%d type=%q", path, resp.StatusCode, payload.Error.Type)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("non-JSON completion requests reached upstream %d time(s)", got)
	}

	resp, err := f.client().Post(f.front.URL+"/openai/v1/files", "text/plain", strings.NewReader("plain upload"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("non-completion endpoint status = %d, want 200", resp.StatusCode)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("non-completion endpoint hits = %d, want 1", got)
	}
}

func TestReadInspectableRequestIdentityLimit(t *testing.T) {
	if _, _, err := readInspectableRequestLimit(strings.NewReader("12345"), "", 4); !errors.Is(err, errIdentityRequestLimit) {
		t.Fatalf("over-limit error = %v, want %v", err, errIdentityRequestLimit)
	}
	body, wasGzip, err := readInspectableRequestLimit(strings.NewReader("1234"), "", 4)
	if err != nil || wasGzip || string(body) != "1234" {
		t.Fatalf("at-limit body = %q gzip=%t err=%v", body, wasGzip, err)
	}
}

func TestEstimateInputTokensDiscountsBase64Images(t *testing.T) {
	plain := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hello"}]}`)
	if got, want := estimateInputTokens(plain), int64((len(plain)+3)/4); got != want {
		t.Fatalf("plain tokens = %d, want %d", got, want)
	}

	payload := strings.Repeat("A", 20000)
	dataURI := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + payload + `"}}]}]}`)
	want := int64((len(dataURI)-len(payload)+3)/4) + imageInputTokenEstimate
	if got := estimateInputTokens(dataURI); got != want {
		t.Fatalf("data URI tokens = %d, want %d", got, want)
	}

	anthropic := []byte(`{"model":"claude","messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + payload + `"}}]}]}`)
	want = int64((len(anthropic)-len(payload)+3)/4) + imageInputTokenEstimate
	if got := estimateInputTokens(anthropic); got != want {
		t.Fatalf("anthropic image tokens = %d, want %d", got, want)
	}

	two := []byte(`{"messages":[{"content":[{"image_url":{"url":"data:image/png;base64,` + payload + `"}},{"image_url":{"url":"data:image/png;base64,` + payload + `"}}]}]}`)
	want = int64((len(two)-2*len(payload)+3)/4) + 2*imageInputTokenEstimate
	if got := estimateInputTokens(two); got != want {
		t.Fatalf("two image tokens = %d, want %d", got, want)
	}

	notImage := []byte(`{"data":"` + payload + `"}`)
	if got, want := estimateInputTokens(notImage), int64((len(notImage)+3)/4); got != want {
		t.Fatalf("non-image base64 tokens = %d, want %d", got, want)
	}
	if estimateInputTokens(nil) != 0 {
		t.Fatal("nil body estimated tokens")
	}
}

func TestSecretBlockRollsBackLoopObservation(t *testing.T) {
	var hits int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	detector := guard.New(guard.Config{Threshold: 3, Window: time.Minute})
	f := newConfiguredFixture(t, scanner.ModeBlock, 10, upstream, nil, detector)

	secretBody := `{"model":"claude-opus-5","messages":[{"role":"user","content":"OPENAI_API_KEY=sk-proj-AbCdEf0123456789AbCdEf"},{"role":"assistant","content":"noted"},{"role":"user","content":"same failing test"}]}`
	for attempt := 1; attempt <= 3; attempt++ {
		resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(secretBody))
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("secret attempt %d status = %d body = %s", attempt, resp.StatusCode, got)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("secret requests reached upstream %d time(s)", got)
	}

	cleanBody := `{"model":"claude-opus-5","messages":[{"role":"user","content":"no secret here"},{"role":"assistant","content":"noted"},{"role":"user","content":"same failing test"}]}`
	resp, err := f.client().Post(f.front.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(cleanBody))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("clean retry status = %d body = %s", resp.StatusCode, got)
	}
	if gotHits := atomic.LoadInt32(&hits); gotHits != 1 {
		t.Fatalf("clean retry upstream hits = %d, want 1", gotHits)
	}
	if stats := f.proxy.Stats(); stats.LoopRejected != 0 {
		t.Fatalf("secret blocks polluted the loop breaker: %+v", stats)
	}
}
