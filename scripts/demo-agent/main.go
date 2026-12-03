// Command demo-agent is a deterministic fake coding agent used by demo.tape.
//
// It starts a local mock Anthropic upstream, sends a tool result containing
// fake credentials through the kfuse proxy (from ANTHROPIC_BASE_URL), then
// retries after the budget breaker trips. The mock upstream prints the payload
// it received, which shows kfuse's redaction markers. This is demo tooling and
// is not part of the kfuse binary.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Keep mockAddr in sync with scripts/demo-setup.sh, which writes the temporary
// kfuse config pointing anthropic_upstream at this address.
const mockAddr = "127.0.0.1:44771"

const demoModel = "claude-opus-4-5"

// The credentials are deliberately fake, match kfuse's detection rules, and
// are not in the built-in documentation-example allowlist.
var demoRequest = []byte(`{
  "model": "claude-opus-4-5",
  "max_tokens": 1024,
  "messages": [
    {
      "role": "user",
      "content": [
        {
          "type": "tool_result",
          "tool_use_id": "toolu_demo",
          "content": "deploy log:\nAWS_ACCESS_KEY_ID=AKIAZZ7QW3XY4PQR8TST\nANTHROPIC_API_KEY=sk-ant-api03-AbCdEf0123456789"
        }
      ]
    }
  ]
}`)

func main() {
	base := strings.TrimRight(os.Getenv("ANTHROPIC_BASE_URL"), "/")
	if base == "" {
		fmt.Fprintln(os.Stderr, "demo-agent: ANTHROPIC_BASE_URL is not set; run this under `kfuse run`")
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", mockAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "demo-agent: start mock upstream on %s: %v\n", mockAddr, err)
		os.Exit(1)
	}
	mock := &http.Server{Handler: http.HandlerFunc(mockUpstream)}
	go func() {
		_ = mock.Serve(ln)
	}()
	defer func() {
		_ = mock.Close()
	}()

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}

	fmt.Println("agent: sending a tool result that leaked two credentials...")
	resp, err := post(context.Background(), client, base+"/v1/messages")
	if err != nil {
		fmt.Printf("agent: request aborted: %v\n", err)
	} else {
		_, readErr := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			fmt.Printf("agent: HTTP %d, then kfuse aborted the stream (budget trip)\n", resp.StatusCode)
		} else {
			fmt.Printf("agent: HTTP %d (stream completed unexpectedly)\n", resp.StatusCode)
		}
	}

	time.Sleep(200 * time.Millisecond)
	fmt.Println("agent: retrying in the runaway loop...")
	resp, err = post(context.Background(), client, base+"/v1/messages")
	if err != nil {
		fmt.Printf("agent: retry failed: %v\n", err)
		return
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	fmt.Printf("agent: HTTP %d\n", resp.StatusCode)
	fmt.Printf("agent: %s\n", strings.TrimSpace(string(body)))
}

func post(ctx context.Context, client *http.Client, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(demoRequest))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	return client.Do(req)
}

func mockUpstream(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "could not read body", http.StatusBadRequest)
		return
	}

	fmt.Println("upstream: outbound payload arrived already sanitized by kfuse:")
	printRedacted(body)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	// 220,000 input tokens at Opus rates is about $1.10, enough to trip the
	// demo's $1.00 budget on the first usage event.
	fmt.Fprintf(w,
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_demo\",\"model\":%q,\"usage\":{\"input_tokens\":220000,\"output_tokens\":1}}}\n\n",
		demoModel)
	flush(flusher)
	fmt.Println("upstream: reported 220,000 input tokens (~$1.10 at Opus rates)")
	time.Sleep(150 * time.Millisecond)

	fmt.Fprint(w,
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":2}}\n\n")
	flush(flusher)
}

func flush(f http.Flusher) {
	if f != nil {
		f.Flush()
	}
}

// printRedacted walks the forwarded JSON and prints only lines carrying kfuse
// redaction markers, so the demo shows that the raw credentials never reached
// the mock upstream.
func printRedacted(body []byte) {
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		fmt.Println("  <could not decode forwarded payload>")
		return
	}

	found := 0
	var walk func(any)
	walk = func(value any) {
		switch v := value.(type) {
		case string:
			for _, line := range strings.Split(v, "\n") {
				if strings.Contains(line, "[KFUSE_REDACTED:") {
					fmt.Printf("  %s\n", line)
					found++
				}
			}
		case []any:
			for _, item := range v {
				walk(item)
			}
		case map[string]any:
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(doc)
	if found == 0 {
		fmt.Println("  <no redaction markers found>")
	}
}
