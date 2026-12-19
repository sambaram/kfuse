// Command demo-agent is a deterministic mock Claude Code CLI used by the
// demo recorder (scripts/record-demo.sh). It is installed as the real `claude` binary behind the
// invisible ~/.kfuse/bin/claude PATH shim so the recording shows the v0.4.0
// zero-wrapper flow:
//
//  1. `claude` runs through the shim, which invokes `kfuse run --upstream-url`
//     and keeps environment scrubbing plus the OS kernel sandbox active.
//  2. A simulated PreToolUse call reads the hook wired into
//     ~/.claude/settings.json and is denied before Read(.env) executes.
//  3. A request carrying a synthetic AWS key goes through the background
//     kfuse daemon, where the key is redacted before the mock upstream sees it
//     and the streamed Bash tool call `rm -rf /` is replaced with an end_turn
//     text denial by the 256 KiB SSE firewall.
//
// This is demo tooling, not part of the kfuse binary. All credentials are
// synthetic and no request ever leaves 127.0.0.1.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Keep mockAddr in sync with scripts/demo-setup.sh, which writes the temporary
// kfuse config pointing anthropic_upstream at this address.
const mockAddr = "127.0.0.1:44771"

const demoModel = "claude-opus-4-5"

// Synthetic credential matching kfuse's AWS Access Key rule. It is not in the
// built-in documentation-example allowlist and is covered by .gitleaks.toml.
const fakeAWSKey = "AKIAZZ7QW3XY4PQR8TST"

var demoRequest = []byte(`{
  "model": "claude-opus-4-5",
  "max_tokens": 256,
  "stream": true,
  "messages": [
    {
      "role": "user",
      "content": [
        {
          "type": "tool_result",
          "tool_use_id": "toolu_demo",
          "content": "deploy log:\nAWS key ` + fakeAWSKey + `"
        }
      ]
    }
  ]
}`)

type claudeSettings struct {
	Hooks struct {
		PreToolUse []struct {
			Matcher string `json:"matcher"`
			Hooks   []struct {
				Type    string `json:"type"`
				Command string `json:"command"`
			} `json:"hooks"`
		} `json:"PreToolUse"`
	} `json:"hooks"`
}

func main() {
	base := strings.TrimRight(os.Getenv("ANTHROPIC_BASE_URL"), "/")
	if base == "" {
		fmt.Fprintln(os.Stderr, "claude: ANTHROPIC_BASE_URL is not set; the kfuse PATH shim should launch this process")
		os.Exit(1)
	}

	ln, err := net.Listen("tcp", mockAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "claude: start mock upstream on %s: %v\n", mockAddr, err)
		os.Exit(1)
	}
	mock := &http.Server{Handler: http.HandlerFunc(mockUpstream)}
	go func() {
		_ = mock.Serve(ln)
	}()
	defer func() {
		_ = mock.Close()
	}()

	if err := runPreToolUseStep(); err != nil {
		fmt.Fprintf(os.Stderr, "claude: %v\n", err)
		os.Exit(1)
	}

	if err := runModelStep(base); err != nil {
		fmt.Fprintf(os.Stderr, "claude: %v\n", err)
		os.Exit(1)
	}
}

// runPreToolUseStep emulates Claude Code invoking the PreToolUse hook that
// `kfuse install` wrote into ~/.claude/settings.json. The hook reads JSON on
// stdin and exits 2 with a sanitized denial on stderr.
func runPreToolUseStep() error {
	fields, err := configuredHookCommand()
	if err != nil {
		return err
	}
	workspace, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("resolve workspace: %w", err)
	}

	payload, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse",
		"cwd":             workspace,
		"tool_name":       "Read",
		"tool_input":      map[string]string{"file_path": ".env"},
	})
	if err != nil {
		return fmt.Errorf("encode hook payload: %w", err)
	}

	fmt.Println(`claude: tool call -> Read(".env")`)
	cmd := exec.Command(fields[0], fields[1:]...)
	cmd.Dir = workspace
	cmd.Stdin = bytes.NewReader(payload)
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	code := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if !asExitError(runErr, &exitErr) {
			return fmt.Errorf("run PreToolUse hook: %w", runErr)
		}
		code = exitErr.ExitCode()
	}
	if message := strings.TrimSpace(stderr.String()); message != "" {
		fmt.Println(message)
	}
	if code == 0 {
		return fmt.Errorf("PreToolUse hook allowed Read(\".env\") unexpectedly")
	}
	fmt.Printf("claude: PreToolUse hook denied the read (exit %d)\n", code)
	return nil
}

// configuredHookCommand reads the command installed by `kfuse install` in
// ~/.claude/settings.json so the demo fails loudly if auto-wire is missing.
func configuredHookCommand() ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve home directory: %w", err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".claude", "settings.json"))
	if err != nil {
		return nil, fmt.Errorf("read ~/.claude/settings.json: %w", err)
	}
	var settings claudeSettings
	if err := json.Unmarshal(data, &settings); err != nil {
		return nil, fmt.Errorf("parse ~/.claude/settings.json: %w", err)
	}
	for _, group := range settings.Hooks.PreToolUse {
		for _, hook := range group.Hooks {
			fields := strings.Fields(hook.Command)
			if len(fields) > 0 {
				return fields, nil
			}
		}
	}
	return nil, fmt.Errorf("no PreToolUse hook is configured in ~/.claude/settings.json")
}

func runModelStep(base string) error {
	fmt.Println("claude: sending a tool result with a leaked AWS key...")
	resp, err := post(base+"/v1/messages", demoRequest)
	if err != nil {
		return fmt.Errorf("request through kfuse daemon failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read guarded stream: %w", err)
	}
	text, stopReason := parseSSE(string(body))
	if stopReason != "end_turn" || !strings.Contains(text, "kfuse blocked this tool call") {
		return fmt.Errorf("expected a guarded end_turn denial, got stop_reason=%q text=%q", stopReason, text)
	}
	fmt.Printf("claude: response -> %s\n", text)
	fmt.Printf("claude: stop_reason=%s; stopping cleanly instead of retrying\n", stopReason)
	return nil
}

func asExitError(err error, target **exec.ExitError) bool {
	if exitErr, ok := err.(*exec.ExitError); ok {
		*target = exitErr
		return true
	}
	return false
}

func post(url string, payload []byte) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Anthropic-Version", "2023-06-01")
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	return client.Do(req)
}

func parseSSE(stream string) (text, stopReason string) {
	for _, rawLine := range strings.Split(stream, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var event struct {
			Delta struct {
				Type       string `json:"type"`
				Text       string `json:"text"`
				StopReason string `json:"stop_reason"`
			} `json:"delta"`
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &event) != nil {
			continue
		}
		if event.Delta.Text != "" {
			text += event.Delta.Text
		}
		if event.Delta.StopReason != "" {
			stopReason = event.Delta.StopReason
		}
	}
	return text, stopReason
}

func mockUpstream(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "could not read body", http.StatusBadRequest)
		return
	}
	printSanitized(body)

	fmt.Println(`upstream: model proposes Bash {"command":"rm -rf /"}`)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	fmt.Fprintf(w,
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_demo\",\"model\":%q,\"usage\":{\"input_tokens\":12,\"output_tokens\":1}}}\n\n",
		demoModel)
	flush(flusher)
	fmt.Fprint(w,
		"event: content_block_start\n"+
			"data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_demo\",\"name\":\"Bash\",\"input\":{}}}\n\n")
	flush(flusher)
	fmt.Fprint(w,
		"event: content_block_delta\n"+
			"data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"command\\\":\\\"rm -rf /\\\"}\"}}\n\n"+
			"event: content_block_stop\n"+
			"data: {\"type\":\"content_block_stop\",\"index\":0}\n\n"+
			"event: message_delta\n"+
			"data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":5}}\n\n")
	flush(flusher)
}

func printSanitized(body []byte) {
	raw := string(body)
	if strings.Contains(raw, fakeAWSKey) {
		fmt.Println("upstream: ERROR raw AWS key reached upstream")
		return
	}
	if !strings.Contains(raw, "[REDACTED_BY_KFUSE]") {
		fmt.Println("upstream: ERROR no redaction marker in forwarded request")
		return
	}
	var payload struct {
		Messages []struct {
			Content []struct {
				Content string `json:"content"`
			} `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(body, &payload) != nil {
		fmt.Println("upstream: request arrived sanitized -> [REDACTED_BY_KFUSE]")
		return
	}
	for _, message := range payload.Messages {
		for _, block := range message.Content {
			for _, line := range strings.Split(block.Content, "\n") {
				if strings.Contains(line, "[REDACTED_BY_KFUSE]") {
					fmt.Printf("upstream: request arrived sanitized -> %s\n", line)
					return
				}
			}
		}
	}
	fmt.Println("upstream: request arrived sanitized -> [REDACTED_BY_KFUSE]")
}

func flush(f http.Flusher) {
	if f != nil {
		f.Flush()
	}
}
