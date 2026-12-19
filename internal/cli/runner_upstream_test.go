package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/scanner"
)

func TestDaemonBaseURLValidation(t *testing.T) {
	valid := []struct {
		raw  string
		want string
	}{
		{"http://127.0.0.1:8787", "http://127.0.0.1:8787"},
		{" http://127.0.0.1:8787/ ", "http://127.0.0.1:8787"},
		{"https://proxy.example", "https://proxy.example"},
	}
	for _, tt := range valid {
		got, err := DaemonBaseURL(tt.raw)
		if err != nil {
			t.Errorf("DaemonBaseURL(%q): %v", tt.raw, err)
			continue
		}
		if got != tt.want {
			t.Errorf("DaemonBaseURL(%q) = %q, want %q", tt.raw, got, tt.want)
		}
	}
	invalid := []string{
		"",
		"127.0.0.1:8787",
		"ftp://127.0.0.1:8787",
		"http://",
		"http://127.0.0.1:8787/path",
		"http://127.0.0.1:8787/?x=1",
		"http://user:pass@127.0.0.1:8787",
	}
	for _, raw := range invalid {
		if got, err := DaemonBaseURL(raw); err == nil {
			t.Errorf("DaemonBaseURL(%q) = %q, want error", raw, got)
		}
	}
}

func TestRunnerRejectsInvalidUpstreamURLBeforeLaunch(t *testing.T) {
	runner := NewRunner(Options{
		UpstreamURL: "ftp://127.0.0.1:1",
		Command:     []string{"definitely-not-executed"},
	})
	if _, err := runner.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "--upstream-url") {
		t.Fatalf("Run error = %v, want --upstream-url validation error", err)
	}
}

func TestServeHealthEndpoint(t *testing.T) {
	var stderr bytes.Buffer
	temp := t.TempDir()
	addr, done, cancel := startServe(t, ServeOptions{
		BudgetUSD: 1,
		Mode:      scanner.ModeRedact,
		Port:      0,
		Stderr:    &stderr,
		LogPath:   filepath.Join(temp, "latest.log"),
		StatePath: filepath.Join(temp, "state.json"),
		AuditPath: filepath.Join(temp, "audit.jsonl"),
	})
	resp, err := http.Get("http://" + addr.String() + "/health")
	if err != nil {
		cancel()
		t.Fatalf("GET /health: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	cancel()
	got := <-done
	if got.err != nil {
		t.Fatalf("Serve: %v", got.err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != `{"status":"ok"}` {
		t.Fatalf("GET /health = %d %q", resp.StatusCode, string(body))
	}
}

func TestRunnerUpstreamURLRoutesThroughDaemonAndKeepsSandboxing(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_DAEMON_HELPER") == "1" {
		base := os.Getenv("ANTHROPIC_BASE_URL")
		fmt.Println("ANTHROPIC=" + base)
		fmt.Println("OPENAI=" + os.Getenv("OPENAI_BASE_URL"))
		fmt.Println("SECRET=[" + os.Getenv("DEPLOY_SECRET") + "]")
		fmt.Println("MARKER=" + os.Getenv("KFUSE_TEST_MARKER"))
		resp, err := http.Post(base+"/v1/messages", "application/json", strings.NewReader(`{"ok":true}`))
		if err != nil {
			fmt.Println("HTTP=error")
			os.Exit(1)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		fmt.Printf("HTTP=%d SSE=%t\n", resp.StatusCode, strings.Contains(string(body), "message_stop"))
		os.Exit(0)
	}

	var gotPath, gotBody string
	daemonServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotPath = r.URL.Path
		gotBody = string(body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
	}))
	defer daemonServer.Close()

	temp := t.TempDir()
	logPath := filepath.Join(temp, "latest.log")
	statePath := filepath.Join(temp, "state.json")
	auditPath := filepath.Join(temp, "audit.jsonl")
	var stdout, stderr bytes.Buffer
	env := append(os.Environ(),
		"GO_WANT_KFUSE_DAEMON_HELPER=1",
		"DEPLOY_SECRET=must-be-scrubbed",
		"KFUSE_TEST_MARKER=preserved",
		"ANTHROPIC_BASE_URL=https://stale.example/anthropic",
		"OPENAI_BASE_URL=https://stale.example/openai",
	)
	runner := NewRunner(Options{
		UpstreamURL:      daemonServer.URL,
		Command:          []string{os.Args[0], "-test.run=TestRunnerUpstreamURLRoutesThroughDaemonAndKeepsSandboxing"},
		Stdin:            strings.NewReader(""),
		Stdout:           &stdout,
		Stderr:           &stderr,
		Env:              env,
		SandboxMode:      "warn",
		SandboxWorkspace: temp,
		ScrubEnv:         true,
		LogPath:          logPath,
		StatePath:        statePath,
		AuditPath:        auditPath,
	})
	summary, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v (stderr: %s)", err, stderr.String())
	}
	if summary.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr: %s", summary.ExitCode, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"ANTHROPIC=" + daemonServer.URL + "/anthropic",
		"OPENAI=" + daemonServer.URL + "/openai/v1",
		"SECRET=[]",
		"MARKER=preserved",
		"HTTP=200 SSE=true",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("child output missing %q:\n%s", want, out)
		}
	}
	if gotPath != "/anthropic/v1/messages" {
		t.Fatalf("daemon path = %q, want /anthropic/v1/messages", gotPath)
	}
	if gotBody != `{"ok":true}` {
		t.Fatalf("daemon body = %q", gotBody)
	}
	errText := stderr.String()
	for _, want := range []string{"active daemon proxy: " + daemonServer.URL, "sandbox dry-run", "DEPLOY_SECRET"} {
		if !strings.Contains(errText, want) {
			t.Fatalf("stderr missing %q:\n%s", want, errText)
		}
	}
	for _, path := range []string{logPath, statePath, auditPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("daemon mode created local session file %s: %v", path, err)
		}
	}
}
