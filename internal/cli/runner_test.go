package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/state"
)

func TestEnvWithOverridesPreservesAndReplaces(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"ANTHROPIC_BASE_URL=https://old.example",
		"OPENAI_BASE_URL=https://old.example",
		"KFUSE_TEST_MARKER=preserved",
	}
	out := envWithOverrides(base,
		[2]string{"ANTHROPIC_BASE_URL", "http://127.0.0.1:1111/anthropic"},
		[2]string{"OPENAI_BASE_URL", "http://127.0.0.1:1111/openai"},
	)

	if countEnv(out, "ANTHROPIC_BASE_URL") != 1 || countEnv(out, "OPENAI_BASE_URL") != 1 {
		t.Fatalf("duplicate base URL entries: %v", out)
	}
	if value, _ := lookupEnv(out, "ANTHROPIC_BASE_URL"); value != "http://127.0.0.1:1111/anthropic" {
		t.Fatalf("anthropic value = %q", value)
	}
	if value, _ := lookupEnv(out, "OPENAI_BASE_URL"); value != "http://127.0.0.1:1111/openai" {
		t.Fatalf("openai value = %q", value)
	}
	if value, _ := lookupEnv(out, "KFUSE_TEST_MARKER"); value != "preserved" {
		t.Fatalf("marker = %q", value)
	}
	if value, _ := lookupEnv(out, "PATH"); value != "/usr/bin" {
		t.Fatalf("PATH = %q", value)
	}
}

func TestPrintSummaryShowsShadowDryRunSavings(t *testing.T) {
	var out bytes.Buffer
	printSummary(&out, Summary{
		BudgetUSD:        2,
		ShadowWouldBlock: 3,
		ShadowWouldTrip:  2,
		ShadowSavedUSD:   0.75,
	})
	text := out.String()
	if !strings.Contains(text, "SHADOW DRY-RUN") ||
		!strings.Contains(text, "would block 3 secret leak(s)") ||
		!strings.Contains(text, "would trip 2 time(s)") ||
		!strings.Contains(text, "estimated savings $0.750000") {
		t.Fatalf("shadow summary missing:\n%s", text)
	}
}

func TestRunnerUploadsSanitizedCloudEvents(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_CLOUD_HELPER") == "1" {
		os.Exit(0)
	}
	bodies := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/policy":
			http.NotFound(w, r)
		case "/api/v1/events":
			body, _ := io.ReadAll(r.Body)
			select {
			case bodies <- string(body):
			default:
			}
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"status":"accepted"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := cloud.NewClient(cloud.Credentials{CloudURL: server.URL, Token: "tok_test"}, server.Client())
	if err != nil {
		t.Fatalf("cloud.NewClient: %v", err)
	}

	var stdout, stderr bytes.Buffer
	runner := NewRunner(Options{
		BudgetUSD:            1,
		Mode:                 scanner.ModeRedact,
		Command:              []string{os.Args[0], "-test.run=TestRunnerUploadsSanitizedCloudEvents"},
		Stdin:                strings.NewReader(""),
		Stdout:               &stdout,
		Stderr:               &stderr,
		Env:                  append(os.Environ(), "GO_WANT_KFUSE_CLOUD_HELPER=1"),
		LogPath:              filepath.Join(t.TempDir(), "latest.log"),
		StatePath:            filepath.Join(t.TempDir(), "state.json"),
		AuditPath:            filepath.Join(t.TempDir(), "audit.jsonl"),
		AgentType:            "claude",
		Cloud:                client,
		CloudPolicyTimeout:   time.Second,
		CloudRefreshInterval: time.Hour,
		AutoUpdatePricing:    false,
	})
	if _, err := runner.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v, stderr=%s", err, stderr.String())
	}
	select {
	case payload := <-bodies:
		if !strings.Contains(payload, `"event_type":"session_summary"`) {
			t.Fatalf("cloud payload = %s", payload)
		}
		for _, forbidden := range []string{"prompt", "request_body", "source_code", "file_path", "hostname"} {
			if strings.Contains(payload, forbidden) {
				t.Fatalf("cloud payload contains %q: %s", forbidden, payload)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no sanitized cloud event batch was uploaded")
	}
}

func TestRunnerInjectsEnvironmentAndPrintsSummary(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_HELPER") == "1" {
		fmt.Println("ANTHROPIC=" + os.Getenv("ANTHROPIC_BASE_URL"))
		fmt.Println("OPENAI=" + os.Getenv("OPENAI_BASE_URL"))
		fmt.Println("MARKER=" + os.Getenv("KFUSE_MARKER"))
		os.Exit(0)
	}

	var stdout, stderr bytes.Buffer
	env := append(os.Environ(),
		"GO_WANT_KFUSE_HELPER=1",
		"KFUSE_MARKER=preserved",
	)
	runner := NewRunner(Options{
		BudgetUSD: 1.00,
		Mode:      scanner.ModeRedact,
		Command:   []string{os.Args[0], "-test.run=TestRunnerInjectsEnvironmentAndPrintsSummary"},
		Stdin:     strings.NewReader(""),
		Stdout:    &stdout,
		Stderr:    &stderr,
		Env:       env,
		LogPath:   filepath.Join(t.TempDir(), "latest.log"),
		StatePath: filepath.Join(t.TempDir(), "state.json"),
		AuditPath: filepath.Join(t.TempDir(), "audit.jsonl"),
	})
	summary, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v (stderr: %s)", err, stderr.String())
	}
	if summary.ExitCode != 0 {
		t.Fatalf("exit code = %d (stderr: %s)", summary.ExitCode, stderr.String())
	}

	out := stdout.String()
	if !strings.Contains(out, "ANTHROPIC=http://127.0.0.1:") || !strings.Contains(out, "/anthropic") {
		t.Fatalf("child did not see injected Anthropic base URL:\n%s", out)
	}
	if !strings.Contains(out, "OPENAI=http://127.0.0.1:") || !strings.Contains(out, "/openai") {
		t.Fatalf("child did not see injected OpenAI base URL:\n%s", out)
	}
	if !strings.Contains(out, "MARKER=preserved") {
		t.Fatalf("child environment was not preserved:\n%s", out)
	}
	if !strings.Contains(stderr.String(), "SESSION SUMMARY") {
		t.Fatalf("missing summary:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "secrets caught") {
		t.Fatalf("summary missing secret count:\n%s", stderr.String())
	}
}

func TestRunnerRejectsMissingCommandAndBadBudget(t *testing.T) {
	if _, err := NewRunner(Options{}).Run(context.Background()); err == nil {
		t.Fatal("expected missing-command error")
	}
	if _, err := NewRunner(Options{
		BudgetUSD: 0,
		Command:   []string{"does-not-matter"},
	}).Run(context.Background()); err == nil {
		t.Fatal("expected invalid-budget error")
	}
}

func TestRunnerWritesLiveAlertsToSessionLog(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_ALERT_HELPER") == "1" {
		client := &http.Client{Timeout: 5 * time.Second}
		base := os.Getenv("ANTHROPIC_BASE_URL")
		body := `{"messages":[{"role":"user","content":"sk-ant-api03-AbCdEf0123456789"}]}`
		resp, err := client.Post(base+"/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			fmt.Println("STATUS=error")
			os.Exit(1)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		fmt.Printf("STATUS=%d\n", resp.StatusCode)
		os.Exit(0)
	}

	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	logPath := filepath.Join(t.TempDir(), "latest.log")
	statePath := filepath.Join(t.TempDir(), "state.json")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	var stdout, stderr bytes.Buffer
	runner := NewRunner(Options{
		BudgetUSD:         10,
		Mode:              scanner.ModeBlock,
		Command:           []string{os.Args[0], "-test.run=TestRunnerWritesLiveAlertsToSessionLog"},
		Stdin:             strings.NewReader(""),
		Stdout:            &stdout,
		Stderr:            &stderr,
		Env:               append(os.Environ(), "GO_WANT_KFUSE_ALERT_HELPER=1"),
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		LogPath:           logPath,
		StatePath:         statePath,
		AuditPath:         auditPath,
	})
	summary, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v (stderr: %s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "STATUS=403") {
		t.Fatalf("child did not observe a blocked response:\n%s", stdout.String())
	}
	if strings.Contains(stderr.String(), "SECRET DETECTED") {
		t.Fatalf("live alert reached stderr:\n%s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "SESSION SUMMARY") {
		t.Fatalf("missing summary:\n%s", stderr.String())
	}
	if atomic.LoadInt32(&hits) != 0 {
		t.Fatal("blocked request reached upstream")
	}

	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	if !strings.Contains(logText, "SECRET DETECTED") || !strings.Contains(logText, "BLOCKED") {
		t.Fatalf("live alert missing from session log:\n%s", logText)
	}
	if strings.Contains(logText, "sk-ant-api03-AbCdEf0123456789") {
		t.Fatal("session log leaked the secret value")
	}
	if summary.SecretsCaught != 1 || summary.BlockedRequests != 1 {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.LogPath != logPath || summary.LogErr != "" {
		t.Fatalf("summary log fields = %q, %q", summary.LogPath, summary.LogErr)
	}
	if summary.StatePath != statePath || summary.AuditPath != auditPath {
		t.Fatalf("summary persistence paths = %q, %q", summary.StatePath, summary.AuditPath)
	}

	snapshot, err := state.LoadAt(statePath, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.SecretBlocked["ANTHROPIC_API_KEY"] != 1 {
		t.Fatalf("state blocked counts = %v", snapshot.SecretBlocked)
	}
	events, err := audit.Read(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	var blockedEvent, summaryEvent bool
	for _, event := range events {
		switch event.EventType {
		case audit.EventSecretBlocked:
			if event.SecretType == "ANTHROPIC_API_KEY" && event.ActionTaken == "blocked" && event.Provider == "anthropic" {
				blockedEvent = true
			}
		case audit.EventSessionSummary:
			summaryEvent = true
		}
	}
	if !blockedEvent || !summaryEvent {
		t.Fatalf("audit events = %+v, want secret_blocked and session_summary", events)
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditData), "sk-ant-api03-AbCdEf0123456789") {
		t.Fatal("audit log leaked the secret value")
	}
}

func TestRunnerPassesAllowlistToScanner(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_ALLOWLIST_HELPER") == "1" {
		client := &http.Client{Timeout: 5 * time.Second}
		base := os.Getenv("ANTHROPIC_BASE_URL")
		body := `{"messages":[{"role":"user","content":"AKIAZZ7QW3XY4PQR8TST"}]}`
		resp, err := client.Post(base+"/v1/messages", "application/json", strings.NewReader(body))
		if err != nil {
			fmt.Println("STATUS=error")
			os.Exit(1)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		fmt.Printf("STATUS=%d\n", resp.StatusCode)
		os.Exit(0)
	}

	var hits int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	logPath := filepath.Join(t.TempDir(), "latest.log")
	var stdout, stderr bytes.Buffer
	runner := NewRunner(Options{
		BudgetUSD:         10,
		Mode:              scanner.ModeBlock,
		Command:           []string{os.Args[0], "-test.run=TestRunnerPassesAllowlistToScanner"},
		Stdin:             strings.NewReader(""),
		Stdout:            &stdout,
		Stderr:            &stderr,
		Env:               append(os.Environ(), "GO_WANT_KFUSE_ALLOWLIST_HELPER=1"),
		AnthropicUpstream: upstream.URL,
		OpenAIUpstream:    upstream.URL,
		Allowlist:         []string{"AKIAZZ7QW3XY4PQR8TST"},
		LogPath:           logPath,
		StatePath:         filepath.Join(t.TempDir(), "state.json"),
		AuditPath:         filepath.Join(t.TempDir(), "audit.jsonl"),
	})
	summary, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v (stderr: %s)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), "STATUS=200") {
		t.Fatalf("allowlisted request was not forwarded:\n%s", stdout.String())
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("upstream hits = %d, want 1", hits)
	}
	if summary.SecretsCaught != 0 || summary.BlockedRequests != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "SECRET DETECTED") {
		t.Fatalf("allowlisted value produced an alert:\n%s", data)
	}
}

func TestRunnerContextCancellationStopsChildAndShutsDownCleanly(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_CANCEL_HELPER") == "1" {
		fmt.Println("CHILD_READY")
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stdoutReader, stdoutWriter := io.Pipe()
	defer stdoutReader.Close()
	defer stdoutWriter.Close()
	var stderr bytes.Buffer

	runner := NewRunner(Options{
		BudgetUSD: 1,
		Mode:      scanner.ModeRedact,
		Command:   []string{os.Args[0], "-test.run=TestRunnerContextCancellationStopsChildAndShutsDownCleanly"},
		Stdin:     strings.NewReader(""),
		Stdout:    stdoutWriter,
		Stderr:    &stderr,
		Env:       append(os.Environ(), "GO_WANT_KFUSE_CANCEL_HELPER=1"),
		LogPath:   filepath.Join(t.TempDir(), "latest.log"),
		StatePath: filepath.Join(t.TempDir(), "state.json"),
		AuditPath: filepath.Join(t.TempDir(), "audit.jsonl"),
	})
	type result struct {
		summary Summary
		err     error
	}
	done := make(chan result, 1)
	go func() {
		summary, err := runner.Run(ctx)
		done <- result{summary: summary, err: err}
	}()

	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(stdoutReader).ReadString('\n')
		ready <- line
	}()
	select {
	case line := <-ready:
		if !strings.Contains(line, "CHILD_READY") {
			t.Fatalf("unexpected child output: %q", line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child did not start")
	}

	cancel()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("Run after cancellation: %v (stderr: %s)", got.err, stderr.String())
		}
		if got.summary.ExitCode == 0 {
			t.Fatal("cancelled child unexpectedly reported a clean zero exit")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runner deadlocked after context cancellation")
	}
	if !strings.Contains(stderr.String(), "SESSION SUMMARY") {
		t.Fatalf("missing shutdown summary after cancellation:\n%s", stderr.String())
	}
}

func countEnv(env []string, key string) int {
	count := 0
	for _, entry := range env {
		if k, _, ok := strings.Cut(entry, "="); ok && k == key {
			count++
		}
	}
	return count
}

func TestInheritUpstreamFromEnvAndClaudeSettings(t *testing.T) {
	settings := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(settings, []byte(`{"env":{"ANTHROPIC_BASE_URL":"https://api.deepseek.com/anthropic/"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	got := applyInheritedUpstreams(Options{
		Env: []string{
			"ANTHROPIC_BASE_URL=https://api.deepseek.com/anthropic",
			"OPENAI_BASE_URL=http://127.0.0.1:11434/v1",
		},
		ClaudeSettingsPath: settings,
	})
	if got.AnthropicUpstream != "https://api.deepseek.com/anthropic" {
		t.Fatalf("anthropic upstream = %q", got.AnthropicUpstream)
	}
	if got.OpenAIUpstream != "http://127.0.0.1:11434" {
		t.Fatalf("openai upstream = %q", got.OpenAIUpstream)
	}

	loopback := applyInheritedUpstreams(Options{
		Env: []string{
			"ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic",
			"OPENAI_BASE_URL=http://localhost:8787/openai/v1",
		},
		ClaudeSettingsPath: settings,
	})
	if loopback.AnthropicUpstream != "" || loopback.OpenAIUpstream != "" {
		t.Fatalf("kfuse base URL was inherited: anthropic=%q openai=%q", loopback.AnthropicUpstream, loopback.OpenAIUpstream)
	}

	fromSettings := applyInheritedUpstreams(Options{
		Env:                []string{"PATH=/usr/bin"},
		ClaudeSettingsPath: settings,
	})
	if fromSettings.AnthropicUpstream != "https://api.deepseek.com/anthropic" {
		t.Fatalf("settings anthropic upstream = %q", fromSettings.AnthropicUpstream)
	}
	if fromSettings.OpenAIUpstream != "" {
		t.Fatalf("settings supplied an openai upstream: %q", fromSettings.OpenAIUpstream)
	}

	kept := applyInheritedUpstreams(Options{
		AnthropicUpstream:  "https://enterprise.example",
		Env:                []string{"ANTHROPIC_BASE_URL=https://api.deepseek.com/anthropic"},
		ClaudeSettingsPath: settings,
	})
	if kept.AnthropicUpstream != "https://enterprise.example" {
		t.Fatalf("configured anthropic upstream = %q", kept.AnthropicUpstream)
	}

	explicit := applyInheritedUpstreams(Options{
		AnthropicUpstream: "https://gateway.example/anthropic",
		OpenAIUpstream:    "https://gateway.example",
		ExplicitUpstream:  true,
		Env: []string{
			"ANTHROPIC_BASE_URL=https://api.deepseek.com/anthropic",
			"OPENAI_BASE_URL=http://127.0.0.1:11434/v1",
		},
		ClaudeSettingsPath: settings,
	})
	if explicit.AnthropicUpstream != "https://gateway.example/anthropic" || explicit.OpenAIUpstream != "https://gateway.example" {
		t.Fatalf("explicit upstream changed: anthropic=%q openai=%q", explicit.AnthropicUpstream, explicit.OpenAIUpstream)
	}
}
