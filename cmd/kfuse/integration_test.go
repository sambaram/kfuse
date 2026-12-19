package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/shim"
)

func saveIntegrationFuncs(t *testing.T) {
	t.Helper()
	oldExec := executablePath
	oldInstall := daemonInstall
	oldEnsure := daemonEnsureRunning
	oldUninstall := daemonUninstall
	oldStatus := daemonStatus
	oldShimInstall := shimInstall
	oldShimUninstall := shimUninstall
	oldShimBinDir := shimBinDir
	oldAutoApply := autowireApply
	oldAutoRemove := autowireRemove
	oldAutoGuard := autowireGuardProject
	t.Cleanup(func() {
		executablePath = oldExec
		daemonInstall = oldInstall
		daemonEnsureRunning = oldEnsure
		daemonUninstall = oldUninstall
		daemonStatus = oldStatus
		shimInstall = oldShimInstall
		shimUninstall = oldShimUninstall
		shimBinDir = oldShimBinDir
		autowireApply = oldAutoApply
		autowireRemove = oldAutoRemove
		autowireGuardProject = oldAutoGuard
	})
}

func TestNewCommandsHaveHelp(t *testing.T) {
	setTempHome(t)
	for _, args := range [][]string{
		{"install", "--help"},
		{"uninstall", "--help"},
		{"guard", "--help"},
		{"hook", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("run(%v) = %d, stderr: %s", args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Usage:") {
			t.Fatalf("run(%v) missing usage: %s", args, stdout.String())
		}
	}
}

func TestInstallCommandWiresDaemonShimsAndAutowire(t *testing.T) {
	saveIntegrationFuncs(t)
	home := setTempHome(t)
	binDir := filepath.Join(home, ".kfuse", "bin")
	var calls []string
	executablePath = func() (string, error) {
		calls = append(calls, "executable")
		return "/opt/kfuse", nil
	}
	daemonEnsureRunning = func(binaryPath string) (string, error) {
		calls = append(calls, "ensure:"+binaryPath)
		return "http://127.0.0.1:8787", nil
	}
	daemonInstall = func(binaryPath string, port int) (string, error) {
		calls = append(calls, fmt.Sprintf("install:%s:%d", binaryPath, port))
		return "http://127.0.0.1:9000", nil
	}
	shimInstall = func(binaryPath string, targets []string) ([]string, error) {
		calls = append(calls, "shims:"+binaryPath)
		return []string{filepath.Join(binDir, "claude"), filepath.Join(binDir, "codex")}, nil
	}
	shimBinDir = func() string { return binDir }
	autowireApply = func(shimDir, proxyURL string) error {
		calls = append(calls, "apply:"+shimDir+"="+proxyURL)
		return nil
	}

	var stdout, stderr bytes.Buffer
	if code := installCommand(nil, &stdout, &stderr); code != 0 {
		t.Fatalf("install = %d, stderr: %s", code, stderr.String())
	}
	wantCalls := []string{
		"executable",
		"ensure:/opt/kfuse",
		"shims:/opt/kfuse",
		"apply:" + binDir + "=http://127.0.0.1:8787",
	}
	if strings.Join(calls, "\x00") != strings.Join(wantCalls, "\x00") {
		t.Fatalf("install calls = %v, want %v", calls, wantCalls)
	}
	for _, want := range []string{
		"Daemon: running at http://127.0.0.1:8787",
		binDir,
		filepath.Join(binDir, "claude"),
		"Auto-wire:",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("install output missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestInstallCommandExplicitPortAndValidation(t *testing.T) {
	saveIntegrationFuncs(t)
	home := setTempHome(t)
	binDir := filepath.Join(home, ".kfuse", "bin")
	executablePath = func() (string, error) { return "/opt/kfuse", nil }
	daemonEnsureRunning = func(string) (string, error) {
		t.Fatal("EnsureRunning called with explicit --port")
		return "", nil
	}
	var gotPort int
	daemonInstall = func(binaryPath string, port int) (string, error) {
		gotPort = port
		return "http://127.0.0.1:9123", nil
	}
	shimInstall = func(string, []string) ([]string, error) { return []string{filepath.Join(binDir, "claude")}, nil }
	shimBinDir = func() string { return binDir }
	autowireApply = func(string, string) error { return nil }

	var stdout, stderr bytes.Buffer
	if code := installCommand([]string{"--port", "9123"}, &stdout, &stderr); code != 0 {
		t.Fatalf("install --port 9123 = %d, stderr: %s", code, stderr.String())
	}
	if gotPort != 9123 {
		t.Fatalf("daemon port = %d, want 9123", gotPort)
	}
	if !strings.Contains(stdout.String(), "http://127.0.0.1:9123") {
		t.Fatalf("install output missing daemon URL:\n%s", stdout.String())
	}

	for _, port := range []string{"-1", "65536"} {
		stdout.Reset()
		stderr.Reset()
		if code := installCommand([]string{"--port", port}, &stdout, &stderr); code != 2 {
			t.Fatalf("install --port %s = %d, want 2", port, code)
		}
	}
}

func TestUninstallCommandRemovesAllComponents(t *testing.T) {
	saveIntegrationFuncs(t)
	var calls []string
	daemonUninstall = func() error {
		calls = append(calls, "daemon")
		return nil
	}
	shimUninstall = func() error {
		calls = append(calls, "shims")
		return nil
	}
	autowireRemove = func() error {
		calls = append(calls, "autowire")
		return nil
	}
	var stdout, stderr bytes.Buffer
	if code := uninstallCommand(nil, &stdout, &stderr); code != 0 {
		t.Fatalf("uninstall = %d, stderr: %s", code, stderr.String())
	}
	if strings.Join(calls, ",") != "daemon,shims,autowire" {
		t.Fatalf("uninstall calls = %v", calls)
	}
	for _, want := range []string{"Daemon:", "Shims:", "Auto-wire:"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("uninstall output missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestUninstallCommandContinuesAfterComponentError(t *testing.T) {
	saveIntegrationFuncs(t)
	daemonUninstall = func() error { return errors.New("daemon teardown failed") }
	shimCalled := false
	shimUninstall = func() error {
		shimCalled = true
		return nil
	}
	autowireCalled := false
	autowireRemove = func() error {
		autowireCalled = true
		return nil
	}
	var stdout, stderr bytes.Buffer
	if code := uninstallCommand(nil, &stdout, &stderr); code != 1 {
		t.Fatalf("uninstall with error = %d, want 1", code)
	}
	if !shimCalled || !autowireCalled {
		t.Fatalf("uninstall stopped early: shims=%t autowire=%t", shimCalled, autowireCalled)
	}
	if !strings.Contains(stderr.String(), "daemon teardown failed") {
		t.Fatalf("stderr missing failure: %s", stderr.String())
	}
}

func TestGuardCommandAppliesProjectRules(t *testing.T) {
	setTempHome(t)
	workspace := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := guardCommand([]string{"--dir", workspace}, &stdout, &stderr); code != 0 {
		t.Fatalf("guard = %d, stderr: %s", code, stderr.String())
	}
	for _, want := range []string{".cursorignore", ".clineignore", ".claude/settings.json"} {
		if _, err := os.Stat(filepath.Join(workspace, want)); err != nil {
			t.Fatalf("guard did not create %s: %v", want, err)
		}
	}
	cursor, err := os.ReadFile(filepath.Join(workspace, ".cursorignore"))
	if err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{".env", ".env.*", "*.pem", "*.key"} {
		if !strings.Contains(string(cursor), pattern) {
			t.Fatalf(".cursorignore missing %q:\n%s", pattern, cursor)
		}
	}
	settings, err := os.ReadFile(filepath.Join(workspace, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"Read(.env)", "Read(.env.*)", "Read(*.pem)", "Read(*.key)"} {
		if !strings.Contains(string(settings), rule) {
			t.Fatalf(".claude/settings.json missing %q:\n%s", rule, settings)
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := guardCommand([]string{"--dir", workspace}, &stdout, &stderr); code != 0 {
		t.Fatalf("repeated guard = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "no changes") {
		t.Fatalf("repeated guard output = %q, want no changes", stdout.String())
	}
}

func TestGuardCommandReportsMalformedSettings(t *testing.T) {
	setTempHome(t)
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(workspace, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".claude", "settings.json"), []byte(`{"permissions":`), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := guardCommand([]string{"--dir", workspace}, &stdout, &stderr); code != 1 {
		t.Fatalf("guard malformed = %d, want 1", code)
	}
	if stderr.Len() == 0 {
		t.Fatal("guard malformed did not report an error")
	}
}

func TestHookPreToolUseAllowAndBlock(t *testing.T) {
	setTempHome(t)
	workspace := t.TempDir()
	tests := []struct {
		name       string
		payload    string
		wantCode   int
		wantStderr []string
		notStderr  []string
	}{
		{
			name:     "allow shell",
			payload:  fmt.Sprintf(`{"hook_event_name":"PreToolUse","cwd":%q,"tool_name":"Bash","tool_input":{"command":"ls -la"}}`, workspace),
			wantCode: 0,
		},
		{
			name:       "block destructive shell",
			payload:    fmt.Sprintf(`{"cwd":%q,"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`, workspace),
			wantCode:   2,
			wantStderr: []string{"blocked tool call", "destructive"},
			notStderr:  []string{"rm -rf"},
		},
		{
			name:       "block protected path read",
			payload:    fmt.Sprintf(`{"cwd":%q,"tool_name":"Read","tool_input":{"file_path":".env"}}`, workspace),
			wantCode:   2,
			wantStderr: []string{"blocked tool call", "protected_path"},
			notStderr:  []string{".env"},
		},
		{
			name:     "allow source read",
			payload:  fmt.Sprintf(`{"cwd":%q,"tool_name":"Read","tool_input":{"file_path":"src/main.go"}}`, workspace),
			wantCode: 0,
		},
		{
			name:     "allow unknown tool",
			payload:  fmt.Sprintf(`{"cwd":%q,"tool_name":"TodoWrite","tool_input":{"todos":[]}}`, workspace),
			wantCode: 0,
		},
		{
			name:       "malformed json",
			payload:    `{"tool_name":`,
			wantCode:   2,
			wantStderr: []string{"blocking fail-closed"},
		},
		{
			name:       "missing tool name",
			payload:    `{"tool_input":{"command":"ls"}}`,
			wantCode:   2,
			wantStderr: []string{"missing tool_name"},
		},
		{
			name:       "missing tool input",
			payload:    `{"tool_name":"Bash"}`,
			wantCode:   2,
			wantStderr: []string{"tool_input"},
		},
		{
			name:       "invalid tool input type",
			payload:    `{"tool_name":"Bash","tool_input":"ls"}`,
			wantCode:   2,
			wantStderr: []string{"tool_input"},
		},
		{
			name:       "oversized input",
			payload:    fmt.Sprintf(`{"tool_name":"Bash","tool_input":{"command":%q}}`, strings.Repeat("a", maxHookInputBytes)),
			wantCode:   2,
			wantStderr: []string{"too large"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := hookCommand([]string{"pretooluse"}, strings.NewReader(tt.payload), &stdout, &stderr)
			if code != tt.wantCode {
				t.Fatalf("code = %d, want %d (stderr: %s)", code, tt.wantCode, stderr.String())
			}
			for _, want := range tt.wantStderr {
				if !strings.Contains(stderr.String(), want) {
					t.Fatalf("stderr missing %q: %s", want, stderr.String())
				}
			}
			for _, unwanted := range tt.notStderr {
				if strings.Contains(stderr.String(), unwanted) {
					t.Fatalf("stderr leaked input %q: %s", unwanted, stderr.String())
				}
			}
			if tt.wantCode == 0 && stderr.Len() != 0 {
				t.Fatalf("allowed hook wrote stderr: %s", stderr.String())
			}
		})
	}
}

func TestHookUsesProjectPolicyAndGuardrailsToggle(t *testing.T) {
	home := setTempHome(t)
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, ".kfuse.yaml"), []byte("deny_shell:\n  - git push --force\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"cwd":%q,"tool_name":"Bash","tool_input":{"command":"git push --force"}}`, workspace)
	var stdout, stderr bytes.Buffer
	if code := hookCommand([]string{"pretooluse"}, strings.NewReader(payload), &stdout, &stderr); code != 2 {
		t.Fatalf("project deny_shell code = %d, want 2 (stderr: %s)", code, stderr.String())
	}

	if err := os.MkdirAll(filepath.Join(home, ".kfuse"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kfuse", "config.yaml"), []byte("guardrails: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	dangerous := fmt.Sprintf(`{"cwd":%q,"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}`, workspace)
	if code := hookCommand([]string{"pretooluse"}, strings.NewReader(dangerous), &stdout, &stderr); code != 0 {
		t.Fatalf("guardrails disabled code = %d, want 0 (stderr: %s)", code, stderr.String())
	}
}

func TestHookCommandSubcommandHandling(t *testing.T) {
	setTempHome(t)
	var stdout, stderr bytes.Buffer
	if code := hookCommand(nil, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("hook with no subcommand = %d, want 2", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := hookCommand([]string{"unknown"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("hook unknown subcommand = %d, want 2", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := hookCommand([]string{"PreToolUse"}, strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"ls"}}`), &stdout, &stderr); code != 0 {
		t.Fatalf("hook PreToolUse alias = %d, want 0 (stderr: %s)", code, stderr.String())
	}
}

func TestStatusAndDoctorReportDaemonShimAndEnv(t *testing.T) {
	saveIntegrationFuncs(t)
	home := setTempHome(t)
	proxyURL := "http://127.0.0.1:8787"
	daemonStatus = func() (bool, string, string) {
		return true, proxyURL, "service=active; health=ok"
	}
	if _, err := shim.InstallShims("/opt/kfuse", nil); err != nil {
		t.Fatalf("shim.InstallShims: %v", err)
	}
	binDir := filepath.Join(home, ".kfuse", "bin")
	t.Setenv("PATH", binDir)
	t.Setenv("ANTHROPIC_BASE_URL", proxyURL+"/anthropic")
	t.Setenv("OPENAI_BASE_URL", proxyURL+"/openai/v1")

	var stdout, stderr bytes.Buffer
	if code := run([]string{"status"}, &stdout, &stderr); code != 0 {
		t.Fatalf("status = %d, stderr: %s", code, stderr.String())
	}
	statusText := stdout.String()
	for _, want := range []string{
		"daemon      : running at " + proxyURL,
		"service=active",
		"shims       : active",
		"claude",
		"codex",
		"auto-wired  : active",
		proxyURL + "/anthropic",
		proxyURL + "/openai/v1",
	} {
		if !strings.Contains(statusText, want) {
			t.Fatalf("status missing %q:\n%s", want, statusText)
		}
	}

	getenv := func(key string) string {
		switch key {
		case "ANTHROPIC_BASE_URL":
			return proxyURL + "/anthropic"
		case "OPENAI_BASE_URL":
			return proxyURL + "/openai/v1"
		case "PATH":
			return binDir
		default:
			return ""
		}
	}
	var doctorOut bytes.Buffer
	if code := diagnose(&doctorOut, getenv, func(int) error { return nil }); code != 0 {
		t.Fatalf("doctor = %d\n%s", code, doctorOut.String())
	}
	doctorText := doctorOut.String()
	for _, want := range []string{
		"daemon: running at " + proxyURL,
		"shim precedence: active",
		"auto-wired env: active",
	} {
		if !strings.Contains(doctorText, want) {
			t.Fatalf("doctor missing %q:\n%s", want, doctorText)
		}
	}
}

func TestDiagnosticsReportInactiveAndProfileWiring(t *testing.T) {
	saveIntegrationFuncs(t)
	home := setTempHome(t)
	daemonStatus = func() (bool, string, string) {
		return false, "", "service=not-installed; health=missing-proxy-url"
	}
	t.Setenv("PATH", t.TempDir())
	t.Setenv("ANTHROPIC_BASE_URL", "")
	t.Setenv("OPENAI_BASE_URL", "")

	shimText, shimOK := shimPrecedenceStatus(os.Getenv)
	if shimOK || !strings.Contains(shimText, "not installed") {
		t.Fatalf("shim status = %q, ok=%t, want not installed", shimText, shimOK)
	}
	envText, envOK := autoWireEnvStatus(os.Getenv, "")
	if envOK || envText != "not configured" {
		t.Fatalf("env status = %q, ok=%t, want not configured", envText, envOK)
	}
	if err := os.WriteFile(filepath.Join(home, ".zshrc"),
		[]byte("# >>> kfuse >>>\nexport ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic\n# <<< kfuse <<<\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envText, envOK = autoWireEnvStatus(os.Getenv, "")
	if !envOK || !strings.Contains(envText, "shell profiles") {
		t.Fatalf("env status with profile block = %q, ok=%t", envText, envOK)
	}
}

func TestShimPrecedenceDetectsShadowing(t *testing.T) {
	home := setTempHome(t)
	if _, err := shim.InstallShims("/opt/kfuse", nil); err != nil {
		t.Fatalf("shim.InstallShims: %v", err)
	}
	binDir := filepath.Join(home, ".kfuse", "bin")
	realDir := filepath.Join(home, "realbin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	name := "claude"
	if runtime.GOOS == "windows" {
		name = "claude.exe"
	}
	if err := os.WriteFile(filepath.Join(realDir, name), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", strings.Join([]string{realDir, binDir}, string(os.PathListSeparator)))
	text, ok := shimPrecedenceStatus(os.Getenv)
	if ok || !strings.Contains(text, "shadowed") {
		t.Fatalf("shim status = %q, ok=%t, want shadowed", text, ok)
	}
}

func TestRunCommandAcceptsUpstreamURL(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_UPSTREAM_FLAG_HELPER") == "1" {
		fmt.Println("ANTHROPIC=" + os.Getenv("ANTHROPIC_BASE_URL"))
		fmt.Println("OPENAI=" + os.Getenv("OPENAI_BASE_URL"))
		os.Exit(0)
	}
	setTempHome(t)
	chdirForTest(t, t.TempDir())
	t.Setenv("GO_WANT_KFUSE_UPSTREAM_FLAG_HELPER", "1")
	daemonBase := "http://127.0.0.1:65534"
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"run", "--no-receipt", "--offline", "--sandbox", "warn",
		"--upstream-url", daemonBase, "--", os.Args[0], "-test.run=TestRunCommandAcceptsUpstreamURL",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run --upstream-url = %d, stderr: %s", code, stderr.String())
	}
	for _, want := range []string{
		"ANTHROPIC=" + daemonBase + "/anthropic",
		"OPENAI=" + daemonBase + "/openai/v1",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("child output missing %q:\n%s", want, stdout.String())
		}
	}
	if !strings.Contains(stderr.String(), "active daemon proxy: "+daemonBase) {
		t.Fatalf("stderr missing active daemon notice:\n%s", stderr.String())
	}
}

func TestRunCommandRejectsInvalidUpstreamURL(t *testing.T) {
	setTempHome(t)
	chdirForTest(t, t.TempDir())
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"run", "--upstream-url", "ftp://127.0.0.1:1", "--", "does-not-matter"}, "--upstream-url"},
		{[]string{"run", "--upstream", "https://example.com", "--upstream-url", "http://127.0.0.1:8787", "--", "does-not-matter"}, "cannot be combined"},
		{[]string{"run", "--upstream-url", "", "--", "does-not-matter"}, "--upstream-url"},
	}
	for _, tt := range cases {
		var stdout, stderr bytes.Buffer
		if code := run(tt.args, &stdout, &stderr); code != 2 {
			t.Fatalf("run(%v) = %d, want 2 (stderr: %s)", tt.args, code, stderr.String())
		}
		if !strings.Contains(stderr.String(), tt.want) {
			t.Fatalf("run(%v) stderr = %q, want %q", tt.args, stderr.String(), tt.want)
		}
	}
}
