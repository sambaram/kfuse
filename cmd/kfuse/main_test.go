package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/config"
)

func TestHelpAndVersion(t *testing.T) {
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"help"}, "Usage:"},
		{[]string{"--help"}, "Usage:"},
		{[]string{"run", "--help"}, "kfuse run"},
		{[]string{"serve", "--help"}, "kfuse serve"},
		{[]string{"init", "--help"}, "kfuse init"},
		{[]string{"topup", "--help"}, "kfuse topup"},
		{[]string{"receipt", "--help"}, "kfuse receipt"},
		{[]string{"status", "--help"}, "kfuse status"},
		{[]string{"share", "--help"}, "kfuse share"},
		{[]string{"watch", "--help"}, "kfuse watch"},
		{[]string{"audit", "--help"}, "kfuse audit"},
		{[]string{"login", "--help"}, "kfuse login"},
		{[]string{"logout", "--help"}, "kfuse logout"},
		{[]string{"update-pricing", "--help"}, "kfuse update-pricing"},
		{[]string{"version"}, "kfuse 0.5.0"},
	}
	for _, test := range tests {
		var stdout, stderr bytes.Buffer
		if code := run(test.args, &stdout, &stderr); code != 0 {
			t.Fatalf("run(%v) = %d, stderr: %s", test.args, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), test.want) {
			t.Fatalf("run(%v) output = %q, want %q", test.args, stdout.String(), test.want)
		}
	}
}

func TestBudgetPricingOverridesPreserveConfiguredRates(t *testing.T) {
	got := budgetPricingOverrides(map[string]config.ModelPricing{
		"custom-model": {
			Input:      1.25,
			Output:     7.5,
			CacheRead:  0.25,
			CacheWrite: 2,
		},
	})
	want := budget.ModelPrice{Input: 1.25, Output: 7.5, CacheRead: 0.25, CacheWrite: 2}
	if got["custom-model"] != want {
		t.Fatalf("pricing override = %+v, want %+v", got["custom-model"], want)
	}
	if budgetPricingOverrides(nil) != nil {
		t.Fatal("empty config should not allocate pricing overrides")
	}
}

func TestNoArgsAndUnknownCommand(t *testing.T) {
	for _, args := range [][]string{nil, {"nope"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Fatalf("run(%v) = %d, want 2", args, code)
		}
		if !strings.Contains(stderr.String(), "Usage:") {
			t.Fatalf("run(%v) missing usage: %s", args, stderr.String())
		}
	}
}

func setTempHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

// chdirForTest isolates commands that resolve the workspace from the current
// working directory. Tests in this package do not run in parallel.
func chdirForTest(t *testing.T, dir string) {
	t.Helper()
	previous, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(previous); err != nil {
			t.Errorf("restore working directory: %v", err)
		}
	})
}

func TestServeRejectsInvalidOptions(t *testing.T) {
	setTempHome(t)
	tests := [][]string{
		{"serve", "--port", "0"},
		{"serve", "--port", "70000"},
		{"serve", "--budget", "0"},
		{"serve", "--daily-budget", "-1"},
		{"serve", "--daily-budget", "NaN"},
		{"serve", "--mode", "allow"},
		{"serve", "--downgrade-at", "-0.1"},
		{"serve", "--downgrade-at", "1.1"},
		{"serve", "extra"},
		{"run", "--daily-budget", "-1", "--", "does-not-matter"},
		{"run", "--downgrade-at", "2", "--", "does-not-matter"},
	}
	for _, args := range tests {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Fatalf("run(%v) = %d, want 2 (stderr: %s)", args, code, stderr.String())
		}
	}
}

func TestInitCommandCreatesHomeConfig(t *testing.T) {
	home := setTempHome(t)
	workspace := t.TempDir()
	chdirForTest(t, workspace)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(init) = %d, stderr: %s", code, stderr.String())
	}
	path := filepath.Join(home, ".kfuse", "config.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("init did not create %s: %v", path, err)
	}
	if !strings.Contains(stdout.String(), "Claude Code") {
		t.Fatalf("init output missing setup snippets:\n%s", stdout.String())
	}
	for _, want := range []string{"/gemini", "/openrouter", "/custom/<name>"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("init output missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestCLIFlagsOverrideProjectConfig(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_CLI_HELPER") == "1" {
		return
	}
	home := setTempHome(t)
	globalDir := filepath.Join(home, ".kfuse")
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(globalDir, "config.yaml"),
		[]byte("budget: 1.00\nmode: block\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, ".kfuse.yaml"),
		[]byte("budget: 2.00\nmode: block\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chdirForTest(t, workspace)
	t.Setenv("GO_WANT_KFUSE_CLI_HELPER", "1")

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"run", "--budget", "9.00", "--mode", "redact", "--no-receipt", "--",
		os.Args[0], "-test.run=TestCLIFlagsOverrideProjectConfig",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "budget $9.00 | daily $15.00 | mode redact") {
		t.Fatalf("CLI flags did not win over .kfuse.yaml:\n%s", stderr.String())
	}
}

// TestDashDashWithoutCommand proves `kfuse -- ...` routes to run without a
// subcommand spelling.
func TestDashDashWithoutCommand(t *testing.T) {
	setTempHome(t)
	chdirForTest(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run(--) = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "no command supplied") {
		t.Fatalf("missing command message:\n%s", stderr.String())
	}
}

// TestDashDashRunsWithZeroConfigDefaults proves `kfuse -- <cmd>` works before
// `kfuse init` and applies the $10.00 / redact zero-config defaults.
func TestDashDashRunsWithZeroConfigDefaults(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_ZEROCONF_HELPER") == "1" {
		return
	}
	home := setTempHome(t)
	chdirForTest(t, t.TempDir())
	t.Setenv("GO_WANT_KFUSE_ZEROCONF_HELPER", "1")

	var stdout, stderr bytes.Buffer
	code := run([]string{"--offline", "--", os.Args[0], "-test.run=TestDashDashRunsWithZeroConfigDefaults"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run(-- cmd) = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "of $10.00") {
		t.Fatalf("zero-config budget was not $10.00:\n%s", stderr.String())
	}
	logPath := filepath.Join(home, ".kfuse", "latest.log")
	logText, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read live log: %v", err)
	}
	if !strings.Contains(string(logText), "budget $10.00 | mode redact") || !strings.Contains(string(logText), "daily budget $15.00") {
		t.Fatalf("zero-config defaults missing from the session log:\n%s", logText)
	}
}

// TestLeadingFlagRoutesToRun proves `kfuse --budget 5 -- claude` reaches the run
// command instead of being reported as an unknown command.
func TestLeadingFlagRoutesToRun(t *testing.T) {
	setTempHome(t)
	chdirForTest(t, t.TempDir())

	var stdout, stderr bytes.Buffer
	if code := run([]string{"--budget", "1.00", "--"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run(--budget 1.00 --) = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "no command supplied") {
		t.Fatalf("the run command was not reached:\n%s", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"--nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run(--nope) = %d, want 2", code)
	}
}

func TestDoctorReportsSetup(t *testing.T) {
	setTempHome(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".kfuse.yaml"), []byte("budget: 3.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chdirForTest(t, dir)
	var out bytes.Buffer
	code := diagnose(&out, func(key string) string {
		if key == "ANTHROPIC_BASE_URL" {
			return "http://127.0.0.1:8787/anthropic"
		}
		return ""
	}, func(int) error { return nil })
	if code != 0 {
		t.Fatalf("doctor = %d\n%s", code, out.String())
	}
	text := out.String()
	for _, want := range []string{
		"config: ok",
		"port 8787: available",
		"ANTHROPIC_BASE_URL: http://127.0.0.1:8787/anthropic",
		"OPENAI_BASE_URL: (unset)",
		"Routes (kfuse serve):",
		"deepseek    http://127.0.0.1:8787/deepseek/v1",
		"upstream    http://127.0.0.1:8787/upstream/<host>/v1",
		"Claude Code",
		"Cursor",
		"Cline",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("doctor missing %q:\n%s", want, text)
		}
	}

	out.Reset()
	if code := diagnose(&out, func(string) string { return "" }, func(int) error { return os.ErrExist }); code == 0 || !strings.Contains(out.String(), "port 8787: busy") {
		t.Fatalf("busy port doctor = %d\n%s", code, out.String())
	}
}
