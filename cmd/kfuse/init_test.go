package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/config"
)

func TestInitCreatesConfigWithDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".kfuse", "config.yaml")
	workspace := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(path, workspace, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("init = %d, stderr: %s", code, stderr.String())
	}

	cfg, err := config.LoadFile(path)
	if err != nil {
		t.Fatalf("created config does not load: %v", err)
	}
	if cfg.BudgetUSD != 5.00 || cfg.Mode != "redact" || cfg.Port != 8787 {
		t.Fatalf("cfg = %+v, want budget 5.00 / mode redact / port 8787", cfg)
	}
	if !cfg.AutoUpdatePricing {
		t.Fatal("created config must enable auto_update_pricing")
	}
	if cfg.WarnAt != 0.5 {
		t.Fatalf("warn_at must default to 0.5: %+v", cfg)
	}
	if cfg.DowngradeAt != 0 || cfg.FallbackModel != "" {
		t.Fatalf("auto-downgrade must default to disabled: %+v", cfg)
	}

	out := stdout.String()
	for _, want := range []string{
		"Created " + path,
		"kfuse serve --port 8787",
		"http://127.0.0.1:8787/anthropic",
		"http://127.0.0.1:8787/openai/v1",
		"Claude Code",
		"Cline",
		"Cursor",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("init output missing %q:\n%s", want, out)
		}
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}

func TestInitNeverWritesTelemetryConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".kfuse", "config.yaml")
	created, err := writeDefaultConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("config was not created")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "telemetry") {
		t.Fatalf("default config must not mention telemetry:\n%s", data)
	}

	workspace := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(path, workspace, []string{"--no-guard-files"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init = %d, stderr=%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "[y/N]") {
		t.Fatalf("init must not prompt for anything:\n%s", stdout.String())
	}
}

func TestInitLeavesExistingConfigUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte("budget: 1.25\nmode: block\nport: 9090\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	workspace := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(path, workspace, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("init = %d, stderr: %s", code, stderr.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, original) {
		t.Fatalf("existing config was modified:\n%s", data)
	}
	out := stdout.String()
	if !strings.Contains(out, "already exists") {
		t.Fatalf("missing existing-config notice:\n%s", out)
	}
	if !strings.Contains(out, "http://127.0.0.1:9090/anthropic") {
		t.Fatalf("snippets did not use the existing port:\n%s", out)
	}
}

func TestSetupSnippetsUseHostShell(t *testing.T) {
	var windows bytes.Buffer
	printSetupSnippets(&windows, 8787, "windows")
	if !strings.Contains(windows.String(), "$env:ANTHROPIC_BASE_URL") {
		t.Fatalf("Windows snippets missing PowerShell syntax:\n%s", windows.String())
	}
	if strings.Contains(windows.String(), "export ANTHROPIC_BASE_URL") {
		t.Fatalf("Windows snippets contain POSIX syntax:\n%s", windows.String())
	}

	var unix bytes.Buffer
	printSetupSnippets(&unix, 8787, "linux")
	if !strings.Contains(unix.String(), "export ANTHROPIC_BASE_URL") {
		t.Fatalf("Unix snippets missing export syntax:\n%s", unix.String())
	}
	if strings.Contains(unix.String(), "$env:ANTHROPIC_BASE_URL") {
		t.Fatalf("Unix snippets contain PowerShell syntax:\n%s", unix.String())
	}
	if !strings.Contains(unix.String(), "http://127.0.0.1:8787/openai/v1") {
		t.Fatalf("snippets missing OpenAI /v1 endpoint:\n%s", unix.String())
	}
}

func TestInitRejectsConfigDirectory(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(dir, t.TempDir(), nil, &stdout, &stderr); code != 1 {
		t.Fatalf("init on directory = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "is a directory") {
		t.Fatalf("missing directory error: %s", stderr.String())
	}
}

func TestInitRejectsArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(path, t.TempDir(), []string{"extra"}, &stdout, &stderr); code != 2 {
		t.Fatalf("init with argument = %d, want 2", code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("config was created despite invalid arguments")
	}
}

func TestResolveAndRenderShellAliases(t *testing.T) {
	tests := []struct {
		shell    string
		goos     string
		shellEnv string
		psPath   string
		want     string
	}{
		{"auto", "linux", "/bin/zsh", "", "zsh"},
		{"auto", "linux", "/bin/bash", "", "bash"},
		{"auto", "linux", "/usr/bin/fish", "", "fish"},
		{"auto", "windows", "", "", "powershell"},
		{"pwsh", "linux", "/bin/bash", "", "powershell"},
	}
	for _, test := range tests {
		got, err := resolveShell(test.shell, test.goos, test.shellEnv, test.psPath)
		if err != nil {
			t.Fatal(err)
		}
		if got != test.want {
			t.Fatalf("resolveShell(%q) = %q, want %q", test.shell, got, test.want)
		}
	}
	if _, err := resolveShell("tcsh", "linux", "", ""); err == nil {
		t.Fatal("unsupported shell was accepted")
	}

	home := t.TempDir()
	for _, shell := range []string{"zsh", "bash", "fish", "powershell"} {
		profile, block := shellAlias(home, shell, "linux", "")
		if profile == "" || !strings.Contains(block, "kfuse run --") {
			t.Fatalf("%s alias = %q / %q", shell, profile, block)
		}
		if shell == "fish" && !strings.Contains(block, "command -s claude") {
			t.Fatalf("fish alias does not bypass its own function: %s", block)
		}
		if shell == "powershell" && !strings.Contains(block, "function global:claude") {
			t.Fatalf("PowerShell alias is not a function: %s", block)
		}
	}
}

func TestInitShellAppendsAliasIdempotently(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SHELL", "/bin/zsh")
	configPath := filepath.Join(home, ".kfuse", "config.yaml")

	workspace := t.TempDir()
	for i := 0; i < 2; i++ {
		var stdout, stderr bytes.Buffer
		if code := initCommandAt(configPath, workspace, []string{"--shell", "zsh"}, &stdout, &stderr); code != 0 {
			t.Fatalf("init shell = %d: %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "alias claude='kfuse run -- claude'") {
			t.Fatalf("init shell did not print the alias:\n%s", stdout.String())
		}
	}
	data, err := os.ReadFile(filepath.Join(home, ".zshrc"))
	if err != nil {
		t.Fatal(err)
	}
	alias := "alias claude='kfuse run -- claude'"
	if strings.Count(string(data), alias) != 1 {
		t.Fatalf("alias was not appended exactly once:\n%s", data)
	}
}

func TestNormalizeInitShellArguments(t *testing.T) {
	got, err := normalizeInitArgs([]string{"--shell", "fish"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "--shell=fish" {
		t.Fatalf("normalized args = %v", got)
	}
	got, err = normalizeInitArgs([]string{"--shell"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "--shell=auto" {
		t.Fatalf("normalized auto args = %v", got)
	}
}

func TestInitLocalCreatesProjectTemplateOnly(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	workspace := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(configPath, workspace, []string{"--local"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init --local = %d, stderr: %s", code, stderr.String())
	}
	localPath := filepath.Join(workspace, ".kfuse.yaml")
	data, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatalf("init --local did not create %s: %v", localPath, err)
	}
	if !strings.Contains(string(data), "# budget:") || !strings.Contains(string(data), "# loop_threshold:") ||
		!strings.Contains(string(data), "warn_at: 0.5") {
		t.Fatalf("local template is missing example keys:\n%s", data)
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatal("init --local created the global config")
	}
	if !strings.Contains(stdout.String(), "Created "+localPath) {
		t.Fatalf("missing creation notice:\n%s", stdout.String())
	}

	cfg, err := config.LoadFileOnto(localPath, config.Default())
	if err != nil {
		t.Fatalf("created template does not load: %v", err)
	}
	if cfg.BudgetUSD != config.DefaultBudgetUSD {
		t.Fatalf("commented template changed budget to %v", cfg.BudgetUSD)
	}

	// A second run never overwrites the existing local file.
	stdout.Reset()
	stderr.Reset()
	if code := initCommandAt(configPath, workspace, []string{"--local"}, &stdout, &stderr); code != 0 {
		t.Fatalf("second init --local = %d, stderr: %s", code, stderr.String())
	}
	again, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Fatal("init --local overwrote the existing project config")
	}
	if !strings.Contains(stdout.String(), "already exists") {
		t.Fatalf("missing existing-file notice:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := initCommandAt(configPath, workspace, []string{"--local", "--shell", "zsh"}, &stdout, &stderr); code != 2 {
		t.Fatalf("--local --shell = %d, want 2", code)
	}
}

func TestInitPresetWritesProjectFile(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	workspace := t.TempDir()
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(configPath, workspace, []string{"--preset", "nextjs"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init --preset = %d, stderr=%s", code, stderr.String())
	}
	body, err := os.ReadFile(filepath.Join(workspace, config.ProjectFileName))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, want := range []string{"budget: 5.00", ".env*", "rm -rf", "git push --force"} {
		if !strings.Contains(text, want) {
			t.Fatalf("preset file missing %q:\n%s", want, text)
		}
	}
	if _, err := os.Stat(configPath); !os.IsNotExist(err) {
		t.Fatal("preset init created a global config")
	}
	cfg, err := config.LoadFile(filepath.Join(workspace, config.ProjectFileName))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 5 || !cfg.Guardrails {
		t.Fatalf("parsed preset = %+v", cfg)
	}
}

func TestInitListPresets(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(filepath.Join(t.TempDir(), "config.yaml"), t.TempDir(), []string{"--list-presets"}, &stdout, &stderr); code != 0 {
		t.Fatalf("list = %d, stderr=%s", code, stderr.String())
	}
	for _, want := range []string{"nextjs", "python-ml", "strict-prod"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("missing %q:\n%s", want, stdout.String())
		}
	}
}

func TestInitRejectsUnknownPreset(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(filepath.Join(t.TempDir(), "config.yaml"), t.TempDir(), []string{"--preset", "nope"}, &stdout, &stderr); code == 0 {
		t.Fatal("unknown preset was accepted")
	}
}
