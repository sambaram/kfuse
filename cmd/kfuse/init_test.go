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
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(path, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("init = %d, stderr: %s", code, stderr.String())
	}

	cfg, err := config.LoadFile(path)
	if err != nil {
		t.Fatalf("created config does not load: %v", err)
	}
	if cfg.BudgetUSD != 5.00 || cfg.Mode != "redact" || cfg.Port != 8787 {
		t.Fatalf("cfg = %+v, want budget 5.00 / mode redact / port 8787", cfg)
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

func TestInitLeavesExistingConfigUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	original := []byte("budget: 1.25\nmode: block\nport: 9090\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := initCommandAt(path, nil, &stdout, &stderr); code != 0 {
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
	if code := initCommandAt(dir, nil, &stdout, &stderr); code != 1 {
		t.Fatalf("init on directory = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "is a directory") {
		t.Fatalf("missing directory error: %s", stderr.String())
	}
}

func TestInitRejectsArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(path, []string{"extra"}, &stdout, &stderr); code != 2 {
		t.Fatalf("init with argument = %d, want 2", code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("config was created despite invalid arguments")
	}
}
