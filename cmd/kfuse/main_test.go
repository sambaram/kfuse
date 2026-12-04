package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		{[]string{"status", "--help"}, "kfuse status"},
		{[]string{"watch", "--help"}, "kfuse watch"},
		{[]string{"audit", "--help"}, "kfuse audit"},
		{[]string{"version"}, "kfuse 0.1.6"},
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

func TestServeRejectsInvalidOptions(t *testing.T) {
	setTempHome(t)
	tests := [][]string{
		{"serve", "--port", "0"},
		{"serve", "--port", "70000"},
		{"serve", "--budget", "0"},
		{"serve", "--daily-budget", "-1"},
		{"serve", "--daily-budget", "NaN"},
		{"serve", "--mode", "allow"},
		{"serve", "extra"},
		{"run", "--daily-budget", "-1", "--", "does-not-matter"},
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
