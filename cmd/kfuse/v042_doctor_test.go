package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/config"
)

func TestDoctorUsesCanonicalPortFromProxyURL(t *testing.T) {
	saveIntegrationFuncs(t)
	home := setTempHome(t)
	chdirForTest(t, t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".kfuse"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kfuse", "proxy.url"),
		[]byte("http://127.0.0.1:9123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonStatus = func() (bool, string, string) {
		return true, "http://127.0.0.1:9123", "service=installed; pid=6001; health=ok"
	}
	getenv := func(key string) string {
		switch key {
		case "ANTHROPIC_BASE_URL":
			return "http://127.0.0.1:9123/anthropic"
		case "OPENAI_BASE_URL":
			return "http://127.0.0.1:9123/openai/v1"
		case "PATH":
			return t.TempDir()
		default:
			return ""
		}
	}
	var out bytes.Buffer
	code := diagnose(&out, getenv, func(port int) error {
		if port != 9123 {
			t.Errorf("doctor probed port %d, want canonical 9123", port)
		}
		return nil
	})
	if code != 0 {
		t.Fatalf("doctor = %d\n%s", code, out.String())
	}
	text := out.String()
	for _, want := range []string{
		"port 9123: available",
		"canonical daemon: http://127.0.0.1:9123",
		"deepseek    http://127.0.0.1:9123/deepseek/v1",
		"upstream    http://127.0.0.1:9123/upstream/<host>/v1",
		"http://127.0.0.1:9123/openai/v1",
		"auto-wired env: active",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("doctor missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "http://127.0.0.1:8787") {
		t.Fatalf("doctor hardcoded 8787 despite canonical 9123:\n%s", text)
	}
}

func TestDoctorWarnsOnStaleEnvBaseURL(t *testing.T) {
	saveIntegrationFuncs(t)
	setTempHome(t)
	chdirForTest(t, t.TempDir())
	daemonStatus = func() (bool, string, string) {
		return true, "http://127.0.0.1:8787", "service=installed; pid=5412; health=ok"
	}
	getenv := func(key string) string {
		switch key {
		case "ANTHROPIC_BASE_URL":
			return "http://127.0.0.1:54773/anthropic"
		case "OPENAI_BASE_URL":
			return "http://127.0.0.1:54773/openai/v1"
		case "PATH":
			return t.TempDir()
		default:
			return ""
		}
	}
	var out bytes.Buffer
	if code := diagnose(&out, getenv, func(int) error { return nil }); code != 0 {
		t.Fatalf("doctor = %d\n%s", code, out.String())
	}
	text := out.String()
	for _, want := range []string{
		"does not match canonical daemon URL",
		"actual=http://127.0.0.1:54773/anthropic",
		"expected=http://127.0.0.1:8787/anthropic",
		"actual=http://127.0.0.1:54773/openai/v1",
		"expected=http://127.0.0.1:8787/openai/v1",
		"opened before",
		"reload the editor",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("doctor missing warning %q:\n%s", want, text)
		}
	}
}

func TestStatusUsesCanonicalURLAndWarnsOnStaleEnv(t *testing.T) {
	saveIntegrationFuncs(t)
	home := setTempHome(t)
	if err := os.MkdirAll(filepath.Join(home, ".kfuse"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kfuse", "proxy.url"),
		[]byte("http://127.0.0.1:8787\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonStatus = func() (bool, string, string) {
		return true, "http://127.0.0.1:8787", "service=installed; pid=5412; health=ok"
	}
	t.Setenv("ANTHROPIC_BASE_URL", "http://127.0.0.1:54773/anthropic")
	t.Setenv("OPENAI_BASE_URL", "http://127.0.0.1:54773/openai/v1")
	statePath := filepath.Join(home, ".kfuse", "state.json")
	var out bytes.Buffer
	if code := printStatus(&out, config.Config{DailyBudgetUSD: 2}, statePath, time.Now()); code != 0 {
		t.Fatalf("printStatus = %d", code)
	}
	text := out.String()
	for _, want := range []string{
		"daemon      : running at http://127.0.0.1:8787 (service=installed; pid=5412; health=ok)",
		"auto-wired  : not matching daemon",
		"warning     :",
		"does not match canonical daemon URL",
		"actual=http://127.0.0.1:54773/anthropic",
		"expected=http://127.0.0.1:8787/anthropic",
		"opened before",
		"reload the editor",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("status missing %q:\n%s", want, text)
		}
	}
}

func TestStatusFallsBackToCanonicalURLWhenDaemonStatusOmitsIt(t *testing.T) {
	saveIntegrationFuncs(t)
	home := setTempHome(t)
	daemonStatus = func() (bool, string, string) {
		return true, "", "pid=5412; health=ok"
	}
	t.Setenv("ANTHROPIC_BASE_URL", "")
	t.Setenv("OPENAI_BASE_URL", "")
	statePath := filepath.Join(home, ".kfuse", "state.json")
	var out bytes.Buffer
	if code := printStatus(&out, config.Config{DailyBudgetUSD: 2}, statePath, time.Now()); code != 0 {
		t.Fatalf("printStatus = %d", code)
	}
	if !strings.Contains(out.String(), "daemon      : running at http://127.0.0.1:8787 (pid=5412; health=ok)") {
		t.Fatalf("status did not use canonical daemon URL:\n%s", out.String())
	}
}
