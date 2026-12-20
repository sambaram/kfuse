package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCommandDoesNotClobberProxyURLOrPersistentEnv(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_ISOLATION_HELPER") == "1" {
		fmt.Println("ANTHROPIC=" + os.Getenv("ANTHROPIC_BASE_URL"))
		fmt.Println("OPENAI=" + os.Getenv("OPENAI_BASE_URL"))
		os.Exit(0)
	}
	home := setTempHome(t)
	chdirForTest(t, t.TempDir())
	proxyPath := filepath.Join(home, ".kfuse", "proxy.url")
	pidPath := filepath.Join(home, ".kfuse", "daemon.pid")
	if err := os.MkdirAll(filepath.Join(home, ".kfuse"), 0o700); err != nil {
		t.Fatal(err)
	}
	const canonical = "http://127.0.0.1:8787"
	if err := os.WriteFile(proxyPath, []byte(canonical+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pidPath, []byte("5412"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GO_WANT_KFUSE_ISOLATION_HELPER", "1")
	t.Setenv("ANTHROPIC_BASE_URL", canonical+"/anthropic")
	t.Setenv("OPENAI_BASE_URL", canonical+"/openai/v1")

	checkFiles := func(label string) {
		t.Helper()
		data, err := os.ReadFile(proxyPath)
		if err != nil {
			t.Fatalf("%s: read proxy.url: %v", label, err)
		}
		if string(data) != canonical+"\n" {
			t.Fatalf("%s: proxy.url = %q, want canonical %q", label, string(data), canonical)
		}
		pidData, err := os.ReadFile(pidPath)
		if err != nil {
			t.Fatalf("%s: read daemon.pid: %v", label, err)
		}
		if string(pidData) != "5412" {
			t.Fatalf("%s: daemon.pid = %q, want 5412", label, string(pidData))
		}
		if got := os.Getenv("ANTHROPIC_BASE_URL"); got != canonical+"/anthropic" {
			t.Fatalf("%s: parent ANTHROPIC_BASE_URL changed to %q", label, got)
		}
		if got := os.Getenv("OPENAI_BASE_URL"); got != canonical+"/openai/v1" {
			t.Fatalf("%s: parent OPENAI_BASE_URL changed to %q", label, got)
		}
	}

	t.Run("normal run uses ephemeral child proxy only", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"run", "--no-receipt", "--offline", "--sandbox", "warn", "--",
			os.Args[0], "-test.run=TestRunCommandDoesNotClobberProxyURLOrPersistentEnv",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run = %d, stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "ANTHROPIC=http://127.0.0.1:") {
			t.Fatalf("child did not receive ephemeral proxy URL:\n%s", stdout.String())
		}
		checkFiles("normal run")
	})

	t.Run("shim-style upstream-url run", func(t *testing.T) {
		daemonBase := "http://127.0.0.1:65534"
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"run", "--no-receipt", "--offline", "--sandbox", "warn",
			"--upstream-url", daemonBase, "--",
			os.Args[0], "-test.run=TestRunCommandDoesNotClobberProxyURLOrPersistentEnv",
		}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run = %d, stderr: %s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "ANTHROPIC="+daemonBase+"/anthropic") {
			t.Fatalf("child did not use shim upstream URL:\n%s", stdout.String())
		}
		checkFiles("shim run")
	})
}
