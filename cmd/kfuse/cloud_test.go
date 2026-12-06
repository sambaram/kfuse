package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/cloud"
)

func TestLoginPersistsVerifiedCredentials(t *testing.T) {
	home := setTempHome(t)
	var gotAuth, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{"version":1,"daily_budget_usd":25,"mode":"redact"}`))
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"login", "--cloud-url", server.URL, "--token", "tok_test"}, &stdout, &stderr); code != 0 {
		t.Fatalf("login = %d, stderr=%s", code, stderr.String())
	}
	if gotAuth != "Bearer tok_test" || gotPath != "/api/v1/policy" {
		t.Fatalf("verification request = auth %q path %q", gotAuth, gotPath)
	}
	path := filepath.Join(home, ".kfuse", "cloud.json")
	creds, err := cloud.Load(path)
	if err != nil {
		t.Fatalf("stored credentials: %v", err)
	}
	if creds.CloudURL != server.URL || creds.Token != "tok_test" {
		t.Fatalf("stored credentials = %+v", creds)
	}
	if strings.Contains(stdout.String(), "tok_test") {
		t.Fatalf("login printed the device token:\n%s", stdout.String())
	}
}

func TestLoginRejectsUnauthorizedToken(t *testing.T) {
	home := setTempHome(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"login", "--cloud-url", server.URL, "--token", "bad"}, &stdout, &stderr); code != 1 {
		t.Fatalf("login with a rejected token = %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(home, ".kfuse", "cloud.json")); !os.IsNotExist(err) {
		t.Fatalf("credentials were stored after a rejected token: %v", err)
	}
}

func TestLoginRequiresFlags(t *testing.T) {
	setTempHome(t)
	for _, args := range [][]string{
		{"login"},
		{"login", "--cloud-url", "https://kfuse.example.com"},
		{"login", "--token", "tok_test"},
		{"login", "extra"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Fatalf("run(%v) = %d, want 2 (stderr: %s)", args, code, stderr.String())
		}
	}
}

func TestLoginNoVerifySkipsTheControlPlane(t *testing.T) {
	home := setTempHome(t)
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"login", "--cloud-url", server.URL, "--token", "tok_test", "--no-verify"}, &stdout, &stderr); code != 0 {
		t.Fatalf("login --no-verify = %d, stderr=%s", code, stderr.String())
	}
	if called {
		t.Fatal("--no-verify still contacted the control plane")
	}
	if _, err := cloud.Load(filepath.Join(home, ".kfuse", "cloud.json")); err != nil {
		t.Fatalf("credentials were not stored: %v", err)
	}
}

func TestLogoutRemovesCredentialsIdempotently(t *testing.T) {
	home := setTempHome(t)
	path := filepath.Join(home, ".kfuse", "cloud.json")
	if err := cloud.Save(path, cloud.Credentials{CloudURL: "https://kfuse.example.com", Token: "tok_test"}); err != nil {
		t.Fatalf("seed credentials: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"logout"}, &stdout, &stderr); code != 0 {
		t.Fatalf("logout = %d, stderr=%s", code, stderr.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cloud.json still present after logout: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"logout"}, &stdout, &stderr); code != 0 {
		t.Fatalf("second logout = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Not logged in") {
		t.Fatalf("second logout output = %q", stdout.String())
	}
}
