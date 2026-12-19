package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/cloud"
)

func TestCloudInitCallsRelayAndSavesConfig(t *testing.T) {
	home := setTempHome(t)
	var gotMethod, gotPath string
	var gotBody map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"team_token":"kf_v1.abc","join_cmd":"kfuse cloud join kf_v1.abc"}`))
	}))
	defer server.Close()
	t.Setenv("KFUSE_CLOUD_URL", server.URL)

	var stdout, stderr bytes.Buffer
	code := run([]string{"cloud", "init", "--team", "acme", "--slack", "https://hooks.slack.com/services/T/B/X"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("cloud init = %d, stderr=%s", code, stderr.String())
	}
	if gotMethod != http.MethodPost || gotPath != "/v1/init" {
		t.Fatalf("relay request = %s %s", gotMethod, gotPath)
	}
	if gotBody["team_name"] != "acme" || gotBody["slack_webhook"] != "https://hooks.slack.com/services/T/B/X" {
		t.Fatalf("relay body = %+v", gotBody)
	}
	path := filepath.Join(home, ".kfuse", "cloud.json")
	creds, err := cloud.Load(path)
	if err != nil {
		t.Fatalf("stored credentials: %v", err)
	}
	if creds.TeamToken != "kf_v1.abc" || creds.CloudURL != server.URL {
		t.Fatalf("stored credentials = %+v", creds)
	}
	if !strings.Contains(stdout.String(), "kfuse cloud join kf_v1.abc") {
		t.Fatalf("init output missing join command:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "hooks.slack.com") {
		t.Fatalf("init output echoed the Slack webhook:\n%s", stdout.String())
	}
}

func TestCloudInitFailureDoesNotSaveConfig(t *testing.T) {
	home := setTempHome(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()
	t.Setenv("KFUSE_CLOUD_URL", server.URL)

	var stdout, stderr bytes.Buffer
	code := run([]string{"cloud", "init", "--team", "acme", "--slack", "https://hooks.slack.com/services/T/B/X"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("cloud init against failing relay = %d, want 1", code)
	}
	if _, err := os.Stat(filepath.Join(home, ".kfuse", "cloud.json")); !os.IsNotExist(err) {
		t.Fatalf("cloud.json was saved after a failed init: %v", err)
	}
}

func TestCloudJoinStatusAndLeave(t *testing.T) {
	home := setTempHome(t)
	t.Setenv("KFUSE_CLOUD_URL", "")
	const token = "kf_v1.teamsecret"
	const policyURL = "https://raw.githubusercontent.com/acme/policy/main/kfuse.yaml"

	var stdout, stderr bytes.Buffer
	code := run([]string{"cloud", "join", token, "--policy-url", policyURL}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("cloud join = %d, stderr=%s", code, stderr.String())
	}
	path := filepath.Join(home, ".kfuse", "cloud.json")
	creds, err := cloud.Load(path)
	if err != nil {
		t.Fatalf("stored credentials: %v", err)
	}
	if creds.TeamToken != token || creds.PolicyURL != policyURL || creds.CloudURL != cloud.DefaultCloudURL {
		t.Fatalf("stored credentials = %+v", creds)
	}
	if strings.Contains(stdout.String(), token) {
		t.Fatalf("join output printed the team token:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"cloud", "status"}, &stdout, &stderr); code != 0 {
		t.Fatalf("cloud status = %d, stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, cloud.DefaultCloudURL) || !strings.Contains(out, policyURL) ||
		!strings.Contains(out, "configured") {
		t.Fatalf("status output = %q", out)
	}
	if strings.Contains(out, token) {
		t.Fatalf("status output printed the team token:\n%s", out)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"cloud", "leave"}, &stdout, &stderr); code != 0 {
		t.Fatalf("cloud leave = %d, stderr=%s", code, stderr.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cloud.json still present after leave: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"cloud", "leave"}, &stdout, &stderr); code != 0 {
		t.Fatalf("second cloud leave = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Not connected") {
		t.Fatalf("second leave output = %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"cloud", "status"}, &stdout, &stderr); code != 0 {
		t.Fatalf("status after leave = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "not configured") {
		t.Fatalf("status after leave = %q", stdout.String())
	}
}

func TestCloudJoinAcceptsFlagsBeforeTokenAndPreservesRelay(t *testing.T) {
	home := setTempHome(t)
	path := filepath.Join(home, ".kfuse", "cloud.json")
	if err := cloud.Save(path, cloud.Credentials{CloudURL: "http://127.0.0.1:4321", TeamToken: "kf_v1.old"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KFUSE_CLOUD_URL", "")

	var stdout, stderr bytes.Buffer
	code := run([]string{"cloud", "join", "--policy-url=https://example.com/p.yaml", "kf_v1.new"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("cloud join = %d, stderr=%s", code, stderr.String())
	}
	creds, err := cloud.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if creds.TeamToken != "kf_v1.new" || creds.PolicyURL != "https://example.com/p.yaml" ||
		creds.CloudURL != "http://127.0.0.1:4321" {
		t.Fatalf("stored credentials = %+v", creds)
	}
}

func TestCloudCommandValidationAndHelp(t *testing.T) {
	setTempHome(t)
	for _, args := range [][]string{
		{"cloud"},
		{"cloud", "nope"},
		{"cloud", "init"},
		{"cloud", "init", "--team", "acme"},
		{"cloud", "init", "--slack", "https://hooks.slack.com/x"},
		{"cloud", "init", "extra", "--team", "acme", "--slack", "https://hooks.slack.com/x"},
		{"cloud", "join"},
		{"cloud", "join", "kf_v1.x", "--policy-url"},
		{"cloud", "join", "kf_v1.x", "--policy-url", "ftp://bad"},
		{"cloud", "join", "a", "b"},
		{"cloud", "join", "--unknown", "kf_v1.x"},
		{"cloud", "status", "extra"},
		{"cloud", "leave", "extra"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 2 {
			t.Fatalf("run(%v) = %d, want 2 (stderr: %s)", args, code, stderr.String())
		}
	}
	for _, args := range [][]string{
		{"cloud", "--help"},
		{"cloud", "init", "--help"},
		{"cloud", "join", "--help"},
		{"cloud", "status", "--help"},
		{"cloud", "leave", "--help"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("run(%v) = %d, want 0 (stderr: %s)", args, code, stderr.String())
		}
		if strings.TrimSpace(stdout.String()) == "" {
			t.Fatalf("run(%v) printed no help", args)
		}
	}
}
