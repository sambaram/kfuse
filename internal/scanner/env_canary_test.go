package scanner

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStartupLoadsNonTrivialEnvCanaryValues(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(
		"# local secrets\n"+
			"export SERVICE_TOKEN=\"workspace-token-123\" # live\n"+
			"DB_PASSWORD='space value 123'\n"+
			"TRUE_VALUE=true\n"+
			"LOOPBACK=127.0.0.1\n"+
			"SHORT=abcdefg\n"+
			"TEMPLATE=${PRODUCTION_SECRET}\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.local"), []byte(
		"LOW_ENTROPY=constant-env-secret\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte(
		"EXAMPLE_TOKEN=${YOUR_TOKEN}\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "not-an-env-file"), []byte(
		"IGNORED=outside-secret-value\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	oldDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldDir) })

	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"content": "token=workspace-token-123 password=space value 123 config=constant-env-secret " +
			"trivial=true loopback=127.0.0.1 short=abcdefg missing=outside-secret-value",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified {
		t.Fatal("expected exact workspace env values to be redacted")
	}
	for _, value := range []string{"workspace-token-123", "space value 123", "constant-env-secret"} {
		if bytes.Contains(result.Body, []byte(value)) {
			t.Fatal("a workspace env canary value survived redaction")
		}
	}
	if !bytes.Contains(result.Body, []byte("outside-secret-value")) {
		t.Fatal("non-.env file was loaded into the canary")
	}
	if got := bytes.Count(result.Body, []byte(RedactionMarker)); got != 3 {
		t.Fatalf("redaction marker count = %d, body = %s", got, result.Body)
	}
	if bytes.Contains(result.Body, []byte(RedactionMarker+"ENV_VAR]")) {
		t.Fatalf("env marker kept a type suffix: %s", result.Body)
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != TypeEnvVar || result.Findings[0].Count != 3 {
		t.Fatalf("findings = %+v, want one ENV_VAR finding with count 3", result.Findings)
	}
	if !json.Valid(result.Body) {
		t.Fatalf("redacted body is invalid JSON: %s", result.Body)
	}
	for _, value := range []string{"workspace-token-123", "space value 123", "constant-env-secret"} {
		if strings.Contains(warning.String(), value) {
			t.Fatal("warning leaked a workspace env canary value")
		}
	}
}

func TestEnvCanaryBlockModeLeavesBodyUntouched(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("SERVICE_TOKEN=constant-env-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(ModeBlock, nil)
	if err != nil {
		t.Fatal(err)
	}
	if count, err := s.LoadEnvCanaryFromDir(dir); err != nil {
		t.Fatal(err)
	} else if count != 1 {
		t.Fatalf("loaded canary count = %d, want 1", count)
	}

	body := []byte(`{"content":"SERVICE_TOKEN=constant-env-secret"}`)
	original := append([]byte(nil), body...)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified || !bytes.Equal(result.Body, original) {
		t.Fatal("block mode rewrote the env canary payload")
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != TypeEnvVar || result.Findings[0].Count != 1 {
		t.Fatalf("findings = %+v, want one ENV_VAR", result.Findings)
	}
}

func TestEnvCanaryReloadReplacesPreviousValues(t *testing.T) {
	s, err := New(ModeRedact, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDir := t.TempDir()
	newDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(oldDir, ".env"), []byte("TOKEN=old-workspace-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(newDir, ".env"), []byte("TOKEN=new-workspace-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadEnvCanaryFromDir(oldDir); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadEnvCanaryFromDir(newDir); err != nil {
		t.Fatal(err)
	}

	result, err := s.ScanJSON([]byte(`{"old":"old-workspace-value","new":"new-workspace-value"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(result.Body, []byte("old-workspace-value")) {
		t.Fatal("reload retained the previous canary set")
	}
	if bytes.Contains(result.Body, []byte("new-workspace-value")) {
		t.Fatal("reload did not activate the new canary")
	}
}
