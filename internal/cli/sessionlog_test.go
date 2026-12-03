package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultLogPathEndsWithLatestLog(t *testing.T) {
	path, err := DefaultLogPath()
	if err != nil {
		t.Fatal(err)
	}
	wantSuffix := filepath.Join(".kfuse", "latest.log")
	if !strings.HasSuffix(path, wantSuffix) {
		t.Fatalf("path = %q, want suffix %q", path, wantSuffix)
	}
}

func TestOpenAlertLogTruncatesAndAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "latest.log")
	if err := os.WriteFile(path, []byte("stale session\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	log, gotPath, err := openAlertLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != path {
		t.Fatalf("path = %q, want %q", gotPath, path)
	}
	if _, err := log.Write([]byte("alert one\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := log.Write([]byte("alert two\n")); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "stale session") {
		t.Fatalf("session log was not truncated: %s", text)
	}
	if !strings.Contains(text, "alert one") || !strings.Contains(text, "alert two") {
		t.Fatalf("session log missing alerts: %s", text)
	}
}

func TestOpenAlertLogCreatesParentDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "dir", "latest.log")
	log, _, err := openAlertLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("session log was not created: %v", err)
	}
}
