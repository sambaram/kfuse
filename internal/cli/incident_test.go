package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sambaram/kfuse/pkg/redactor"
)

func TestIncidentRingWraps(t *testing.T) {
	ring := newIncidentRing(15)
	red := redactor.New(redactor.Options{Secrets: []string{"plant-secret-value"}})
	for i := 0; i < 20; i++ {
		ring.push(red, IncidentNote{Time: time.Now().UTC(), Summary: "note", Outcome: "allow"})
	}
	got := ring.snapshot()
	if len(got) != 15 {
		t.Fatalf("len = %d, want 15", len(got))
	}
}

func TestIncidentFlushRedactsSecret(t *testing.T) {
	dir := t.TempDir()
	secret := "sk-ant-api03-AbCdEf0123456789plant"
	red := redactor.New(redactor.Options{Secrets: []string{secret}})
	ring := newIncidentRing(15)
	ring.push(red, IncidentNote{
		Time:    time.Now().UTC(),
		Tool:    "bash",
		Summary: "run with " + secret,
		Outcome: "deny " + secret,
	})
	s := &session{incidents: ring, incidentRedactor: red, incidentDir: dir, live: os.Stderr}
	s.flushIncidents("burn_rate")
	deadline := time.Now().Add(2 * time.Second)
	var path string
	var body []byte
	var readErr error
	for time.Now().Before(deadline) {
		path = s.lastIncidentPath()
		if path != "" {
			body, readErr = os.ReadFile(path)
			if readErr == nil {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if path == "" {
		t.Fatal("incident file path not set")
	}
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !strings.HasPrefix(filepath.Base(path), "incident-") {
		t.Fatalf("basename = %q", filepath.Base(path))
	}
	if strings.Contains(string(body), secret) {
		t.Fatal("secret still present in incident JSON")
	}
	if !strings.Contains(string(body), redactor.TokenPrefix) {
		t.Fatal("expected redaction token in incident JSON")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
		}
	}
	var payload incidentPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.RuleID != "burn_rate" {
		t.Fatalf("rule_id = %q", payload.RuleID)
	}
}
