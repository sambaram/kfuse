package sandbox

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPrepareEnvScrubsCredentials(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"OPENAI_API_KEY=sk-real",
		"GITHUB_TOKEN=ghp_real",
		"DATABASE_URL=postgres://user:pass@host/db",
		"AWS_SECRET_ACCESS_KEY=secret",
		"AWS_REGION=us-east-1",
		"ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic",
		"KFUSE_BUDGET=5",
		"MY_PASSWORD=hunter2",
		"HOME=/home/dev",
	}
	cleaned, removed := PrepareEnv(env, nil)
	joined := strings.Join(cleaned, "\n")
	for _, banned := range []string{"OPENAI_API_KEY", "GITHUB_TOKEN", "DATABASE_URL", "AWS_SECRET_ACCESS_KEY", "MY_PASSWORD"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("%s survived scrubbing: %v", banned, cleaned)
		}
	}
	for _, kept := range []string{"PATH=", "AWS_REGION=", "ANTHROPIC_BASE_URL=", "KFUSE_BUDGET=", "HOME="} {
		if !strings.Contains(joined, kept) {
			t.Fatalf("%s was removed: %v", kept, cleaned)
		}
	}
	if len(removed) != 5 {
		t.Fatalf("removed = %v, want 5 names", removed)
	}
	for _, name := range removed {
		if strings.Contains(name, "=") || strings.Contains(name, "secret") {
			t.Fatalf("removed list leaked a value: %v", removed)
		}
	}
}

func TestPrepareEnvAllowlist(t *testing.T) {
	cleaned, _ := PrepareEnv([]string{"DEPLOY_TOKEN=keep-me"}, []string{"DEPLOY_TOKEN"})
	if len(cleaned) != 1 {
		t.Fatalf("allowlisted variable was scrubbed: %v", cleaned)
	}
}

func TestSensitiveEnvKey(t *testing.T) {
	sensitive := []string{"API_KEY", "openai_api_key", "AWS_ACCESS_KEY_ID", "DB_PASSWORD", "GCP_CREDENTIALS", "SOME_TOKEN"}
	for _, key := range sensitive {
		if !IsSensitiveEnvKey(key) {
			t.Fatalf("%s should be sensitive", key)
		}
	}
	safe := []string{"PATH", "HOME", "AWS_REGION", "KFUSE_MODE", "ANTHROPIC_BASE_URL", "TERM"}
	for _, key := range safe {
		if IsSensitiveEnvKey(key) {
			t.Fatalf("%s should not be sensitive", key)
		}
	}
}

func TestTripwireFormat(t *testing.T) {
	alert := Tripwire("evil.example.com:443", "domain not in allowed_domains", "")
	lines := strings.Split(strings.TrimSuffix(alert, "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("tripwire has %d lines: %q", len(lines), alert)
	}
	if !strings.HasPrefix(lines[0], "[KFUSE TRIPPED] Blocked outbound request / file access:") {
		t.Fatalf("line 1 = %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "Reason: ") || !strings.HasPrefix(lines[2], "Override: ") {
		t.Fatalf("unexpected lines: %q", lines)
	}
}

func TestPathDenied(t *testing.T) {
	rules := []string{".env", ".env*", ".git/", ".github/workflows/", "secrets.yaml"}
	cases := map[string]bool{
		".env":                     true,
		".env.local":               true,
		".git/config":              true,
		".github/workflows/ci.yml": true,
		"secrets.yaml":             true,
		"src/.env":                 true,
		"improve.env":              false,
		"internal/proxy/server.go": false,
	}
	for rel, want := range cases {
		if got := PathDenied(rel, rules); got != want {
			t.Fatalf("PathDenied(%q) = %t, want %t", rel, got, want)
		}
	}
}

func TestSpecMarshalRoundTrip(t *testing.T) {
	spec := BuildSpec(`C:\work\repo`, []string{".env*", ".git/"}, true, 8787)
	raw := spec.MarshalEnv()
	var decoded Spec
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatalf("spec JSON invalid: %v (%s)", err, raw)
	}
	if decoded.Workspace != spec.Workspace || !decoded.NoNet || decoded.AllowPort != 8787 {
		t.Fatalf("round trip mismatch: %+v vs %+v", decoded, spec)
	}
	if len(decoded.DenyPaths) != 2 {
		t.Fatalf("deny paths lost: %+v", decoded)
	}
}

func TestSeatbeltProfileShape(t *testing.T) {
	spec := BuildSpec(t.TempDir(), []string{".env*", ".git/"}, true, 8787)
	profile := SeatbeltProfile(spec)
	if !strings.HasPrefix(profile, "(version 1)\n(deny default)") {
		t.Fatalf("profile must default-deny:\n%s", profile)
	}
	if !strings.Contains(profile, "(deny network*)") {
		t.Fatalf("network not denied:\n%s", profile)
	}
	if !strings.Contains(profile, "localhost:8787") {
		t.Fatalf("proxy port not allowed:\n%s", profile)
	}
	allowAt := strings.Index(profile, "(allow file-read* file-write*")
	denyAt := strings.Index(profile, "(deny file-read* file-write*")
	if allowAt < 0 || denyAt < 0 || denyAt < allowAt {
		t.Fatalf("deny rules must follow allow rules:\n%s", profile)
	}
	if strings.Contains(profile, "\x00") {
		t.Fatal("profile contains NUL")
	}
}

func TestResolveLaunchFailsClosedWithoutKernel(t *testing.T) {
	mode, note, err := ResolveLaunch("auto", false, false)
	if err != nil || mode != string(ModeOff) || note == "" {
		t.Fatalf("auto without a kernel = %q %q %v", mode, note, err)
	}
	if _, _, err := ResolveLaunch("auto", false, true); err == nil {
		t.Fatal("--no-net on a platform without a kernel sandbox was allowed")
	}
	if _, _, err := ResolveLaunch("enforce", false, false); err == nil {
		t.Fatal("--sandbox enforce on a platform without a kernel sandbox was allowed")
	}
	mode, note, err = ResolveLaunch("auto", true, true)
	if err != nil || mode != string(ModeEnforce) || note != "" {
		t.Fatalf("auto with a kernel = %q %q %v", mode, note, err)
	}
}

func TestResolveLaunchWithContainmentSeparatesKernelAndProcessBoundaries(t *testing.T) {
	mode, note, err := ResolveLaunchWithContainment("auto", false, true, false)
	if err != nil || mode != string(ModeOff) || !strings.Contains(note, "Job Object") {
		t.Fatalf("auto with containment only = %q %q %v", mode, note, err)
	}
	mode, _, err = ResolveLaunchWithContainment("enforce", false, true, false)
	if err != nil || mode != string(ModeEnforce) {
		t.Fatalf("enforce with containment only = %q %v", mode, err)
	}
	if _, _, err := ResolveLaunchWithContainment("enforce", false, true, true); err == nil {
		t.Fatal("--no-net was accepted without a kernel network sandbox")
	}
	if _, _, err := ResolveLaunchWithContainment("auto", false, true, true); err == nil {
		t.Fatal("--no-net was accepted with process containment alone")
	}
}

func TestPrepareWrapsOnlyWhenEnforcing(t *testing.T) {
	cfg := Config{Workspace: t.TempDir(), Mode: ModeWarn, ScrubEnv: true}
	prepared := cfg.Prepare([]string{"true"}, []string{"API_KEY=secret"})
	if prepared.Wrapped {
		t.Fatal("warn mode must not wrap")
	}
	if len(prepared.Notes) == 0 {
		t.Fatal("warn mode should explain what it would do")
	}
	if containsAPIKey(prepared.Env) {
		t.Fatalf("environment not scrubbed: %v", prepared.Env)
	}
}

func containsAPIKey(env []string) bool {
	for _, entry := range env {
		if strings.HasPrefix(entry, "API_KEY=") {
			return true
		}
	}
	return false
}
