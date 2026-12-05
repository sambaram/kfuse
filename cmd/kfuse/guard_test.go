package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func initWorkspaceGuard(t *testing.T, workspace string, args ...string) (string, string) {
	t.Helper()
	configPath := filepath.Join(t.TempDir(), ".kfuse", "config.yaml")
	var stdout, stderr bytes.Buffer
	if code := initCommandAt(configPath, workspace, args, &stdout, &stderr); code != 0 {
		t.Fatalf("init = %d, stderr: %s", code, stderr.String())
	}
	return stdout.String(), stderr.String()
}

func TestInitCreatesClaudeGuardRules(t *testing.T) {
	workspace := t.TempDir()
	stdout, stderr := initWorkspaceGuard(t, workspace)
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}

	path := filepath.Join(workspace, ".claude", "settings.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		Permissions struct {
			Deny []string `json:"deny"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatalf("settings are not valid JSON: %v\n%s", err, data)
	}
	if !reflect.DeepEqual(root.Permissions.Deny, claudeDenyRules) {
		t.Fatalf("deny rules = %v, want %v", root.Permissions.Deny, claudeDenyRules)
	}
	for _, want := range []string{
		"Guard rules: .claude/settings.json (+3)",
		"skipped .cursorignore, .clineignore",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("init output missing %q:\n%s", want, stdout)
		}
	}
	for _, name := range []string{".cursorignore", ".clineignore"} {
		if _, err := os.Stat(filepath.Join(workspace, name)); !os.IsNotExist(err) {
			t.Fatalf("%s was created without workspace context", name)
		}
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o644 {
			t.Fatalf("settings mode = %o, want 644", perm)
		}
	}
}

func TestInitMergesClaudeSettingsPreservingUserData(t *testing.T) {
	workspace := t.TempDir()
	settingsDir := filepath.Join(workspace, ".claude")
	if err := os.MkdirAll(settingsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(settingsDir, "settings.json")
	original := []byte(`{
  "model": "sonnet",
  "env": {"FOO": "bar"},
  "permissions": {
    "allow": ["Bash(go test:*)"],
    "deny": ["Read(secrets/**)", "Read(.env*)"],
    "additionalDirectories": ["../shared"]
  },
  "timeout": 9007199254740993
}`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, stderr := initWorkspaceGuard(t, workspace); stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("9007199254740993")) {
		t.Fatalf("large integer was not preserved exactly:\n%s", data)
	}

	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	var permissions map[string]json.RawMessage
	if err := json.Unmarshal(root["permissions"], &permissions); err != nil {
		t.Fatal(err)
	}
	var deny, allow, dirs []string
	if err := json.Unmarshal(permissions["deny"], &deny); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(permissions["allow"], &allow); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(permissions["additionalDirectories"], &dirs); err != nil {
		t.Fatal(err)
	}
	wantDeny := []string{"Read(secrets/**)", "Read(.env*)", "Read(*.pem)", "Read(*id_rsa*)"}
	if !reflect.DeepEqual(deny, wantDeny) {
		t.Fatalf("merged deny = %v, want %v", deny, wantDeny)
	}
	if !reflect.DeepEqual(allow, []string{"Bash(go test:*)"}) {
		t.Fatalf("allow permissions changed: %v", allow)
	}
	if !reflect.DeepEqual(dirs, []string{"../shared"}) {
		t.Fatalf("additionalDirectories changed: %v", dirs)
	}
	var env map[string]string
	if err := json.Unmarshal(root["env"], &env); err != nil || env["FOO"] != "bar" {
		t.Fatalf("env changed: %v / %v", env, err)
	}
	var model string
	if err := json.Unmarshal(root["model"], &model); err != nil || model != "sonnet" {
		t.Fatalf("model changed: %q / %v", model, err)
	}

	before := append([]byte(nil), data...)
	if _, stderr := initWorkspaceGuard(t, workspace); stderr != "" {
		t.Fatalf("second init stderr: %s", stderr)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("second init was not idempotent:\nbefore:\n%s\nafter:\n%s", before, after)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("existing settings mode = %o, want 600", perm)
		}
	}
}

func TestInitLeavesMalformedSettingsUntouched(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"truncated", `{"permissions":`},
		{"top-level-array", `[]`},
		{"permissions-array", `{"permissions":[]}`},
		{"deny-object", `{"permissions":{"deny":{}}}`},
		{"deny-non-string", `{"permissions":{"deny":[1]}}`},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			workspace := t.TempDir()
			settingsDir := filepath.Join(workspace, ".claude")
			if err := os.MkdirAll(settingsDir, 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(settingsDir, "settings.json")
			if err := os.WriteFile(path, []byte(test.content), 0o644); err != nil {
				t.Fatal(err)
			}
			_, stderr := initWorkspaceGuard(t, workspace)
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != test.content {
				t.Fatalf("malformed settings were modified:\n%s", data)
			}
			if !strings.Contains(stderr, "guard rules:") || !strings.Contains(stderr, ".claude/settings.json") {
				t.Fatalf("missing safe-merge warning: %s", stderr)
			}
		})
	}
}

func TestGuardContextCreatesAndUpdatesIgnoreFiles(t *testing.T) {
	workspace := t.TempDir()
	if err := os.Mkdir(filepath.Join(workspace, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, ".clinerules"), []byte("rule\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cursorPath := filepath.Join(workspace, ".cursorignore")
	if err := os.WriteFile(cursorPath, []byte(".env*\ncustom.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	stdout, stderr := initWorkspaceGuard(t, workspace)
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
	if !strings.Contains(stdout, ".cursorignore (+2)") || !strings.Contains(stdout, ".clineignore (+3)") {
		t.Fatalf("guard summary = %s", stdout)
	}

	cursor, err := os.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{".env*", "custom.log", "*.pem", "*id_rsa*"} {
		if !strings.Contains(string(cursor), want) {
			t.Fatalf(".cursorignore missing %q:\n%s", want, cursor)
		}
	}
	if strings.Count(string(cursor), ".env*") != 1 {
		t.Fatalf("existing .cursorignore pattern was duplicated:\n%s", cursor)
	}
	cline, err := os.ReadFile(filepath.Join(workspace, ".clineignore"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range ignorePatterns {
		if !strings.Contains(string(cline), want) {
			t.Fatalf(".clineignore missing %q:\n%s", want, cline)
		}
	}

	before := string(cursor) + "\x00" + string(cline)
	if _, stderr := initWorkspaceGuard(t, workspace); stderr != "" {
		t.Fatalf("second init stderr: %s", stderr)
	}
	afterCursor, _ := os.ReadFile(cursorPath)
	afterCline, _ := os.ReadFile(filepath.Join(workspace, ".clineignore"))
	if before != string(afterCursor)+"\x00"+string(afterCline) {
		t.Fatalf("ignore files were not idempotent")
	}
}

func TestGuardPreservesCRLFIgnoreFile(t *testing.T) {
	workspace := t.TempDir()
	if err := os.Mkdir(filepath.Join(workspace, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(workspace, ".cursorignore")
	if err := os.WriteFile(path, []byte(".env*\r\ncustom.log\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	initWorkspaceGuard(t, workspace)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("*.pem\r\n")) || !bytes.Contains(data, []byte("*id_rsa*\r\n")) {
		t.Fatalf("added patterns did not use CRLF:\n%q", data)
	}
	for i, b := range data {
		if b == '\n' && (i == 0 || data[i-1] != '\r') {
			t.Fatalf("mixed line endings at byte %d:\n%q", i, data)
		}
	}
}

func TestGuardExplicitFlagForcesIgnoreFiles(t *testing.T) {
	workspace := t.TempDir()
	stdout, stderr := initWorkspaceGuard(t, workspace, "--guard-files")
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
	if strings.Contains(stdout, "skipped") {
		t.Fatalf("explicit --guard-files still skipped files:\n%s", stdout)
	}
	for _, name := range []string{".cursorignore", ".clineignore"} {
		data, err := os.ReadFile(filepath.Join(workspace, name))
		if err != nil {
			t.Fatalf("%s was not created: %v", name, err)
		}
		for _, want := range ignorePatterns {
			if !strings.Contains(string(data), want) {
				t.Fatalf("%s missing %q:\n%s", name, want, data)
			}
		}
	}
}

func TestGuardNoGuardFilesSkipsWorkspace(t *testing.T) {
	for _, args := range [][]string{{"--no-guard-files"}, {"--guard-files=false"}} {
		workspace := t.TempDir()
		stdout, stderr := initWorkspaceGuard(t, workspace, args...)
		if stderr != "" {
			t.Fatalf("unexpected stderr: %s", stderr)
		}
		if strings.Contains(stdout, "Guard rules:") {
			t.Fatalf("guard rules ran despite %v:\n%s", args, stdout)
		}
		for _, name := range []string{".claude", ".cursorignore", ".clineignore"} {
			if _, err := os.Stat(filepath.Join(workspace, name)); !os.IsNotExist(err) {
				t.Fatalf("%s exists despite %v", name, args)
			}
		}
	}
}

func TestGuardRefusesSymlinkedIgnoreFile(t *testing.T) {
	workspace := t.TempDir()
	target := filepath.Join(workspace, "shared-ignore")
	if err := os.WriteFile(target, []byte("custom.log\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(workspace, ".cursor"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(workspace, ".cursorignore")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	_, stderr := initWorkspaceGuard(t, workspace)
	if !strings.Contains(stderr, "symlink") {
		t.Fatalf("missing symlink warning: %s", stderr)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "custom.log\n" {
		t.Fatalf("symlink target was modified:\n%s", data)
	}
}

func TestMergeClaudeDenyRejectsIncompatibleStructures(t *testing.T) {
	for _, data := range []string{
		`[]`,
		`"settings"`,
		`{"permissions":[]}`,
		`{"permissions":{"deny":{}}}`,
		`{"permissions":{"deny":[1]}}`,
	} {
		if _, _, err := mergeClaudeDeny([]byte(data), claudeDenyRules); err == nil {
			t.Fatalf("incompatible settings were merged: %s", data)
		}
	}
}
