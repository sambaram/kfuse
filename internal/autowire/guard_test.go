package autowire

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestGuardProjectMergesPatternsIdempotently(t *testing.T) {
	project := t.TempDir()
	cursorPath := filepath.Join(project, ".cursorignore")
	clinePath := filepath.Join(project, ".clineignore")
	settingsPath := filepath.Join(project, ".claude", "settings.json")

	writeTestFile(t, cursorPath, "custom.log\r\n.env\r\n")
	writeTestFile(t, clinePath, "*.pem\n")
	writeTestFile(t, settingsPath, `{
  "model": "opus",
  "permissions": {
    "allow": ["Bash(go test:*)"],
    "deny": ["Read(.env)", "Read(secrets/**)"],
    "additionalDirectories": ["../shared"]
  },
  "timeout": 9007199254740993
}
`)

	changed, err := GuardProject(project)
	if err != nil {
		t.Fatalf("GuardProject: %v", err)
	}
	wantChanged := []string{".cursorignore", ".clineignore", ".claude/settings.json"}
	if !reflect.DeepEqual(changed, wantChanged) {
		t.Fatalf("changed = %v, want %v", changed, wantChanged)
	}

	cursor := readTestFile(t, cursorPath)
	wantCursor := "custom.log\r\n.env\r\n.env.*\r\n*.pem\r\n*.key\r\n"
	if cursor != wantCursor {
		t.Fatalf(".cursorignore = %q, want %q", cursor, wantCursor)
	}
	cline := readTestFile(t, clinePath)
	wantCline := "*.pem\n.env\n.env.*\n*.key\n"
	if cline != wantCline {
		t.Fatalf(".clineignore = %q, want %q", cline, wantCline)
	}

	settingsData, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(settingsData, []byte("9007199254740993")) {
		t.Fatalf("large integer was not preserved:\n%s", settingsData)
	}
	var settings struct {
		Model       string `json:"model"`
		Permissions struct {
			Allow          []string `json:"allow"`
			Deny           []string `json:"deny"`
			AdditionalDirs []string `json:"additionalDirectories"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(settingsData, &settings); err != nil {
		t.Fatalf("settings invalid: %v\n%s", err, settingsData)
	}
	if settings.Model != "opus" {
		t.Fatalf("model = %q", settings.Model)
	}
	if !reflect.DeepEqual(settings.Permissions.Allow, []string{"Bash(go test:*)"}) ||
		!reflect.DeepEqual(settings.Permissions.AdditionalDirs, []string{"../shared"}) {
		t.Fatalf("user permissions changed: %+v", settings.Permissions)
	}
	wantDeny := []string{"Read(.env)", "Read(secrets/**)", "Read(.env.*)", "Read(*.pem)", "Read(*.key)"}
	if !reflect.DeepEqual(settings.Permissions.Deny, wantDeny) {
		t.Fatalf("deny = %v, want %v", settings.Permissions.Deny, wantDeny)
	}

	cursorSnapshot := readTestFile(t, cursorPath)
	clineSnapshot := readTestFile(t, clinePath)
	settingsSnapshot := readTestFile(t, settingsPath)
	changed, err = GuardProject(project)
	if err != nil {
		t.Fatalf("second GuardProject: %v", err)
	}
	if len(changed) != 0 {
		t.Fatalf("second GuardProject changed = %v, want empty", changed)
	}
	if got := readTestFile(t, cursorPath); got != cursorSnapshot {
		t.Fatalf("second GuardProject changed .cursorignore")
	}
	if got := readTestFile(t, clinePath); got != clineSnapshot {
		t.Fatalf("second GuardProject changed .clineignore")
	}
	if got := readTestFile(t, settingsPath); got != settingsSnapshot {
		t.Fatalf("second GuardProject changed settings")
	}
}

func TestGuardProjectCreatesAllGuardFilesInEmptyProject(t *testing.T) {
	project := t.TempDir()
	changed, err := GuardProject(project)
	if err != nil {
		t.Fatalf("GuardProject: %v", err)
	}
	wantChanged := []string{".cursorignore", ".clineignore", ".claude/settings.json"}
	if !reflect.DeepEqual(changed, wantChanged) {
		t.Fatalf("changed = %v, want %v", changed, wantChanged)
	}
	wantIgnore := ".env\n.env.*\n*.pem\n*.key\n"
	for _, name := range []string{".cursorignore", ".clineignore"} {
		if got := readTestFile(t, filepath.Join(project, name)); got != wantIgnore {
			t.Fatalf("%s = %q, want %q", name, got, wantIgnore)
		}
	}
	data, err := os.ReadFile(filepath.Join(project, ".claude", "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		Permissions struct {
			Deny []string `json:"deny"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("settings invalid: %v\n%s", err, data)
	}
	wantDeny := []string{"Read(.env)", "Read(.env.*)", "Read(*.pem)", "Read(*.key)"}
	if !reflect.DeepEqual(settings.Permissions.Deny, wantDeny) {
		t.Fatalf("deny = %v, want %v", settings.Permissions.Deny, wantDeny)
	}

	changed, err = GuardProject(project)
	if err != nil || len(changed) != 0 {
		t.Fatalf("second GuardProject = (%v, %v), want no changes", changed, err)
	}
}

func TestGuardProjectMalformedSettingsLeavesProjectUntouched(t *testing.T) {
	project := t.TempDir()
	cursorPath := filepath.Join(project, ".cursorignore")
	settingsPath := filepath.Join(project, ".claude", "settings.json")
	cursorOriginal := "existing\n"
	settingsOriginal := `{"permissions":{"deny":[1]}}`
	writeTestFile(t, cursorPath, cursorOriginal)
	writeTestFile(t, settingsPath, settingsOriginal)

	if _, err := GuardProject(project); err == nil {
		t.Fatal("GuardProject succeeded on malformed settings")
	}
	if got := readTestFile(t, cursorPath); got != cursorOriginal {
		t.Fatalf(".cursorignore was modified despite error: %q", got)
	}
	if got := readTestFile(t, settingsPath); got != settingsOriginal {
		t.Fatalf("settings were modified despite error: %q", got)
	}
	if _, err := os.Stat(filepath.Join(project, ".clineignore")); !os.IsNotExist(err) {
		t.Fatalf(".clineignore was created despite error: %v", err)
	}
}

func TestGuardProjectRefusesSymlinkedSettings(t *testing.T) {
	project := t.TempDir()
	target := filepath.Join(t.TempDir(), "target.json")
	writeTestFile(t, target, `{"model":"opus"}`)
	settingsPath := filepath.Join(project, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, settingsPath); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := GuardProject(project); err == nil {
		t.Fatal("GuardProject followed a symlink")
	}
	got := readTestFile(t, target)
	if !strings.Contains(got, `"model":"opus"`) {
		t.Fatalf("symlink target was modified: %s", got)
	}
}
