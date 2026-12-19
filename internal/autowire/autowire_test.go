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

type fakeEnvStore struct {
	values      map[string]string
	setCalls    int
	deleteCalls int
}

func newFakeEnvStore(values map[string]string) *fakeEnvStore {
	store := &fakeEnvStore{values: make(map[string]string, len(values))}
	for key, value := range values {
		store.values[key] = value
	}
	return store
}

func (f *fakeEnvStore) Get(name string) (string, bool, error) {
	value, ok := f.values[name]
	return value, ok, nil
}

func (f *fakeEnvStore) Set(name, value string) error {
	f.setCalls++
	f.values[name] = value
	return nil
}

func (f *fakeEnvStore) Delete(name string) error {
	f.deleteCalls++
	delete(f.values, name)
	return nil
}

func useTestEnvironment(t *testing.T, home, goos string, store userEnvStore) {
	t.Helper()
	oldHome := homeDirFunc
	oldGOOS := goosFunc
	oldStore := userEnvStoreFunc
	homeDirFunc = func() (string, error) { return home, nil }
	goosFunc = func() string { return goos }
	userEnvStoreFunc = func() userEnvStore { return store }
	t.Cleanup(func() {
		homeDirFunc = oldHome
		goosFunc = oldGOOS
		userEnvStoreFunc = oldStore
	})
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func requireContains(t *testing.T, content, want string) {
	t.Helper()
	if !strings.Contains(content, want) {
		t.Fatalf("content missing %q:\n%s", want, content)
	}
}

func requireNotContains(t *testing.T, content, unwanted string) {
	t.Helper()
	if strings.Contains(content, unwanted) {
		t.Fatalf("content unexpectedly contains %q:\n%s", unwanted, content)
	}
}

func requireCount(t *testing.T, content, substring string, want int) {
	t.Helper()
	if got := strings.Count(content, substring); got != want {
		t.Fatalf("count(%q) = %d, want %d:\n%s", substring, got, want, content)
	}
}

func decodeJSONNumber(t *testing.T, data []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, data)
	}
	return value
}

func TestApplyUpdatesShellProfilesIdempotentlyAndRemoveStripsBlocks(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "linux", store)

	zshPath := filepath.Join(home, ".zshrc")
	bashPath := filepath.Join(home, ".bashrc")
	psPath := filepath.Join(home, ".config", "powershell", "Microsoft.PowerShell_profile.ps1")

	zshOriginal := "# user zsh\nexport EDITOR=vim\n"
	bashOriginal := "# user bash\nexport FOO=bar\n\n" +
		"# >>> kfuse >>>\n" +
		"export PATH=\"/old/bin:$PATH\"\n" +
		"export ANTHROPIC_BASE_URL=\"http://old.example/anthropic\"\n" +
		"export OPENAI_BASE_URL=\"http://old.example/openai/v1\"\n" +
		"# <<< kfuse <<<\n\n" +
		"alias ll='ls -la'\n"
	psOriginal := "Write-Host 'user profile'\n"
	writeTestFile(t, zshPath, zshOriginal)
	writeTestFile(t, bashPath, bashOriginal)
	writeTestFile(t, psPath, psOriginal)

	shimDir := filepath.Join(home, ".kfuse", "bin")
	proxyURL := "http://127.0.0.1:8787/"
	if err := Apply(shimDir, proxyURL); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if store.setCalls != 0 || store.deleteCalls != 0 {
		t.Fatalf("non-Windows Apply touched env store: sets=%d deletes=%d", store.setCalls, store.deleteCalls)
	}

	cleanDir, err := validateShimBinDir(shimDir)
	if err != nil {
		t.Fatal(err)
	}
	base, err := normalizeProxyBase(proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	posix := posixBlockLines(cleanDir, base)
	ps := powerShellBlockLines(cleanDir, base)

	zsh := readTestFile(t, zshPath)
	if !strings.HasPrefix(zsh, zshOriginal) {
		t.Fatalf("user zsh content was not preserved first:\n%s", zsh)
	}
	requireCount(t, zsh, blockStartMarker, 1)
	requireCount(t, zsh, blockEndMarker, 1)
	for _, line := range posix {
		requireContains(t, zsh, line)
	}
	requireNotContains(t, zsh, "//anthropic")

	bash := readTestFile(t, bashPath)
	requireContains(t, bash, "# user bash")
	requireContains(t, bash, "alias ll='ls -la'")
	requireNotContains(t, bash, "/old/bin")
	requireNotContains(t, bash, "http://old.example")
	requireCount(t, bash, blockStartMarker, 1)
	requireCount(t, bash, blockEndMarker, 1)
	for _, line := range posix {
		requireContains(t, bash, line)
	}

	psContent := readTestFile(t, psPath)
	if !strings.HasPrefix(psContent, psOriginal) {
		t.Fatalf("PowerShell user content was not preserved first:\n%s", psContent)
	}
	requireCount(t, psContent, blockStartMarker, 1)
	requireCount(t, psContent, blockEndMarker, 1)
	for _, line := range ps {
		requireContains(t, psContent, line)
	}

	zshSnapshot := readTestFile(t, zshPath)
	bashSnapshot := readTestFile(t, bashPath)
	psSnapshot := readTestFile(t, psPath)
	if err := Apply(shimDir, proxyURL); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if got := readTestFile(t, zshPath); got != zshSnapshot {
		t.Fatalf("second Apply changed .zshrc:\nbefore:\n%s\nafter:\n%s", zshSnapshot, got)
	}
	if got := readTestFile(t, bashPath); got != bashSnapshot {
		t.Fatalf("second Apply changed .bashrc:\nbefore:\n%s\nafter:\n%s", bashSnapshot, got)
	}
	if got := readTestFile(t, psPath); got != psSnapshot {
		t.Fatalf("second Apply changed PowerShell profile:\nbefore:\n%s\nafter:\n%s", psSnapshot, got)
	}

	newShimDir := filepath.Join(home, "newbin")
	newProxyURL := "http://127.0.0.1:9999"
	if err := Apply(newShimDir, newProxyURL); err != nil {
		t.Fatalf("update Apply: %v", err)
	}
	newCleanDir, err := validateShimBinDir(newShimDir)
	if err != nil {
		t.Fatal(err)
	}
	newBase, err := normalizeProxyBase(newProxyURL)
	if err != nil {
		t.Fatal(err)
	}
	newPosix := posixBlockLines(newCleanDir, newBase)
	newPS := powerShellBlockLines(newCleanDir, newBase)
	for _, path := range []string{zshPath, bashPath} {
		content := readTestFile(t, path)
		requireCount(t, content, blockStartMarker, 1)
		requireCount(t, content, blockEndMarker, 1)
		requireNotContains(t, content, posix[0])
		requireNotContains(t, content, "http://127.0.0.1:8787")
		for _, line := range newPosix {
			requireContains(t, content, line)
		}
	}
	psContent = readTestFile(t, psPath)
	requireCount(t, psContent, blockStartMarker, 1)
	requireNotContains(t, psContent, ps[0])
	requireNotContains(t, psContent, "http://127.0.0.1:8787")
	for _, line := range newPS {
		requireContains(t, psContent, line)
	}

	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := readTestFile(t, zshPath); got != zshOriginal {
		t.Fatalf(".zshrc did not return to original:\nwant:\n%q\ngot:\n%q", zshOriginal, got)
	}
	if got := readTestFile(t, psPath); got != psOriginal {
		t.Fatalf("PowerShell profile did not return to original:\nwant:\n%q\ngot:\n%q", psOriginal, got)
	}
	bash = readTestFile(t, bashPath)
	requireContains(t, bash, "# user bash")
	requireContains(t, bash, "alias ll='ls -la'")
	requireNotContains(t, bash, blockStartMarker)
	requireNotContains(t, bash, blockEndMarker)
	requireNotContains(t, bash, "ANTHROPIC_BASE_URL")

	zshSnapshot = readTestFile(t, zshPath)
	bashSnapshot = readTestFile(t, bashPath)
	psSnapshot = readTestFile(t, psPath)
	if err := Remove(); err != nil {
		t.Fatalf("second Remove: %v", err)
	}
	for path, want := range map[string]string{
		zshPath:  zshSnapshot,
		bashPath: bashSnapshot,
		psPath:   psSnapshot,
	} {
		if got := readTestFile(t, path); got != want {
			t.Fatalf("second Remove changed %s", path)
		}
	}
}

func TestApplyCreatesShellProfilesAndSkipsAbsentPowerShellProfile(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "windows", store)

	if err := Apply("/tmp/kfuse-bin", "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, name := range []string{".zshrc", ".bashrc"} {
		content := readTestFile(t, filepath.Join(home, name))
		requireCount(t, content, blockStartMarker, 1)
		requireContains(t, content, "http://127.0.0.1:8787/anthropic")
		requireContains(t, content, "http://127.0.0.1:8787/openai/v1")
	}
	for _, candidate := range []string{
		filepath.Join(home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
		filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"),
	} {
		if _, err := os.Stat(candidate); !os.IsNotExist(err) {
			t.Fatalf("absent PowerShell profile was created: %s", candidate)
		}
	}

	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	for _, name := range []string{".zshrc", ".bashrc"} {
		content := readTestFile(t, filepath.Join(home, name))
		requireNotContains(t, content, blockStartMarker)
		requireNotContains(t, content, blockEndMarker)
	}
}

func TestApplyPatchesExistingPowerShellProfile(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "windows", store)

	psPath := filepath.Join(home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1")
	psOriginal := "Set-Alias ll Get-ChildItem\n"
	writeTestFile(t, psPath, psOriginal)

	shimDir := filepath.Join(home, "kfuse-bin")
	if err := Apply(shimDir, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	cleanDir, err := validateShimBinDir(shimDir)
	if err != nil {
		t.Fatal(err)
	}
	content := readTestFile(t, psPath)
	if !strings.HasPrefix(content, psOriginal) {
		t.Fatalf("user PowerShell content not preserved:\n%s", content)
	}
	requireCount(t, content, blockStartMarker, 1)
	requireContains(t, content, `$env:Path = "`+cleanDir+`;$env:Path"`)
	requireContains(t, content, `$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787/anthropic"`)
	requireContains(t, content, `$env:OPENAI_BASE_URL = "http://127.0.0.1:8787/openai/v1"`)
	other := filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1")
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatalf("other PowerShell profile should not be created: %s", other)
	}

	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := readTestFile(t, psPath); got != psOriginal {
		t.Fatalf("PowerShell profile not restored:\nwant %q\ngot %q", psOriginal, got)
	}
}

func TestApplyQuotesShellAndPowerShellValues(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "linux", store)
	psPath := filepath.Join(home, ".config", "powershell", "profile.ps1")
	writeTestFile(t, psPath, "")

	shimDir := filepath.Join(home, `kfuse bin`, `$x"`)
	if err := Apply(shimDir, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	cleanDir, err := validateShimBinDir(shimDir)
	if err != nil {
		t.Fatal(err)
	}
	zsh := readTestFile(t, filepath.Join(home, ".zshrc"))
	requireContains(t, zsh, `export PATH="`+escapePOSIXDoubleQuoted(cleanDir)+`:$PATH"`)
	ps := readTestFile(t, psPath)
	requireContains(t, ps, `$env:Path = "`+escapePowerShellDoubleQuoted(cleanDir)+`;$env:Path"`)

	if got, want := escapePOSIXDoubleQuoted(`/tmp/kfuse bin/$x"`), `/tmp/kfuse bin/\$x\"`; got != want {
		t.Fatalf("escapePOSIXDoubleQuoted = %q, want %q", got, want)
	}
	if got, want := escapePOSIXDoubleQuoted(`C:\Users\me\.kfuse\bin`), `C:\Users\me\.kfuse\bin`; got != want {
		t.Fatalf("escapePOSIXDoubleQuoted windows path = %q, want %q", got, want)
	}
	if got, want := escapePowerShellDoubleQuoted("a$b`c\"d"), "a`$b``c`\"d"; got != want {
		t.Fatalf("escapePowerShellDoubleQuoted = %q, want %q", got, want)
	}
}

func TestApplyRejectsInvalidInputsWithoutWrites(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "linux", store)
	zshPath := filepath.Join(home, ".zshrc")
	zshOriginal := "export KEEP=1\n"
	writeTestFile(t, zshPath, zshOriginal)

	cases := []struct {
		name     string
		shimDir  string
		proxyURL string
	}{
		{"empty shim dir", "", "http://127.0.0.1:8787"},
		{"control char shim dir", "/tmp/bin\nx", "http://127.0.0.1:8787"},
		{"empty proxy", "/tmp/bin", ""},
		{"proxy missing host", "/tmp/bin", "http://"},
		{"proxy missing scheme", "/tmp/bin", "127.0.0.1:8787"},
		{"proxy query", "/tmp/bin", "http://127.0.0.1:8787/?x=1"},
		{"proxy fragment", "/tmp/bin", "http://127.0.0.1:8787/#frag"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if err := Apply(test.shimDir, test.proxyURL); err == nil {
				t.Fatal("Apply succeeded, want error")
			}
			if got := readTestFile(t, zshPath); got != zshOriginal {
				t.Fatalf("invalid Apply modified profile:\n%s", got)
			}
			if _, err := os.Stat(filepath.Join(home, ".claude", "settings.json")); !os.IsNotExist(err) {
				t.Fatalf("invalid Apply created settings: %v", err)
			}
			if _, err := os.Stat(stateFilePath(home)); !os.IsNotExist(err) {
				t.Fatalf("invalid Apply created state: %v", err)
			}
		})
	}
}

func TestApplyAndRemoveWindowsEnvironment(t *testing.T) {
	home := t.TempDir()
	originalPath := `C:\Windows;C:\Tools`
	store := newFakeEnvStore(map[string]string{
		envPath:             originalPath,
		envAnthropicBaseURL: "https://old.example/anthropic",
	})
	useTestEnvironment(t, home, "windows", store)

	shimDir := `C:\Users\me\.kfuse\bin`
	proxyURL := "http://127.0.0.1:8787/"
	if err := Apply(shimDir, proxyURL); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	wantPath := shimDir + `;` + originalPath
	if got := store.values[envPath]; got != wantPath {
		t.Fatalf("Path = %q, want %q", got, wantPath)
	}
	if got := store.values[envAnthropicBaseURL]; got != "http://127.0.0.1:8787/anthropic" {
		t.Fatalf("ANTHROPIC_BASE_URL = %q", got)
	}
	if got := store.values[envOpenAIBaseURL]; got != "http://127.0.0.1:8787/openai/v1" {
		t.Fatalf("OPENAI_BASE_URL = %q", got)
	}
	statePath := stateFilePath(home)
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("state file missing: %v", err)
	}

	sets, deletes := store.setCalls, store.deleteCalls
	if err := Apply(shimDir, proxyURL); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	if store.setCalls != sets || store.deleteCalls != deletes {
		t.Fatalf("idempotent Apply wrote registry: sets %d->%d deletes %d->%d", sets, store.setCalls, deletes, store.deleteCalls)
	}
	if got := store.values[envPath]; got != wantPath {
		t.Fatalf("second Apply changed Path: %q", got)
	}

	newShimDir := `C:\Users\me\newbin`
	newProxyURL := "http://127.0.0.1:9999"
	if err := Apply(newShimDir, newProxyURL); err != nil {
		t.Fatalf("update Apply: %v", err)
	}
	wantUpdatedPath := newShimDir + `;` + originalPath
	if got := store.values[envPath]; got != wantUpdatedPath {
		t.Fatalf("updated Path = %q, want %q", got, wantUpdatedPath)
	}
	if got := store.values[envAnthropicBaseURL]; got != "http://127.0.0.1:9999/anthropic" {
		t.Fatalf("updated ANTHROPIC_BASE_URL = %q", got)
	}
	if got := store.values[envOpenAIBaseURL]; got != "http://127.0.0.1:9999/openai/v1" {
		t.Fatalf("updated OPENAI_BASE_URL = %q", got)
	}

	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := store.values[envPath]; got != originalPath {
		t.Fatalf("restored Path = %q, want %q", got, originalPath)
	}
	if got := store.values[envAnthropicBaseURL]; got != "https://old.example/anthropic" {
		t.Fatalf("restored ANTHROPIC_BASE_URL = %q", got)
	}
	if _, ok := store.values[envOpenAIBaseURL]; ok {
		t.Fatalf("OPENAI_BASE_URL was not deleted: %q", store.values[envOpenAIBaseURL])
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("state file still exists after Remove: %v", err)
	}

	sets, deletes = store.setCalls, store.deleteCalls
	if err := Remove(); err != nil {
		t.Fatalf("second Remove: %v", err)
	}
	if store.setCalls != sets || store.deleteCalls != deletes {
		t.Fatalf("second Remove wrote registry: sets %d->%d deletes %d->%d", sets, store.setCalls, deletes, store.deleteCalls)
	}
}

func TestApplyWindowsDeletesOriginallyAbsentPathOnRemove(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "windows", store)

	shimDir := `C:\Users\me\.kfuse\bin`
	if err := Apply(shimDir, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if got := store.values[envPath]; got != shimDir {
		t.Fatalf("Path = %q, want %q", got, shimDir)
	}
	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, ok := store.values[envPath]; ok {
		t.Fatalf("originally absent Path was not deleted: %q", store.values[envPath])
	}
	if _, ok := store.values[envAnthropicBaseURL]; ok {
		t.Fatalf("ANTHROPIC_BASE_URL was not deleted")
	}
	if _, ok := store.values[envOpenAIBaseURL]; ok {
		t.Fatalf("OPENAI_BASE_URL was not deleted")
	}
}

func TestRemoveWindowsEnvironmentFallbackWithoutState(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "windows", store)
	shimDir := defaultShimBinDir(home)
	store.values[envPath] = `C:\Tools;` + shimDir + `;C:\Other`
	store.values[envAnthropicBaseURL] = "http://127.0.0.1:8787/anthropic"
	store.values[envOpenAIBaseURL] = "https://api.openai.com/v1"

	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := store.values[envPath]; got != `C:\Tools;C:\Other` {
		t.Fatalf("Path = %q", got)
	}
	if _, ok := store.values[envAnthropicBaseURL]; ok {
		t.Fatalf("kfuse ANTHROPIC_BASE_URL was not removed")
	}
	if got := store.values[envOpenAIBaseURL]; got != "https://api.openai.com/v1" {
		t.Fatalf("unrelated OPENAI_BASE_URL was changed: %q", got)
	}
}

func TestClaudeSettingsHookMergePreservesUserDataAndRemovesCleanly(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "linux", store)
	settingsPath := filepath.Join(home, ".claude", "settings.json")
	original := []byte(`{
  "model": "sonnet",
  "env": {"FOO": "bar"},
  "permissions": {
    "allow": ["Bash(go test:*)"],
    "deny": ["Read(secrets/**)"]
  },
  "timeout": 9007199254740993,
  "hooks": {
    "PostToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "notify-user"}]}
    ],
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "user-pre-hook"}]}
    ]
  }
}
`)
	writeTestFile(t, settingsPath, string(original))

	if err := Apply("/tmp/kfuse-bin", "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("9007199254740993")) {
		t.Fatalf("large integer was not preserved:\n%s", data)
	}
	var parsed struct {
		Model       string            `json:"model"`
		Env         map[string]string `json:"env"`
		Permissions struct {
			Allow []string `json:"allow"`
			Deny  []string `json:"deny"`
		} `json:"permissions"`
		Hooks struct {
			PostToolUse []json.RawMessage `json:"PostToolUse"`
			PreToolUse  []struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					Type    string `json:"type"`
					Command string `json:"command"`
				} `json:"hooks"`
			} `json:"PreToolUse"`
		} `json:"hooks"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("settings invalid: %v\n%s", err, data)
	}
	if parsed.Model != "sonnet" || parsed.Env["FOO"] != "bar" {
		t.Fatalf("top-level settings changed: %+v", parsed)
	}
	if !reflect.DeepEqual(parsed.Permissions.Allow, []string{"Bash(go test:*)"}) ||
		!reflect.DeepEqual(parsed.Permissions.Deny, []string{"Read(secrets/**)"}) {
		t.Fatalf("permissions changed: %+v", parsed.Permissions)
	}
	if len(parsed.Hooks.PostToolUse) != 1 || len(parsed.Hooks.PreToolUse) != 2 {
		t.Fatalf("hook groups = post %d pre %d", len(parsed.Hooks.PostToolUse), len(parsed.Hooks.PreToolUse))
	}
	userGroup := parsed.Hooks.PreToolUse[0]
	if userGroup.Matcher != "Bash" || len(userGroup.Hooks) != 1 || userGroup.Hooks[0].Command != "user-pre-hook" {
		t.Fatalf("existing PreToolUse group changed: %+v", userGroup)
	}
	kfuseGroup := parsed.Hooks.PreToolUse[1]
	if len(kfuseGroup.Hooks) != 1 || kfuseGroup.Hooks[0].Type != "command" || kfuseGroup.Hooks[0].Command != kfuseHookCommand {
		t.Fatalf("kfuse hook group = %+v", kfuseGroup)
	}

	snapshot := append([]byte(nil), data...)
	if err := Apply("/tmp/kfuse-bin", "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("second Apply: %v", err)
	}
	after, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapshot, after) {
		t.Fatalf("second Apply changed settings:\nbefore:\n%s\nafter:\n%s", snapshot, after)
	}

	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	afterRemove, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(decodeJSONNumber(t, original), decodeJSONNumber(t, afterRemove)) {
		t.Fatalf("settings not semantically restored:\nwant:\n%s\ngot:\n%s", original, afterRemove)
	}
	snapshot = append([]byte(nil), afterRemove...)
	if err := Remove(); err != nil {
		t.Fatalf("second Remove: %v", err)
	}
	final, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(snapshot, final) {
		t.Fatalf("second Remove changed settings:\nbefore:\n%s\nafter:\n%s", snapshot, final)
	}
}

func TestApplyDedupesExistingKfuseHooksWhileKeepingUserHooks(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "linux", store)
	settingsPath := filepath.Join(home, ".claude", "settings.json")
	writeTestFile(t, settingsPath, `{
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [
        {"type": "command", "command": "user-pre-hook"},
        {"type": "command", "command": "kfuse hook pretooluse"}
      ]},
      {"matcher": "Write", "hooks": [
        {"type": "command", "command": "/usr/local/bin/kfuse-hook"}
      ]}
    ]
  }
}`)
	if err := Apply("/tmp/kfuse-bin", "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(data), "user-pre-hook"); got != 1 {
		t.Fatalf("user hook count = %d, want 1:\n%s", got, data)
	}
	if got := strings.Count(string(data), kfuseHookCommand); got != 1 {
		t.Fatalf("kfuse hook count = %d, want 1:\n%s", got, data)
	}
	requireNotContains(t, string(data), "kfuse-hook")
}

func TestRemoveClaudeHookLeavesEmptySettingsObject(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "linux", store)
	settingsPath := filepath.Join(home, ".claude", "settings.json")

	if err := Apply("/tmp/kfuse-bin", "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	requireContains(t, readTestFile(t, settingsPath), kfuseHookCommand)
	if err := Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := strings.TrimSpace(readTestFile(t, settingsPath)); got != "{}" {
		t.Fatalf("settings after removing only kfuse hook = %q, want {}", got)
	}
}

func TestApplyLeavesMalformedClaudeSettingsUntouched(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"truncated", `{"hooks":`},
		{"top-level-array", `[]`},
		{"hooks-array", `{"hooks":[]}`},
		{"pretooluse-object", `{"hooks":{"PreToolUse":{}}}`},
		{"group-hooks-not-array", `{"hooks":{"PreToolUse":[{"hooks":"bad"}]}}`},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			home := t.TempDir()
			store := newFakeEnvStore(nil)
			useTestEnvironment(t, home, "linux", store)
			settingsPath := filepath.Join(home, ".claude", "settings.json")
			writeTestFile(t, settingsPath, test.content)
			if err := Apply("/tmp/kfuse-bin", "http://127.0.0.1:8787"); err == nil {
				t.Fatal("Apply succeeded on malformed settings")
			}
			if got := readTestFile(t, settingsPath); got != test.content {
				t.Fatalf("malformed settings were modified:\n%s", got)
			}
			if err := Remove(); err == nil {
				t.Fatal("Remove succeeded on malformed settings")
			}
			if got := readTestFile(t, settingsPath); got != test.content {
				t.Fatalf("Remove modified malformed settings:\n%s", got)
			}
		})
	}
}

func TestPathEntryHelpers(t *testing.T) {
	cases := []struct {
		name           string
		existing       string
		dir            string
		prependWant    string
		prependChanged bool
		removeWant     string
		removeChanged  bool
	}{
		{
			name:           "empty path",
			existing:       "",
			dir:            `C:\Shim`,
			prependWant:    `C:\Shim`,
			prependChanged: true,
			removeWant:     "",
			removeChanged:  false,
		},
		{
			name:           "already first",
			existing:       `C:\Shim;C:\Windows`,
			dir:            `C:\Shim`,
			prependWant:    `C:\Shim;C:\Windows`,
			prependChanged: false,
			removeWant:     `C:\Windows`,
			removeChanged:  true,
		},
		{
			name:           "moves duplicate and matches case and slash",
			existing:       `C:\Tools;c:/users/me/.kfuse/bin/;C:\Windows`,
			dir:            `C:\Users\Me\.kfuse\bin`,
			prependWant:    `C:\Users\Me\.kfuse\bin;C:\Tools;C:\Windows`,
			prependChanged: true,
			removeWant:     `C:\Tools;C:\Windows`,
			removeChanged:  true,
		},
		{
			name:           "quoted entry",
			existing:       `"C:\Tools";"C:\Shim"`,
			dir:            `C:\Shim`,
			prependWant:    `C:\Shim;"C:\Tools"`,
			prependChanged: true,
			removeWant:     `"C:\Tools"`,
			removeChanged:  true,
		},
		{
			name:           "no match",
			existing:       `C:\Tools;C:\Other`,
			dir:            `C:\Shim`,
			prependWant:    `C:\Shim;C:\Tools;C:\Other`,
			prependChanged: true,
			removeWant:     `C:\Tools;C:\Other`,
			removeChanged:  false,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			gotPrepend, gotChanged := prependPathEntry(test.existing, test.dir, true)
			if gotPrepend != test.prependWant || gotChanged != test.prependChanged {
				t.Fatalf("prependPathEntry = (%q, %v), want (%q, %v)", gotPrepend, gotChanged, test.prependWant, test.prependChanged)
			}
			gotRemove, gotRemoved := removePathEntry(test.existing, test.dir, true)
			if gotRemove != test.removeWant || gotRemoved != test.removeChanged {
				t.Fatalf("removePathEntry = (%q, %v), want (%q, %v)", gotRemove, gotRemoved, test.removeWant, test.removeChanged)
			}
		})
	}
}

func TestRemoveMissingFilesIsNoop(t *testing.T) {
	home := t.TempDir()
	store := newFakeEnvStore(nil)
	useTestEnvironment(t, home, "linux", store)
	if err := Remove(); err != nil {
		t.Fatalf("Remove on empty home: %v", err)
	}
}
