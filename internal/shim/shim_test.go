package shim

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func isolateHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func writeExecutable(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o755); err != nil {
			t.Fatalf("chmod %s: %v", path, err)
		}
	}
}

func platformBinary(target string) string {
	if runtime.GOOS == "windows" {
		return target + ".exe"
	}
	return target
}

func platformShimName(target string) string {
	if runtime.GOOS == "windows" {
		return target + ".cmd"
	}
	return target
}

func TestBinDirUsesHome(t *testing.T) {
	home := isolateHome(t)
	want := filepath.Join(home, ".kfuse", "bin")
	if got := BinDir(); got != want {
		t.Fatalf("BinDir() = %q, want %q", got, want)
	}
}

func TestResolveRealBinarySkipsShimDir(t *testing.T) {
	home := isolateHome(t)
	shimDir := BinDir()
	realDir := filepath.Join(home, "realbin")
	writeExecutable(t, filepath.Join(shimDir, platformBinary("claude")))
	writeExecutable(t, filepath.Join(realDir, platformBinary("claude")))

	pathEnv := strings.Join([]string{shimDir, realDir}, string(os.PathListSeparator))
	got, err := ResolveRealBinary("claude", pathEnv)
	if err != nil {
		t.Fatalf("ResolveRealBinary: %v", err)
	}
	want := filepath.Join(realDir, platformBinary("claude"))
	if got != want {
		t.Fatalf("ResolveRealBinary = %q, want %q", got, want)
	}
}

func TestResolveRealBinarySkipsNonExecutableOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executable bits are Unix-specific")
	}
	home := isolateHome(t)
	shimDir := BinDir()
	nonExecDir := filepath.Join(home, "nonexec")
	realDir := filepath.Join(home, "realbin")
	writeExecutable(t, filepath.Join(shimDir, "claude"))
	if err := os.MkdirAll(nonExecDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonExecDir, "claude"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeExecutable(t, filepath.Join(realDir, "claude"))

	pathEnv := strings.Join([]string{nonExecDir, shimDir, realDir}, string(os.PathListSeparator))
	got, err := ResolveRealBinary("claude", pathEnv)
	if err != nil {
		t.Fatalf("ResolveRealBinary: %v", err)
	}
	want := filepath.Join(realDir, "claude")
	if got != want {
		t.Fatalf("ResolveRealBinary = %q, want %q", got, want)
	}
}

func TestResolveRealBinaryWindowsExtensions(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows extension resolution")
	}
	home := isolateHome(t)
	shimDir := BinDir()
	cmdDir := filepath.Join(home, "npm")
	exeDir := filepath.Join(home, "native")
	writeExecutable(t, filepath.Join(shimDir, "claude.exe"))
	writeExecutable(t, filepath.Join(cmdDir, "claude.cmd"))
	writeExecutable(t, filepath.Join(exeDir, "claude.exe"))

	// A directory earlier in PATH with only .cmd wins when no .exe exists there.
	pathEnv := strings.Join([]string{shimDir, cmdDir}, string(os.PathListSeparator))
	got, err := ResolveRealBinary("claude", pathEnv)
	if err != nil {
		t.Fatalf("ResolveRealBinary(.cmd): %v", err)
	}
	if want := filepath.Join(cmdDir, "claude.cmd"); got != want {
		t.Fatalf("ResolveRealBinary(.cmd) = %q, want %q", got, want)
	}

	// Within the same directory .exe is preferred over .cmd.
	pathEnv = strings.Join([]string{shimDir, exeDir}, string(os.PathListSeparator))
	got, err = ResolveRealBinary("claude", pathEnv)
	if err != nil {
		t.Fatalf("ResolveRealBinary(.exe): %v", err)
	}
	if want := filepath.Join(exeDir, "claude.exe"); got != want {
		t.Fatalf("ResolveRealBinary(.exe) = %q, want %q", got, want)
	}
}

func TestResolveRealBinaryNotFound(t *testing.T) {
	isolateHome(t)
	shimDir := BinDir()
	writeExecutable(t, filepath.Join(shimDir, platformBinary("claude")))

	if got, err := ResolveRealBinary("claude", shimDir); err == nil {
		t.Fatalf("ResolveRealBinary = %q, want error when only shim exists", got)
	}
	if _, err := ResolveRealBinary("", shimDir); err == nil {
		t.Fatal("ResolveRealBinary accepted empty name")
	}
	if _, err := ResolveRealBinary("../claude", shimDir); err == nil {
		t.Fatal("ResolveRealBinary accepted path traversal name")
	}
}

func TestInstallShimsDefaultTargetsAndUninstall(t *testing.T) {
	home := isolateHome(t)
	kfusePath := filepath.Join(home, "kfuse bin", "kfuse")
	if runtime.GOOS == "windows" {
		kfusePath += ".exe"
	}

	installed, err := InstallShims(kfusePath, nil)
	if err != nil {
		t.Fatalf("InstallShims: %v", err)
	}
	if len(installed) != 2 {
		t.Fatalf("installed %d shims, want 2: %v", len(installed), installed)
	}

	dirInfo, err := os.Stat(BinDir())
	if err != nil {
		t.Fatalf("stat shim dir: %v", err)
	}
	if runtime.GOOS != "windows" {
		if got := dirInfo.Mode().Perm(); got != 0o755 {
			t.Fatalf("shim dir mode = %o, want 0755", got)
		}
	}

	for i, target := range []string{"claude", "codex"} {
		wantPath := filepath.Join(BinDir(), platformShimName(target))
		if installed[i] != wantPath {
			t.Fatalf("installed[%d] = %q, want %q", i, installed[i], wantPath)
		}
		info, err := os.Stat(wantPath)
		if err != nil {
			t.Fatalf("stat %s: %v", wantPath, err)
		}
		if runtime.GOOS != "windows" {
			if got := info.Mode().Perm(); got != 0o755 {
				t.Fatalf("%s mode = %o, want 0755", wantPath, got)
			}
		}
		data, err := os.ReadFile(wantPath)
		if err != nil {
			t.Fatalf("read %s: %v", wantPath, err)
		}
		content := string(data)
		for _, want := range []string{
			kfusePath,
			"run --upstream-url",
			"proxy.url",
			".kfuse",
			target,
		} {
			if !strings.Contains(content, want) {
				t.Fatalf("%s missing %q:\n%s", wantPath, want, content)
			}
		}
		if runtime.GOOS == "windows" {
			for _, want := range []string{`%USERPROFILE%\.kfuse\proxy.url`, `%USERPROFILE%\.kfuse\bin`, "%*"} {
				if !strings.Contains(content, want) {
					t.Fatalf("Windows shim missing %q:\n%s", want, content)
				}
			}
		} else {
			if !strings.HasPrefix(content, "#!/bin/sh\n") {
				t.Fatalf("Unix shim missing shebang:\n%s", content)
			}
			if !strings.Contains(content, `"$@"`) {
				t.Fatalf("Unix shim missing argument passthrough:\n%s", content)
			}
		}
	}

	if err := UninstallShims(); err != nil {
		t.Fatalf("UninstallShims: %v", err)
	}
	if _, err := os.Stat(BinDir()); !os.IsNotExist(err) {
		t.Fatalf("shim dir still exists after uninstall: err=%v", err)
	}
	// Uninstalling twice is a no-op.
	if err := UninstallShims(); err != nil {
		t.Fatalf("second UninstallShims: %v", err)
	}
}

func TestInstallShimsCustomTargetsAndValidation(t *testing.T) {
	isolateHome(t)
	installed, err := InstallShims("/opt/kfuse/kfuse", []string{"foo", "bar", "foo"})
	if err != nil {
		t.Fatalf("InstallShims: %v", err)
	}
	if len(installed) != 2 {
		t.Fatalf("installed = %v, want 2 deduplicated paths", installed)
	}

	for _, bad := range []string{"", ".", "..", "../evil", "a/b", `a\b`, ".hidden", "bad name"} {
		if _, err := InstallShims("/opt/kfuse/kfuse", []string{bad}); err == nil {
			t.Fatalf("InstallShims accepted invalid target %q", bad)
		}
	}
	if _, err := InstallShims("", nil); err == nil {
		t.Fatal("InstallShims accepted empty kfuse path")
	}
}

func TestUninstallShimsPreservesUnrelatedFiles(t *testing.T) {
	isolateHome(t)
	if _, err := InstallShims("/opt/kfuse/kfuse", []string{"claude"}); err != nil {
		t.Fatalf("InstallShims: %v", err)
	}
	keep := filepath.Join(BinDir(), "keep.txt")
	if err := os.WriteFile(keep, []byte("user file"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := UninstallShims(); err != nil {
		t.Fatalf("UninstallShims: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("unrelated file was removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(BinDir(), platformShimName("claude"))); !os.IsNotExist(err) {
		t.Fatalf("shim still exists: err=%v", err)
	}
	if err := os.Remove(keep); err != nil {
		t.Fatal(err)
	}
	if err := UninstallShims(); err != nil {
		t.Fatalf("UninstallShims after cleanup: %v", err)
	}
	if _, err := os.Stat(BinDir()); !os.IsNotExist(err) {
		t.Fatalf("empty shim dir left behind: err=%v", err)
	}
}

func TestGenerateUnixShimContentAndEscaping(t *testing.T) {
	kfusePath := `/opt/kfuse dir/$bin"quote\kfuse`
	script := generateUnixShim("claude", kfusePath)

	if !strings.HasPrefix(script, "#!/bin/sh\n") {
		t.Fatalf("missing shebang:\n%s", script)
	}
	for _, want := range []string{
		`[ ! -f "$HOME/.kfuse/proxy.url" ]`,
		`KFUSE_SHIM_DIR="$HOME/.kfuse/bin"`,
		`exec "` + escapeUnixDoubleQuoted(kfusePath) + `" run --upstream-url "$(cat "$HOME/.kfuse/proxy.url")" -- "$KFUSE_REAL_BIN" "$@"`,
		`[ -f "$KFUSE_DIR/claude" ] && [ -x "$KFUSE_DIR/claude" ]`,
		`~/.kfuse/bin`,
		shimMarker,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("Unix shim missing %q:\n%s", want, script)
		}
	}
	escaped := escapeUnixDoubleQuoted(kfusePath)
	if !strings.Contains(script, `exec "`+escaped+`" run --upstream-url`) {
		t.Fatalf("Unix shim does not embed escaped binary path %q:\n%s", escaped, script)
	}
	if strings.Contains(script, `exec "`+kfusePath+`"`) {
		t.Fatalf("Unix shim embedded unescaped binary path:\n%s", script)
	}
}

func TestGenerateWindowsShimContentAndEscaping(t *testing.T) {
	kfusePath := `C:\100%\kfuse\kfuse.exe`
	script := generateWindowsShim("claude", kfusePath)

	for _, want := range []string{
		`set "KFUSE_PROXY_URL_FILE=%USERPROFILE%\.kfuse\proxy.url"`,
		`if not exist "%KFUSE_PROXY_URL_FILE%"`,
		`set "KFUSE_SHIM_DIR=%USERPROFILE%\.kfuse\bin"`,
		`if /i "%KFUSE_CAND_DIR%"=="%KFUSE_SHIM_DIR%"`,
		`run --upstream-url "%KFUSE_PROXY_URL%" -- "%KFUSE_REAL_BIN%" %*`,
		`claude%%E`,
		`for %%E in (.exe .cmd .bat .com)`,
		shimMarker,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("Windows shim missing %q:\n%s", want, script)
		}
	}
	if !strings.Contains(script, `"C:\100%%\kfuse\kfuse.exe"`) {
		t.Fatalf("Windows shim did not escape %% in binary path:\n%s", script)
	}
}

func TestShimExecutesRealBinaryOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell shim execution test")
	}
	home := isolateHome(t)
	proxyURL := "http://127.0.0.1:8787"
	if err := os.MkdirAll(filepath.Join(home, ".kfuse"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kfuse", "proxy.url"), []byte(proxyURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	kfusePath := filepath.Join(home, "fakebin", "kfuse")
	writeExecutable(t, kfusePath)
	fakeKfuse := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/captured.txt\"\n"
	if err := os.WriteFile(kfusePath, []byte(fakeKfuse), 0o755); err != nil {
		t.Fatal(err)
	}

	realDir := filepath.Join(home, "realbin")
	realBin := filepath.Join(realDir, "claude")
	writeExecutable(t, realBin)

	if _, err := InstallShims(kfusePath, []string{"claude"}); err != nil {
		t.Fatalf("InstallShims: %v", err)
	}
	shimPath := filepath.Join(BinDir(), "claude")

	cmd := exec.Command("sh", shimPath, "arg1", "arg two")
	cmd.Env = append(os.Environ(),
		"HOME="+home,
		"PATH="+strings.Join([]string{BinDir(), realDir, os.Getenv("PATH")}, ":"),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("shim execution failed: %v\n%s", err, out)
	}
	data, err := os.ReadFile(filepath.Join(home, "captured.txt"))
	if err != nil {
		t.Fatalf("read captured args: %v", err)
	}
	got := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	want := []string{"run", "--upstream-url", proxyURL, "--", realBin, "arg1", "arg two"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("captured args = %q, want %q", got, want)
	}
	proxyFile, err := os.ReadFile(filepath.Join(home, ".kfuse", "proxy.url"))
	if err != nil {
		t.Fatalf("read proxy.url: %v", err)
	}
	if string(proxyFile) != proxyURL+"\n" {
		t.Fatalf("shim clobbered proxy.url: %q", string(proxyFile))
	}
}

func TestShimFailsWithoutProxyURLOnUnix(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell shim execution test")
	}
	home := isolateHome(t)
	kfusePath := filepath.Join(home, "fakebin", "kfuse")
	writeExecutable(t, kfusePath)
	if err := os.WriteFile(kfusePath, []byte("#!/bin/sh\ntouch \"$HOME/ran\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(home, "realbin")
	writeExecutable(t, filepath.Join(realDir, "claude"))
	if _, err := InstallShims(kfusePath, []string{"claude"}); err != nil {
		t.Fatalf("InstallShims: %v", err)
	}
	cmd := exec.Command("sh", filepath.Join(BinDir(), "claude"))
	cmd.Env = append(os.Environ(),
		"HOME="+home,
		"PATH="+strings.Join([]string{BinDir(), realDir, os.Getenv("PATH")}, ":"),
	)
	if err := cmd.Run(); err == nil {
		t.Fatal("shim succeeded without proxy.url")
	}
	if _, err := os.Stat(filepath.Join(home, "ran")); !os.IsNotExist(err) {
		t.Fatalf("shim launched kfuse without proxy.url: %v", err)
	}
}

func TestShimExecutesRealBinaryOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows batch shim execution test")
	}
	home := isolateHome(t)
	proxyURL := "http://127.0.0.1:8787"
	if err := os.MkdirAll(filepath.Join(home, ".kfuse"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kfuse", "proxy.url"), []byte(proxyURL+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeBin := filepath.Join(home, "fakebin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	kfusePath := filepath.Join(fakeBin, "kfuse.cmd")
	fakeKfuse := "@echo off\r\n" +
		"> \"%USERPROFILE%\\captured.txt\" (\r\n" +
		"echo %~1\r\n" +
		"echo %~2\r\n" +
		"echo %~3\r\n" +
		"echo %~4\r\n" +
		"echo %~5\r\n" +
		"echo %~6\r\n" +
		"echo %~7\r\n" +
		")\r\n"
	if err := os.WriteFile(kfusePath, []byte(fakeKfuse), 0o755); err != nil {
		t.Fatal(err)
	}

	realDir := filepath.Join(home, "realbin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(realDir, "claude.cmd")
	if err := os.WriteFile(realBin, []byte("@echo off\r\nexit /b 0\r\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallShims(kfusePath, []string{"claude"}); err != nil {
		t.Fatalf("InstallShims: %v", err)
	}
	shimPath := filepath.Join(BinDir(), "claude.cmd")

	cmd := exec.Command("cmd", "/c", shimPath, "arg1", "arg two")
	cmd.Env = append(os.Environ(),
		"USERPROFILE="+home,
		"PATH="+strings.Join([]string{BinDir(), realDir, os.Getenv("PATH")}, ";"),
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("shim execution failed: %v\n%s", err, out)
	}
	data, err := os.ReadFile(filepath.Join(home, "captured.txt"))
	if err != nil {
		t.Fatalf("read captured args: %v", err)
	}
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	got := make([]string, 0)
	for _, line := range lines {
		if line != "" {
			got = append(got, line)
		}
	}
	want := []string{"run", "--upstream-url", proxyURL, "--", realBin, "arg1", "arg two"}
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("captured args = %q, want %q", got, want)
	}
	proxyFile, err := os.ReadFile(filepath.Join(home, ".kfuse", "proxy.url"))
	if err != nil {
		t.Fatalf("read proxy.url: %v", err)
	}
	if string(proxyFile) != proxyURL+"\r\n" {
		t.Fatalf("shim clobbered proxy.url: %q", string(proxyFile))
	}
}
