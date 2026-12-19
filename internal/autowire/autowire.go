// Package autowire installs and removes kfuse's local shell, environment,
// Claude hook, and project guard configuration. Every mutation is idempotent,
// scoped to kfuse-owned markers or entries, and preserves unrelated user
// configuration.
package autowire

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Environment inputs are variables so tests can run without touching the real
// home directory or the Windows registry.
var (
	homeDirFunc      = os.UserHomeDir
	goosFunc         = func() string { return runtime.GOOS }
	userEnvStoreFunc = func() userEnvStore { return newPlatformUserEnvStore() }
)

type userEnvStore interface {
	Get(name string) (string, bool, error)
	Set(name, value string) error
	Delete(name string) error
}

type environment struct {
	home     string
	goos     string
	envStore userEnvStore
}

func currentEnvironment() (environment, error) {
	home, err := homeDirFunc()
	if err != nil || strings.TrimSpace(home) == "" {
		for _, key := range []string{"HOME", "USERPROFILE"} {
			if candidate := strings.TrimSpace(os.Getenv(key)); candidate != "" {
				home, err = candidate, nil
				break
			}
		}
	}
	if err != nil {
		return environment{}, fmt.Errorf("resolve home directory: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return environment{}, errors.New("resolve home directory: empty path")
	}
	store := userEnvStoreFunc()
	if store == nil {
		store = newPlatformUserEnvStore()
	}
	return environment{
		home:     filepath.Clean(home),
		goos:     goosFunc(),
		envStore: store,
	}, nil
}

// Apply installs or refreshes:
//   - a marker-delimited block in ~/.zshrc, ~/.bashrc, and any existing
//     PowerShell profile;
//   - a kfuse PreToolUse hook in ~/.claude/settings.json;
//   - on Windows, the HKCU\Environment Path, ANTHROPIC_BASE_URL, and
//     OPENAI_BASE_URL values.
//
// shimBinDir is prepended to PATH. proxyURL is the kfuse proxy origin; the
// block points ANTHROPIC_BASE_URL at <proxyURL>/anthropic and
// OPENAI_BASE_URL at <proxyURL>/openai/v1. Calling Apply repeatedly converges
// on the same files and registry values.
func Apply(shimBinDir, proxyURL string) error {
	env, err := currentEnvironment()
	if err != nil {
		return fmt.Errorf("autowire: %w", err)
	}
	if err := apply(env, shimBinDir, proxyURL); err != nil {
		return fmt.Errorf("autowire: %w", err)
	}
	return nil
}

func apply(env environment, shimBinDir, proxyURL string) error {
	dir, err := validateShimBinDir(shimBinDir)
	if err != nil {
		return err
	}
	base, err := normalizeProxyBase(proxyURL)
	if err != nil {
		return err
	}

	posixLines := posixBlockLines(dir, base)
	powerShellLines := powerShellBlockLines(dir, base)

	var errs []error
	profiles := []struct {
		path  string
		lines []string
	}{
		{filepath.Join(env.home, ".zshrc"), posixLines},
		{filepath.Join(env.home, ".bashrc"), posixLines},
	}
	for _, path := range powerShellProfiles(env) {
		profiles = append(profiles, struct {
			path  string
			lines []string
		}{path, powerShellLines})
	}
	for _, profile := range profiles {
		if err := patchProfileBlock(profile.path, profile.lines); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", profile.path, err))
		}
	}

	settingsPath := filepath.Join(env.home, ".claude", "settings.json")
	if err := patchClaudeHook(settingsPath, true); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", settingsPath, err))
	}

	if env.goos == "windows" {
		if err := applyWindowsEnvironment(env, dir, base); err != nil {
			errs = append(errs, fmt.Errorf("HKCU\\Environment: %w", err))
		}
	}
	return errors.Join(errs...)
}

// Remove strips every kfuse marker block from the shell profiles, removes only
// kfuse's PreToolUse hook from ~/.claude/settings.json, and on Windows restores
// the user environment values saved by Apply. Missing files and absent hooks
// are ignored.
func Remove() error {
	env, err := currentEnvironment()
	if err != nil {
		return fmt.Errorf("autowire: %w", err)
	}
	if err := remove(env); err != nil {
		return fmt.Errorf("autowire: %w", err)
	}
	return nil
}

func remove(env environment) error {
	var errs []error
	profiles := []string{
		filepath.Join(env.home, ".zshrc"),
		filepath.Join(env.home, ".bashrc"),
	}
	profiles = append(profiles, powerShellProfiles(env)...)
	for _, path := range profiles {
		if err := stripProfileBlock(path); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
		}
	}

	settingsPath := filepath.Join(env.home, ".claude", "settings.json")
	if err := patchClaudeHook(settingsPath, false); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", settingsPath, err))
	}

	if env.goos == "windows" {
		if err := removeWindowsEnvironment(env); err != nil {
			errs = append(errs, fmt.Errorf("HKCU\\Environment: %w", err))
		}
	}
	return errors.Join(errs...)
}

func validateShimBinDir(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", errors.New("shim bin directory is required")
	}
	if strings.ContainsAny(dir, "\r\n\x00") {
		return "", errors.New("shim bin directory contains control characters")
	}
	return filepath.Clean(dir), nil
}

func normalizeProxyBase(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("proxy URL is required")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", errors.New("proxy URL contains control characters")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("invalid proxy URL %q", raw)
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("proxy URL %q must not contain a query or fragment", raw)
	}
	return strings.TrimRight(trimmed, "/"), nil
}

func posixBlockLines(shimBinDir, proxyBase string) []string {
	return []string{
		`export PATH="` + escapePOSIXDoubleQuoted(shimBinDir) + `:$PATH"`,
		`export ANTHROPIC_BASE_URL="` + escapePOSIXDoubleQuoted(proxyBase+"/anthropic") + `"`,
		`export OPENAI_BASE_URL="` + escapePOSIXDoubleQuoted(proxyBase+"/openai/v1") + `"`,
	}
}

func powerShellBlockLines(shimBinDir, proxyBase string) []string {
	return []string{
		`$env:Path = "` + escapePowerShellDoubleQuoted(shimBinDir) + `;$env:Path"`,
		`$env:ANTHROPIC_BASE_URL = "` + escapePowerShellDoubleQuoted(proxyBase+"/anthropic") + `"`,
		`$env:OPENAI_BASE_URL = "` + escapePowerShellDoubleQuoted(proxyBase+"/openai/v1") + `"`,
	}
}

// escapePOSIXDoubleQuoted escapes s for placement inside a POSIX shell
// double-quoted string. Backslashes are only doubled when the shell would
// otherwise treat them as escapes, keeping ordinary Windows paths readable.
func escapePOSIXDoubleQuoted(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '$', '`':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\\':
			if i+1 >= len(s) {
				b.WriteString(`\\`)
				continue
			}
			switch s[i+1] {
			case '$', '`', '"', '\\', '\n':
				b.WriteString(`\\`)
			default:
				b.WriteByte('\\')
			}
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func escapePowerShellDoubleQuoted(s string) string {
	return strings.NewReplacer(
		"`", "``",
		"$", "`$",
		`"`, "`\"",
	).Replace(s)
}

func powerShellProfiles(env environment) []string {
	var candidates []string
	if env.goos == "windows" {
		candidates = []string{
			filepath.Join(env.home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
			filepath.Join(env.home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"),
		}
	} else {
		candidates = []string{
			filepath.Join(env.home, ".config", "powershell", "Microsoft.PowerShell_profile.ps1"),
			filepath.Join(env.home, ".config", "powershell", "profile.ps1"),
		}
	}
	var existing []string
	for _, candidate := range candidates {
		if _, err := os.Lstat(candidate); err == nil {
			existing = append(existing, candidate)
		}
	}
	return existing
}

func patchProfileBlock(path string, contents []string) error {
	data, info, exists, err := readFileForPatch(path)
	if err != nil {
		return err
	}
	updated, err := upsertBlock(data, contents)
	if err != nil {
		return err
	}
	if exists && bytes.Equal(updated, data) {
		return nil
	}
	perm := os.FileMode(0o644)
	if exists {
		perm = info.Mode().Perm()
	}
	return writeFileAtomic(path, updated, perm, 0o700)
}

func stripProfileBlock(path string) error {
	data, info, exists, err := readFileForPatch(path)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	updated, changed, err := removeBlocks(data)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	return writeFileAtomic(path, updated, info.Mode().Perm(), 0o700)
}
