package main

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sambaram/kfuse/internal/shim"
)

func formatDaemonSummary(running bool, proxyURL, detail string) string {
	switch {
	case running && proxyURL != "":
		return fmt.Sprintf("running at %s (%s)", proxyURL, detail)
	case running:
		return fmt.Sprintf("running (%s)", detail)
	case proxyURL != "":
		return fmt.Sprintf("not running (proxy %s; %s)", proxyURL, detail)
	default:
		return fmt.Sprintf("not running (%s)", detail)
	}
}

func shimPrecedenceStatus(getenv func(string) string) (string, bool) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	binDir := shimBinDir()
	canonBin := canonicalDiagnosticPath(binDir)
	entries := splitDiagnosticPath(getenv("PATH"))
	shimIndex := -1
	for i, entry := range entries {
		if sameDiagnosticPath(canonicalDiagnosticPath(entry), canonBin) {
			shimIndex = i
			break
		}
	}
	installed := installedShimTargets(binDir)
	if shimIndex < 0 {
		if len(installed) == 0 && !diagnosticDirExists(binDir) {
			return fmt.Sprintf("not installed (%s is not on PATH)", binDir), false
		}
		return fmt.Sprintf("inactive (%s is not on PATH)", binDir), false
	}
	var shadowed []string
	for _, target := range installed {
		realPath, realIndex, ok := firstRealBinary(entries, canonBin, target)
		if ok && realIndex < shimIndex {
			shadowed = append(shadowed, fmt.Sprintf("%s at %s", target, filepath.Dir(realPath)))
		}
	}
	if len(shadowed) > 0 {
		return fmt.Sprintf("inactive (%s is shadowed on PATH by %s)", binDir, strings.Join(shadowed, ", ")), false
	}
	if len(installed) == 0 {
		return fmt.Sprintf("not installed (%s is on PATH but no shims exist)", binDir), false
	}
	return fmt.Sprintf("active (%s precedes real binaries on PATH for %s)", binDir, strings.Join(installed, ", ")), true
}

func splitDiagnosticPath(pathEnv string) []string {
	raw := filepath.SplitList(pathEnv)
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		cleaned := strings.Trim(strings.TrimSpace(entry), `"`)
		if cleaned == "" {
			cleaned = "."
		}
		out = append(out, cleaned)
	}
	return out
}

func canonicalDiagnosticPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		p = resolved
	}
	return filepath.Clean(p)
}

func sameDiagnosticPath(a, b string) bool {
	if a == b {
		return true
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.EqualFold(a, b)
	}
	return false
}

func installedShimTargets(binDir string) []string {
	var out []string
	for _, target := range shim.DefaultTargets {
		if shimFilePresent(binDir, target) {
			out = append(out, target)
		}
	}
	return out
}

func shimFilePresent(binDir, target string) bool {
	names := []string{target}
	if runtime.GOOS == "windows" {
		names = []string{target + ".cmd", target + ".exe", target + ".bat", target + ".com", target}
	}
	for _, name := range names {
		info, err := os.Stat(filepath.Join(binDir, name))
		if err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

func firstRealBinary(entries []string, canonBin, target string) (string, int, bool) {
	names := []string{target}
	if runtime.GOOS == "windows" {
		names = []string{target + ".exe", target + ".cmd", target + ".bat", target + ".com", target}
	}
	for i, dir := range entries {
		if sameDiagnosticPath(canonicalDiagnosticPath(dir), canonBin) {
			continue
		}
		for _, name := range names {
			full := filepath.Join(dir, name)
			info, err := os.Stat(full)
			if err != nil || info.IsDir() {
				continue
			}
			if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
				continue
			}
			return full, i, true
		}
	}
	return "", -1, false
}

func diagnosticDirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func autoWireEnvStatus(getenv func(string) string, proxyURL string) (string, bool) {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	anthropic := strings.TrimSpace(getenv("ANTHROPIC_BASE_URL"))
	openai := strings.TrimSpace(getenv("OPENAI_BASE_URL"))
	base := strings.TrimRight(strings.TrimSpace(proxyURL), "/")
	if base != "" {
		anthropicMatch := sameURLValue(anthropic, base+"/anthropic")
		openaiMatch := sameURLValue(openai, base+"/openai/v1")
		switch {
		case anthropicMatch && openaiMatch:
			return fmt.Sprintf("active (ANTHROPIC_BASE_URL=%s, OPENAI_BASE_URL=%s)", anthropic, openai), true
		case anthropicMatch || openaiMatch:
			return fmt.Sprintf("partial (ANTHROPIC_BASE_URL=%s, OPENAI_BASE_URL=%s)",
				displayEnv(anthropic), displayEnv(openai)), false
		case anthropic != "" || openai != "":
			return fmt.Sprintf("not matching daemon (ANTHROPIC_BASE_URL=%s, OPENAI_BASE_URL=%s)",
				displayEnv(anthropic), displayEnv(openai)), false
		}
	}
	if anthropic == "" && openai == "" {
		if shellProfilesWired() {
			return "configured in shell profiles (not loaded in this process)", true
		}
		if autowireStatePresent() {
			return "configured in user environment (not loaded in this process)", true
		}
		return "not configured", false
	}
	anthropicOK := anthropic == "" || isKfuseEnvURL("anthropic", anthropic)
	openaiOK := openai == "" || isKfuseEnvURL("openai", openai)
	if anthropicOK && openaiOK {
		return fmt.Sprintf("set (ANTHROPIC_BASE_URL=%s, OPENAI_BASE_URL=%s)",
			displayEnv(anthropic), displayEnv(openai)), true
	}
	return fmt.Sprintf("inactive (ANTHROPIC_BASE_URL=%s, OPENAI_BASE_URL=%s)",
		displayEnv(anthropic), displayEnv(openai)), false
}

func sameURLValue(a, b string) bool {
	a = strings.TrimRight(strings.TrimSpace(a), "/")
	b = strings.TrimRight(strings.TrimSpace(b), "/")
	return a != "" && a == b
}

func isKfuseEnvURL(kind, raw string) bool {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" {
		return false
	}
	switch strings.ToLower(parsed.Hostname()) {
	case "127.0.0.1", "localhost", "::1":
	default:
		return false
	}
	path := strings.TrimRight(parsed.Path, "/")
	switch kind {
	case "anthropic":
		return path == "/anthropic"
	case "openai":
		return path == "/openai" || path == "/openai/v1"
	default:
		return false
	}
}

func diagnosticHome() string {
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		return filepath.Clean(home)
	}
	for _, key := range []string{"HOME", "USERPROFILE"} {
		if home := strings.TrimSpace(os.Getenv(key)); home != "" {
			return filepath.Clean(home)
		}
	}
	return ""
}

func shellProfilesWired() bool {
	home := diagnosticHome()
	if home == "" {
		return false
	}
	candidates := []string{
		".zshrc",
		".bashrc",
		filepath.Join(".config", "powershell", "Microsoft.PowerShell_profile.ps1"),
		filepath.Join(".config", "powershell", "profile.ps1"),
		filepath.Join("Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
		filepath.Join("Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"),
	}
	for _, rel := range candidates {
		if profileHasKfuseBlock(filepath.Join(home, rel)) {
			return true
		}
	}
	return false
}

func profileHasKfuseBlock(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	text := string(data)
	return strings.Contains(text, "# >>> kfuse >>>") && strings.Contains(text, "# <<< kfuse <<<")
}

func autowireStatePresent() bool {
	home := diagnosticHome()
	if home == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(home, ".kfuse", "autowire.json"))
	return err == nil
}
