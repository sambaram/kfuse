package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/sambaram/kfuse/internal/sandbox"
	"github.com/sambaram/kfuse/internal/shim"
)

type securityReport struct {
	RawAPIKeys         []string `json:"raw_api_keys"`
	Privilege          string   `json:"privilege"`
	Containment        string   `json:"containment"`
	WindowsReadNotice  string   `json:"windows_read_notice,omitempty"`
	UnshimmedBinaries  []string `json:"unshimmed_binaries"`
	DirectOutboundHint string   `json:"direct_outbound_hint,omitempty"`
}

func diagnoseSecurity(stdout io.Writer, getenv func(string) string, listen func(int) error, asJSON bool) int {
	_ = listen
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	report := securityReport{
		RawAPIKeys:        detectRawAPIKeys(getenv),
		Privilege:         privilegeStatus(),
		Containment:       containmentStatus(),
		UnshimmedBinaries: unshimmedAIBinaries(getenv),
	}
	if runtime.GOOS == "windows" {
		report.WindowsReadNotice = "Job Objects and Low Integrity do not block .env reads at kernel level"
	}
	if getenv("ANTHROPIC_BASE_URL") == "" && getenv("OPENAI_BASE_URL") == "" {
		report.DirectOutboundHint = "ANTHROPIC_BASE_URL and OPENAI_BASE_URL are unset; a client may call providers directly"
	}
	ok := len(report.RawAPIKeys) == 0 && len(report.UnshimmedBinaries) == 0
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		if len(report.RawAPIKeys) == 0 {
			fmt.Fprintln(stdout, "raw api keys: none detected")
		} else {
			fmt.Fprintf(stdout, "raw api keys: detected in %s (values not printed)\n", strings.Join(report.RawAPIKeys, ", "))
		}
		fmt.Fprintf(stdout, "privilege: %s\n", report.Privilege)
		fmt.Fprintf(stdout, "containment: %s\n", report.Containment)
		if report.WindowsReadNotice != "" {
			fmt.Fprintf(stdout, "windows: %s\n", report.WindowsReadNotice)
		}
		if len(report.UnshimmedBinaries) == 0 {
			fmt.Fprintln(stdout, "unshimmed ai binaries: none")
		} else {
			fmt.Fprintf(stdout, "unshimmed ai binaries: %s\n", strings.Join(report.UnshimmedBinaries, ", "))
		}
		if report.DirectOutboundHint != "" {
			fmt.Fprintf(stdout, "warning: %s\n", report.DirectOutboundHint)
		}
	}
	if ok {
		return 0
	}
	return 1
}

func detectRawAPIKeys(getenv func(string) string) []string {
	found := make([]string, 0)
	for _, name := range []string{
		"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY",
		"GEMINI_API_KEY", "GOOGLE_API_KEY", "DEEPSEEK_API_KEY",
	} {
		if looksLikeRawKey(getenv(name)) {
			found = append(found, "env:"+name)
		}
	}
	cwd, err := os.Getwd()
	if err == nil {
		for _, name := range []string{".env", ".env.local"} {
			if fileHasRawKey(filepath.Join(cwd, name)) {
				found = append(found, "file:"+name)
			}
		}
	}
	return found
}

func looksLikeRawKey(value string) bool {
	value = strings.TrimSpace(value)
	return strings.HasPrefix(value, "sk-ant-") ||
		strings.HasPrefix(value, "sk-proj-") ||
		strings.HasPrefix(value, "AIza")
}

func fileHasRawKey(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	text := string(data)
	return strings.Contains(text, "sk-ant-") ||
		strings.Contains(text, "sk-proj-") ||
		strings.Contains(text, "AIza")
}

func privilegeStatus() string {
	if runtime.GOOS == "windows" {
		return "user-level daemon; Windows Job Object containment is not a separate privileged broker"
	}
	return "user-level daemon; OS sandbox helper drops into the child, not a root broker"
}

func containmentStatus() string {
	switch runtime.GOOS {
	case "linux":
		if sandbox.Supported() {
			return "Landlock available (kernel >= 5.13 required)"
		}
		return "Landlock unavailable; kernel >= 5.13 required"
	case "darwin":
		if sandbox.Supported() {
			return "Seatbelt available"
		}
		return "Seatbelt unavailable"
	case "windows":
		if sandbox.ContainmentSupported() {
			return "Job Object containment available; no kernel .env read block"
		}
		return "Job Object containment unavailable"
	default:
		return "no OS containment backend"
	}
}

func unshimmedAIBinaries(getenv func(string) string) []string {
	pathEnv := getenv("PATH")
	shimDir := shim.BinDir()
	found := make([]string, 0)
	for _, name := range []string{"claude", "codex"} {
		for _, dir := range filepath.SplitList(pathEnv) {
			if dir == "" || (shimDir != "" && samePath(dir, shimDir)) {
				continue
			}
			candidate := filepath.Join(dir, name)
			if runtime.GOOS == "windows" {
				candidate += ".exe"
			}
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				found = append(found, candidate)
				break
			}
		}
	}
	return found
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}
