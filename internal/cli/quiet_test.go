package cli

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/scanner"
)

func TestSuppressStartupBanners(t *testing.T) {
	tests := []struct {
		name    string
		command []string
		want    bool
	}{
		{"version long", []string{"claude", "--version"}, true},
		{"version short", []string{"claude", "-v"}, true},
		{"version upper", []string{"claude", "-V"}, true},
		{"help long", []string{"claude", "--help"}, true},
		{"help short", []string{"claude", "-h"}, true},
		{"print short", []string{"claude", "-p", "hello"}, true},
		{"print long", []string{"claude", "--print", "hello"}, true},
		{"print equals", []string{"claude", "--print=hello"}, true},
		{"normal interactive", []string{"claude"}, false},
		{"normal with prompt", []string{"claude", "--model", "sonnet", "hello"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := SuppressStartupBanners(tt.command); got != tt.want {
				t.Fatalf("SuppressStartupBanners(%v) = %t, want %t", tt.command, got, tt.want)
			}
		})
	}
}

func TestRunnerQuietSuppressesStartupBanners(t *testing.T) {
	if os.Getenv("GO_WANT_KFUSE_QUIET_HELPER") == "1" {
		fmt.Println("CHILD_OK")
		os.Exit(0)
	}
	var stdout, stderr bytes.Buffer
	temp := t.TempDir()
	runner := NewRunner(Options{
		BudgetUSD: 1,
		Mode:      scanner.ModeRedact,
		Command:   []string{os.Args[0], "-test.run=TestRunnerQuietSuppressesStartupBanners"},
		Quiet:     true,
		Receipt:   true,
		Stdin:     strings.NewReader(""),
		Stdout:    &stdout,
		Stderr:    &stderr,
		Env:       append(os.Environ(), "GO_WANT_KFUSE_QUIET_HELPER=1"),
		LogPath:   filepath.Join(temp, "latest.log"),
		StatePath: filepath.Join(temp, "state.json"),
		AuditPath: filepath.Join(temp, "audit.jsonl"),
	})
	summary, err := runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v (stderr: %s)", err, stderr.String())
	}
	if summary.ExitCode != 0 {
		t.Fatalf("exit code = %d (stderr: %s)", summary.ExitCode, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CHILD_OK") {
		t.Fatalf("child output missing:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "[KFUSE]") || strings.Contains(stderr.String(), "[KFUSE]") {
		t.Fatalf("quiet run leaked banners:\nstdout=%s\nstderr=%s", stdout.String(), stderr.String())
	}
}
