//go:build linux

package tests

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/sandbox"
)

const landlockHelperMarker = "GO_WANT_KFUSE_LANDLOCK_HELPER"

// TestLandlockBlocksEnvAndSymlink proves the kernel boundary cannot be bypassed
// with a symlink inside the workspace. Landlock has no deny rules, so kfuse
// grants entries individually and skips denied files and symlinks.
func TestLandlockBlocksEnvAndSymlink(t *testing.T) {
	if os.Getenv(landlockHelperMarker) == "1" {
		runLandlockProbe()
		return
	}
	if sandbox.LandlockABI() == 0 {
		t.Skip("Landlock unavailable on this kernel")
	}
	workspace := t.TempDir()
	if err := os.WriteFile(filepath.Join(workspace, ".env"), []byte("TOKEN=do-not-read\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "notes.txt"), []byte("public\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(workspace, "innocent.txt")
	if err := os.Symlink(".env", link); err != nil {
		t.Logf("symlinks unavailable, continuing without the symlink case: %v", err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestLandlockBlocksEnvAndSymlink")
	cmd.Env = append(os.Environ(), landlockHelperMarker+"=1", "KFUSE_TEST_WS="+workspace)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("landlock probe failed: %v\n%s", err, out)
	}
	output := string(out)
	if !strings.Contains(output, "env=denied") {
		t.Fatalf(".env was readable under Landlock:\n%s", output)
	}
	if !strings.Contains(output, "notes=ok") {
		t.Fatalf("ordinary workspace file was blocked:\n%s", output)
	}
	if _, statErr := os.Lstat(link); statErr == nil && !strings.Contains(output, "symlink=denied") {
		t.Fatalf("symlink bypassed the deny rule:\n%s", output)
	}
}

func runLandlockProbe() {
	workspace := os.Getenv("KFUSE_TEST_WS")
	spec := sandbox.BuildSpec(workspace, []string{".env"}, false, 0)
	if err := sandbox.Apply(spec); err != nil {
		fmt.Printf("apply-error=%v\n", err)
		os.Exit(3)
	}
	fmt.Printf("env=%s ", readResult(filepath.Join(workspace, ".env")))
	fmt.Printf("notes=%s ", readResult(filepath.Join(workspace, "notes.txt")))
	fmt.Printf("symlink=%s\n", readResult(filepath.Join(workspace, "innocent.txt")))
	os.Exit(0)
}

func readResult(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "denied"
	}
	if info.IsDir() {
		return "ok"
	}
	if _, err := os.ReadFile(path); err != nil {
		return "denied"
	}
	return "ok"
}
