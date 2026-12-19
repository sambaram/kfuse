package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCurrentPlatformProcessHelpers(t *testing.T) {
	if processAlive(0) || processAlive(-1) {
		t.Fatal("non-positive pid reported alive")
	}
	if !processAlive(os.Getpid()) {
		t.Fatalf("current process %d reported not alive", os.Getpid())
	}
	if err := terminateProcess(0); err != nil {
		t.Fatalf("terminateProcess(0): %v", err)
	}
}

func TestStartDetachedProcessFailsForMissingBinary(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "daemon.log")
	missingBinary := filepath.Join(dir, "missing-kfuse-binary")
	pid, err := startDetachedProcess(missingBinary, []string{"serve", "--port", "8787"}, logPath)
	if err == nil {
		t.Fatalf("startDetachedProcess succeeded with pid %d for missing binary", pid)
	}
	if pid != 0 {
		t.Fatalf("pid = %d on error, want 0", pid)
	}
}
