package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/proc"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/state"
)

func TestServeWritesPIDAndPrunesStaleSessions(t *testing.T) {
	temp := t.TempDir()
	statePath := filepath.Join(temp, "state.json")
	now := time.Now()
	dead, err := state.New(state.Options{
		Path:      statePath,
		LimitUSD:  2,
		SessionID: "ghost-session",
		PID:       999999999,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := dead.BeginSession(); err != nil {
		t.Fatal(err)
	}

	pidPath := filepath.Join(temp, "daemon.pid")
	if err := proc.Write(pidPath, 999999); err != nil {
		t.Fatalf("seed stale daemon.pid: %v", err)
	}
	var stderr bytes.Buffer
	_, done, cancel := startServe(t, ServeOptions{
		BudgetUSD: 1,
		Mode:      scanner.ModeRedact,
		Port:      0,
		Stderr:    &stderr,
		LogPath:   filepath.Join(temp, "latest.log"),
		StatePath: statePath,
		AuditPath: filepath.Join(temp, "audit.jsonl"),
	})
	pid, ok := proc.Read(pidPath)
	if !ok || pid != os.Getpid() {
		cancel()
		<-done
		t.Fatalf("daemon.pid = (%d, %t), want (%d, true)", pid, ok, os.Getpid())
	}
	snapshot, err := state.LoadAt(statePath, now)
	if err != nil {
		cancel()
		<-done
		t.Fatal(err)
	}
	for _, session := range snapshot.ActiveSessions {
		if session.ID == "ghost-session" {
			cancel()
			<-done
			t.Fatalf("Serve did not prune stale session: %+v", snapshot.ActiveSessions)
		}
	}
	cancel()
	if result := <-done; result.err != nil {
		t.Fatalf("Serve: %v", result.err)
	}
	if _, ok := proc.Read(pidPath); ok {
		t.Fatal("Serve did not remove daemon.pid on graceful exit")
	}
}
