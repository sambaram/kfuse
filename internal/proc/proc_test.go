package proc

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPIDFileWriteReadOverwriteAndRemoveIfOwned(t *testing.T) {
	path := filepath.Join(t.TempDir(), PIDFileName)
	if err := Write(path, 4321); err != nil {
		t.Fatalf("Write: %v", err)
	}
	pid, ok := Read(path)
	if !ok || pid != 4321 {
		t.Fatalf("Read = (%d, %t), want (4321, true)", pid, ok)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("pid file mode = %o, want 600", info.Mode().Perm())
		}
	}
	if err := Write(path, 8765); err != nil {
		t.Fatalf("overwrite Write: %v", err)
	}
	if pid, ok := Read(path); !ok || pid != 8765 {
		t.Fatalf("Read after overwrite = (%d, %t), want (8765, true)", pid, ok)
	}
	if err := RemoveIfOwned(path, 4321); err != nil {
		t.Fatalf("RemoveIfOwned wrong pid: %v", err)
	}
	if _, ok := Read(path); !ok {
		t.Fatal("RemoveIfOwned removed a file owned by another PID")
	}
	if err := RemoveIfOwned(path, 8765); err != nil {
		t.Fatalf("RemoveIfOwned: %v", err)
	}
	if _, ok := Read(path); ok {
		t.Fatal("RemoveIfOwned left the owned PID file behind")
	}
}

func TestAlive(t *testing.T) {
	if Alive(0) || Alive(-1) {
		t.Fatal("non-positive pid reported alive")
	}
	if !Alive(os.Getpid()) {
		t.Fatalf("current process %d reported not alive", os.Getpid())
	}
}
