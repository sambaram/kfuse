package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestUninstallStopsLiveDaemonWithStalePIDFile(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "windows")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "http://127.0.0.1:54803"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	writeTestFile(t, p.pidFile, "999", 0o600)
	m.processAlive = func(pid int) bool { return pid == 5412 }
	m.portAvailable = func(port int) bool { return port != 8787 }
	m.probePID = func(proxyURL string, timeout time.Duration) (int, error) {
		if proxyURL == "http://127.0.0.1:8787" {
			return 5412, nil
		}
		return 0, errors.New("no listener")
	}
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		return nil
	}
	cmds.handler = func(name string, args []string) ([]byte, error) {
		return nil, errors.New("value not found")
	}
	if err := m.uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !reflect.DeepEqual(terminated, []int{5412}) {
		t.Fatalf("terminated = %v, want [5412]", terminated)
	}
	assertMissing(t, p.proxyURL)
	assertMissing(t, p.pidFile)
	assertMissing(t, p.vbsFile)
}

func TestUninstallFindsKfuseViaPortOwnerWhenHealthFails(t *testing.T) {
	m, _, _ := newTestDaemon(t, "linux")
	m.portAvailable = func(port int) bool { return port != 8787 }
	m.probePID = func(string, time.Duration) (int, error) { return 0, errors.New("not responding") }
	m.portOwner = func(port int) (int, string, error) {
		if port != 8787 {
			t.Fatalf("portOwner port = %d, want 8787", port)
		}
		return 5412, "kfuse.exe", nil
	}
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		return nil
	}
	if err := m.uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !reflect.DeepEqual(terminated, []int{5412}) {
		t.Fatalf("terminated = %v, want [5412]", terminated)
	}
}

func TestEnsurePortForServeReplacesKfuseDaemon(t *testing.T) {
	m, _, _ := newTestDaemon(t, "linux")
	busy := true
	m.portAvailable = func(port int) bool { return port != 8787 || !busy }
	m.probePID = func(string, time.Duration) (int, error) { return 6001, nil }
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		busy = false
		return nil
	}
	if err := m.ensurePortForServe(8787); err != nil {
		t.Fatalf("ensurePortForServe: %v", err)
	}
	if !reflect.DeepEqual(terminated, []int{6001}) {
		t.Fatalf("terminated = %v, want [6001]", terminated)
	}
}

func TestEnsurePortForServeRejectsForeignProcess(t *testing.T) {
	m, _, _ := newTestDaemon(t, "linux")
	m.portAvailable = func(int) bool { return false }
	m.probePID = func(string, time.Duration) (int, error) { return 0, errors.New("not kfuse") }
	m.portOwner = func(int) (int, string, error) { return 5412, "nginx.exe", nil }
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		return nil
	}
	err := m.ensurePortForServe(8787)
	if err == nil {
		t.Fatal("ensurePortForServe accepted a foreign listener")
	}
	for _, want := range []string{"5412", "nginx.exe"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ensurePortForServe error = %v, want %q", err, want)
		}
	}
	if len(terminated) != 0 {
		t.Fatalf("terminated = %v, want no foreign process termination", terminated)
	}
}

func TestCanonicalURLAndPortFromProxyURL(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	if got := CanonicalURL(); got != "http://127.0.0.1:8787" {
		t.Fatalf("fallback CanonicalURL = %q, want 8787", got)
	}
	if got := CanonicalPort(); got != 8787 {
		t.Fatalf("fallback CanonicalPort = %d, want 8787", got)
	}
	dir := filepath.Join(home, ".kfuse")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy.url"), []byte("http://127.0.0.1:9123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CanonicalURL(); got != "http://127.0.0.1:9123" {
		t.Fatalf("CanonicalURL = %q, want 9123", got)
	}
	if got := CanonicalPort(); got != 9123 {
		t.Fatalf("CanonicalPort = %d, want 9123", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy.url"), []byte("not-a-url"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CanonicalURL(); got != "http://127.0.0.1:8787" {
		t.Fatalf("invalid proxy.url CanonicalURL = %q, want fallback 8787", got)
	}
}
