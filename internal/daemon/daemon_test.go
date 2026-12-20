package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type commandCall struct {
	name string
	args []string
}

type fakeCommander struct {
	mu      sync.Mutex
	calls   []commandCall
	handler func(name string, args []string) ([]byte, error)
}

func (f *fakeCommander) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, commandCall{name: name, args: append([]string(nil), args...)})
	handler := f.handler
	f.mu.Unlock()
	if handler != nil {
		return handler(name, args)
	}
	return nil, nil
}

func (f *fakeCommander) snapshot() []commandCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]commandCall, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fakeCommander) reset() {
	f.mu.Lock()
	f.calls = nil
	f.mu.Unlock()
}

type startCall struct {
	binaryPath string
	args       []string
	logPath    string
}

func newTestDaemon(t *testing.T, goos string) (*manager, string, *fakeCommander) {
	t.Helper()
	home := t.TempDir()
	cmds := &fakeCommander{}
	m := &manager{
		goos:            goos,
		homeDir:         func() (string, error) { return home, nil },
		run:             cmds.run,
		startBackground: func(string, []string, string) (int, error) { return 4242, nil },
		terminatePID:    func(int) error { return nil },
		processAlive:    func(int) bool { return true },
		probe:           func(string, time.Duration) error { return nil },
		portAvailable:   func(int) bool { return true },
		portOwner:       func(int) (int, string, error) { return 0, "", errors.New("no listener") },
		installTimeout:  200 * time.Millisecond,
		ensureTimeout:   20 * time.Millisecond,
		pollInterval:    time.Millisecond,
		commandTimeout:  time.Second,
	}
	return m, home, cmds
}

func testPaths(t *testing.T, m *manager) daemonPaths {
	t.Helper()
	p, err := m.paths()
	if err != nil {
		t.Fatalf("paths: %v", err)
	}
	return p
}

func readFileString(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func writeTestFile(t *testing.T, path, content string, perm os.FileMode) {
	t.Helper()
	if err := ensureDir(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := writeFileAtomic(path, []byte(content), perm); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func assertMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be absent, stat error: %v", path, err)
	}
}

func assertProxyURLFile(t *testing.T, p daemonPaths, want string) {
	t.Helper()
	data, err := os.ReadFile(p.proxyURL)
	if err != nil {
		t.Fatalf("read proxy URL file: %v", err)
	}
	if string(data) != want {
		t.Fatalf("proxy URL file = %q, want %q", string(data), want)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(p.proxyURL)
		if err != nil {
			t.Fatalf("stat proxy URL file: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("proxy URL mode = %o, want 600", got)
		}
	}
	entries, err := os.ReadDir(p.stateDir)
	if err != nil {
		t.Fatalf("read state dir: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".tmp-") {
			t.Fatalf("temporary file left behind in state dir: %s", entry.Name())
		}
	}
}

func assertCalls(t *testing.T, got []commandCall, want ...commandCall) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("command calls mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}

func countCommand(calls []commandCall, name string, args ...string) int {
	count := 0
	for _, call := range calls {
		if call.name == name && reflect.DeepEqual(call.args, args) {
			count++
		}
	}
	return count
}

func TestDefaultManagerConfiguration(t *testing.T) {
	m := defaultManager()
	if m.goos != runtime.GOOS {
		t.Fatalf("goos = %q, want %q", m.goos, runtime.GOOS)
	}
	if m.installTimeout != 3*time.Second {
		t.Fatalf("install timeout = %s, want 3s", m.installTimeout)
	}
	if m.ensureTimeout != 200*time.Millisecond {
		t.Fatalf("ensure timeout = %s, want 200ms", m.ensureTimeout)
	}
	if m.pollInterval != healthPollInterval {
		t.Fatalf("poll interval = %s, want %s", m.pollInterval, healthPollInterval)
	}
	if m.commandTimeout != commandTimeout {
		t.Fatalf("command timeout = %s, want %s", m.commandTimeout, commandTimeout)
	}
	if m.homeDir == nil || m.run == nil || m.startBackground == nil || m.terminatePID == nil ||
		m.processAlive == nil || m.probe == nil || m.portAvailable == nil || m.portOwner == nil {
		t.Fatal("default manager has a nil dependency")
	}
}

func TestParseProxyURL(t *testing.T) {
	valid := []struct {
		raw      string
		wantURL  string
		wantPort int
	}{
		{"http://127.0.0.1:8787", "http://127.0.0.1:8787", 8787},
		{" http://127.0.0.1:8787/ \n", "http://127.0.0.1:8787", 8787},
		{"http://localhost:9001", "http://127.0.0.1:9001", 9001},
	}
	for _, tt := range valid {
		gotURL, gotPort, err := parseProxyURL(tt.raw)
		if err != nil {
			t.Errorf("parseProxyURL(%q) error: %v", tt.raw, err)
			continue
		}
		if gotURL != tt.wantURL || gotPort != tt.wantPort {
			t.Errorf("parseProxyURL(%q) = (%q, %d), want (%q, %d)", tt.raw, gotURL, gotPort, tt.wantURL, tt.wantPort)
		}
	}
	invalid := []string{
		"",
		"   ",
		"https://127.0.0.1:8787",
		"http://example.com:8787",
		"http://127.0.0.1",
		"http://127.0.0.1:0",
		"http://127.0.0.1:65536",
		"http://127.0.0.1:8787/path",
		"http://user:pass@127.0.0.1:8787",
		"http://127.0.0.1:8787?x=1",
		"http://127.0.0.1:8787#frag",
	}
	for _, raw := range invalid {
		if gotURL, gotPort, err := parseProxyURL(raw); err == nil {
			t.Errorf("parseProxyURL(%q) = (%q, %d), want error", raw, gotURL, gotPort)
		}
	}
}

func TestWriteProxyURLAtomicAndPrivate(t *testing.T) {
	m, _, _ := newTestDaemon(t, "linux")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	assertProxyURLFile(t, p, "http://127.0.0.1:8787")
	if err := writeProxyURL(p, "http://127.0.0.1:9000"); err != nil {
		t.Fatalf("writeProxyURL overwrite: %v", err)
	}
	assertProxyURLFile(t, p, "http://127.0.0.1:9000")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(p.stateDir)
		if err != nil {
			t.Fatalf("stat state dir: %v", err)
		}
		if got := info.Mode().Perm(); got&0o077 != 0 {
			t.Fatalf("state dir mode = %o, want no group/other access", got)
		}
	}
}

func TestWriteFileAtomicCleansTempOnRenameFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "occupied")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	if err := writeFileAtomic(target, []byte("x"), 0o600); err == nil {
		t.Fatal("expected rename failure when target is a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".occupied.tmp-") {
			t.Fatalf("temp file leaked after failed rename: %s", entry.Name())
		}
	}
}

func TestRenderLaunchdPlist(t *testing.T) {
	content := renderLaunchdPlist(`/opt/kfuse & <co>/kfuse`, 8787, `/Users/test/.kfuse/daemon.log`)
	for _, want := range []string{
		`<?xml version="1.0" encoding="UTF-8"?>`,
		"<key>Label</key>\n\t<string>dev.kfuse.daemon</string>",
		"<key>ProgramArguments</key>",
		"<string>serve</string>",
		"<string>--port</string>",
		"<string>8787</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<true/>",
		"<key>StandardOutPath</key>",
		"<key>StandardErrorPath</key>",
		"<string>/Users/test/.kfuse/daemon.log</string>",
	} {
		if !strings.Contains(content, want) {
			t.Fatalf("plist missing %q:\n%s", want, content)
		}
	}
	if !strings.Contains(content, "&amp;") || !strings.Contains(content, "&lt;co") {
		t.Fatalf("plist did not XML-escape binary path:\n%s", content)
	}
	if strings.Contains(content, "<co>") {
		t.Fatalf("plist contains unescaped binary path:\n%s", content)
	}
}

func TestRenderSystemdUnit(t *testing.T) {
	unit := renderSystemdUnit("/opt/kfuse", 8787)
	for _, want := range []string{
		"[Unit]",
		"Description=kfuse local safety proxy",
		"Type=simple",
		"ExecStart=/opt/kfuse serve --port 8787",
		"Restart=always",
		"RestartSec=2",
		"[Install]",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit missing %q:\n%s", want, unit)
		}
	}
	quoted := renderSystemdUnit("/opt/kfuse app/kfuse", 9001)
	if !strings.Contains(quoted, `ExecStart="/opt/kfuse app/kfuse" serve --port 9001`) {
		t.Fatalf("space-containing path was not quoted:\n%s", quoted)
	}
	escapedQuote := renderSystemdUnit(`/opt/a"b/kfuse`, 9003)
	if !strings.Contains(escapedQuote, `ExecStart="/opt/a\"b/kfuse" serve --port 9003`) {
		t.Fatalf("quote in path was not escaped:\n%s", escapedQuote)
	}
	percent := renderSystemdUnit("/opt/%h/kfuse", 9002)
	if !strings.Contains(percent, "ExecStart=/opt/%%h/kfuse serve --port 9002") {
		t.Fatalf("percent in path was not escaped:\n%s", percent)
	}
}

func TestSystemdState(t *testing.T) {
	long := strings.Repeat("a", 40)
	tests := []struct {
		name string
		out  string
		err  error
		want string
	}{
		{"active", "active\n", nil, "active"},
		{"inactive error", "inactive\n", errors.New("exit 3"), "inactive"},
		{"empty error", "", errors.New("bus unavailable"), "inactive"},
		{"empty success", "", nil, "unknown"},
		{"multiline", "active\nextra", nil, "active"},
		{"truncated", long, nil, strings.Repeat("a", 32)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := systemdState([]byte(tt.out), tt.err); got != tt.want {
				t.Fatalf("systemdState = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWindowsVBSContentAndStartupCommand(t *testing.T) {
	got := windowsVBSContent(`C:\Program Files\kfuse\kfuse.exe`, 8787)
	want := "Set sh = CreateObject(\"WScript.Shell\")\n" +
		"sh.Run \"\"\"C:\\Program Files\\kfuse\\kfuse.exe\"\" serve --port 8787\", 0, False\n"
	if got != want {
		t.Fatalf("windowsVBSContent = %q, want %q", got, want)
	}
	if strings.Contains(got, "wscript.exe") {
		t.Fatalf("VBS unexpectedly contains registry wrapper: %q", got)
	}
	cmd := windowsStartupCommand(`C:\Users\Adm\.kfuse\kfuse-serve.vbs`)
	wantCmd := `wscript.exe //B //Nologo "C:\Users\Adm\.kfuse\kfuse-serve.vbs"`
	if cmd != wantCmd {
		t.Fatalf("windowsStartupCommand = %q, want %q", cmd, wantCmd)
	}
}

func TestProbeHealthPIDReadsHeader(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != healthPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Kfuse-PID", "4242")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	pid, err := probeHealthPID(server.URL, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("probeHealthPID: %v", err)
	}
	if pid != 4242 {
		t.Fatalf("probeHealthPID pid = %d, want 4242", pid)
	}
}

func TestProbeHealth(t *testing.T) {
	t.Run("ok hits health path", func(t *testing.T) {
		var paths []string
		var mu sync.Mutex
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.Path)
			mu.Unlock()
			if r.URL.Path != healthPath {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		if err := probeHealth(server.URL, 500*time.Millisecond); err != nil {
			t.Fatalf("probeHealth: %v", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(paths) != 1 || paths[0] != healthPath {
			t.Fatalf("health paths = %v, want [%s]", paths, healthPath)
		}
	})

	t.Run("ignores proxy environment", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
		t.Setenv("http_proxy", "http://127.0.0.1:1")
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
		if err := probeHealth(server.URL, 500*time.Millisecond); err != nil {
			t.Fatalf("probeHealth with proxy env: %v", err)
		}
	})

	t.Run("non-200 is an error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer server.Close()
		err := probeHealth(server.URL, 500*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "503") {
			t.Fatalf("probeHealth error = %v, want HTTP 503", err)
		}
	})

	t.Run("timeout is enforced", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		defer server.Close()
		start := time.Now()
		err := probeHealth(server.URL, 30*time.Millisecond)
		if err == nil {
			t.Fatal("probeHealth expected timeout error")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("probeHealth took %s, timeout was not enforced", elapsed)
		}
	})
}

func TestChoosePort(t *testing.T) {
	t.Run("defaults to 8787 when free", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "linux")
		var checked int
		m.portAvailable = func(port int) bool { checked = port; return port == DefaultPort }
		got, err := m.choosePort(0)
		if err != nil {
			t.Fatalf("choosePort: %v", err)
		}
		if got != DefaultPort || checked != DefaultPort {
			t.Fatalf("choosePort = %d (checked %d), want %d", got, checked, DefaultPort)
		}
	})

	t.Run("default busy with kfuse daemon keeps canonical port", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "darwin")
		m.portAvailable = func(int) bool { return false }
		m.probePID = func(proxyURL string, timeout time.Duration) (int, error) {
			if proxyURL != "http://127.0.0.1:8787" {
				t.Fatalf("probed %q, want canonical daemon URL", proxyURL)
			}
			return 5412, nil
		}
		got, err := m.choosePort(0)
		if err != nil {
			t.Fatalf("choosePort: %v", err)
		}
		if got != DefaultPort {
			t.Fatalf("choosePort = %d, want %d", got, DefaultPort)
		}
	})

	t.Run("default busy with foreign process fails naming pid and process", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "darwin")
		m.portAvailable = func(int) bool { return false }
		m.probePID = func(string, time.Duration) (int, error) { return 0, errors.New("not kfuse") }
		m.portOwner = func(port int) (int, string, error) {
			return 5412, "nginx.exe", nil
		}
		if got, err := m.choosePort(0); err == nil {
			t.Fatalf("choosePort = %d, want foreign-process error", got)
		} else if !strings.Contains(err.Error(), "5412") || !strings.Contains(err.Error(), "nginx") {
			t.Fatalf("choosePort error = %v, want PID and process name", err)
		}
	})

	t.Run("explicit free port kept", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "linux")
		m.portAvailable = func(port int) bool { return port == 9001 }
		got, err := m.choosePort(9001)
		if err != nil {
			t.Fatalf("choosePort: %v", err)
		}
		if got != 9001 {
			t.Fatalf("choosePort = %d, want 9001", got)
		}
	})

	t.Run("explicit busy port held by foreign process is rejected", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "linux")
		m.portAvailable = func(int) bool { return false }
		m.probePID = func(string, time.Duration) (int, error) { return 0, errors.New("not kfuse") }
		m.portOwner = func(int) (int, string, error) { return 777, "postgres", nil }
		if got, err := m.choosePort(9001); err == nil {
			t.Fatalf("choosePort = %d, want error", got)
		} else if !strings.Contains(err.Error(), "777") || !strings.Contains(err.Error(), "postgres") {
			t.Fatalf("choosePort error = %v, want PID and process name", err)
		}
	})

	t.Run("invalid requested ports", func(t *testing.T) {
		for _, port := range []int{-1, 65536} {
			m, _, _ := newTestDaemon(t, "linux")
			called := false
			m.portAvailable = func(int) bool { called = true; return true }
			if got, err := m.choosePort(port); err == nil {
				t.Errorf("choosePort(%d) = %d, want error", port, got)
			}
			if called {
				t.Errorf("choosePort(%d) checked availability for invalid port", port)
			}
		}
	})

	t.Run("unidentified busy listener is rejected", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "linux")
		m.portAvailable = func(int) bool { return false }
		m.probePID = func(string, time.Duration) (int, error) { return 0, errors.New("not kfuse") }
		m.portOwner = func(int) (int, string, error) { return 0, "", errors.New("no netstat") }
		if _, err := m.choosePort(8787); err == nil {
			t.Fatal("choosePort accepted an unidentified listener")
		}
	})
}

func TestWaitForHealthRetriesUntilSuccess(t *testing.T) {
	m, _, _ := newTestDaemon(t, "linux")
	var attempts int32
	notReady := errors.New("not ready")
	m.probe = func(proxyURL string, timeout time.Duration) error {
		if atomic.AddInt32(&attempts, 1) < 3 {
			return notReady
		}
		return nil
	}
	if err := m.waitForHealth("http://127.0.0.1:8787", 200*time.Millisecond); err != nil {
		t.Fatalf("waitForHealth: %v", err)
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Fatalf("probe attempts = %d, want 3", got)
	}
}

func TestFindFreePortIsBindable(t *testing.T) {
	port, err := findFreePort()
	if err != nil {
		t.Fatalf("findFreePort: %v", err)
	}
	if port <= 0 || port > 65535 {
		t.Fatalf("findFreePort returned invalid port %d", port)
	}
	if !isPortAvailable(port) {
		t.Fatalf("port %d returned by findFreePort is not available", port)
	}
}
