package daemon

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestInstallValidatesInputs(t *testing.T) {
	tests := []struct {
		name       string
		binaryPath string
		port       int
	}{
		{"empty binary", "", 8787},
		{"whitespace binary", "   ", 8787},
		{"newline binary", "/opt/kfuse\nserve", 8787},
		{"negative port", "/opt/kfuse", -1},
		{"port too large", "/opt/kfuse", 65536},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, _, cmds := newTestDaemon(t, "darwin")
			p := testPaths(t, m)
			got, err := m.install(tt.binaryPath, tt.port)
			if err == nil {
				t.Fatalf("install succeeded with %q/%d, got URL %q", tt.binaryPath, tt.port, got)
			}
			if got != "" {
				t.Fatalf("install returned URL %q on error", got)
			}
			if len(cmds.snapshot()) != 0 {
				t.Fatalf("install ran commands for invalid input: %#v", cmds.snapshot())
			}
			assertMissing(t, p.stateDir)
		})
	}
}

func TestInstallDarwinLaunchAgent(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	var probes []struct {
		url     string
		timeout time.Duration
	}
	m.probe = func(proxyURL string, timeout time.Duration) error {
		probes = append(probes, struct {
			url     string
			timeout time.Duration
		}{proxyURL, timeout})
		return nil
	}
	got, err := m.install("/opt/kfuse", 0)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	wantURL := "http://127.0.0.1:8787"
	if got != wantURL {
		t.Fatalf("install returned %q, want %q", got, wantURL)
	}
	p := testPaths(t, m)
	plist := readFileString(t, p.launchAgent)
	for _, want := range []string{
		"<key>Label</key>\n\t<string>dev.kfuse.daemon</string>",
		"<string>/opt/kfuse</string>",
		"<string>serve</string>",
		"<string>--port</string>",
		"<string>8787</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<true/>",
		"<string>" + xmlEscape(p.logFile) + "</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist missing %q:\n%s", want, plist)
		}
	}
	assertProxyURLFile(t, p, wantURL)
	assertCalls(t, cmds.snapshot(),
		commandCall{name: "launchctl", args: []string{"unload", "-w", p.launchAgent}},
		commandCall{name: "launchctl", args: []string{"load", "-w", p.launchAgent}},
	)
	if len(probes) != 1 || probes[0].url != wantURL || probes[0].timeout <= 0 || probes[0].timeout > m.installTimeout {
		t.Fatalf("unexpected health probes: %#v", probes)
	}
	assertMissing(t, p.pidFile)
}

func TestInstallReplacesKfuseDaemonOnBusyCanonicalPort(t *testing.T) {
	m, _, _ := newTestDaemon(t, "darwin")
	busy := true
	m.portAvailable = func(port int) bool { return port != 8787 || !busy }
	m.probePID = func(proxyURL string, timeout time.Duration) (int, error) {
		if proxyURL == "http://127.0.0.1:8787" {
			return 6001, nil
		}
		return 0, errors.New("not kfuse")
	}
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		busy = false
		return nil
	}
	var probedURL string
	m.probe = func(proxyURL string, timeout time.Duration) error {
		probedURL = proxyURL
		return nil
	}
	got, err := m.install("/opt/kfuse", 8787)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	wantURL := "http://127.0.0.1:8787"
	if got != wantURL || probedURL != wantURL {
		t.Fatalf("install/probe = %q/%q, want %q", got, probedURL, wantURL)
	}
	if !reflect.DeepEqual(terminated, []int{6001}) {
		t.Fatalf("terminated = %v, want [6001]", terminated)
	}
	p := testPaths(t, m)
	plist := readFileString(t, p.launchAgent)
	if !strings.Contains(plist, "<string>8787</string>") {
		t.Fatalf("plist did not use canonical port:\n%s", plist)
	}
	assertProxyURLFile(t, p, wantURL)
}

func TestInstallFailsWhenCanonicalPortHeldByForeignProcess(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	m.portAvailable = func(port int) bool { return false }
	m.probePID = func(string, time.Duration) (int, error) { return 0, errors.New("not kfuse") }
	m.portOwner = func(port int) (int, string, error) { return 5412, "nginx.exe", nil }
	started := false
	m.startBackground = func(string, []string, string) (int, error) {
		started = true
		return 999, nil
	}
	got, err := m.install("/opt/kfuse", 8787)
	if err == nil {
		t.Fatalf("install succeeded with URL %q; want foreign-process error", got)
	}
	for _, want := range []string{"5412", "nginx.exe"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("install error = %v, want %q", err, want)
		}
	}
	if started {
		t.Fatal("install started a daemon while a foreign process held the canonical port")
	}
	p := testPaths(t, m)
	assertMissing(t, p.proxyURL)
	assertMissing(t, p.launchAgent)
	if len(cmds.snapshot()) != 0 {
		t.Fatalf("install ran commands for foreign port conflict: %#v", cmds.snapshot())
	}
}

func TestInstallHealthCheckFailureDoesNotWriteProxyURL(t *testing.T) {
	m, _, _ := newTestDaemon(t, "darwin")
	m.installTimeout = 20 * time.Millisecond
	m.pollInterval = time.Millisecond
	readyErr := errors.New("not ready")
	attempts := 0
	m.probe = func(string, time.Duration) error {
		attempts++
		return readyErr
	}
	got, err := m.install("/opt/kfuse", 8787)
	if err == nil {
		t.Fatal("expected install error when health never succeeds")
	}
	if got != "" {
		t.Fatalf("install returned URL %q on error", got)
	}
	if !errors.Is(err, readyErr) {
		t.Fatalf("install error = %v, want wrapped readiness error", err)
	}
	if attempts < 2 {
		t.Fatalf("probe attempts = %d, want retries", attempts)
	}
	p := testPaths(t, m)
	assertMissing(t, p.proxyURL)
	if !fileExists(p.launchAgent) {
		t.Fatal("plist should have been written before health check")
	}
}

func TestInstallLaunchctlLoadFailure(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	loadErr := errors.New("launchctl load failed")
	cmds.handler = func(name string, args []string) ([]byte, error) {
		if name == "launchctl" && len(args) > 0 && args[0] == "load" {
			return nil, loadErr
		}
		return nil, nil
	}
	probed := false
	m.probe = func(string, time.Duration) error {
		probed = true
		return nil
	}
	if _, err := m.install("/opt/kfuse", 8787); !errors.Is(err, loadErr) {
		t.Fatalf("install error = %v, want wrapped load error", err)
	}
	if probed {
		t.Fatal("health probe ran after launchctl load failure")
	}
	p := testPaths(t, m)
	assertMissing(t, p.proxyURL)
}

func TestInstallLinuxSystemd(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "linux")
	started := 0
	m.startBackground = func(string, []string, string) (int, error) {
		started++
		return 123, nil
	}
	var probedURL string
	m.probe = func(proxyURL string, timeout time.Duration) error {
		probedURL = proxyURL
		return nil
	}
	got, err := m.install("/usr/local/bin/kfuse", 8787)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	wantURL := "http://127.0.0.1:8787"
	if got != wantURL || probedURL != wantURL {
		t.Fatalf("install/probe = %q/%q, want %q", got, probedURL, wantURL)
	}
	p := testPaths(t, m)
	unit := readFileString(t, p.systemdUnit)
	for _, want := range []string{
		"[Unit]",
		"ExecStart=/usr/local/bin/kfuse serve --port 8787",
		"Restart=always",
		"[Install]",
		"WantedBy=default.target",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("systemd unit missing %q:\n%s", want, unit)
		}
	}
	assertProxyURLFile(t, p, wantURL)
	assertMissing(t, p.pidFile)
	if started != 0 {
		t.Fatalf("systemd path started %d detached processes, want 0", started)
	}
	assertCalls(t, cmds.snapshot(),
		commandCall{name: "systemctl", args: []string{"--user", "daemon-reload"}},
		commandCall{name: "systemctl", args: []string{"--user", "enable", "kfuse.service"}},
		commandCall{name: "systemctl", args: []string{"--user", "restart", "kfuse.service"}},
	)
}

func TestInstallLinuxFallsBackToPIDFile(t *testing.T) {
	stages := []string{"daemon-reload", "enable", "restart"}
	for _, failStage := range stages {
		t.Run(failStage, func(t *testing.T) {
			m, _, cmds := newTestDaemon(t, "linux")
			cmds.handler = func(name string, args []string) ([]byte, error) {
				if name == "systemctl" && len(args) >= 2 && args[0] == "--user" && args[1] == failStage {
					return nil, errors.New("user bus unavailable")
				}
				return nil, nil
			}
			var starts []startCall
			m.startBackground = func(binaryPath string, args []string, logPath string) (int, error) {
				starts = append(starts, startCall{
					binaryPath: binaryPath,
					args:       append([]string(nil), args...),
					logPath:    logPath,
				})
				return 5555, nil
			}
			m.probe = func(string, time.Duration) error { return nil }
			got, err := m.install("/usr/local/bin/kfuse", 8787)
			if err != nil {
				t.Fatalf("install: %v", err)
			}
			wantURL := "http://127.0.0.1:8787"
			if got != wantURL {
				t.Fatalf("install returned %q, want %q", got, wantURL)
			}
			p := testPaths(t, m)
			if len(starts) != 1 {
				t.Fatalf("start calls = %d, want 1", len(starts))
			}
			if starts[0].binaryPath != "/usr/local/bin/kfuse" ||
				!reflect.DeepEqual(starts[0].args, []string{"serve", "--port", "8787"}) ||
				starts[0].logPath != p.logFile {
				t.Fatalf("unexpected start call: %#v", starts[0])
			}
			if gotPID := readFileString(t, p.pidFile); gotPID != "5555" {
				t.Fatalf("daemon.pid = %q, want 5555", gotPID)
			}
			assertProxyURLFile(t, p, wantURL)
			if !fileExists(p.systemdUnit) {
				t.Fatal("systemd unit file should remain after fallback")
			}
			failArgs := map[string][]string{
				"daemon-reload": {"--user", "daemon-reload"},
				"enable":        {"--user", "enable", "kfuse.service"},
				"restart":       {"--user", "restart", "kfuse.service"},
			}
			if countCommand(cmds.snapshot(), "systemctl", failArgs[failStage]...) != 1 {
				t.Fatalf("failing systemctl stage %q was not attempted once: %#v", failStage, cmds.snapshot())
			}
		})
	}
}

func TestInstallLinuxFallbackStartFailure(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "linux")
	cmds.handler = func(string, []string) ([]byte, error) {
		return nil, errors.New("no systemd user bus")
	}
	startErr := errors.New("spawn failed")
	m.startBackground = func(string, []string, string) (int, error) {
		return 0, startErr
	}
	if _, err := m.install("/usr/local/bin/kfuse", 8787); !errors.Is(err, startErr) {
		t.Fatalf("install error = %v, want wrapped start error", err)
	}
	p := testPaths(t, m)
	assertMissing(t, p.pidFile)
	assertMissing(t, p.proxyURL)
}

func TestInstallWindowsRunEntryAndProcess(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "windows")
	var starts []startCall
	m.startBackground = func(binaryPath string, args []string, logPath string) (int, error) {
		starts = append(starts, startCall{
			binaryPath: binaryPath,
			args:       append([]string(nil), args...),
			logPath:    logPath,
		})
		return 777, nil
	}
	m.probe = func(string, time.Duration) error { return nil }
	binary := `C:\Program Files\kfuse\kfuse.exe`
	got, err := m.install(binary, 8787)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	wantURL := "http://127.0.0.1:8787"
	if got != wantURL {
		t.Fatalf("install returned %q, want %q", got, wantURL)
	}
	p := testPaths(t, m)
	assertProxyURLFile(t, p, wantURL)
	if gotPID := readFileString(t, p.pidFile); gotPID != "777" {
		t.Fatalf("daemon.pid = %q, want 777", gotPID)
	}
	if gotScript, wantScript := readFileString(t, p.vbsFile), windowsVBSContent(binary, 8787); gotScript != wantScript {
		t.Fatalf("kfuse-serve.vbs = %q, want %q", gotScript, wantScript)
	}
	if len(starts) != 1 {
		t.Fatalf("start calls = %d, want 1", len(starts))
	}
	if starts[0].binaryPath != binary ||
		!reflect.DeepEqual(starts[0].args, []string{"serve", "--port", "8787"}) ||
		starts[0].logPath != p.logFile {
		t.Fatalf("unexpected start call: %#v", starts[0])
	}
	startupCommand := windowsStartupCommand(p.vbsFile)
	if strings.Contains(startupCommand, "serve --port") || strings.Contains(startupCommand, binary) {
		t.Fatalf("Run value contains raw serve command: %q", startupCommand)
	}
	assertCalls(t, cmds.snapshot(), commandCall{
		name: "reg",
		args: []string{
			"add", windowsRunKey, "/v", "kfuse", "/t", "REG_SZ",
			"/d", startupCommand, "/f",
		},
	})
}

func TestInstallWindowsFailures(t *testing.T) {
	t.Run("registry failure prevents spawn", func(t *testing.T) {
		m, _, cmds := newTestDaemon(t, "windows")
		regErr := errors.New("registry denied")
		cmds.handler = func(name string, args []string) ([]byte, error) {
			if name == "reg" && len(args) > 0 && args[0] == "add" {
				return nil, regErr
			}
			return nil, nil
		}
		started := false
		m.startBackground = func(string, []string, string) (int, error) {
			started = true
			return 777, nil
		}
		if _, err := m.install(`C:\kfuse.exe`, 8787); !errors.Is(err, regErr) {
			t.Fatalf("install error = %v, want wrapped registry error", err)
		}
		if started {
			t.Fatal("detached process started after registry failure")
		}
		p := testPaths(t, m)
		assertMissing(t, p.proxyURL)
		assertMissing(t, p.pidFile)
		assertMissing(t, p.vbsFile)
	})

	t.Run("spawn failure removes startup entry", func(t *testing.T) {
		m, _, cmds := newTestDaemon(t, "windows")
		registered := false
		cmds.handler = func(name string, args []string) ([]byte, error) {
			if name != "reg" || len(args) == 0 {
				return nil, nil
			}
			switch args[0] {
			case "add":
				registered = true
				return nil, nil
			case "query":
				if registered {
					return []byte("kfuse"), nil
				}
				return nil, errors.New("value not found")
			case "delete":
				registered = false
				return nil, nil
			}
			return nil, nil
		}
		spawnErr := errors.New("spawn failed")
		m.startBackground = func(string, []string, string) (int, error) {
			return 0, spawnErr
		}
		if _, err := m.install(`C:\kfuse.exe`, 8787); !errors.Is(err, spawnErr) {
			t.Fatalf("install error = %v, want wrapped spawn error", err)
		}
		if registered {
			t.Fatal("startup entry remained registered after spawn failure")
		}
		if countCommand(cmds.snapshot(), "reg", "delete", windowsRunKey, "/v", "kfuse", "/f") != 1 {
			t.Fatalf("startup entry cleanup not invoked: %#v", cmds.snapshot())
		}
		p := testPaths(t, m)
		assertMissing(t, p.proxyURL)
		assertMissing(t, p.pidFile)
		assertMissing(t, p.vbsFile)
	})
}

func TestUninstallDarwinRemovesServiceFiles(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	if _, err := m.install("/opt/kfuse", 8787); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := testPaths(t, m)
	writeTestFile(t, p.pidFile, "4242", 0o600)
	cmds.reset()
	if err := m.uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	assertMissing(t, p.launchAgent)
	assertMissing(t, p.proxyURL)
	assertMissing(t, p.pidFile)
	assertCalls(t, cmds.snapshot(), commandCall{
		name: "launchctl",
		args: []string{"unload", "-w", p.launchAgent},
	})
	cmds.reset()
	if err := m.uninstall(); err != nil {
		t.Fatalf("second uninstall: %v", err)
	}
	if len(cmds.snapshot()) != 0 {
		t.Fatalf("second uninstall ran commands: %#v", cmds.snapshot())
	}
}

func TestUninstallLinuxStopsServiceAndPIDFallback(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "linux")
	if _, err := m.install("/usr/bin/kfuse", 8787); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := testPaths(t, m)
	writeTestFile(t, p.pidFile, "4242", 0o600)
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		return nil
	}
	cmds.reset()
	if err := m.uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	assertMissing(t, p.systemdUnit)
	assertMissing(t, p.proxyURL)
	assertMissing(t, p.pidFile)
	if !reflect.DeepEqual(terminated, []int{4242}) {
		t.Fatalf("terminated = %v, want [4242]", terminated)
	}
	assertCalls(t, cmds.snapshot(),
		commandCall{name: "systemctl", args: []string{"--user", "disable", "--now", "kfuse.service"}},
		commandCall{name: "systemctl", args: []string{"--user", "daemon-reload"}},
	)
	cmds.reset()
	terminated = nil
	if err := m.uninstall(); err != nil {
		t.Fatalf("second uninstall: %v", err)
	}
	if len(cmds.snapshot()) != 0 || len(terminated) != 0 {
		t.Fatalf("second uninstall performed work: calls=%#v terminated=%v", cmds.snapshot(), terminated)
	}
}

func TestUninstallLinuxIgnoresUnavailableSystemd(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "linux")
	p := testPaths(t, m)
	writeTestFile(t, p.systemdUnit, renderSystemdUnit("/usr/bin/kfuse", 8787), 0o644)
	writeTestFile(t, p.pidFile, "99", 0o600)
	if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	cmds.handler = func(string, []string) ([]byte, error) {
		return nil, errors.New("user bus unavailable")
	}
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		return nil
	}
	if err := m.uninstall(); err != nil {
		t.Fatalf("uninstall with unavailable systemd: %v", err)
	}
	assertMissing(t, p.systemdUnit)
	assertMissing(t, p.proxyURL)
	assertMissing(t, p.pidFile)
	if !reflect.DeepEqual(terminated, []int{99}) {
		t.Fatalf("terminated = %v, want [99]", terminated)
	}
}

func TestUninstallWindowsRemovesStartupAndProcess(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "windows")
	registered := false
	cmds.handler = func(name string, args []string) ([]byte, error) {
		if name != "reg" || len(args) == 0 {
			return nil, nil
		}
		switch args[0] {
		case "add":
			registered = true
			return nil, nil
		case "query":
			if registered {
				return []byte("kfuse"), nil
			}
			return nil, errors.New("value not found")
		case "delete":
			if !registered {
				return nil, errors.New("value not found")
			}
			registered = false
			return nil, nil
		}
		return nil, nil
	}
	m.startBackground = func(string, []string, string) (int, error) { return 777, nil }
	if _, err := m.install(`C:\kfuse.exe`, 8787); err != nil {
		t.Fatalf("install: %v", err)
	}
	p := testPaths(t, m)
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		return nil
	}
	cmds.reset()
	if err := m.uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if registered {
		t.Fatal("startup entry still registered")
	}
	if !reflect.DeepEqual(terminated, []int{777}) {
		t.Fatalf("terminated = %v, want [777]", terminated)
	}
	assertMissing(t, p.proxyURL)
	assertMissing(t, p.pidFile)
	assertMissing(t, p.vbsFile)
	assertCalls(t, cmds.snapshot(),
		commandCall{name: "reg", args: []string{"query", windowsRunKey, "/v", "kfuse"}},
		commandCall{name: "reg", args: []string{"delete", windowsRunKey, "/v", "kfuse", "/f"}},
	)
	cmds.reset()
	terminated = nil
	if err := m.uninstall(); err != nil {
		t.Fatalf("second uninstall: %v", err)
	}
	if len(terminated) != 0 {
		t.Fatalf("second uninstall terminated %v, want none", terminated)
	}
	assertCalls(t, cmds.snapshot(), commandCall{
		name: "reg",
		args: []string{"query", windowsRunKey, "/v", "kfuse"},
	})
}

func TestUninstallWindowsReportsDeleteFailure(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "windows")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	writeTestFile(t, p.pidFile, "777", 0o600)
	deleteErr := errors.New("registry delete denied")
	cmds.handler = func(name string, args []string) ([]byte, error) {
		if name == "reg" && len(args) > 0 {
			switch args[0] {
			case "query":
				return []byte("kfuse"), nil
			case "delete":
				return nil, deleteErr
			}
		}
		return nil, nil
	}
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		return nil
	}
	err := m.uninstall()
	if !errors.Is(err, deleteErr) {
		t.Fatalf("uninstall error = %v, want wrapped delete error", err)
	}
	assertMissing(t, p.proxyURL)
	assertMissing(t, p.pidFile)
	if !reflect.DeepEqual(terminated, []int{777}) {
		t.Fatalf("terminated = %v, want [777]", terminated)
	}
}

func TestEnsureRunningHealthyReturnsRecordedURL(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	var probes []time.Duration
	m.probe = func(proxyURL string, timeout time.Duration) error {
		probes = append(probes, timeout)
		return nil
	}
	got, err := m.ensureRunning("/opt/kfuse")
	if err != nil {
		t.Fatalf("ensureRunning: %v", err)
	}
	if got != "http://127.0.0.1:8787" {
		t.Fatalf("ensureRunning = %q, want recorded URL", got)
	}
	if !reflect.DeepEqual(probes, []time.Duration{m.ensureTimeout}) {
		t.Fatalf("probe timeouts = %v, want [%s]", probes, m.ensureTimeout)
	}
	if len(cmds.snapshot()) != 0 {
		t.Fatalf("healthy ensureRunning ran commands: %#v", cmds.snapshot())
	}
}

func TestEnsureRunningRestartsOnceWhenUnhealthy(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	notReady := errors.New("stale proxy")
	probes := 0
	var probesSeen []struct {
		url     string
		timeout time.Duration
	}
	m.probe = func(proxyURL string, timeout time.Duration) error {
		probes++
		probesSeen = append(probesSeen, struct {
			url     string
			timeout time.Duration
		}{proxyURL, timeout})
		if probes == 1 {
			return notReady
		}
		return nil
	}
	got, err := m.ensureRunning("/opt/kfuse")
	if err != nil {
		t.Fatalf("ensureRunning: %v", err)
	}
	wantURL := "http://127.0.0.1:8787"
	if got != wantURL {
		t.Fatalf("ensureRunning = %q, want %q", got, wantURL)
	}
	if len(probesSeen) != 3 {
		t.Fatalf("probe count = %d, want 3: %#v", len(probesSeen), probesSeen)
	}
	if probesSeen[0].url != wantURL || probesSeen[0].timeout != m.ensureTimeout {
		t.Fatalf("initial probe = %#v, want %s with %s", probesSeen[0], wantURL, m.ensureTimeout)
	}
	if probesSeen[1].url != wantURL || probesSeen[1].timeout <= 0 || probesSeen[1].timeout > m.installTimeout {
		t.Fatalf("restart health probe = %#v, want %s within install timeout", probesSeen[1], wantURL)
	}
	if probesSeen[2].url != wantURL || probesSeen[2].timeout != m.ensureTimeout {
		t.Fatalf("verification probe = %#v, want %s with %s", probesSeen[2], wantURL, m.ensureTimeout)
	}
	if gotLoads := countCommand(cmds.snapshot(), "launchctl", "load", "-w", p.launchAgent); gotLoads != 1 {
		t.Fatalf("launchctl load calls = %d, want 1", gotLoads)
	}
	assertProxyURLFile(t, p, wantURL)
}

func TestEnsureRunningReusesHealthyCanonicalAndHealsMetadata(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "http://127.0.0.1:54773"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	writeTestFile(t, p.pidFile, "111", 0o600)
	m.probePID = func(proxyURL string, timeout time.Duration) (int, error) {
		if proxyURL != "http://127.0.0.1:8787" {
			return 0, errors.New("unexpected probe")
		}
		return 5412, nil
	}
	got, err := m.ensureRunning("/opt/kfuse")
	if err != nil {
		t.Fatalf("ensureRunning: %v", err)
	}
	wantURL := "http://127.0.0.1:8787"
	if got != wantURL {
		t.Fatalf("ensureRunning = %q, want %q", got, wantURL)
	}
	assertProxyURLFile(t, p, wantURL)
	if pid := readFileString(t, p.pidFile); pid != "5412" {
		t.Fatalf("healed daemon.pid = %q, want 5412", pid)
	}
	if len(cmds.snapshot()) != 0 {
		t.Fatalf("healthy ensureRunning ran commands: %#v", cmds.snapshot())
	}
}

func TestEnsureRunningFailsOnForeignCanonicalPort(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	m.portAvailable = func(int) bool { return false }
	m.probe = func(string, time.Duration) error { return errors.New("connection refused") }
	m.portOwner = func(int) (int, string, error) { return 5412, "nginx.exe", nil }
	got, err := m.ensureRunning("/opt/kfuse")
	if err == nil {
		t.Fatalf("ensureRunning = %q, want foreign-process error", got)
	}
	for _, want := range []string{"5412", "nginx.exe"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("ensureRunning error = %v, want %q", err, want)
		}
	}
	if len(cmds.snapshot()) != 0 {
		t.Fatalf("ensureRunning ran launchctl with foreign port conflict: %#v", cmds.snapshot())
	}
}

func TestEnsureRunningFailsClosedAfterFailedRestart(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "linux")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	m.installTimeout = 20 * time.Millisecond
	m.pollInterval = time.Millisecond
	stillDown := errors.New("still down")
	probes := 0
	m.probe = func(proxyURL string, timeout time.Duration) error {
		probes++
		if probes == 1 && timeout != m.ensureTimeout {
			t.Errorf("initial ensure probe timeout = %s, want %s", timeout, m.ensureTimeout)
		}
		return stillDown
	}
	got, err := m.ensureRunning("/opt/kfuse")
	if err == nil {
		t.Fatal("ensureRunning succeeded while daemon stayed unreachable")
	}
	if got != "" {
		t.Fatalf("ensureRunning returned URL %q on error", got)
	}
	if !errors.Is(err, stillDown) {
		t.Fatalf("ensureRunning error = %v, want wrapped probe error", err)
	}
	if probes < 3 {
		t.Fatalf("probes = %d, want restart verification attempts", probes)
	}
	if countCommand(cmds.snapshot(), "systemctl", "--user", "restart", "kfuse.service") != 1 {
		t.Fatalf("expected exactly one restart attempt: %#v", cmds.snapshot())
	}
}

func TestEnsureRunningStartsWhenProxyURLMissing(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "darwin")
	probes := 0
	m.probe = func(string, time.Duration) error {
		probes++
		if probes == 1 {
			return errors.New("daemon not running")
		}
		return nil
	}
	got, err := m.ensureRunning("/opt/kfuse")
	if err != nil {
		t.Fatalf("ensureRunning: %v", err)
	}
	wantURL := "http://127.0.0.1:8787"
	if got != wantURL {
		t.Fatalf("ensureRunning = %q, want %q", got, wantURL)
	}
	p := testPaths(t, m)
	assertProxyURLFile(t, p, wantURL)
	if countCommand(cmds.snapshot(), "launchctl", "load", "-w", p.launchAgent) != 1 {
		t.Fatalf("launchctl load not called once: %#v", cmds.snapshot())
	}
}

func TestEnsureRunningRepairsInvalidProxyURL(t *testing.T) {
	m, _, _ := newTestDaemon(t, "darwin")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "not-a-url"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	m.probe = func(string, time.Duration) error { return nil }
	got, err := m.ensureRunning("/opt/kfuse")
	if err != nil {
		t.Fatalf("ensureRunning: %v", err)
	}
	wantURL := "http://127.0.0.1:8787"
	if got != wantURL {
		t.Fatalf("ensureRunning = %q, want %q", got, wantURL)
	}
	assertProxyURLFile(t, p, wantURL)
}

func TestEnsureRunningMissingProxyURLRequiresBinary(t *testing.T) {
	m, _, _ := newTestDaemon(t, "darwin")
	if _, err := m.ensureRunning(""); err == nil {
		t.Fatal("ensureRunning with missing proxy.url and empty binaryPath succeeded")
	}
}

func TestStatusLinuxHealthy(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "linux")
	p := testPaths(t, m)
	writeTestFile(t, p.systemdUnit, renderSystemdUnit("/usr/bin/kfuse", 8787), 0o644)
	writeTestFile(t, p.pidFile, "5555", 0o600)
	if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	cmds.handler = func(name string, args []string) ([]byte, error) {
		if name == "systemctl" && reflect.DeepEqual(args, []string{"--user", "is-active", "kfuse.service"}) {
			return []byte("active\n"), nil
		}
		return nil, fmt.Errorf("unexpected command %s %v", name, args)
	}
	var probeTimeouts []time.Duration
	m.probe = func(proxyURL string, timeout time.Duration) error {
		probeTimeouts = append(probeTimeouts, timeout)
		return nil
	}
	running, proxyURL, detail := m.status()
	if !running {
		t.Fatalf("status running = false, detail %q", detail)
	}
	if proxyURL != "http://127.0.0.1:8787" {
		t.Fatalf("status proxyURL = %q", proxyURL)
	}
	for _, want := range []string{"service=active", "pid=5555", "health=ok"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail %q missing %q", detail, want)
		}
	}
	if !reflect.DeepEqual(probeTimeouts, []time.Duration{m.ensureTimeout}) {
		t.Fatalf("probe timeouts = %v, want [%s]", probeTimeouts, m.ensureTimeout)
	}
	assertCalls(t, cmds.snapshot(), commandCall{
		name: "systemctl",
		args: []string{"--user", "is-active", "kfuse.service"},
	})
}

func TestStatusUnhealthyAndMissing(t *testing.T) {
	t.Run("unhealthy recorded URL", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "linux")
		p := testPaths(t, m)
		if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
			t.Fatalf("writeProxyURL: %v", err)
		}
		m.probe = func(string, time.Duration) error { return errors.New("connection refused") }
		running, proxyURL, detail := m.status()
		if running {
			t.Fatal("status running = true for unreachable proxy")
		}
		if proxyURL != "http://127.0.0.1:8787" {
			t.Fatalf("status proxyURL = %q", proxyURL)
		}
		for _, want := range []string{"service=not-installed", "health=unreachable", "connection refused"} {
			if !strings.Contains(detail, want) {
				t.Fatalf("detail %q missing %q", detail, want)
			}
		}
	})

	t.Run("missing proxy URL", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "darwin")
		m.probe = func(string, time.Duration) error { return errors.New("connection refused") }
		running, proxyURL, detail := m.status()
		if running || proxyURL != "http://127.0.0.1:8787" {
			t.Fatalf("status = (%t, %q), want (false, canonical URL)", running, proxyURL)
		}
		for _, want := range []string{"service=not-installed", "health=missing-proxy-url"} {
			if !strings.Contains(detail, want) {
				t.Fatalf("detail %q missing %q", detail, want)
			}
		}
	})

	t.Run("missing proxy URL heals when canonical daemon is healthy", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "darwin")
		m.probePID = func(string, time.Duration) (int, error) { return 5412, nil }
		running, proxyURL, detail := m.status()
		if !running || proxyURL != "http://127.0.0.1:8787" {
			t.Fatalf("status = (%t, %q), want (true, canonical URL)", running, proxyURL)
		}
		for _, want := range []string{"pid=5412", "health=ok"} {
			if !strings.Contains(detail, want) {
				t.Fatalf("detail %q missing %q", detail, want)
			}
		}
		p := testPaths(t, m)
		assertProxyURLFile(t, p, "http://127.0.0.1:8787")
		if pid := readFileString(t, p.pidFile); pid != "5412" {
			t.Fatalf("healed daemon.pid = %q, want 5412", pid)
		}
	})

	t.Run("invalid proxy URL", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "darwin")
		p := testPaths(t, m)
		if err := writeProxyURL(p, "ftp://example.com:21"); err != nil {
			t.Fatalf("writeProxyURL: %v", err)
		}
		m.probe = func(string, time.Duration) error { return errors.New("connection refused") }
		running, proxyURL, detail := m.status()
		if running || proxyURL != "http://127.0.0.1:8787" {
			t.Fatalf("status = (%t, %q), want (false, canonical URL)", running, proxyURL)
		}
		if !strings.Contains(detail, "health=invalid-proxy-url") {
			t.Fatalf("detail %q missing invalid proxy URL marker", detail)
		}
	})
}

func TestStatusServiceStates(t *testing.T) {
	t.Run("darwin loaded and not loaded", func(t *testing.T) {
		m, _, cmds := newTestDaemon(t, "darwin")
		p := testPaths(t, m)
		writeTestFile(t, p.launchAgent, "plist", 0o644)
		m.probe = func(string, time.Duration) error { return nil }
		cmds.handler = func(string, []string) ([]byte, error) {
			return nil, errors.New("not loaded")
		}
		_, _, detail := m.status()
		if !strings.Contains(detail, "service=installed-not-loaded") {
			t.Fatalf("detail = %q, want installed-not-loaded", detail)
		}
		cmds.handler = func(string, []string) ([]byte, error) {
			return []byte("loaded"), nil
		}
		_, _, detail = m.status()
		if !strings.Contains(detail, "service=loaded") {
			t.Fatalf("detail = %q, want loaded", detail)
		}
	})

	t.Run("windows installed and stale pid", func(t *testing.T) {
		m, _, cmds := newTestDaemon(t, "windows")
		p := testPaths(t, m)
		if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
			t.Fatalf("writeProxyURL: %v", err)
		}
		writeTestFile(t, p.pidFile, "777", 0o600)
		registered := true
		cmds.handler = func(name string, args []string) ([]byte, error) {
			if name == "reg" && len(args) > 0 && args[0] == "query" {
				if registered {
					return []byte("kfuse"), nil
				}
				return nil, errors.New("not found")
			}
			return nil, fmt.Errorf("unexpected command %s %v", name, args)
		}
		m.probe = func(string, time.Duration) error { return nil }
		running, _, detail := m.status()
		if !running {
			t.Fatalf("status running = false, detail %q", detail)
		}
		for _, want := range []string{"service=installed", "pid=777", "health=ok"} {
			if !strings.Contains(detail, want) {
				t.Fatalf("detail %q missing %q", detail, want)
			}
		}
		registered = false
		m.processAlive = func(int) bool { return false }
		_, _, detail = m.status()
		for _, want := range []string{"service=not-installed", "health=ok"} {
			if !strings.Contains(detail, want) {
				t.Fatalf("detail %q missing %q", detail, want)
			}
		}
		if strings.Contains(detail, "pid=stale") {
			t.Fatalf("healthy daemon reported stale pid: %q", detail)
		}
		assertMissing(t, p.pidFile)
	})

	t.Run("windows heals stale pid from health", func(t *testing.T) {
		m, _, cmds := newTestDaemon(t, "windows")
		p := testPaths(t, m)
		if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
			t.Fatalf("writeProxyURL: %v", err)
		}
		writeTestFile(t, p.pidFile, "111", 0o600)
		cmds.handler = func(name string, args []string) ([]byte, error) {
			if name == "reg" && len(args) > 0 && args[0] == "query" {
				return []byte("kfuse"), nil
			}
			return nil, fmt.Errorf("unexpected command %s %v", name, args)
		}
		m.processAlive = func(int) bool { return false }
		m.probePID = func(string, time.Duration) (int, error) { return 2222, nil }
		running, _, detail := m.status()
		if !running {
			t.Fatalf("status running = false, detail %q", detail)
		}
		for _, want := range []string{"service=installed", "pid=2222", "health=ok"} {
			if !strings.Contains(detail, want) {
				t.Fatalf("detail %q missing %q", detail, want)
			}
		}
		if strings.Contains(detail, "pid=stale") {
			t.Fatalf("healthy daemon reported stale pid: %q", detail)
		}
		if got := readFileString(t, p.pidFile); got != "2222" {
			t.Fatalf("healed daemon.pid = %q, want 2222", got)
		}
	})

	t.Run("windows heals missing pid from health", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "windows")
		p := testPaths(t, m)
		if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
			t.Fatalf("writeProxyURL: %v", err)
		}
		m.probePID = func(string, time.Duration) (int, error) { return 3333, nil }
		running, _, detail := m.status()
		if !running {
			t.Fatalf("status running = false, detail %q", detail)
		}
		if !strings.Contains(detail, "pid=3333") {
			t.Fatalf("detail %q missing healed pid", detail)
		}
		if got := readFileString(t, p.pidFile); got != "3333" {
			t.Fatalf("healed daemon.pid = %q, want 3333", got)
		}
	})

	t.Run("windows unhealthy treats pid as stale", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "windows")
		p := testPaths(t, m)
		if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
			t.Fatalf("writeProxyURL: %v", err)
		}
		writeTestFile(t, p.pidFile, "777", 0o600)
		m.probe = func(string, time.Duration) error { return errors.New("connection refused") }
		running, _, detail := m.status()
		if running {
			t.Fatalf("status running = true for unreachable health, detail %q", detail)
		}
		for _, want := range []string{"pid=stale", "health=unreachable"} {
			if !strings.Contains(detail, want) {
				t.Fatalf("detail %q missing %q", detail, want)
			}
		}
	})
}

func TestUninstallWindowsStopsDaemonFromHealthWhenPIDMissing(t *testing.T) {
	m, _, cmds := newTestDaemon(t, "windows")
	p := testPaths(t, m)
	if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
		t.Fatalf("writeProxyURL: %v", err)
	}
	if err := writeFileAtomic(p.vbsFile, []byte("script"), 0o600); err != nil {
		t.Fatalf("write vbs: %v", err)
	}
	var terminated []int
	m.terminatePID = func(pid int) error {
		terminated = append(terminated, pid)
		return nil
	}
	m.probePID = func(proxyURL string, timeout time.Duration) (int, error) {
		if proxyURL == "http://127.0.0.1:8787" {
			return 5151, nil
		}
		return 0, errors.New("unexpected URL")
	}
	cmds.handler = func(string, []string) ([]byte, error) {
		return nil, errors.New("value not found")
	}
	if err := m.uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !reflect.DeepEqual(terminated, []int{5151}) {
		t.Fatalf("terminated = %v, want [5151]", terminated)
	}
	assertMissing(t, p.pidFile)
	assertMissing(t, p.proxyURL)
	assertMissing(t, p.vbsFile)
}

func TestStopPIDFallback(t *testing.T) {
	t.Run("terminates and removes pid file", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "linux")
		p := testPaths(t, m)
		writeTestFile(t, p.pidFile, "4321", 0o600)
		var terminated []int
		m.terminatePID = func(pid int) error {
			terminated = append(terminated, pid)
			return nil
		}
		if err := m.stopPIDFallback(p); err != nil {
			t.Fatalf("stopPIDFallback: %v", err)
		}
		if !reflect.DeepEqual(terminated, []int{4321}) {
			t.Fatalf("terminated = %v, want [4321]", terminated)
		}
		assertMissing(t, p.pidFile)
	})

	t.Run("removes pid file even when termination fails", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "linux")
		p := testPaths(t, m)
		writeTestFile(t, p.pidFile, "4321", 0o600)
		termErr := errors.New("access denied")
		m.terminatePID = func(int) error { return termErr }
		err := m.stopPIDFallback(p)
		if !errors.Is(err, termErr) {
			t.Fatalf("stopPIDFallback error = %v, want wrapped termination error", err)
		}
		assertMissing(t, p.pidFile)
	})

	t.Run("invalid pid file removed without termination", func(t *testing.T) {
		m, _, _ := newTestDaemon(t, "linux")
		p := testPaths(t, m)
		writeTestFile(t, p.pidFile, "not-a-pid", 0o600)
		called := false
		m.terminatePID = func(int) error {
			called = true
			return nil
		}
		if err := m.stopPIDFallback(p); err != nil {
			t.Fatalf("stopPIDFallback: %v", err)
		}
		if called {
			t.Fatal("terminate called for invalid pid file")
		}
		assertMissing(t, p.pidFile)
	})
}

func TestStartBackgroundProcessRejectsInvalidPID(t *testing.T) {
	m, _, _ := newTestDaemon(t, "linux")
	p := testPaths(t, m)
	m.startBackground = func(string, []string, string) (int, error) { return 0, nil }
	if _, err := m.startBackgroundProcess("/usr/bin/kfuse", 8787, p); err == nil {
		t.Fatal("startBackgroundProcess accepted pid 0")
	}
	assertMissing(t, p.pidFile)
}

func TestUninstallRemovesOrphanRuntimeFiles(t *testing.T) {
	for _, goos := range []string{"darwin", "linux", "windows"} {
		t.Run(goos, func(t *testing.T) {
			m, _, _ := newTestDaemon(t, goos)
			p := testPaths(t, m)
			if err := writeProxyURL(p, "http://127.0.0.1:8787"); err != nil {
				t.Fatalf("writeProxyURL: %v", err)
			}
			writeTestFile(t, p.pidFile, "4242", 0o600)
			if err := m.uninstall(); err != nil {
				t.Fatalf("uninstall: %v", err)
			}
			assertMissing(t, p.proxyURL)
			assertMissing(t, p.pidFile)
		})
	}
}
