// Package daemon manages a user-level background kfuse proxy service.
package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultPort is the preferred loopback port for the background proxy.
	DefaultPort = 8787

	serviceLabel         = "dev.kfuse.daemon"
	systemdService       = "kfuse.service"
	windowsStartupValue  = "kfuse"
	windowsRunKey        = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	healthPath           = "/health"
	healthPIDHeader      = "X-Kfuse-PID"
	installHealthTimeout = 3 * time.Second
	ensureHealthTimeout  = 200 * time.Millisecond
	healthPollInterval   = 50 * time.Millisecond
	commandTimeout       = 10 * time.Second
	statusCommandTimeout = 2 * time.Second
)

type commandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

type backgroundStarter func(binaryPath string, args []string, logPath string) (int, error)

type manager struct {
	goos            string
	homeDir         func() (string, error)
	run             commandRunner
	startBackground backgroundStarter
	terminatePID    func(pid int) error
	processAlive    func(pid int) bool
	probe           func(proxyURL string, timeout time.Duration) error
	probePID        func(proxyURL string, timeout time.Duration) (int, error)
	portAvailable   func(port int) bool
	freePort        func() (int, error)
	installTimeout  time.Duration
	ensureTimeout   time.Duration
	pollInterval    time.Duration
	commandTimeout  time.Duration
}

type daemonPaths struct {
	home        string
	stateDir    string
	proxyURL    string
	pidFile     string
	logFile     string
	vbsFile     string
	launchAgent string
	systemdUnit string
}

func defaultManager() *manager {
	return &manager{
		goos:            runtime.GOOS,
		homeDir:         os.UserHomeDir,
		run:             execCommand,
		startBackground: startDetachedProcess,
		terminatePID:    terminateProcess,
		processAlive:    processAlive,
		probe:           probeHealth,
		probePID:        probeHealthPID,
		portAvailable:   isPortAvailable,
		freePort:        findFreePort,
		installTimeout:  installHealthTimeout,
		ensureTimeout:   ensureHealthTimeout,
		pollInterval:    healthPollInterval,
		commandTimeout:  commandTimeout,
	}
}

// Install registers and starts the user-level background proxy service.
// It returns the loopback proxy origin after /health responds with HTTP 200.
func Install(binaryPath string, port int) (proxyURL string, err error) {
	return defaultManager().install(binaryPath, port)
}

// Uninstall stops and removes the background proxy service and its runtime files.
func Uninstall() error {
	return defaultManager().uninstall()
}

// EnsureRunning returns a healthy proxy URL, restarting the daemon at most once
// from binaryPath when the recorded proxy URL is unreachable.
func EnsureRunning(binaryPath string) (proxyURL string, err error) {
	return defaultManager().ensureRunning(binaryPath)
}

// Status inspects the installed service and its /health endpoint without
// changing local state.
func Status() (running bool, proxyURL string, detail string) {
	return defaultManager().status()
}

func (m *manager) paths() (daemonPaths, error) {
	homeFunc := m.homeDir
	if homeFunc == nil {
		homeFunc = os.UserHomeDir
	}
	home, err := homeFunc()
	if err != nil {
		return daemonPaths{}, fmt.Errorf("resolve home directory: %w", err)
	}
	home = strings.TrimSpace(home)
	if home == "" {
		return daemonPaths{}, fmt.Errorf("resolve home directory: empty path")
	}
	home = filepath.Clean(home)
	stateDir := filepath.Join(home, ".kfuse")
	return daemonPaths{
		home:        home,
		stateDir:    stateDir,
		proxyURL:    filepath.Join(stateDir, "proxy.url"),
		pidFile:     filepath.Join(stateDir, "daemon.pid"),
		logFile:     filepath.Join(stateDir, "daemon.log"),
		vbsFile:     filepath.Join(stateDir, "kfuse-serve.vbs"),
		launchAgent: filepath.Join(home, "Library", "LaunchAgents", serviceLabel+".plist"),
		systemdUnit: filepath.Join(home, ".config", "systemd", "user", systemdService),
	}, nil
}

func (m *manager) install(binaryPath string, port int) (string, error) {
	if strings.TrimSpace(binaryPath) == "" {
		return "", fmt.Errorf("binary path is required")
	}
	if strings.ContainsAny(binaryPath, "\r\n\x00") {
		return "", fmt.Errorf("binary path contains unsupported control characters")
	}
	p, err := m.paths()
	if err != nil {
		return "", err
	}
	chosenPort, err := m.choosePort(port)
	if err != nil {
		return "", err
	}
	if err := ensureDir(p.stateDir, 0o700); err != nil {
		return "", fmt.Errorf("create state directory: %w", err)
	}
	proxyURL := proxyURLForPort(chosenPort)
	if err := m.installService(binaryPath, chosenPort, p); err != nil {
		return "", err
	}
	if err := m.waitForHealth(proxyURL, m.installTimeoutOrDefault()); err != nil {
		return "", fmt.Errorf("start kfuse daemon at %s: %w", proxyURL, err)
	}
	if err := writeProxyURL(p, proxyURL); err != nil {
		return "", err
	}
	return proxyURL, nil
}

func (m *manager) installService(binaryPath string, port int, p daemonPaths) error {
	switch m.goos {
	case "darwin":
		return m.installLaunchd(binaryPath, port, p)
	case "linux":
		return m.installLinux(binaryPath, port, p)
	case "windows":
		return m.installWindows(binaryPath, port, p)
	default:
		return fmt.Errorf("unsupported operating system %q", m.goos)
	}
}

func (m *manager) uninstall() error {
	p, err := m.paths()
	if err != nil {
		return err
	}
	var errs []error
	switch m.goos {
	case "darwin":
		errs = append(errs, m.uninstallLaunchd(p))
	case "linux":
		errs = append(errs, m.uninstallLinux(p))
	case "windows":
		errs = append(errs, m.uninstallWindows(p))
	default:
		errs = append(errs, fmt.Errorf("unsupported operating system %q", m.goos))
	}
	if err := removeIfExists(p.proxyURL); err != nil {
		errs = append(errs, fmt.Errorf("remove proxy URL file: %w", err))
	}
	if err := removeIfExists(p.pidFile); err != nil {
		errs = append(errs, fmt.Errorf("remove daemon PID file: %w", err))
	}
	return errors.Join(errs...)
}

func (m *manager) ensureRunning(binaryPath string) (string, error) {
	p, err := m.paths()
	if err != nil {
		return "", err
	}
	raw, readErr := readProxyURL(p)
	if readErr != nil && !os.IsNotExist(readErr) {
		return "", fmt.Errorf("read proxy URL: %w", readErr)
	}
	restartPort := 0
	if readErr == nil {
		if recordedURL, port, parseErr := parseProxyURL(raw); parseErr == nil {
			if err := m.doProbe(recordedURL, m.ensureTimeoutOrDefault()); err == nil {
				return recordedURL, nil
			}
			restartPort = port
		}
	}
	restartedURL, err := m.install(binaryPath, restartPort)
	if err != nil {
		return "", fmt.Errorf("restart kfuse daemon: %w", err)
	}
	if err := m.doProbe(restartedURL, m.ensureTimeoutOrDefault()); err != nil {
		return "", fmt.Errorf("kfuse daemon at %s did not become healthy after restart: %w", restartedURL, err)
	}
	return restartedURL, nil
}

func (m *manager) status() (bool, string, string) {
	p, err := m.paths()
	if err != nil {
		return false, "", fmt.Sprintf("service=unavailable; health=unavailable: %v", err)
	}
	serviceDetail := m.serviceStatus(p)
	raw, readErr := readProxyURL(p)
	var proxyURL string
	var healthDetail string
	healthy := false
	livePID := 0
	switch {
	case readErr != nil && os.IsNotExist(readErr):
		healthDetail = "health=missing-proxy-url"
	case readErr != nil:
		healthDetail = fmt.Sprintf("health=proxy-url-unreadable: %v", readErr)
	default:
		canonicalURL, _, parseErr := parseProxyURL(raw)
		if parseErr != nil {
			healthDetail = "health=invalid-proxy-url"
		} else {
			proxyURL = canonicalURL
			if pid, err := m.probeStatus(canonicalURL, m.ensureTimeoutOrDefault()); err != nil {
				healthDetail = fmt.Sprintf("health=unreachable: %v", err)
			} else {
				healthy = true
				livePID = pid
				healthDetail = "health=ok"
			}
		}
	}
	parts := make([]string, 0, 3)
	if serviceDetail != "" {
		parts = append(parts, serviceDetail)
	}
	if pidPart := m.reconcilePID(p, healthy, livePID); pidPart != "" {
		parts = append(parts, pidPart)
	}
	if healthDetail != "" {
		parts = append(parts, healthDetail)
	}
	return healthy, proxyURL, strings.Join(parts, "; ")
}

func (m *manager) probeStatus(proxyURL string, timeout time.Duration) (int, error) {
	if m.probePID != nil {
		return m.probePID(proxyURL, timeout)
	}
	if m.probe != nil {
		return 0, m.probe(proxyURL, timeout)
	}
	return probeHealthPID(proxyURL, timeout)
}

// reconcilePID returns the sanitized pid= status fragment. A healthy daemon
// heals a missing, stale, or mismatched daemon.pid with the live PID reported
// by /health. Unhealthy daemons treat any recorded PID as stale.
func (m *manager) reconcilePID(p daemonPaths, healthy bool, livePID int) string {
	pid, ok := readPIDFile(p.pidFile)
	if !healthy {
		if ok {
			return "pid=stale"
		}
		return ""
	}
	if livePID > 0 {
		if !ok || pid != livePID || !m.isAlive(pid) {
			_ = writeFileAtomic(p.pidFile, []byte(strconv.Itoa(livePID)), 0o600)
		}
		return fmt.Sprintf("pid=%d", livePID)
	}
	if ok {
		if m.isAlive(pid) {
			return fmt.Sprintf("pid=%d", pid)
		}
		_ = removeIfExists(p.pidFile)
	}
	return ""
}

func (m *manager) serviceStatus(p daemonPaths) string {
	switch m.goos {
	case "darwin":
		return m.launchdStatus(p)
	case "linux":
		return m.linuxStatus(p)
	case "windows":
		return m.windowsStatus(p)
	default:
		return "service=unsupported"
	}
}

func (m *manager) choosePort(port int) (int, error) {
	if port < 0 || port > 65535 {
		return 0, fmt.Errorf("port must be between 0 and 65535")
	}
	if port == 0 {
		port = DefaultPort
	}
	available := m.portAvailable
	if available == nil {
		available = isPortAvailable
	}
	if available(port) {
		return port, nil
	}
	freePort := m.freePort
	if freePort == nil {
		freePort = findFreePort
	}
	selected, err := freePort()
	if err != nil {
		return 0, fmt.Errorf("port %d is busy and no free loopback port is available: %w", port, err)
	}
	if selected < 1 || selected > 65535 {
		return 0, fmt.Errorf("selected invalid loopback port %d", selected)
	}
	return selected, nil
}

func (m *manager) installTimeoutOrDefault() time.Duration {
	if m.installTimeout > 0 {
		return m.installTimeout
	}
	return installHealthTimeout
}

func (m *manager) ensureTimeoutOrDefault() time.Duration {
	if m.ensureTimeout > 0 {
		return m.ensureTimeout
	}
	return ensureHealthTimeout
}

func (m *manager) commandTimeoutOrDefault() time.Duration {
	if m.commandTimeout > 0 {
		return m.commandTimeout
	}
	return commandTimeout
}

func (m *manager) pollIntervalOrDefault() time.Duration {
	if m.pollInterval > 0 {
		return m.pollInterval
	}
	return healthPollInterval
}

func (m *manager) doProbe(proxyURL string, timeout time.Duration) error {
	if m.probe != nil {
		return m.probe(proxyURL, timeout)
	}
	return probeHealth(proxyURL, timeout)
}

func (m *manager) waitForHealth(proxyURL string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = installHealthTimeout
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		if err := m.doProbe(proxyURL, remaining); err == nil {
			return nil
		} else {
			lastErr = err
		}
		remaining = time.Until(deadline)
		if remaining <= 0 {
			break
		}
		interval := m.pollIntervalOrDefault()
		if interval > remaining {
			interval = remaining
		}
		time.Sleep(interval)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("health check timed out")
	}
	return fmt.Errorf("health check failed within %s: %w", timeout, lastErr)
}

func (m *manager) runTimed(timeout time.Duration, name string, args ...string) ([]byte, error) {
	if timeout <= 0 {
		timeout = m.commandTimeoutOrDefault()
	}
	runner := m.run
	if runner == nil {
		runner = execCommand
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return runner(ctx, name, args...)
}

func execCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = strings.TrimSpace(stdout.String())
		}
		if message != "" {
			return stdout.Bytes(), fmt.Errorf("%s: %w: %s", name, err, message)
		}
		return stdout.Bytes(), fmt.Errorf("%s: %w", name, err)
	}
	return stdout.Bytes(), nil
}

func (m *manager) startBackgroundProcess(binaryPath string, port int, p daemonPaths) (int, error) {
	if err := ensureDir(p.stateDir, 0o700); err != nil {
		return 0, fmt.Errorf("create state directory: %w", err)
	}
	starter := m.startBackground
	if starter == nil {
		starter = startDetachedProcess
	}
	args := []string{"serve", "--port", strconv.Itoa(port)}
	pid, err := starter(binaryPath, args, p.logFile)
	if err != nil {
		return 0, fmt.Errorf("start detached daemon: %w", err)
	}
	if pid <= 0 {
		return 0, fmt.Errorf("start detached daemon: invalid pid %d", pid)
	}
	if err := writeFileAtomic(p.pidFile, []byte(strconv.Itoa(pid)), 0o600); err != nil {
		_ = m.terminate(pid)
		return 0, fmt.Errorf("write daemon PID file: %w", err)
	}
	return pid, nil
}

func (m *manager) stopPIDFallback(p daemonPaths) error {
	var errs []error
	seen := make(map[int]bool)
	stop := func(pid int) {
		if pid <= 0 || seen[pid] {
			return
		}
		seen[pid] = true
		if err := m.terminate(pid); err != nil {
			errs = append(errs, fmt.Errorf("terminate daemon pid %d: %w", pid, err))
		}
	}
	if pid, ok := readPIDFile(p.pidFile); ok {
		stop(pid)
	}
	for _, candidate := range daemonHealthURLs(p) {
		if livePID, err := m.probeStatus(candidate, m.ensureTimeoutOrDefault()); err == nil {
			stop(livePID)
		}
	}
	if err := removeIfExists(p.pidFile); err != nil {
		errs = append(errs, fmt.Errorf("remove daemon PID file: %w", err))
	}
	return errors.Join(errs...)
}

func daemonHealthURLs(p daemonPaths) []string {
	urls := make([]string, 0, 2)
	if raw, err := readProxyURL(p); err == nil {
		if canonical, _, err := parseProxyURL(raw); err == nil {
			urls = append(urls, canonical)
		}
	}
	defaultURL := proxyURLForPort(DefaultPort)
	for _, existing := range urls {
		if existing == defaultURL {
			return urls
		}
	}
	return append(urls, defaultURL)
}

func (m *manager) terminate(pid int) error {
	if m.terminatePID != nil {
		return m.terminatePID(pid)
	}
	return terminateProcess(pid)
}

func (m *manager) isAlive(pid int) bool {
	if m.processAlive != nil {
		return m.processAlive(pid)
	}
	return processAlive(pid)
}

func (m *manager) pidDetail(p daemonPaths) []string {
	pid, ok := readPIDFile(p.pidFile)
	if !ok {
		return nil
	}
	if m.isAlive(pid) {
		return []string{fmt.Sprintf("pid=%d", pid)}
	}
	return []string{"pid=stale"}
}

func writeProxyURL(p daemonPaths, proxyURL string) error {
	if err := ensureDir(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if err := writeFileAtomic(p.proxyURL, []byte(proxyURL), 0o600); err != nil {
		return fmt.Errorf("write proxy URL: %w", err)
	}
	return nil
}

func readProxyURL(p daemonPaths) (string, error) {
	data, err := os.ReadFile(p.proxyURL)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func readPIDFile(path string) (int, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func proxyURLForPort(port int) string {
	return fmt.Sprintf("http://127.0.0.1:%d", port)
}

func parseProxyURL(raw string) (string, int, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", 0, fmt.Errorf("empty proxy URL")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", 0, fmt.Errorf("parse proxy URL: %w", err)
	}
	if parsed.Scheme != "http" {
		return "", 0, fmt.Errorf("unsupported proxy URL scheme %q", parsed.Scheme)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", 0, fmt.Errorf("proxy URL must be a loopback origin")
	}
	host := parsed.Hostname()
	if host != "127.0.0.1" && host != "localhost" {
		return "", 0, fmt.Errorf("proxy URL host %q is not loopback", host)
	}
	portText := parsed.Port()
	if portText == "" {
		return "", 0, fmt.Errorf("proxy URL missing port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("proxy URL has invalid port")
	}
	return proxyURLForPort(port), port, nil
}

func probeHealth(proxyURL string, timeout time.Duration) error {
	_, err := probeHealthPID(proxyURL, timeout)
	return err
}

func probeHealthPID(proxyURL string, timeout time.Duration) (int, error) {
	if timeout <= 0 {
		timeout = ensureHealthTimeout
	}
	base := strings.TrimRight(proxyURL, "/")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+healthPath, nil)
	if err != nil {
		return 0, fmt.Errorf("build health request: %w", err)
	}
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: timeout, Transport: transport}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("health endpoint returned HTTP %d", resp.StatusCode)
	}
	pid := 0
	if raw := strings.TrimSpace(resp.Header.Get(healthPIDHeader)); raw != "" {
		if parsed, parseErr := strconv.Atoi(raw); parseErr == nil && parsed > 0 {
			pid = parsed
		}
	}
	return pid, nil
}

func isPortAvailable(port int) bool {
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = listener.Close()
	return true
}

func findFreePort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer listener.Close()
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("unexpected listener address %q", listener.Addr().String())
	}
	return addr.Port, nil
}

func ensureDir(dir string, perm os.FileMode) error {
	if dir == "" {
		return nil
	}
	return os.MkdirAll(dir, perm)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}
	defer cleanup()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	tmpName = ""
	return nil
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
