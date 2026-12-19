package daemon

import (
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

func (m *manager) installLinux(binaryPath string, port int, p daemonPaths) error {
	if err := ensureDir(filepath.Dir(p.systemdUnit), 0o755); err != nil {
		return fmt.Errorf("create systemd user directory: %w", err)
	}
	unit := renderSystemdUnit(binaryPath, port)
	if err := writeFileAtomic(p.systemdUnit, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd user unit: %w", err)
	}
	if err := m.stopPIDFallback(p); err != nil {
		return fmt.Errorf("stop existing daemon process: %w", err)
	}
	if err := m.trySystemd(); err == nil {
		return nil
	}
	if _, err := m.startBackgroundProcess(binaryPath, port, p); err != nil {
		return err
	}
	return nil
}

func (m *manager) trySystemd() error {
	timeout := m.commandTimeoutOrDefault()
	if _, err := m.runTimed(timeout, "systemctl", "--user", "daemon-reload"); err != nil {
		return err
	}
	if _, err := m.runTimed(timeout, "systemctl", "--user", "enable", systemdService); err != nil {
		return err
	}
	if _, err := m.runTimed(timeout, "systemctl", "--user", "restart", systemdService); err != nil {
		return err
	}
	return nil
}

func (m *manager) uninstallLinux(p daemonPaths) error {
	var errs []error
	if fileExists(p.systemdUnit) {
		_, _ = m.runTimed(m.commandTimeoutOrDefault(), "systemctl", "--user", "disable", "--now", systemdService)
		if err := removeIfExists(p.systemdUnit); err != nil {
			errs = append(errs, fmt.Errorf("remove systemd user unit: %w", err))
		}
		_, _ = m.runTimed(statusCommandTimeout, "systemctl", "--user", "daemon-reload")
	}
	if err := m.stopPIDFallback(p); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (m *manager) linuxStatus(p daemonPaths) string {
	parts := make([]string, 0, 3)
	if fileExists(p.systemdUnit) {
		out, err := m.runTimed(statusCommandTimeout, "systemctl", "--user", "is-active", systemdService)
		parts = append(parts, "service="+systemdState(out, err))
	} else {
		parts = append(parts, "service=not-installed")
	}
	parts = append(parts, m.pidDetail(p)...)
	return strings.Join(parts, " ")
}

func systemdState(out []byte, err error) string {
	state := strings.TrimSpace(string(out))
	if i := strings.IndexAny(state, "\r\n"); i >= 0 {
		state = strings.TrimSpace(state[:i])
	}
	if state == "" {
		if err != nil {
			return "inactive"
		}
		return "unknown"
	}
	if len(state) > 32 {
		state = state[:32]
	}
	return state
}

func renderSystemdUnit(binaryPath string, port int) string {
	execStart := systemdQuote(binaryPath) + " serve --port " + strconv.Itoa(port)
	return fmt.Sprintf(`[Unit]
Description=kfuse local safety proxy
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=2

[Install]
WantedBy=default.target
`, execStart)
}

func systemdQuote(arg string) string {
	escaped := strings.ReplaceAll(arg, "%", "%%")
	if !strings.ContainsAny(escaped, " \t\"'\\") {
		return escaped
	}
	escaped = strings.ReplaceAll(escaped, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}
