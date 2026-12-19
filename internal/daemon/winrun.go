package daemon

import (
	"errors"
	"fmt"
	"strings"
)

func (m *manager) installWindows(binaryPath string, port int, p daemonPaths) error {
	if err := m.stopPIDFallback(p); err != nil {
		return fmt.Errorf("stop existing daemon process: %w", err)
	}
	startupCommand := windowsStartupCommand(binaryPath, port)
	if _, err := m.runTimed(m.commandTimeoutOrDefault(), "reg", "add", windowsRunKey, "/v", windowsStartupValue, "/t", "REG_SZ", "/d", startupCommand, "/f"); err != nil {
		return fmt.Errorf("register kfuse startup entry: %w", err)
	}
	if _, err := m.startBackgroundProcess(binaryPath, port, p); err != nil {
		_ = m.removeWindowsStartup()
		return err
	}
	return nil
}

func (m *manager) uninstallWindows(p daemonPaths) error {
	var errs []error
	if err := m.removeWindowsStartup(); err != nil {
		errs = append(errs, err)
	}
	if err := m.stopPIDFallback(p); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (m *manager) windowsStartupRegistered() bool {
	_, err := m.runTimed(statusCommandTimeout, "reg", "query", windowsRunKey, "/v", windowsStartupValue)
	return err == nil
}

func (m *manager) removeWindowsStartup() error {
	if !m.windowsStartupRegistered() {
		return nil
	}
	if _, err := m.runTimed(m.commandTimeoutOrDefault(), "reg", "delete", windowsRunKey, "/v", windowsStartupValue, "/f"); err != nil {
		return fmt.Errorf("remove kfuse startup entry: %w", err)
	}
	return nil
}

func (m *manager) windowsStatus(p daemonPaths) string {
	parts := []string{"service=not-installed"}
	if m.windowsStartupRegistered() {
		parts[0] = "service=installed"
	}
	parts = append(parts, m.pidDetail(p)...)
	return strings.Join(parts, " ")
}

func windowsStartupCommand(binaryPath string, port int) string {
	return fmt.Sprintf(`"%s" serve --port %d`, binaryPath, port)
}
