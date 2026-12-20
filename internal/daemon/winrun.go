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
	if err := ensureDir(p.stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	script := windowsVBSContent(binaryPath, port)
	if err := writeFileAtomic(p.vbsFile, []byte(script), 0o600); err != nil {
		return fmt.Errorf("write Windows startup script: %w", err)
	}
	startupCommand := windowsStartupCommand(p.vbsFile)
	if _, err := m.runTimed(m.commandTimeoutOrDefault(), "reg", "add", windowsRunKey, "/v", windowsStartupValue, "/t", "REG_SZ", "/d", startupCommand, "/f"); err != nil {
		_ = removeIfExists(p.vbsFile)
		return fmt.Errorf("register kfuse startup entry: %w", err)
	}
	if _, err := m.startBackgroundProcess(binaryPath, port, p); err != nil {
		_ = m.removeWindowsStartup()
		_ = removeIfExists(p.vbsFile)
		return err
	}
	return nil
}

func (m *manager) uninstallWindows(p daemonPaths) error {
	var errs []error
	if err := m.stopPIDFallback(p); err != nil {
		errs = append(errs, err)
	}
	if err := m.removeWindowsStartup(); err != nil {
		errs = append(errs, err)
	}
	if err := removeIfExists(p.vbsFile); err != nil {
		errs = append(errs, fmt.Errorf("remove Windows startup script: %w", err))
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
	if m.windowsStartupRegistered() {
		return "service=installed"
	}
	return "service=not-installed"
}

// windowsVBSContent renders the hidden WScript launcher installed at
// ~/.kfuse/kfuse-serve.vbs.
func windowsVBSContent(binaryPath string, port int) string {
	return fmt.Sprintf(
		"Set sh = CreateObject(\"WScript.Shell\")\nsh.Run \"\"\"%s\"\" serve --port %d\", 0, False\n",
		strings.ReplaceAll(binaryPath, `"`, `""`),
		port,
	)
}

// windowsStartupCommand returns the HKCU Run value that launches the VBS
// wrapper without a console window.
func windowsStartupCommand(vbsPath string) string {
	return fmt.Sprintf(`wscript.exe //B //Nologo "%s"`, vbsPath)
}
