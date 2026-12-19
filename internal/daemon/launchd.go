package daemon

import (
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

func (m *manager) installLaunchd(binaryPath string, port int, p daemonPaths) error {
	if err := ensureDir(filepath.Dir(p.launchAgent), 0o755); err != nil {
		return fmt.Errorf("create LaunchAgents directory: %w", err)
	}
	plist := renderLaunchdPlist(binaryPath, port, p.logFile)
	if err := writeFileAtomic(p.launchAgent, []byte(plist), 0o644); err != nil {
		return fmt.Errorf("write launch agent plist: %w", err)
	}
	timeout := m.commandTimeoutOrDefault()
	_, _ = m.runTimed(timeout, "launchctl", "unload", "-w", p.launchAgent)
	if _, err := m.runTimed(timeout, "launchctl", "load", "-w", p.launchAgent); err != nil {
		return fmt.Errorf("load launch agent: %w", err)
	}
	return nil
}

func (m *manager) uninstallLaunchd(p daemonPaths) error {
	if !fileExists(p.launchAgent) {
		return nil
	}
	_, _ = m.runTimed(m.commandTimeoutOrDefault(), "launchctl", "unload", "-w", p.launchAgent)
	if err := removeIfExists(p.launchAgent); err != nil {
		return fmt.Errorf("remove launch agent plist: %w", err)
	}
	return nil
}

func (m *manager) launchdStatus(p daemonPaths) string {
	if !fileExists(p.launchAgent) {
		return "service=not-installed"
	}
	if _, err := m.runTimed(statusCommandTimeout, "launchctl", "list", serviceLabel); err != nil {
		return "service=installed-not-loaded"
	}
	return "service=loaded"
}

func renderLaunchdPlist(binaryPath string, port int, logPath string) string {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n<dict>\n")
	b.WriteString("\t<key>Label</key>\n\t<string>" + xmlEscape(serviceLabel) + "</string>\n")
	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, arg := range []string{binaryPath, "serve", "--port", strconv.Itoa(port)} {
		b.WriteString("\t\t<string>" + xmlEscape(arg) + "</string>\n")
	}
	b.WriteString("\t</array>\n")
	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<true/>\n")
	if logPath != "" {
		b.WriteString("\t<key>StandardOutPath</key>\n\t<string>" + xmlEscape(logPath) + "</string>\n")
		b.WriteString("\t<key>StandardErrorPath</key>\n\t<string>" + xmlEscape(logPath) + "</string>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

func xmlEscape(value string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(value))
	return b.String()
}
