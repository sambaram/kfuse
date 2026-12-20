package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sambaram/kfuse/internal/autowire"
	"github.com/sambaram/kfuse/internal/daemon"
	"github.com/sambaram/kfuse/internal/shim"
)

var (
	executablePath       = os.Executable
	daemonInstall        = daemon.Install
	daemonEnsureRunning  = daemon.EnsureRunning
	daemonUninstall      = daemon.Uninstall
	daemonStatus         = daemon.Status
	shimInstall          = shim.InstallShims
	shimUninstall        = shim.UninstallShims
	shimBinDir           = shim.BinDir
	autowireApply        = autowire.Apply
	autowireRemove       = autowire.Remove
	autowireGuardProject = autowire.GuardProject
)

const installUsage = `Usage:
  kfuse install [--port PORT] [--preset NAME]

Installs and starts the persistent user-level kfuse daemon, installs PATH
shims for agent binaries (claude and codex), and auto-wires shell profiles,
user environment variables, and the Claude Code PreToolUse guard hook.

The canonical daemon URL is http://127.0.0.1:8787 (or the explicit --port) and
is written to ~/.kfuse/proxy.url together with ~/.kfuse/daemon.pid. If the
port is held by an existing kfuse daemon, install stops and replaces it; if a
non-kfuse process holds the port, install fails naming its PID and process.

Flags:
  --port PORT     loopback port (default 0 uses the canonical port 8787)
  --preset NAME   strict-prod enables virtual keys and fail_open false
  -h, --help      show this help
`

const uninstallUsage = `Usage:
  kfuse uninstall

Stops and removes the user-level kfuse daemon, PATH shims, shell profile
blocks, Claude Code hook wiring, and user environment overrides. Missing
components are ignored.
`

const guardUsage = `Usage:
  kfuse guard [--dir PATH]

Adds secret-file ignore patterns to .cursorignore and .clineignore and Read
deny rules to .claude/settings.json in the project directory. Existing user
entries are preserved and repeated runs are idempotent.

Flags:
  --dir PATH    project directory to guard (default: current directory)
  -h, --help    show this help
`

func installCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, installUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, installUsage) }
	port := fs.Int("port", 0, "preferred loopback port; 0 chooses 8787 or a free port")
	presetName := fs.String("preset", "", "install preset; strict-prod enables virtual keys")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: install takes no positional arguments")
		return 2
	}
	if *port < 0 || *port > 65535 {
		fmt.Fprintln(stderr, "kfuse: --port must be between 0 and 65535")
		return 2
	}

	binaryPath, err := executablePath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: resolve kfuse executable: %v\n", err)
		return 1
	}
	var proxyURL string
	if *port == 0 {
		proxyURL, err = daemonEnsureRunning(binaryPath)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: start daemon: %v\n", err)
			return 1
		}
	} else {
		proxyURL, err = daemonInstall(binaryPath, *port)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: install daemon: %v\n", err)
			return 1
		}
	}
	shims, err := shimInstall(binaryPath, nil)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: install shims: %v\n", err)
		return 1
	}
	if err := autowireApply(shimBinDir(), proxyURL); err != nil {
		fmt.Fprintf(stderr, "kfuse: auto-wire: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Daemon: running at %s\n", proxyURL)
	fmt.Fprintf(stdout, "Shims: installed %d in %s\n", len(shims), shimBinDir())
	for _, path := range shims {
		fmt.Fprintf(stdout, "  %s\n", path)
	}
	fmt.Fprintln(stdout, "Auto-wire: shell profiles, Claude Code hook, and environment updated")
	if err := applyInstallPreset(*presetName, stdout); err != nil {
		fmt.Fprintf(stderr, "kfuse: install preset: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Open a new shell to load the updated PATH and base URLs.")
	return 0
}

func applyInstallPreset(name string, stdout io.Writer) error {
	name = strings.TrimSpace(name)
	if name == "" {
		fmt.Fprintln(stdout, "Mode: redact (default install)")
		return nil
	}
	if name != "strict-prod" {
		return fmt.Errorf("unknown preset %q; install supports strict-prod", name)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".kfuse")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "config.yaml")
	body := "mode: block\nvirtual_keys: true\nfail_open: false\nguardrails: true\nsandbox: enforce\n"
	if existing, readErr := os.ReadFile(path); readErr == nil {
		text := string(existing)
		if !strings.Contains(text, "virtual_keys:") {
			text += "\n" + body
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			return err
		}
	} else if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "Preset: strict-prod (virtual keys, fail_open false, OS containment)")
	return nil
}

func uninstallCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, uninstallUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse uninstall", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, uninstallUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: uninstall takes no positional arguments")
		return 2
	}

	failed := false
	if err := daemonUninstall(); err != nil {
		fmt.Fprintf(stderr, "kfuse: uninstall daemon: %v\n", err)
		failed = true
	} else {
		fmt.Fprintln(stdout, "Daemon: stopped and removed")
	}
	if err := shimUninstall(); err != nil {
		fmt.Fprintf(stderr, "kfuse: uninstall shims: %v\n", err)
		failed = true
	} else {
		fmt.Fprintln(stdout, "Shims: removed")
	}
	if err := autowireRemove(); err != nil {
		fmt.Fprintf(stderr, "kfuse: uninstall auto-wire: %v\n", err)
		failed = true
	} else {
		fmt.Fprintln(stdout, "Auto-wire: removed")
	}
	if failed {
		return 1
	}
	return 0
}

func guardCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, guardUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse guard", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, guardUsage) }
	dir := fs.String("dir", "", "project directory to guard")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: guard takes no positional arguments")
		return 2
	}
	workspace := strings.TrimSpace(*dir)
	if workspace == "" {
		var err error
		workspace, err = os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: resolve workspace: %v\n", err)
			return 1
		}
	}
	changed, err := autowireGuardProject(workspace)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: guard: %v\n", err)
		return 1
	}
	if len(changed) == 0 {
		fmt.Fprintln(stdout, "Guard rules: no changes")
		return 0
	}
	fmt.Fprintf(stdout, "Guard rules: %s\n", strings.Join(changed, ", "))
	return 0
}
