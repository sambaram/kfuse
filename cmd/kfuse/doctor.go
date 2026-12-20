package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/proxy"
)

const doctorUsage = `Usage:
  kfuse doctor [--security] [--json]

Checks that the global and project configs parse, whether the canonical daemon
port (from ~/.kfuse/proxy.url, default 8787) can be bound, prints daemon health,
PATH shim precedence, and auto-wired environment status, and shows the current
ANTHROPIC_BASE_URL and OPENAI_BASE_URL values with copy-paste setup for Claude
Code, Cursor, and Cline. If a shell base URL does not match the canonical
daemon URL it warns that the terminal/editor may have opened before install.
It also lists every local route, including /deepseek, /upstream/{host}, and
configured upstreams.
`

func doctorCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, doctorUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, doctorUsage) }
	security := fs.Bool("security", false, "run credential, privilege, containment, and bypass checks")
	asJSON := fs.Bool("json", false, "print machine-readable doctor output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: doctor takes no positional arguments")
		return 2
	}
	if *security || *asJSON {
		return diagnoseSecurity(stdout, os.Getenv, listenLocal, *asJSON)
	}
	return diagnose(stdout, os.Getenv, listenLocal)
}

func listenLocal(port int) error {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	return ln.Close()
}

func diagnose(stdout io.Writer, getenv func(string) string, listen func(int) error) int {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	ok := true
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stdout, "config: FAIL workspace: %v\n", err)
		ok = false
		cwd = ""
	}
	if path, pathErr := config.DefaultPath(); pathErr != nil {
		fmt.Fprintf(stdout, "config: FAIL global path: %v\n", pathErr)
		ok = false
	} else if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
		fmt.Fprintln(stdout, "config: ok (no global config)")
	} else if statErr != nil {
		fmt.Fprintf(stdout, "config: FAIL global config: %v\n", statErr)
		ok = false
	} else if _, loadErr := config.LoadFile(path); loadErr != nil {
		fmt.Fprintf(stdout, "config: FAIL global config: %v\n", loadErr)
		ok = false
	} else {
		fmt.Fprintln(stdout, "config: ok global")
	}
	if cwd != "" {
		if path := config.FindLocalPath(cwd); path == "" {
			fmt.Fprintln(stdout, "config: ok (no project .kfuse.yaml)")
		} else if _, loadErr := config.LoadFile(path); loadErr != nil {
			fmt.Fprintf(stdout, "config: FAIL project config: %v\n", loadErr)
			ok = false
		} else {
			fmt.Fprintln(stdout, "config: ok project")
		}
	}
	merged, loadErr := config.Load()
	if loadErr != nil {
		fmt.Fprintf(stdout, "config: FAIL merged config: %v\n", loadErr)
		ok = false
		// Fall back to defaults so the route summary is still printable.
		merged = config.Default()
	}

	canonicalOrigin := canonicalDaemonOrigin()
	port := daemonPortFromOrigin(canonicalOrigin)
	if listen == nil {
		fmt.Fprintf(stdout, "port %d: skipped\n", port)
	} else if listenErr := listen(port); listenErr != nil {
		fmt.Fprintf(stdout, "port %d: busy\n", port)
		ok = false
	} else {
		fmt.Fprintf(stdout, "port %d: available\n", port)
	}

	fmt.Fprintf(stdout, "ANTHROPIC_BASE_URL: %s\n", displayEnv(getenv("ANTHROPIC_BASE_URL")))
	fmt.Fprintf(stdout, "OPENAI_BASE_URL: %s\n", displayEnv(getenv("OPENAI_BASE_URL")))
	for _, mismatch := range envBaseURLMismatches(getenv, canonicalOrigin) {
		fmt.Fprintf(stdout, "warning: %s\n", formatEnvMismatchWarning(mismatch))
	}
	daemonRunning, daemonURL, daemonDetail := daemonStatus()
	displayURL := strings.TrimSpace(daemonURL)
	if displayURL == "" {
		displayURL = canonicalOrigin
	}
	fmt.Fprintf(stdout, "canonical daemon: %s\n", canonicalOrigin)
	fmt.Fprintf(stdout, "daemon: %s\n", formatDaemonSummary(daemonRunning, displayURL, daemonDetail))
	shimSummary, _ := shimPrecedenceStatus(getenv)
	fmt.Fprintf(stdout, "shim precedence: %s\n", shimSummary)
	envSummary, _ := autoWireEnvStatus(getenv, canonicalOrigin)
	fmt.Fprintf(stdout, "auto-wired env: %s\n", envSummary)
	fmt.Fprintln(stdout)
	printRouteSummary(stdout, port, merged)
	fmt.Fprintln(stdout)
	printSetupSnippets(stdout, port, runtime.GOOS)
	if ok {
		return 0
	}
	return 1
}

func displayEnv(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "(unset)"
	}
	return value
}

// printRouteSummary lists the local endpoints `kfuse serve` exposes, including
// the /deepseek and /upstream/{host} routes and every configured alias. It
// prints only origins, never credentials.
func printRouteSummary(w io.Writer, port int, cfg config.Config) {
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	fmt.Fprintln(w, "Routes (kfuse serve):")
	fmt.Fprintf(w, "  anthropic   %s%s\n", base, proxy.AnthropicPrefix)
	fmt.Fprintf(w, "  openai      %s%s/v1\n", base, proxy.OpenAIPrefix)
	fmt.Fprintf(w, "  gemini      %s%s\n", base, proxy.GeminiPrefix)
	fmt.Fprintf(w, "  openrouter  %s%s\n", base, proxy.OpenRouterPrefix)
	fmt.Fprintf(w, "  grok        %s%s/v1\n", base, proxy.GrokPrefix)
	fmt.Fprintf(w, "  deepseek    %s%s/v1  (OpenAI-compatible)\n", base, proxy.DeepSeekPrefix)
	fmt.Fprintf(w, "  upstream    %s%s/<host>/v1  (e.g. %s%s/api.groq.com/v1)\n",
		base, proxy.UpstreamPrefix, base, proxy.UpstreamPrefix)

	names := make([]string, 0, len(cfg.CustomUpstreams))
	for name := range cfg.CustomUpstreams {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(w, "  %-11s %s%s/%s\n", "custom/"+name, base, proxy.CustomPrefix, name)
	}
	aliases := make([]string, 0, len(cfg.Upstreams))
	for name := range cfg.Upstreams {
		aliases = append(aliases, name)
	}
	sort.Strings(aliases)
	for _, name := range aliases {
		fmt.Fprintf(w, "  %-11s %s/%s\n", name, base, name)
	}
}
