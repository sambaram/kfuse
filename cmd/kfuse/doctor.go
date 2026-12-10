package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"

	"github.com/sambaram/kfuse/internal/config"
)

const doctorUsage = `Usage:
  kfuse doctor

Checks that the global and project configs parse, whether port 8787 can be
bound, and prints the current ANTHROPIC_BASE_URL and OPENAI_BASE_URL values
with copy-paste setup for Claude Code, Cursor, and Cline.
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
	if _, loadErr := config.Load(); loadErr != nil {
		fmt.Fprintf(stdout, "config: FAIL merged config: %v\n", loadErr)
		ok = false
	}

	port := config.DefaultPort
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
