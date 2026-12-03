package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"syscall"

	"github.com/sambaram/kfuse/internal/cli"
	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/scanner"
)

// version is overridden at build time by GoReleaser.
var version = "0.1.0"

const topUsage = `kfuse - a local safety fuse for AI coding agents

Usage:
  kfuse run [--budget USD] [--mode redact|block] -- <command> [args...]
  kfuse serve [--port PORT] [--budget USD] [--mode redact|block]
  kfuse init
  kfuse version
  kfuse help

Examples:
  kfuse run --budget 2.00 -- claude
  kfuse serve --port 8787
  kfuse init
  kfuse run --budget 1.50 --mode block -- cline

Environment injected into a run child:
  ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic
  OPENAI_BASE_URL=http://127.0.0.1:<port>/openai

Endpoints for serve (default port 8787):
  http://127.0.0.1:8787/anthropic
  http://127.0.0.1:8787/openai

Optional config (~/.kfuse/config.yaml):
  budget: 2.00
  mode: redact
  port: 8787
  allowlist: AKIAIOSFODNN7EXAMPLE   # substring, or "re:<pattern>"; repeatable

Session log:
  ~/.kfuse/latest.log  (sanitized live alerts; summary prints after exit)
`

const runUsage = `Usage:
  kfuse run [--budget USD] [--mode redact|block] -- <command> [args...]

Flags:
  --budget USD        hard session spend limit (config default: 2.00)
  --mode redact       replace secrets and allow the request (default)
  --mode block        refuse requests containing secrets with HTTP 403

Everything after -- is executed as the child agent command.
`

const serveUsage = `Usage:
  kfuse serve [--port PORT] [--budget USD] [--mode redact|block]

Starts the loopback proxy for IDE extensions such as Cline, Roo Code, and
Cursor. Point their custom base URL at:
  http://127.0.0.1:<port>/anthropic
  http://127.0.0.1:<port>/openai

Flags:
  --port PORT         loopback port (config default: 8787)
  --budget USD        hard session spend limit (config default: 2.00)
  --mode redact       replace secrets and allow the request (default)
  --mode block        refuse requests containing secrets with HTTP 403

Press Ctrl+C to stop and print the session summary.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, topUsage)
		return 2
	}

	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, topUsage)
		return 0
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "kfuse %s\n", version)
		return 0
	case "run":
		return runCommand(args[1:], stdout, stderr)
	case "serve":
		return serveCommand(args[1:], stdout, stderr)
	case "init":
		return initCommand(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "kfuse: unknown command %q\n\n", args[0])
		fmt.Fprint(stderr, topUsage)
		return 2
	}
}

func runCommand(args []string, stdout, stderr io.Writer) int {
	// Keep --help useful even when the config file is malformed.
	for _, arg := range args {
		if arg == "--" {
			break
		}
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, runUsage)
			return 0
		}
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: config: %v\n", err)
		return 1
	}

	fs := flag.NewFlagSet("kfuse run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, runUsage)
	}
	budget := fs.Float64("budget", cfg.BudgetUSD, "hard session spend limit in USD")
	modeText := fs.String("mode", cfg.Mode, "secret handling mode: redact or block")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *budget <= 0 || math.IsNaN(*budget) || math.IsInf(*budget, 0) {
		fmt.Fprintln(stderr, "kfuse: --budget must be a positive finite USD amount")
		return 2
	}
	mode, err := scanner.ParseMode(*modeText)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: --%v\n", err)
		return 2
	}
	command := fs.Args()
	if len(command) == 0 {
		fmt.Fprintln(stderr, "kfuse: no command supplied")
		fmt.Fprint(stderr, runUsage)
		return 2
	}

	runner := cli.NewRunner(cli.Options{
		BudgetUSD:         *budget,
		Mode:              mode,
		Command:           command,
		Stdin:             os.Stdin,
		Stdout:            stdout,
		Stderr:            stderr,
		Env:               os.Environ(),
		AnthropicUpstream: cfg.AnthropicUpstream,
		OpenAIUpstream:    cfg.OpenAIUpstream,
		Allowlist:         cfg.Allowlist,
	})

	summary, err := runner.Run(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		if summary.ExitCode == 0 {
			return 1
		}
	}
	return summary.ExitCode
}

func serveCommand(args []string, stdout, stderr io.Writer) int {
	// Keep --help useful even when the config file is malformed.
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, serveUsage)
			return 0
		}
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: config: %v\n", err)
		return 1
	}

	fs := flag.NewFlagSet("kfuse serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, serveUsage)
	}
	port := fs.Int("port", cfg.Port, "loopback port to listen on")
	budget := fs.Float64("budget", cfg.BudgetUSD, "hard session spend limit in USD")
	modeText := fs.String("mode", cfg.Mode, "secret handling mode: redact or block")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: serve takes no positional arguments")
		return 2
	}

	if *budget <= 0 || math.IsNaN(*budget) || math.IsInf(*budget, 0) {
		fmt.Fprintln(stderr, "kfuse: --budget must be a positive finite USD amount")
		return 2
	}
	mode, err := scanner.ParseMode(*modeText)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: --%v\n", err)
		return 2
	}
	if *port < 1 || *port > 65535 {
		fmt.Fprintln(stderr, "kfuse: --port must be between 1 and 65535")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if _, err := cli.Serve(ctx, cli.ServeOptions{
		BudgetUSD:         *budget,
		Mode:              mode,
		Port:              *port,
		Stderr:            stderr,
		AnthropicUpstream: cfg.AnthropicUpstream,
		OpenAIUpstream:    cfg.OpenAIUpstream,
		Allowlist:         cfg.Allowlist,
	}); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return 0
}
