package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"

	"github.com/sambaram/kfuse/internal/cli"
	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/proxy"
	"github.com/sambaram/kfuse/internal/state"
)

const watchUsage = `Usage:
  kfuse watch

Refreshes a full-screen monitor every 500ms with the local-day budget bar,
active sessions, configured endpoints, and recent sanitized alerts from
~/.kfuse/latest.log. Press Ctrl+C to stop; the terminal cursor is restored.
`

func watchCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, watchUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, watchUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: watch takes no positional arguments")
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: config: %v\n", err)
		return 1
	}
	statePath, err := state.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	logPath, err := cli.DefaultLogPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := cli.Watch(ctx, cli.WatchOptions{
		Out:            stdout,
		StatePath:      statePath,
		LogPath:        logPath,
		DailyBudgetUSD: cfg.DailyBudgetUSD,
		Endpoints:      watchEndpoints(cfg),
		Refresh:        500 * time.Millisecond,
	}); err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return 0
}

func watchEndpoints(cfg config.Config) []cli.WatchEndpoint {
	base := fmt.Sprintf("http://127.0.0.1:%d", cfg.Port)
	endpoints := []cli.WatchEndpoint{
		{Name: "anthropic", URL: base + proxy.AnthropicPrefix},
		{Name: "openai", URL: base + proxy.OpenAIPrefix},
		{Name: "gemini", URL: base + proxy.GeminiPrefix},
		{Name: "openrouter", URL: base + proxy.OpenRouterPrefix},
		{Name: "grok", URL: base + proxy.GrokPrefix},
		{Name: "deepseek", URL: base + proxy.DeepSeekPrefix},
		{Name: "upstream", URL: base + proxy.UpstreamPrefix + "/<host>"},
	}
	names := make([]string, 0, len(cfg.CustomUpstreams)+len(cfg.Upstreams))
	for name := range cfg.CustomUpstreams {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		endpoints = append(endpoints, cli.WatchEndpoint{
			Name: "custom/" + name,
			URL:  base + proxy.CustomPrefix + "/" + name,
		})
	}
	aliases := make([]string, 0, len(cfg.Upstreams))
	for name := range cfg.Upstreams {
		aliases = append(aliases, name)
	}
	sort.Strings(aliases)
	for _, name := range aliases {
		endpoints = append(endpoints, cli.WatchEndpoint{
			Name: name,
			URL:  base + "/" + name,
		})
	}
	return endpoints
}
