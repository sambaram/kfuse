package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/sambaram/kfuse/internal/share"
	"github.com/sambaram/kfuse/internal/state"
)

const shareUsage = `Usage:
  kfuse share

Prints a copy-pasteable impact card with estimated saved spend, broken tool
loops, and redacted secrets. It contains aggregate metadata only: no paths,
project names, prompts, model names, or secret values.
`

func shareCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, shareUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse share", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, shareUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: share takes no positional arguments")
		return 2
	}
	statePath, err := state.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return printShare(stdout, statePath, time.Now())
}

func printShare(w io.Writer, statePath string, now time.Time) int {
	snapshot, err := state.LoadAt(statePath, now)
	if err != nil {
		fmt.Fprintf(w, "kfuse: share: %v\n", err)
		return 1
	}
	share.Render(w, share.Data{
		EstimatedSavedUSD: snapshot.EstimatedSavedUSD,
		LoopsBroken:       snapshot.DailyLoopTrips,
		SecretsPrevented:  sumCounts(snapshot.SecretRedacted),
	})
	return 0
}
