package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/share"
	"github.com/sambaram/kfuse/internal/state"
	"github.com/sambaram/kfuse/internal/stats"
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
	return printShare(stdout, cfg, statePath, time.Now())
}

func printShare(w io.Writer, cfg config.Config, statePath string, now time.Time) int {
	snapshot, err := state.LoadAt(statePath, now)
	if err != nil {
		fmt.Fprintf(w, "kfuse: share: %v\n", err)
		return 1
	}
	data := shareDataFromSnapshot(cfg, snapshot)
	if path, err := stats.DefaultPath(); err == nil {
		if cumulative, err := stats.Load(path); err == nil {
			data = applyCumulativeStats(data, cumulative)
		}
	}
	data.Color = true
	share.Render(w, data)
	return 0
}

func shareDataFromSnapshot(cfg config.Config, snapshot state.Snapshot) share.Data {
	receiptData := receiptDataFromSnapshot(cfg, snapshot)
	return share.Data{
		EstimatedSavedUSD: receiptData.EstimatedSavedUSD,
		LoopsCut:          receiptData.LoopsBroken,
		SecretsRedacted:   receiptData.SecretsRedacted,
		ThreatsBlocked:    receiptData.ToolsBlocked,
		SessionSpendUSD:   receiptData.SessionSpendUSD,
		SessionLimitUSD:   receiptData.SessionLimitUSD,
		TotalSpendUSD:     receiptData.DailySpendUSD,
	}
}

// applyCumulativeStats prefers all-time counters when they have been recorded.
// A missing or empty stats file leaves the session snapshot in place.
func applyCumulativeStats(data share.Data, cumulative stats.Stats) share.Data {
	if cumulative.TotalSpentUSD > 0 {
		data.TotalSpendUSD = cumulative.TotalSpentUSD
	}
	if cumulative.EstimatedSavedUSD > 0 || cumulative.LoopsCut > 0 || cumulative.BlockedThreats > 0 || cumulative.SecretsRedacted > 0 {
		data.EstimatedSavedUSD = cumulative.EstimatedSavedUSD
		data.LoopsCut = cumulative.LoopsCut
		data.ThreatsBlocked = cumulative.BlockedThreats
		data.SecretsRedacted = cumulative.SecretsRedacted
	}
	return data
}
