package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/receipt"
	"github.com/sambaram/kfuse/internal/state"
)

const receiptUsage = `Usage:
  kfuse receipt [--share]

Prints a compact ASCII receipt for today's local state: session and daily
spend, estimated savings from hard stops, loop/secret counters, and the top
models and tools by cost or loop count, including shadow dry-run counts. It is
read-only and prints metadata only, never prompts or secret values. Pass
--share to render the sanitized social sharing card instead.
`

func receiptCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, receiptUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse receipt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, receiptUsage) }
	shareCard := fs.Bool("share", false, "render a copy-pasteable share card")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: receipt takes no positional arguments")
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
	if *shareCard {
		return printShare(stdout, cfg, statePath, time.Now())
	}
	return printReceipt(stdout, cfg, statePath, time.Now())
}

// printReceipt is the testable core of receiptCommand.
func printReceipt(w io.Writer, cfg config.Config, statePath string, now time.Time) int {
	snapshot, err := state.LoadAt(statePath, now)
	if err != nil {
		fmt.Fprintf(w, "kfuse: receipt: %v\n", err)
		return 1
	}
	receipt.Render(w, receiptDataFromSnapshot(cfg, snapshot))
	return 0
}

func receiptDataFromSnapshot(cfg config.Config, snapshot state.Snapshot) receipt.Data {
	data := receipt.Data{
		DailySpendUSD:     snapshot.DailySpendUSD,
		EstimatedSavedUSD: snapshot.EstimatedSavedUSD,
		LoopsBroken:       snapshot.DailyLoopTrips,
		ToolsBlocked:      snapshot.GuardrailBlocks,
		BudgetTrips:       snapshot.BudgetTrips,
		SecretsRedacted:   sumCounts(snapshot.SecretRedacted),
		SecretsBlocked:    sumCounts(snapshot.SecretBlocked),
		ShadowWouldBlock:  sumCounts(snapshot.ShadowBlocked),
		ShadowWouldTrip:   snapshot.ShadowTrips,
		Models:            snapshot.DailyModelCosts,
		Tools:             snapshot.DailyToolLoops,
	}
	if cfg.DailyBudgetUSD > 0 {
		data.DailyLimitUSD = cfg.DailyBudgetUSD + snapshot.DailyTopUpUSD
	}
	if len(snapshot.ActiveSessions) > 0 {
		for _, session := range snapshot.ActiveSessions {
			data.SessionSpendUSD += session.SpendUSD
			data.SessionLimitUSD += session.LimitUSD + session.TopUpUSD
		}
	} else {
		data.SessionSpendUSD = snapshot.LastSessionSpendUSD
		data.SessionLimitUSD = cfg.BudgetUSD
		if snapshot.LastSessionLimitUSD > 0 {
			data.SessionLimitUSD = snapshot.LastSessionLimitUSD
		}
	}
	return data
}

func sumCounts(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}
