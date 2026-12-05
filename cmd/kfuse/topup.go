package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/state"
)

const topupUsage = `Usage:
  kfuse topup <usd_amount>

Adds extra USD allowance to the running session budgets and today's persistent
daily cap. The update is written to ~/.kfuse/state.json under the same OS
advisory lock as spend accounting, so running kfuse processes pick it up on
their next request without a restart. A sanitized budget_topup event is
appended to ~/.kfuse/audit.jsonl.

Examples:
  kfuse topup 2.00
  kfuse topup 0.50
`

func topupCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, topupUsage)
			return 0
		}
	}
	statePath, err := state.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	auditPath, err := audit.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return topupCommandAt(statePath, auditPath, args, stdout, stderr)
}

// topupCommandAt is the testable core of topupCommand.
func topupCommandAt(statePath, auditPath string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("kfuse topup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, topupUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "kfuse: topup requires exactly one USD amount")
		return 2
	}
	amount, err := strconv.ParseFloat(strings.TrimSpace(fs.Arg(0)), 64)
	if err != nil || amount <= 0 || math.IsNaN(amount) || math.IsInf(amount, 0) {
		fmt.Fprintln(stderr, "kfuse: topup amount must be a positive finite USD amount")
		return 2
	}

	store, err := state.New(state.Options{Path: statePath})
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	result, err := store.TopUp(amount)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: top-up: %v\n", err)
		return 1
	}

	if err := logTopUpAudit(auditPath, amount); err != nil {
		fmt.Fprintf(stderr, "kfuse: warning: top-up applied but audit logging failed: %v\n", err)
	}

	fmt.Fprintf(stdout, "[KFUSE] budget top-up: +$%.6f\n", amount)
	fmt.Fprintf(stdout, "  daily top-up : $%.6f today\n", result.DailyTopUpUSD)
	fmt.Fprintf(stdout, "  sessions     : %d updated\n", result.SessionsUpdated)
	fmt.Fprintf(stdout, "  state file   : %s\n", statePath)
	fmt.Fprintln(stdout, "Running kfuse processes apply the new limit on their next request.")
	return 0
}

func logTopUpAudit(path string, amount float64) error {
	logger, err := audit.Open(path)
	if err != nil {
		return err
	}
	defer logger.Close()
	return logger.Log(audit.Event{
		EventType:        audit.EventBudgetTopUp,
		EstimatedCostUSD: amount,
		ActionTaken:      "budget_topup",
	})
}
