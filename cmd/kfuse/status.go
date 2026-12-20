package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/state"
)

const statusUsage = `Usage:
  kfuse status

Prints today's persisted spend vs. daily_budget, active and recent session
spend, sanitized redacted/blocked secret counts by type, and budget hard-stop
count from ~/.kfuse/state.json. It also reports the canonical daemon URL
(~/.kfuse/proxy.url, default 8787), daemon health/PID, PATH shim precedence, and
auto-wired environment status, and warns when the current shell base URLs do not
match the canonical daemon. It is read-only and never prints a secret value or
prompt.
`

func statusCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, statusUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, statusUsage) }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: status takes no positional arguments")
		return 2
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: config: %v\n", err)
		return 1
	}
	path, err := state.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return printStatus(stdout, cfg, path, time.Now())
}

// printStatus renders a read-only snapshot. It is separate from file discovery
// so tests can point at a temporary state file.
func printStatus(w io.Writer, cfg config.Config, statePath string, now time.Time) int {
	snapshot, err := state.LoadLiveAt(statePath, now, nil)
	if err != nil {
		fmt.Fprintf(w, "[KFUSE] status: %v\n", err)
		return 1
	}

	fmt.Fprintf(w, "[KFUSE] STATUS  %s\n", snapshot.Date)
	if cfg.DailyBudgetUSD > 0 {
		limit := cfg.DailyBudgetUSD + snapshot.DailyTopUpUSD
		fmt.Fprintf(w, "  daily spend : $%.6f / $%.2f (%.2f%%)",
			snapshot.DailySpendUSD, limit, statusPercent(snapshot.DailySpendUSD, limit))
		if snapshot.DailyTopUpUSD > 0 {
			fmt.Fprintf(w, " (+$%.2f top-up)", snapshot.DailyTopUpUSD)
		}
		fmt.Fprintln(w)
	} else {
		fmt.Fprintf(w, "  daily spend : $%.6f (no daily cap)\n", snapshot.DailySpendUSD)
	}

	if len(snapshot.ActiveSessions) == 0 {
		fmt.Fprintln(w, "  active      : none")
	} else {
		activeSpend, activeLimit := 0.0, 0.0
		for _, session := range snapshot.ActiveSessions {
			activeSpend += session.SpendUSD
			activeLimit += session.LimitUSD + session.TopUpUSD
		}
		fmt.Fprintf(w, "  active      : %d session(s), $%.6f / $%.2f\n",
			len(snapshot.ActiveSessions), activeSpend, activeLimit)
		for _, session := range snapshot.ActiveSessions {
			suffix := ""
			if session.TopUpUSD > 0 {
				suffix = fmt.Sprintf(" (+$%.2f top-up)", session.TopUpUSD)
			}
			fmt.Fprintf(w, "    %-8s started %s  $%.6f / $%.2f%s\n",
				shortSessionID(session.ID), session.StartedAt, session.SpendUSD,
				session.LimitUSD+session.TopUpUSD, suffix)
		}
	}

	if snapshot.LastSessionEndedAt != "" {
		fmt.Fprintf(w, "  last session: $%.6f (ended %s)\n",
			snapshot.LastSessionSpendUSD, snapshot.LastSessionEndedAt)
	} else {
		fmt.Fprintln(w, "  last session: none today")
	}

	types := secretTypes(snapshot.SecretRedacted, snapshot.SecretBlocked)
	if len(types) == 0 {
		fmt.Fprintln(w, "  secrets     : none recorded today")
	} else {
		for _, typ := range types {
			fmt.Fprintf(w, "  secret      : %s redacted=%d blocked=%d\n",
				typ, snapshot.SecretRedacted[typ], snapshot.SecretBlocked[typ])
		}
	}
	shadowTypes := secretTypes(snapshot.ShadowBlocked, nil)
	shadowCount := 0
	for _, typ := range shadowTypes {
		shadowCount += snapshot.ShadowBlocked[typ]
	}
	if snapshot.ShadowTrips > 0 || shadowCount > 0 {
		fmt.Fprintf(w, "  SHADOW      : would block %d secret leak(s), would trip %d time(s), estimated savings $%.6f\n",
			shadowCount, snapshot.ShadowTrips, snapshot.EstimatedSavedUSD)
	}
	fmt.Fprintf(w, "  budget trips: %d\n", snapshot.BudgetTrips)
	fmt.Fprintf(w, "  avoided     : $%.6f (pre-flight & loop stops)\n", snapshot.EstimatedSavedUSD)
	canonicalOrigin := canonicalDaemonOrigin()
	daemonRunning, daemonURL, daemonDetail := daemonStatus()
	displayURL := strings.TrimSpace(daemonURL)
	if displayURL == "" {
		displayURL = canonicalOrigin
	}
	fmt.Fprintf(w, "  daemon      : %s\n", formatDaemonSummary(daemonRunning, displayURL, daemonDetail))
	shimSummary, _ := shimPrecedenceStatus(os.Getenv)
	fmt.Fprintf(w, "  shims       : %s\n", shimSummary)
	envSummary, _ := autoWireEnvStatus(os.Getenv, canonicalOrigin)
	fmt.Fprintf(w, "  auto-wired  : %s\n", envSummary)
	for _, mismatch := range envBaseURLMismatches(os.Getenv, canonicalOrigin) {
		fmt.Fprintf(w, "  warning     : %s\n", formatEnvMismatchWarning(mismatch))
	}
	fmt.Fprintf(w, "  state file  : %s\n", snapshot.StatePath)
	return 0
}

func statusPercent(spent, limit float64) float64 {
	if limit <= 0 {
		return 0
	}
	return spent / limit * 100
}

func shortSessionID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func secretTypes(redacted, blocked map[string]int) []string {
	seen := make(map[string]struct{}, len(redacted)+len(blocked))
	for typ := range redacted {
		seen[typ] = struct{}{}
	}
	for typ := range blocked {
		seen[typ] = struct{}{}
	}
	types := make([]string, 0, len(seen))
	for typ := range seen {
		types = append(types, typ)
	}
	sort.Strings(types)
	return types
}
