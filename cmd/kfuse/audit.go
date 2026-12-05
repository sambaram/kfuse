package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
)

const auditUsage = `Usage:
  kfuse audit [--format json|csv] [--since YYYY-MM-DD] [--out FILE] [--summary]

Reads ~/.kfuse/audit.jsonl and writes the selected sanitized events to stdout
or --out. Audit records contain only timestamp, event type, provider, model,
estimated cost, secret type label, and action taken; never request bodies,
prompts, or secret values.

Flags:
  --format json   JSONL export (default)
  --format csv    CSV export with a header row
  --since DATE    include events on/after DATE (local time, YYYY-MM-DD)
  --out FILE      write output to FILE (mode 0600) instead of stdout
  --summary       print aggregated spend, redaction/block counts, and trips
`

func auditCommand(args []string, stdout, stderr io.Writer) int {
	path, err := audit.DefaultPath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return auditCommandAt(path, args, stdout, stderr)
}

// auditCommandAt is the testable core of auditCommand.
func auditCommandAt(path string, args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, auditUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, auditUsage) }
	format := fs.String("format", "json", "export format: json or csv")
	sinceText := fs.String("since", "", "include events on/after YYYY-MM-DD")
	outPath := fs.String("out", "", "write output to this file instead of stdout")
	summary := fs.Bool("summary", false, "print an aggregate summary instead of events")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintln(stderr, "kfuse: audit takes no positional arguments")
		return 2
	}
	if *format != "json" && *format != "csv" {
		fmt.Fprintln(stderr, "kfuse: --format must be json or csv")
		return 2
	}

	var cutoff *time.Time
	if *sinceText != "" {
		parsed, err := time.ParseInLocation("2006-01-02", *sinceText, time.Local)
		if err != nil {
			fmt.Fprintln(stderr, "kfuse: --since must be YYYY-MM-DD")
			return 2
		}
		cutoff = &parsed
	}

	events, err := audit.Read(path)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	filtered, err := audit.FilterSince(events, cutoff)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}

	writer := stdout
	if *outPath != "" {
		file, err := os.OpenFile(*outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "kfuse: open --out: %v\n", err)
			return 1
		}
		_ = file.Chmod(0o600)
		defer file.Close()
		writer = file
	}

	if *summary {
		printAuditSummary(writer, audit.Summarize(filtered))
		return 0
	}
	if *format == "csv" {
		err = audit.WriteCSV(writer, filtered)
	} else {
		err = audit.WriteJSONL(writer, filtered)
	}
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	return 0
}

func printAuditSummary(w io.Writer, summary audit.Summary) {
	fmt.Fprintln(w, "[KFUSE] AUDIT SUMMARY")
	fmt.Fprintf(w, "  events        : %d\n", summary.Events)
	if summary.FirstTimestamp == "" {
		fmt.Fprintln(w, "  window        : none")
	} else {
		fmt.Fprintf(w, "  window        : %s .. %s\n", summary.FirstTimestamp, summary.LastTimestamp)
	}
	fmt.Fprintf(w, "  sessions      : %d\n", summary.Sessions)
	fmt.Fprintf(w, "  session spend : $%.6f\n", summary.SpendUSD)
	fmt.Fprintf(w, "  secret redact : %s\n", formatTypeCounts(summary.Redacted))
	fmt.Fprintf(w, "  secret block  : %s\n", formatTypeCounts(summary.Blocked))
	fmt.Fprintf(w, "  budget trips  : %d\n", summary.BudgetTrips)
	fmt.Fprintf(w, "  loop trips    : %d\n", summary.LoopTrips)
	fmt.Fprintf(w, "  budget topups : %d ($%.6f)\n", summary.BudgetTopUps, summary.TopUpUSD)
}

func formatTypeCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	out := ""
	for _, typ := range audit.SortedTypes(counts) {
		if out != "" {
			out += ", "
		}
		out += fmt.Sprintf("%s=%d", typ, counts[typ])
	}
	return out
}
