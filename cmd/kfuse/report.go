package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
)

const reportUsage = `Usage:
  kfuse report --team [--days 14] [--format markdown|json]

Prints a team security report from the local hash-chained audit queue and
~/.kfuse/audit.jsonl. The report never includes secret values, prompts, or
source code.
`

type teamReport struct {
	Days                 int            `json:"days"`
	ZeroKeyExposureScore int            `json:"zero_key_exposure_score"`
	VirtualKeyRequests   int            `json:"virtual_key_requests"`
	RawKeyRequests       int            `json:"raw_key_requests"`
	RawAPIKeys           []string       `json:"raw_api_keys"`
	SecretsRedacted      map[string]int `json:"secrets_redacted"`
	ShadowAI             []string       `json:"shadow_ai"`
	BlockedTools         int            `json:"blocked_tools"`
	PolicyViolations     int            `json:"policy_violations"`
	AuditChain           string         `json:"audit_chain"`
}

func reportCommand(args []string, stdout, stderr io.Writer) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" {
			fmt.Fprint(stdout, reportUsage)
			return 0
		}
	}
	fs := flag.NewFlagSet("kfuse report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, reportUsage) }
	team := fs.Bool("team", false, "print the team security report")
	days := fs.Int("days", 14, "lookback window in days")
	format := fs.String("format", "markdown", "markdown or json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if !*team {
		fmt.Fprintln(stderr, "kfuse: report requires --team")
		return 2
	}
	if *days <= 0 {
		fmt.Fprintln(stderr, "kfuse: --days must be positive")
		return 2
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintln(stderr, "kfuse: --format must be markdown or json")
		return 2
	}
	queuePath, err := audit.DefaultQueuePath()
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	report, err := buildTeamReport(queuePath, *days, os.Getenv)
	if err != nil {
		fmt.Fprintf(stderr, "kfuse: %v\n", err)
		return 1
	}
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "kfuse: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "# kfuse team report (%d days)\n\n", report.Days)
	fmt.Fprintf(stdout, "- Zero Key Exposure Score: %d\n", report.ZeroKeyExposureScore)
	fmt.Fprintf(stdout, "- Virtual key requests: %d\n", report.VirtualKeyRequests)
	fmt.Fprintf(stdout, "- Raw key requests: %d\n", report.RawKeyRequests)
	if len(report.RawAPIKeys) == 0 {
		fmt.Fprintln(stdout, "- Raw API keys on this machine: none detected")
	} else {
		fmt.Fprintf(stdout, "- Raw API keys on this machine: detected in %s (values not printed)\n", strings.Join(report.RawAPIKeys, ", "))
	}
	fmt.Fprintf(stdout, "- Secrets and PII redacted:\n")
	if len(report.SecretsRedacted) == 0 {
		fmt.Fprintln(stdout, "  - none")
	} else {
		for kind, count := range report.SecretsRedacted {
			fmt.Fprintf(stdout, "  - %s: %d\n", kind, count)
		}
	}
	fmt.Fprintf(stdout, "- Shadow AI inventory: %s\n", joinOrNone(report.ShadowAI))
	fmt.Fprintf(stdout, "- Blocked high-risk tool calls: %d\n", report.BlockedTools)
	fmt.Fprintf(stdout, "- Policy violations: %d\n", report.PolicyViolations)
	fmt.Fprintf(stdout, "- Audit chain integrity: %s\n", report.AuditChain)
	return 0
}

func buildTeamReport(queuePath string, days int, getenv func(string) string) (teamReport, error) {
	report := teamReport{
		Days:            days,
		SecretsRedacted: make(map[string]int),
		RawAPIKeys:      detectRawAPIKeys(getenv),
		AuditChain:      "VERIFIED",
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	if err := audit.VerifyAuditChain(queuePath); err != nil {
		if !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "cannot find") {
			if _, statErr := os.Stat(queuePath); statErr == nil {
				report.AuditChain = "BROKEN"
			}
		}
	}
	records, err := audit.ReadQueue(queuePath)
	if err != nil {
		return report, err
	}
	inventory := make(map[string]struct{})
	for _, record := range records {
		ts, parseErr := time.Parse(time.RFC3339Nano, record.Timestamp)
		if parseErr != nil {
			ts, parseErr = time.Parse(time.RFC3339, record.Timestamp)
		}
		if parseErr == nil && ts.Before(cutoff) {
			continue
		}
		if record.Agent != "" || record.Model != "" {
			label := strings.TrimSpace(record.Agent + "/" + record.Model)
			label = strings.Trim(label, "/")
			if label != "" {
				inventory[label] = struct{}{}
			}
		}
		switch record.EventType {
		case audit.EventREQUEST:
			switch record.Metadata["auth"] {
			case "virtual_key":
				report.VirtualKeyRequests++
			default:
				report.RawKeyRequests++
			}
		case audit.EventSECRETRedacted, "secret_redacted":
			kind := record.Metadata["secret_type"]
			if kind == "" {
				kind = "unknown"
			}
			report.SecretsRedacted[kind]++
		case audit.EventTOOLBlocked, audit.EventSECURITYBlock, "guardrail_blocked":
			report.BlockedTools++
		case audit.EventPOLICYViolation, audit.EventPOLICYTamperOrExpired:
			report.PolicyViolations++
		}
	}
	for label := range inventory {
		report.ShadowAI = append(report.ShadowAI, label)
	}
	sort.Strings(report.ShadowAI)
	total := report.VirtualKeyRequests + report.RawKeyRequests
	if total > 0 {
		report.ZeroKeyExposureScore = report.VirtualKeyRequests * 100 / total
	} else if len(report.RawAPIKeys) == 0 {
		report.ZeroKeyExposureScore = 100
	}
	return report, nil
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}
