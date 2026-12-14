// Package receipt renders the compact end-of-session ASCII receipt. It is a
// pure formatter: callers supply sanitized counters and model/tool labels only.
package receipt

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

const innerWidth = 58

// Data is the sanitized receipt payload. Model and tool labels are metadata;
// prompts, request bodies, and secret values never enter this package.
type Data struct {
	SessionSpendUSD   float64
	SessionLimitUSD   float64
	DailySpendUSD     float64
	DailyLimitUSD     float64
	EstimatedSavedUSD float64
	LoopsBroken       int
	ToolsBlocked      int
	BudgetTrips       int
	SecretsRedacted   int
	SecretsBlocked    int
	ShadowWouldBlock  int
	ShadowWouldTrip   int
	Models            map[string]float64
	Tools             map[string]int
	IncidentLogPath   string
}

// Render prints a screenshot-friendly ASCII receipt with no ANSI escapes.
func Render(w io.Writer, data Data) {
	if w == nil {
		return
	}
	border := "+" + strings.Repeat("-", innerWidth) + "+"
	fmt.Fprintln(w, border)
	fmt.Fprintln(w, row(center("KFUSE RECEIPT", innerWidth-2)))
	fmt.Fprintln(w, border)
	fmt.Fprintln(w, row(pair("Session spend", moneyPair(data.SessionSpendUSD, data.SessionLimitUSD))))
	fmt.Fprintln(w, row(pair("Daily spend", moneyPair(data.DailySpendUSD, data.DailyLimitUSD))))
	fmt.Fprintln(w, row(pair("Estimated saved", fmt.Sprintf("~$%.2f", data.EstimatedSavedUSD))))
	fmt.Fprintln(w, row(pair("Loops broken", fmt.Sprintf("%d", data.LoopsBroken))))
	fmt.Fprintln(w, row(pair("Tools blocked", fmt.Sprintf("%d", data.ToolsBlocked))))
	fmt.Fprintln(w, row(pair("Budget stops", fmt.Sprintf("%d", data.BudgetTrips))))
	fmt.Fprintln(w, row(pair("Secrets", fmt.Sprintf("%d redacted / %d blocked",
		data.SecretsRedacted, data.SecretsBlocked))))
	if data.ShadowWouldBlock > 0 || data.ShadowWouldTrip > 0 {
		fmt.Fprintln(w, row(pair("Shadow dry-run", fmt.Sprintf("%d leak(s) / %d stop(s)",
			data.ShadowWouldBlock, data.ShadowWouldTrip))))
	}
	fmt.Fprintln(w, border)

	if models := topModels(data.Models, 3); len(models) > 0 {
		fmt.Fprintln(w, row("Top models"))
		for _, entry := range models {
			fmt.Fprintln(w, row(fmt.Sprintf("  %-32s $%.4f", truncate(entry.name, 32), entry.value)))
		}
		fmt.Fprintln(w, border)
	}
	if tools := topTools(data.Tools, 3); len(tools) > 0 {
		fmt.Fprintln(w, row("Top tools"))
		for _, entry := range tools {
			fmt.Fprintln(w, row(fmt.Sprintf("  %-32s %d loop(s)", truncate(entry.name, 32), entry.count)))
		}
		fmt.Fprintln(w, border)
	}
	if path := strings.TrimSpace(data.IncidentLogPath); path != "" {
		fmt.Fprintln(w, row(pair("Incident log", truncate(path, 40))))
		fmt.Fprintln(w, border)
	}
}

func moneyPair(spent, limit float64) string {
	if limit > 0 {
		return fmt.Sprintf("$%.2f / $%.2f", spent, limit)
	}
	return fmt.Sprintf("$%.2f / (no cap)", spent)
}

func pair(label, value string) string {
	return fmt.Sprintf("%-16s%s", label, value)
}

func row(text string) string {
	text = truncate(text, innerWidth-2)
	return "| " + text + strings.Repeat(" ", innerWidth-2-len(text)) + " |"
}

func center(text string, width int) string {
	if len(text) >= width {
		return truncate(text, width)
	}
	left := (width - len(text)) / 2
	return strings.Repeat(" ", left) + text
}

func truncate(text string, width int) string {
	if len(text) <= width {
		return text
	}
	if width <= 3 {
		return text[:width]
	}
	return text[:width-3] + "..."
}

type modelEntry struct {
	name  string
	value float64
}

func topModels(costs map[string]float64, limit int) []modelEntry {
	entries := make([]modelEntry, 0, len(costs))
	for name, value := range costs {
		if value > 0 && name != "" {
			entries = append(entries, modelEntry{name: name, value: value})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].value == entries[j].value {
			return entries[i].name < entries[j].name
		}
		return entries[i].value > entries[j].value
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}

type toolEntry struct {
	name  string
	count int
}

func topTools(loops map[string]int, limit int) []toolEntry {
	entries := make([]toolEntry, 0, len(loops))
	for name, count := range loops {
		if count > 0 && name != "" {
			entries = append(entries, toolEntry{name: name, count: count})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].count == entries[j].count {
			return entries[i].name < entries[j].name
		}
		return entries[i].count > entries[j].count
	})
	if len(entries) > limit {
		entries = entries[:limit]
	}
	return entries
}
