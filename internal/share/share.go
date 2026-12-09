// Package share renders a compact, sanitized terminal card.
package share

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const innerWidth = 52

// Data contains aggregate outcomes only. It intentionally has no paths,
// project names, prompts, model names, hostnames, or secret values.
type Data struct {
	EstimatedSavedUSD float64
	LoopsBroken       int
	SecretsPrevented  int
	ToolsBlocked      int
	SessionSpendUSD   float64
	SessionLimitUSD   float64
	Mode              string
	// Color is set by `kfuse receipt --share` for terminal screenshots.
	// The default stays plain text so copy-paste tests contain no ANSI.
	Color bool
}

// Render writes one card. Color adds ANSI styling without changing its content.
func Render(w io.Writer, data Data) {
	if w == nil {
		return
	}
	top := "╭" + strings.Repeat("─", innerWidth+2) + "╮"
	divider := "├" + strings.Repeat("─", innerWidth+2) + "┤"
	bottom := "╰" + strings.Repeat("─", innerWidth+2) + "╯"

	fmt.Fprintln(w, paint(data.Color, "1;36", top))
	fmt.Fprintln(w, paint(data.Color, "1;97", row("KFUSE STOPPED THE BLEED")))
	fmt.Fprintln(w, paint(data.Color, "1;97", row("LOCAL-FIRST AGENT GUARD")))
	fmt.Fprintln(w, paint(data.Color, "1;36", divider))
	fmt.Fprintln(w, paint(data.Color, "1;92", row(pair("$ SAVED", fmt.Sprintf("+$%.2f", maxFloat(data.EstimatedSavedUSD, 0))))))
	fmt.Fprintln(w, row(pair("LOOPS BROKEN", fmt.Sprintf("%d", maxInt(data.LoopsBroken, 0)))))
	fmt.Fprintln(w, paint(data.Color, "1;91", row(pair("DESTRUCTIVE TOOLS BLOCKED", fmt.Sprintf("%d", maxInt(data.ToolsBlocked, 0))))))
	fmt.Fprintln(w, row(pair("SECRET LEAKS STOPPED", fmt.Sprintf("%d", maxInt(data.SecretsPrevented, 0)))))
	fmt.Fprintln(w, paint(data.Color, "1;36", divider))
	fmt.Fprintln(w, row(pair("SESSION BUDGET", moneyPair(data.SessionSpendUSD, data.SessionLimitUSD))))
	fmt.Fprintln(w, row(pair("MODE", strings.ToUpper(strings.TrimSpace(data.Mode)))))
	fmt.Fprintln(w, paint(data.Color, "1;36", divider))
	fmt.Fprintln(w, paint(data.Color, "1;97", row("kfuse.dev")))
	fmt.Fprintln(w, paint(data.Color, "2;37", row("local-first · stdlib Go · MIT")))
	fmt.Fprintln(w, paint(data.Color, "1;36", bottom))
}

func paint(enabled bool, code, text string) string {
	if !enabled {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func moneyPair(spent, limit float64) string {
	if limit > 0 {
		return fmt.Sprintf("$%.2f / $%.2f", maxFloat(spent, 0), limit)
	}
	return fmt.Sprintf("$%.2f / NO CAP", maxFloat(spent, 0))
}

func pair(label, value string) string {
	if value == "" {
		value = "-"
	}
	return fmt.Sprintf("%-28s%21s", label, value)
}

func row(text string) string {
	text = truncate(text, innerWidth)
	return "│ " + text + strings.Repeat(" ", innerWidth-utf8.RuneCountInString(text)) + " │"
}

func truncate(text string, width int) string {
	if utf8.RuneCountInString(text) <= width {
		return text
	}
	if width <= 3 {
		return string([]rune(text)[:width])
	}
	runes := []rune(text)
	return string(runes[:width-3]) + "..."
}

func maxFloat(value, minimum float64) float64 {
	if value < minimum {
		return minimum
	}
	return value
}

func maxInt(value, minimum int) int {
	if value < minimum {
		return minimum
	}
	return value
}
