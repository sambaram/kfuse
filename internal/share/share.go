// Package share renders a copy-pasteable, sanitized impact card.
package share

import (
	"fmt"
	"io"
	"strings"
)

const innerWidth = 54

// Data contains aggregate outcomes only. It intentionally has no paths,
// project names, prompts, model names, hostnames, or secret values.
type Data struct {
	EstimatedSavedUSD float64
	LoopsBroken       int
	SecretsPrevented  int
}

// Render writes a plain-text social sharing card with no ANSI escapes.
func Render(w io.Writer, data Data) {
	if w == nil {
		return
	}
	border := "+" + strings.Repeat("-", innerWidth) + "+"
	fmt.Fprintln(w, border)
	fmt.Fprintln(w, row(center("KFUSE STOPPED THE BLEED", innerWidth-2)))
	fmt.Fprintln(w, border)
	fmt.Fprintln(w, row(fmt.Sprintf("Estimated spend saved  ~$%.2f", maxFloat(data.EstimatedSavedUSD, 0))))
	fmt.Fprintln(w, row(fmt.Sprintf("Tool loops broken      %d", maxInt(data.LoopsBroken, 0))))
	fmt.Fprintln(w, row(fmt.Sprintf("Secret leaks stopped   %d", maxInt(data.SecretsPrevented, 0))))
	fmt.Fprintln(w, border)
	fmt.Fprintln(w, row("Free forever for individual developers"))
	fmt.Fprintln(w, row("MIT - local-first - stdlib Go"))
	fmt.Fprintln(w, row("github.com/sambaram/kfuse"))
	fmt.Fprintln(w, border)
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
