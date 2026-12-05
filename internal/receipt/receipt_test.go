package receipt

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderIncludesSanitizedTotalsAndTopEntries(t *testing.T) {
	var out bytes.Buffer
	Render(&out, Data{
		SessionSpendUSD:   1.25,
		SessionLimitUSD:   2.00,
		DailySpendUSD:     4.50,
		DailyLimitUSD:     10.00,
		EstimatedSavedUSD: 3.40,
		LoopsBroken:       2,
		BudgetTrips:       1,
		SecretsRedacted:   4,
		SecretsBlocked:    1,
		Models: map[string]float64{
			"claude-sonnet-5": 0.80,
			"gpt-4o":          1.60,
			"gemini-2.5-pro":  0.20,
		},
		Tools: map[string]int{
			"bash":  3,
			"apply": 1,
		},
	})
	text := out.String()
	for _, want := range []string{
		"KFUSE RECEIPT",
		"Session spend",
		"$1.25 / $2.00",
		"Daily spend",
		"$4.50 / $10.00",
		"Estimated saved",
		"~$3.40",
		"Loops broken",
		"Secrets",
		"4 redacted / 1 blocked",
		"Top models",
		"gpt-4o",
		"Top tools",
		"bash",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("receipt missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Fatalf("receipt contains ANSI escapes:\n%q", text)
	}
	gpt := strings.Index(text, "gpt-4o")
	claude := strings.Index(text, "claude-sonnet-5")
	if gpt < 0 || claude < 0 || gpt > claude {
		t.Fatalf("models are not sorted by cost:\n%s", text)
	}
	if strings.Contains(text, "sk-ant") || strings.Contains(text, "password") {
		t.Fatalf("receipt contains forbidden material:\n%s", text)
	}
}

func TestRenderWithoutCapsOrBreakdowns(t *testing.T) {
	var out bytes.Buffer
	Render(&out, Data{SessionSpendUSD: 0.10})
	text := out.String()
	if !strings.Contains(text, "$0.10 / (no cap)") {
		t.Fatalf("missing no-cap rendering:\n%s", text)
	}
	if strings.Contains(text, "Top models") || strings.Contains(text, "Top tools") {
		t.Fatalf("empty breakdowns should be omitted:\n%s", text)
	}
}

func TestRenderBoundsLongLabels(t *testing.T) {
	var out bytes.Buffer
	long := strings.Repeat("m", 200)
	Render(&out, Data{Models: map[string]float64{long: 1}})
	for _, line := range strings.Split(out.String(), "\n") {
		if len(line) > innerWidth+2+20 {
			t.Fatalf("line too wide (%d): %q", len(line), line)
		}
	}
}
