package share

import (
	"bytes"
	"strings"
	"testing"
)

func TestRenderShareCardIsSanitizedAndShareable(t *testing.T) {
	tests := []struct {
		name string
		data Data
		want []string
	}{
		{
			name: "normal",
			data: Data{
				EstimatedSavedUSD: 12.34,
				LoopsBroken:       7,
				SecretsPrevented:  3,
				ToolsBlocked:      2,
				SessionSpendUSD:   0.40,
				SessionLimitUSD:   2,
				Mode:              "redact",
			},
			want: []string{
				"+$12.34", "LOOPS BROKEN", "DESTRUCTIVE TOOLS BLOCKED",
				"$0.40 / $2.00", "REDACT", "kfuse.dev", "MIT",
			},
		},
		{
			name: "empty",
			data: Data{},
			want: []string{"+$0.00", "LOOPS BROKEN", "DESTRUCTIVE TOOLS BLOCKED", "kfuse.dev"},
		},
		{
			name: "negative values are clamped",
			data: Data{EstimatedSavedUSD: -1, LoopsBroken: -2, SecretsPrevented: -3},
			want: []string{"+$0.00", "LOOPS BROKEN", "SECRET LEAKS STOPPED"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			Render(&out, test.data)
			text := out.String()
			for _, want := range test.want {
				if !strings.Contains(text, want) {
					t.Fatalf("share card missing %q:\n%s", want, text)
				}
			}
			for _, forbidden := range []string{"/home/", `C:\`, "prompt", "secret=", "api_key=", "model="} {
				if strings.Contains(strings.ToLower(text), strings.ToLower(forbidden)) {
					t.Fatalf("share card contains forbidden value %q:\n%s", forbidden, text)
				}
			}
			if strings.Contains(text, "\x1b[") {
				t.Fatal("share card contains ANSI escapes")
			}
			if lines := strings.Count(strings.TrimSpace(text), "\n") + 1; lines > 18 {
				t.Fatalf("share card is not compact: %d lines\n%s", lines, text)
			}
		})
	}
}

func TestColorAddsANSIToTheSameCard(t *testing.T) {
	var out bytes.Buffer
	Render(&out, Data{
		EstimatedSavedUSD: 1,
		SessionSpendUSD:   0.1,
		SessionLimitUSD:   1,
		Mode:              "block",
		Color:             true,
	})
	text := out.String()
	for _, want := range []string{"\x1b[", "$ SAVED", "$0.10 / $1.00", "BLOCK", "kfuse.dev"} {
		if !strings.Contains(text, want) {
			t.Fatalf("colored card missing %q:\n%s", want, text)
		}
	}
}
