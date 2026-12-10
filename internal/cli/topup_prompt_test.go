package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestPromptSessionTopUp(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want float64
	}{
		{name: "enter continues", in: "\n", want: AskTopUpUSD},
		{name: "blank line continues", in: "   \n", want: AskTopUpUSD},
		{name: "q stops", in: "q\n", want: 0},
		{name: "Q stops", in: "Q\n", want: 0},
		{name: "quit stops", in: "quit\n", want: 0},
		{name: "other stops", in: "n\n", want: 0},
		{name: "eof stops", in: "", want: 0},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			got := PromptSessionTopUp(strings.NewReader(test.in), &out, 2, 2)
			if got != test.want {
				t.Fatalf("top-up = %v, want %v", got, test.want)
			}
			text := out.String()
			want := "Hit session cap ($2.00/$2.00). Press [Enter] to add $5.00 and continue, or 'q' to stop:"
			if !strings.Contains(text, want) {
				t.Fatalf("prompt = %q", text)
			}
		})
	}
}
