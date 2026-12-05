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
			data: Data{EstimatedSavedUSD: 12.34, LoopsBroken: 7, SecretsPrevented: 3},
			want: []string{"~$12.34", "7", "3", "Free forever", "MIT", "github.com/sambaram/kfuse"},
		},
		{
			name: "empty",
			data: Data{},
			want: []string{"~$0.00", "Tool loops broken      0", "Secret leaks stopped   0"},
		},
		{
			name: "negative values are clamped",
			data: Data{EstimatedSavedUSD: -1, LoopsBroken: -2, SecretsPrevented: -3},
			want: []string{"~$0.00", "Tool loops broken      0", "Secret leaks stopped   0"},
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
		})
	}
}
