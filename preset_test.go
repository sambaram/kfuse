package preset

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/config"
)

func TestPresetsLoadAndParse(t *testing.T) {
	tests := []struct {
		name       string
		budget     float64
		mode       string
		loop       int
		guardrails bool
		needles    []string
	}{
		{
			name:       "nextjs",
			budget:     5,
			mode:       "redact",
			loop:       3,
			guardrails: true,
			needles:    []string{".env*", "next.config.*", ".github/workflows/", "rm -rf", "git push --force"},
		},
		{
			name:       "python-ml",
			budget:     15,
			mode:       "redact",
			loop:       3,
			guardrails: true,
			needles:    []string{"data/", "checkpoints/", "*.pt", "*.safetensors"},
		},
		{
			name:       "strict-prod",
			budget:     5,
			mode:       "block",
			loop:       2,
			guardrails: true,
			needles:    []string{"git push", "docker rm", "kubectl delete", "terraform destroy", "loop_threshold: 2", "virtual_keys: true", "fail_open: false"},
		},
	}
	names := List()
	if len(names) != len(tests) {
		t.Fatalf("presets = %v", names)
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			body, err := Read(test.name)
			if err != nil {
				t.Fatal(err)
			}
			text := string(body)
			for _, needle := range test.needles {
				if !strings.Contains(text, needle) {
					t.Fatalf("preset %s missing %q:\n%s", test.name, needle, text)
				}
			}
			path := filepath.Join(t.TempDir(), ".kfuse.yaml")
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.LoadFile(path)
			if err != nil {
				t.Fatalf("preset does not parse: %v", err)
			}
			if cfg.BudgetUSD != test.budget || cfg.Mode != test.mode || cfg.LoopThreshold != test.loop || cfg.Guardrails != test.guardrails {
				t.Fatalf("parsed = budget %v mode %s loop %d guardrails %v", cfg.BudgetUSD, cfg.Mode, cfg.LoopThreshold, cfg.Guardrails)
			}
		})
	}
}

func TestReadRejectsUnknownPreset(t *testing.T) {
	for _, name := range []string{"", "../nextjs", `..\nextjs`, "nope", "nextjs/extra"} {
		if _, err := Read(name); err == nil {
			t.Fatalf("expected error for %q", name)
		}
	}
}
