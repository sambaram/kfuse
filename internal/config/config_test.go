package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := Default()
	if cfg.BudgetUSD != 2.00 || cfg.Mode != "redact" || cfg.Port != 8787 {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.AnthropicUpstream != "https://api.anthropic.com" || cfg.OpenAIUpstream != "https://api.openai.com" {
		t.Fatalf("default upstreams = %+v", cfg)
	}
	if len(cfg.Allowlist) != 0 {
		t.Fatalf("default allowlist = %v, want none (scanner supplies examples)", cfg.Allowlist)
	}
}

func TestDefaultPathEndsWithKfuseConfig(t *testing.T) {
	path, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	wantSuffix := filepath.Join(".kfuse", "config.yaml")
	if !strings.HasSuffix(path, wantSuffix) {
		t.Fatalf("path = %q, want suffix %q", path, wantSuffix)
	}
}

func TestMissingConfigReturnsDefaults(t *testing.T) {
	cfg, err := LoadFile(filepath.Join(t.TempDir(), "missing.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	if cfg.BudgetUSD != want.BudgetUSD || cfg.Mode != want.Mode || cfg.Port != want.Port ||
		cfg.AnthropicUpstream != want.AnthropicUpstream ||
		cfg.OpenAIUpstream != want.OpenAIUpstream ||
		!slices.Equal(cfg.Allowlist, want.Allowlist) {
		t.Fatalf("cfg = %+v, want defaults", cfg)
	}
}

func TestAllowlistConfigSupportsListsAndRepeatedKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `allowlist:
  - AKIAIOSFODNN7EXAMPLE
  - "re:^sk-ant-fixture-[0-9]+$"
allowlist: "literal-fixture"  # repeated keys append
allowlist:
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"AKIAIOSFODNN7EXAMPLE", "re:^sk-ant-fixture-[0-9]+$", "literal-fixture"}
	if !slices.Equal(cfg.Allowlist, want) {
		t.Fatalf("allowlist = %v, want %v", cfg.Allowlist, want)
	}
}

func TestLoadFlatConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `# kfuse config
budget: 1.25
mode: block
port: 9090
anthropic_upstream: "http://127.0.0.1:1234"
openai_upstream: https://api.openai.com # comment
unknown_future_key: ignored
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 1.25 || cfg.Mode != "block" || cfg.Port != 9090 {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.AnthropicUpstream != "http://127.0.0.1:1234" || cfg.OpenAIUpstream != "https://api.openai.com" {
		t.Fatalf("upstreams = %+v", cfg)
	}
}

func TestBudgetAlias(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("budget_usd: 0.75\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 0.75 {
		t.Fatalf("budget = %v", cfg.BudgetUSD)
	}
}

func TestInvalidConfigValuesFailClosed(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"zero budget", "budget: 0\n"},
		{"negative budget", "budget: -1\n"},
		{"nan budget", "budget: NaN\n"},
		{"invalid mode", "mode: allow\n"},
		{"zero port", "port: 0\n"},
		{"port too high", "port: 70000\n"},
		{"non-numeric port", "port: http\n"},
		{"invalid upstream", "anthropic_upstream: ftp://example.com\n"},
		{"malformed line", "budget 2\n"},
		{"empty allowlist entry", "allowlist: \"\"\n"},
		{"empty allowlist regex", "allowlist: \"re:\"\n"},
		{"invalid allowlist regex", "allowlist: \"re:[abc\"\n"},
		{"orphan list item", "- AKIAIOSFODNN7EXAMPLE\n"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadFile(path); err == nil {
				t.Fatal("expected config error")
			}
		})
	}
}

func TestQuotedCommentMarkerIsPreserved(t *testing.T) {
	value := stripComment(`"value # not a comment" # comment`)
	if value != `"value # not a comment"` {
		t.Fatalf("stripComment = %q", value)
	}
}
