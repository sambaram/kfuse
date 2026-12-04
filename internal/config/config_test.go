package config

import (
	"maps"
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
	if cfg.GeminiUpstream != DefaultGemini || cfg.OpenRouterUpstream != DefaultOpenRouter {
		t.Fatalf("default multi-provider upstreams = %+v", cfg)
	}
	if cfg.DailyBudgetUSD != 0 {
		t.Fatalf("default daily budget = %v, want 0 (disabled)", cfg.DailyBudgetUSD)
	}
	if len(cfg.CustomUpstreams) != 0 {
		t.Fatalf("default custom upstreams = %v", cfg.CustomUpstreams)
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

func TestLoadMultiProviderAndCustomUpstreams(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `daily_budget: 4.25
gemini_upstream: http://127.0.0.1:9000
openrouter_upstream: "https://proxy.example"
custom_upstreams:
  litellm: http://127.0.0.1:4000
  ollama: https://ollama.example
budget: 2.5
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DailyBudgetUSD != 4.25 {
		t.Fatalf("daily budget = %v", cfg.DailyBudgetUSD)
	}
	if cfg.GeminiUpstream != "http://127.0.0.1:9000" || cfg.OpenRouterUpstream != "https://proxy.example" {
		t.Fatalf("upstreams = %+v", cfg)
	}
	if cfg.BudgetUSD != 2.5 {
		t.Fatalf("budget after custom block = %v", cfg.BudgetUSD)
	}
	want := map[string]string{
		"litellm": "http://127.0.0.1:4000",
		"ollama":  "https://ollama.example",
	}
	if !maps.Equal(cfg.CustomUpstreams, want) {
		t.Fatalf("custom upstreams = %v, want %v", cfg.CustomUpstreams, want)
	}
}

func TestRepeatedCustomUpstreamBlocksMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `custom_upstreams:
  first: http://127.0.0.1:1111
custom_upstreams:
  second: http://127.0.0.1:2222
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CustomUpstreams) != 2 || cfg.CustomUpstreams["first"] == "" || cfg.CustomUpstreams["second"] == "" {
		t.Fatalf("custom upstreams = %v", cfg.CustomUpstreams)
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
		{"negative daily budget", "daily_budget: -1\n"},
		{"nan daily budget", "daily_budget: NaN\n"},
		{"non-numeric daily budget", "daily_budget: tomorrow\n"},
		{"invalid gemini upstream", "gemini_upstream: ftp://example.com\n"},
		{"gemini upstream with path", "gemini_upstream: https://example.com/v1beta\n"},
		{"invalid openrouter upstream", "openrouter_upstream: not-a-url\n"},
		{"inline custom upstreams", "custom_upstreams: litellm=http://127.0.0.1:4000\n"},
		{"invalid custom route name", "custom_upstreams:\n  bad name: http://127.0.0.1:4000\n"},
		{"custom upstream with path", "custom_upstreams:\n  local: http://127.0.0.1:4000/v1\n"},
		{"custom upstream missing colon", "custom_upstreams:\n  litellm http://127.0.0.1:4000\n"},
		{"duplicate custom upstream", "custom_upstreams:\n  local: http://127.0.0.1:4000\n  local: http://127.0.0.1:4001\n"},
		{"duplicate custom upstream across blocks", "custom_upstreams:\n  local: http://127.0.0.1:4000\ncustom_upstreams:\n  local: http://127.0.0.1:4001\n"},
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
