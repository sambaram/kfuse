package config

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultDeepSeekUpstream(t *testing.T) {
	if got := Default().DeepSeekUpstream; got != DefaultDeepSeek {
		t.Fatalf("default deepseek upstream = %q, want %q", got, DefaultDeepSeek)
	}
	if DefaultDeepSeek != "https://api.deepseek.com" {
		t.Fatalf("default deepseek origin = %q", DefaultDeepSeek)
	}
}

func TestUpstreamsBlockAndFallbackRates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `deepseek_upstream: https://deepseek.example
custom_upstreams:
  litellm: http://127.0.0.1:4000
upstreams:
  my-vllm: http://127.0.0.1:8000
  groq: "https://api.groq.com"
fallback_input_per_1m: 0.50
fallback_output_per_1m: 1.50
budget: 4.00
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"my-vllm": "http://127.0.0.1:8000",
		"groq":    "https://api.groq.com",
	}
	if !maps.Equal(cfg.Upstreams, want) {
		t.Fatalf("upstreams = %v, want %v", cfg.Upstreams, want)
	}
	if cfg.CustomUpstreams["litellm"] != "http://127.0.0.1:4000" {
		t.Fatalf("custom upstreams = %v", cfg.CustomUpstreams)
	}
	if cfg.DeepSeekUpstream != "https://deepseek.example" {
		t.Fatalf("deepseek upstream = %q", cfg.DeepSeekUpstream)
	}
	if cfg.FallbackInputPer1M != 0.50 || cfg.FallbackOutputPer1M != 1.50 {
		t.Fatalf("fallback rates = %v/%v", cfg.FallbackInputPer1M, cfg.FallbackOutputPer1M)
	}
	if cfg.BudgetUSD != 4.00 {
		t.Fatalf("budget after upstream blocks = %v", cfg.BudgetUSD)
	}
}

func TestUpstreamsAliasValidationFailsClosed(t *testing.T) {
	tests := map[string]string{
		"reserved alias":     "upstreams:\n  openai: https://example.com\n",
		"reserved deepseek":  "upstreams:\n  deepseek: https://example.com\n",
		"reserved dynamic":   "upstreams:\n  upstream: https://example.com\n",
		"invalid origin":     "upstreams:\n  vllm: ftp://example.com\n",
		"origin with path":   "upstreams:\n  vllm: https://example.com/v1\n",
		"invalid alias name": "upstreams:\n  bad name: https://example.com\n",
		"duplicate alias":    "upstreams:\n  vllm: https://a.example\n  vllm: https://b.example\n",
	}
	for name, content := range tests {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(path); err == nil {
			t.Fatalf("%s: expected a config error", name)
		}
	}
}

func TestReservedRouteName(t *testing.T) {
	for _, name := range []string{"anthropic", "openai", "gemini", "openrouter", "grok", "deepseek", "custom", "upstream", "OPENAI"} {
		if !IsReservedRouteName(name) {
			t.Fatalf("%q must be reserved", name)
		}
	}
	for _, name := range []string{"my-vllm", "groq", "litellm", "ollama"} {
		if IsReservedRouteName(name) {
			t.Fatalf("%q must not be reserved", name)
		}
	}
}

func TestFallbackRatesRequireBothKeys(t *testing.T) {
	tests := map[string]string{
		"input only":  "fallback_input_per_1m: 0.50\n",
		"output only": "fallback_output_per_1m: 1.50\n",
	}
	for name, content := range tests {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadFile(path)
		if err == nil || !strings.Contains(err.Error(), "must be set together") {
			t.Fatalf("%s: err = %v, want a paired-rate error", name, err)
		}
	}
}

func TestFallbackRatesRejectInvalidValues(t *testing.T) {
	contents := []string{
		"fallback_input_per_1m: 0\nfallback_output_per_1m: 1\n",
		"fallback_input_per_1m: -1\nfallback_output_per_1m: 1\n",
		"fallback_input_per_1m: NaN\nfallback_output_per_1m: 1\n",
		"fallback_input_per_1m: 1\nfallback_output_per_1m: 1\nfallback_input_per_1m: 2\n",
	}
	for _, content := range contents {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(path); err == nil {
			t.Fatalf("expected a config error for %q", content)
		}
	}
}

func TestUpstreamsMergeOntoBaseWithoutMutatingIt(t *testing.T) {
	base := Default()
	base.Upstreams = map[string]string{
		"keep": "https://keep.example",
		"vllm": "http://127.0.0.1:8000",
	}
	path := filepath.Join(t.TempDir(), ".kfuse.yaml")
	content := "upstreams:\n  vllm: http://127.0.0.1:9000\n  extra: https://extra.example\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFileOnto(path, base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstreams["vllm"] != "http://127.0.0.1:9000" ||
		cfg.Upstreams["extra"] != "https://extra.example" ||
		cfg.Upstreams["keep"] != "https://keep.example" {
		t.Fatalf("merged upstreams = %v", cfg.Upstreams)
	}
	if base.Upstreams["vllm"] != "http://127.0.0.1:8000" || len(base.Upstreams) != 2 {
		t.Fatalf("base config was mutated: %v", base.Upstreams)
	}
}
