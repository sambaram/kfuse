package config

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/sandbox"
)

func TestDefaultEnvAllowlistKeepsProviderKeys(t *testing.T) {
	cfg := Default()
	want := []string{
		"ANTHROPIC_API_KEY",
		"ANTHROPIC_AUTH_TOKEN",
		"OPENAI_API_KEY",
		"GEMINI_API_KEY",
		"DEEPSEEK_API_KEY",
		"OPENROUTER_API_KEY",
		"XAI_API_KEY",
		"GROK_API_KEY",
	}
	for _, name := range want {
		if !slices.Contains(cfg.EnvAllowlist, name) {
			t.Fatalf("default env_allowlist %v is missing %s", cfg.EnvAllowlist, name)
		}
	}
	cleaned, removed := sandbox.PrepareEnv(
		[]string{
			"ANTHROPIC_API_KEY=sk-ant-fixture",
			"ANTHROPIC_AUTH_TOKEN=fixture-token",
			"OPENAI_API_KEY=sk-fixture",
			"GEMINI_API_KEY=fixture-gemini",
			"DEEPSEEK_API_KEY=fixture-deepseek",
			"OPENROUTER_API_KEY=fixture-openrouter",
			"XAI_API_KEY=fixture-xai",
			"GROK_API_KEY=fixture-grok",
			"GITHUB_TOKEN=ghp_fixture",
			"AWS_SECRET_ACCESS_KEY=fixture",
		},
		cfg.EnvAllowlist,
	)
	joined := strings.Join(cleaned, "\n")
	for _, name := range want {
		if !strings.Contains(joined, name+"=") {
			t.Fatalf("default env_allowlist scrubbed provider key %s: %v", name, cleaned)
		}
	}
	for _, name := range []string{"GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY"} {
		if strings.Contains(joined, name) {
			t.Fatalf("non-provider credential %s survived scrubbing: %v", name, cleaned)
		}
	}
	if len(removed) != 2 {
		t.Fatalf("removed = %v, want GITHUB_TOKEN and AWS_SECRET_ACCESS_KEY", removed)
	}
}

func TestEnvAllowlistConfigAddsAndRemoves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(
		"env_allowlist:\n"+
			"  - DEPLOY_TOKEN\n"+
			"  - \"!OPENAI_API_KEY\"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(cfg.EnvAllowlist, "DEPLOY_TOKEN") {
		t.Fatalf("configured env_allowlist entry missing: %v", cfg.EnvAllowlist)
	}
	if slices.Contains(cfg.EnvAllowlist, "OPENAI_API_KEY") {
		t.Fatalf("explicit removal left OPENAI_API_KEY allowlisted: %v", cfg.EnvAllowlist)
	}
	if !slices.Contains(cfg.EnvAllowlist, "ANTHROPIC_API_KEY") {
		t.Fatalf("unrelated default provider key was removed: %v", cfg.EnvAllowlist)
	}

	inline := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(inline, []byte("env_allowlist: \"!GEMINI_API_KEY\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFile(inline)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(cfg.EnvAllowlist, "GEMINI_API_KEY") {
		t.Fatalf("inline removal left GEMINI_API_KEY allowlisted: %v", cfg.EnvAllowlist)
	}
	if !slices.Contains(cfg.EnvAllowlist, "OPENAI_API_KEY") {
		t.Fatalf("inline removal touched other defaults: %v", cfg.EnvAllowlist)
	}
}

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
	if cfg.DailyBudgetUSD != DefaultDailyBudgetUSD {
		t.Fatalf("default daily budget = %v, want %v", cfg.DailyBudgetUSD, DefaultDailyBudgetUSD)
	}
	if len(cfg.CustomUpstreams) != 0 {
		t.Fatalf("default custom upstreams = %v", cfg.CustomUpstreams)
	}
	if len(cfg.Allowlist) != 0 {
		t.Fatalf("default allowlist = %v, want none (scanner supplies examples)", cfg.Allowlist)
	}
	if cfg.LoopThreshold != DefaultLoopThreshold || cfg.LoopWindowSec != DefaultLoopWindowSec {
		t.Fatalf("default loop = %d/%d", cfg.LoopThreshold, cfg.LoopWindowSec)
	}
	if cfg.GrokUpstream != DefaultGrok {
		t.Fatalf("default grok upstream = %q", cfg.GrokUpstream)
	}
	if !cfg.AutoUpdatePricing {
		t.Fatal("auto_update_pricing must default to true")
	}
	if cfg.WarnAt != 0.5 {
		t.Fatalf("default warn_at = %v, want 0.5", cfg.WarnAt)
	}
	if cfg.DowngradeAt != 0 || cfg.FallbackModel != "" {
		t.Fatalf("default downgrade config = %+v", cfg)
	}
	if !cfg.Guardrails {
		t.Fatal("guardrails must default to true")
	}
	if len(cfg.DenyShell) != 0 || len(cfg.DenyPaths) != 0 {
		t.Fatalf("default deny lists = shell %v paths %v, want empty so built-ins apply", cfg.DenyShell, cfg.DenyPaths)
	}
}

func TestGuardrailConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(
		"guardrails: true\n"+
			"deny_shell:\n"+
			"  - \"rm -r\"\n"+
			"  - docker rm\n"+
			"deny_paths:\n"+
			"  - .github/workflows/\n"+
			"  - .kfuse.yaml\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Guardrails || !slices.Equal(cfg.DenyShell, []string{"rm -r", "docker rm"}) ||
		!slices.Equal(cfg.DenyPaths, []string{".github/workflows/", ".kfuse.yaml"}) {
		t.Fatalf("guardrail config = %+v", cfg)
	}

	inline := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(inline, []byte(
		"guardrails: true\ndeny_shell: git push --force\ndeny_paths: secrets/\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFile(inline)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.DenyShell, []string{"git push --force"}) || !slices.Equal(cfg.DenyPaths, []string{"secrets/"}) {
		t.Fatalf("inline guardrail config = %+v", cfg)
	}
}

func TestGuardrailConfigRejectsInvalidValues(t *testing.T) {
	for _, content := range []string{
		"guardrails: sometimes\n",
		"guardrails: true\ndeny_paths:\n  - \" \"\n",
		"offline: maybe\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(path); err == nil {
			t.Fatalf("invalid guardrail config accepted: %q", content)
		}
	}
}

func TestOfflineConfigDisablesPricingRefresh(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(
		"offline: true\nauto_update_pricing: true\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Offline || !cfg.AutoUpdatePricing {
		t.Fatalf("offline config = %+v", cfg)
	}
}

func TestShadowAndDowngradeConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(
		"mode: shadow\ndowngrade_at: 0.80\nfallback_model: gpt-4o-mini\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "shadow" || cfg.DowngradeAt != 0.80 || cfg.FallbackModel != "gpt-4o-mini" {
		t.Fatalf("shadow/downgrade config = %+v", cfg)
	}

	for _, content := range []string{
		"warn_at: -0.1\n",
		"warn_at: 1.1\n",
		"warn_at: NaN\n",
		"downgrade_at: -0.1\n",
		"downgrade_at: 1.1\n",
		"downgrade_at: NaN\n",
		"mode: observe\n",
	} {
		invalid := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(invalid, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(invalid); err == nil {
			t.Fatalf("invalid config accepted: %q", content)
		}
	}
}

func TestZeroConfigBudgetWhenNoFileExists(t *testing.T) {
	setTempHome(t)
	workspace := t.TempDir()

	cfg, err := loadFrom(workspace)
	if err != nil {
		t.Fatalf("loadFrom() error: %v", err)
	}
	if cfg.BudgetUSD != ZeroConfigBudgetUSD {
		t.Fatalf("zero-config budget = %v, want %v", cfg.BudgetUSD, ZeroConfigBudgetUSD)
	}
	if cfg.Mode != DefaultMode {
		t.Fatalf("zero-config mode = %q, want %q", cfg.Mode, DefaultMode)
	}
	if !cfg.Guardrails {
		t.Fatal("zero-config guardrails must be on")
	}
	if len(cfg.DenyShell) != 0 || len(cfg.DenyPaths) != 0 {
		t.Fatalf("zero-config deny lists = shell %v paths %v, want empty so built-ins apply", cfg.DenyShell, cfg.DenyPaths)
	}
}

func TestConfiguredBudgetWinsOverZeroConfigDefault(t *testing.T) {
	home := setTempHome(t)
	dir := filepath.Join(home, ".kfuse")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte("budget: 3.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	workspace := t.TempDir()

	cfg, err := loadFrom(workspace)
	if err != nil {
		t.Fatalf("loadFrom() error: %v", err)
	}
	if cfg.BudgetUSD != 3.00 {
		t.Fatalf("configured budget = %v, want 3.00", cfg.BudgetUSD)
	}
}

func TestUpstreamEnvOverrides(t *testing.T) {
	env := func(values map[string]string) func(string) (string, bool) {
		return func(key string) (string, bool) {
			value, ok := values[key]
			return value, ok
		}
	}
	cfg, err := applyEnv(Default(), env(map[string]string{
		EnvAnthropicUpstream: "https://litellm.internal",
		EnvOpenAIUpstream:    "  https://azure-gateway.internal  ",
	}))
	if err != nil {
		t.Fatalf("applyEnv() error: %v", err)
	}
	if cfg.AnthropicUpstream != "https://litellm.internal" {
		t.Fatalf("anthropic upstream = %q", cfg.AnthropicUpstream)
	}
	if cfg.OpenAIUpstream != "https://azure-gateway.internal" {
		t.Fatalf("openai upstream = %q", cfg.OpenAIUpstream)
	}

	for _, test := range []struct {
		name  string
		key   string
		value string
	}{
		{"anthropic with a path", EnvAnthropicUpstream, "https://gateway.internal/anthropic"},
		{"openai not a URL", EnvOpenAIUpstream, "not-a-url"},
		{"openai without a scheme", EnvOpenAIUpstream, "gateway.internal:8080"},
	} {
		if _, err := applyEnv(Default(), env(map[string]string{test.key: test.value})); err == nil {
			t.Fatalf("%s was accepted", test.name)
		}
	}
}

func TestAutoUpdatePricingCanBeDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("auto_update_pricing: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AutoUpdatePricing {
		t.Fatal("auto_update_pricing: false was not honored")
	}

	invalid := filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(invalid, []byte("auto_update_pricing: sometimes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(invalid); err == nil {
		t.Fatal("invalid auto_update_pricing value was accepted")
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

func TestLoadModelPricingBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `budget: 1.00
model_pricing:
  gpt-5.4:
    input: 1.25
    output: 10
    cache_read: 0.125
    cache_write: 0
  custom/model:
    input: "2.5"
    output: 4.5
    ignored_future_rate: 99
    # comment inside the block
  us.anthropic.claude-v1:0:
    input: 3
budget: 2.00
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 2.00 {
		t.Fatalf("budget after model_pricing block = %v", cfg.BudgetUSD)
	}
	if len(cfg.ModelPricing) != 3 {
		t.Fatalf("model pricing = %+v", cfg.ModelPricing)
	}
	gpt := cfg.ModelPricing["gpt-5.4"]
	if gpt.Input != 1.25 || gpt.Output != 10 || gpt.CacheRead != 0.125 || gpt.CacheWrite != 0 {
		t.Fatalf("gpt-5.4 pricing = %+v", gpt)
	}
	custom := cfg.ModelPricing["custom/model"]
	if custom.Input != 2.5 || custom.Output != 4.5 {
		t.Fatalf("custom model pricing = %+v", custom)
	}
	bedrock := cfg.ModelPricing["us.anthropic.claude-v1:0"]
	if bedrock.Input != 3 {
		t.Fatalf("colon model ID pricing = %+v", bedrock)
	}
}

func TestModelPricingValidation(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"inline block", "model_pricing: gpt-5.4\n"},
		{"rate before model", "model_pricing:\n  input: 2.0\n"},
		{"model without rates", "model_pricing:\n  gpt-5.4:\n"},
		{"model header with value", "model_pricing:\n  gpt-5.4: 1.0\n"},
		{"empty model ID", "model_pricing:\n  :\n    input: 1\n"},
		{"negative rate", "model_pricing:\n  gpt-5.4:\n    input: -1\n"},
		{"non-numeric rate", "model_pricing:\n  gpt-5.4:\n    input: cheap\n"},
		{"duplicate rate", "model_pricing:\n  gpt-5.4:\n    input: 1\n    input: 2\n"},
		{"unknown-only rates", "model_pricing:\n  gpt-5.4:\n    future_rate: 1\n"},
		{"duplicate model", "model_pricing:\n  gpt-5.4:\n    input: 1\n  gpt-5.4:\n    input: 2\n"},
		{
			"duplicate model across blocks",
			"model_pricing:\n  m:\n    input: 1\nmodel_pricing:\n  m:\n    input: 2\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadFile(path); err == nil {
				t.Fatal("expected model_pricing error")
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

func TestLoadGrokLoopAndIgnoreEnterpriseKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `grok_upstream: https://grok-proxy.example.com
loop_threshold: 5
loop_window_sec: 10
control_plane_url: https://control.example.com
team_token: org-token-value
slack_webhook_url: https://hooks.slack.com/services/T000/B000/XXXX
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GrokUpstream != "https://grok-proxy.example.com" {
		t.Fatalf("grok upstream = %q", cfg.GrokUpstream)
	}
	if cfg.LoopThreshold != 5 || cfg.LoopWindowSec != 10 {
		t.Fatalf("loop config = %d/%d", cfg.LoopThreshold, cfg.LoopWindowSec)
	}
}

func TestLoopModeConfig(t *testing.T) {
	if cfg := Default(); cfg.LoopMode != "smart" {
		t.Fatalf("default loop mode = %q, want smart", cfg.LoopMode)
	}
	tests := []struct {
		name    string
		content string
		want    string
		wantErr bool
	}{
		{"default", "budget: 3.00\n", "smart", false},
		{"exact", "loop_mode: exact\n", "exact", false},
		{"content-free", "loop_mode: content-free\n", "content-free", false},
		{"smart", "loop_mode: smart\n", "smart", false},
		{"case insensitive", "loop_mode: SMART\n", "smart", false},
		{"invalid", "loop_mode: fuzzy\n", "", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadFile(path)
			if test.wantErr {
				if err == nil {
					t.Fatal("expected config error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.LoopMode != test.want {
				t.Fatalf("loop_mode = %q, want %q", cfg.LoopMode, test.want)
			}
		})
	}
}

func TestLoopZeroDisablesDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("loop_threshold: 0\nloop_window_sec: 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LoopThreshold != 0 || cfg.LoopWindowSec != 0 {
		t.Fatalf("loop config = %d/%d", cfg.LoopThreshold, cfg.LoopWindowSec)
	}
}

func lookupEnv(values map[string]string) func(string) (string, bool) {
	return func(name string) (string, bool) {
		value, ok := values[name]
		return value, ok
	}
}

func TestApplyEnvOverridesConfigValues(t *testing.T) {
	// cfg simulates values loaded from ~/.kfuse/config.yaml. CLI flags default
	// from this resolved config, so any explicit flag still wins over env.
	cfg := Default()
	cfg.BudgetUSD = 1.00
	cfg.DailyBudgetUSD = 2.00
	cfg.Mode = "block"
	cfg.Port = 8080

	got, err := applyEnv(cfg, lookupEnv(map[string]string{
		EnvBudget:      "3.50",
		EnvDailyBudget: "0",
		EnvMode:        "REDACT",
		EnvPort:        "9090",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.BudgetUSD != 3.50 || got.DailyBudgetUSD != 0 {
		t.Fatalf("env budgets = %v/%v", got.BudgetUSD, got.DailyBudgetUSD)
	}
	if got.Mode != "redact" || got.Port != 9090 {
		t.Fatalf("env mode/port = %q/%d", got.Mode, got.Port)
	}

	got, err = applyEnv(cfg, lookupEnv(map[string]string{EnvMode: "shadow"}))
	if err != nil {
		t.Fatal(err)
	}
	if got.Mode != "shadow" {
		t.Fatalf("shadow env mode = %q", got.Mode)
	}
}

func TestApplyEnvLeavesUnsetValues(t *testing.T) {
	cfg := Default()
	cfg.BudgetUSD = 1.25
	cfg.DailyBudgetUSD = 4
	cfg.Mode = "block"
	cfg.Port = 8080
	got, err := applyEnv(cfg, lookupEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if got.BudgetUSD != 1.25 || got.DailyBudgetUSD != 4 || got.Mode != "block" || got.Port != 8080 {
		t.Fatalf("unset env changed config: %+v", got)
	}
}

func TestApplyEnvRejectsInvalidValues(t *testing.T) {
	tests := []struct {
		name  string
		key   string
		value string
	}{
		{"zero budget", EnvBudget, "0"},
		{"negative budget", EnvBudget, "-1"},
		{"non-numeric budget", EnvBudget, "lots"},
		{"NaN budget", EnvBudget, "NaN"},
		{"infinite budget", EnvBudget, "Inf"},
		{"empty budget", EnvBudget, ""},
		{"negative daily budget", EnvDailyBudget, "-0.01"},
		{"non-numeric daily budget", EnvDailyBudget, "tomorrow"},
		{"empty daily budget", EnvDailyBudget, ""},
		{"invalid mode", EnvMode, "allow"},
		{"empty mode", EnvMode, ""},
		{"zero port", EnvPort, "0"},
		{"port too high", EnvPort, "70000"},
		{"non-numeric port", EnvPort, "http"},
		{"empty port", EnvPort, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := applyEnv(Default(), lookupEnv(map[string]string{test.key: test.value}))
			if err == nil {
				t.Fatal("expected validation error")
			}
			if !strings.Contains(err.Error(), test.key) {
				t.Fatalf("error %q does not name %s", err, test.key)
			}
		})
	}
}

func setTempHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func TestLoadAppliesEnvOverConfigFile(t *testing.T) {
	home := setTempHome(t)
	dir := filepath.Join(home, ".kfuse")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte("budget: 1.00\ndaily_budget: 2.00\nmode: redact\nport: 8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvBudget, "3.00")
	t.Setenv(EnvDailyBudget, "4.00")
	t.Setenv(EnvMode, "block")
	t.Setenv(EnvPort, "9090")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 3.00 || cfg.DailyBudgetUSD != 4.00 || cfg.Mode != "block" || cfg.Port != 9090 {
		t.Fatalf("env did not override file: %+v", cfg)
	}
}

func TestLoadRejectsInvalidEnvAtStartup(t *testing.T) {
	setTempHome(t)
	t.Setenv(EnvMode, "allow")
	_, err := Load()
	if err == nil {
		t.Fatal("invalid KFUSE_MODE was accepted")
	}
	if !strings.Contains(err.Error(), EnvMode) {
		t.Fatalf("error %q does not name %s", err, EnvMode)
	}
}

func TestConfigRejectsInvalidLoopAndEnterpriseValues(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{"negative loop threshold", "loop_threshold: -1\n"},
		{"non-numeric loop threshold", "loop_threshold: many\n"},
		{"negative loop window", "loop_window_sec: -1\n"},
		{"non-numeric loop window", "loop_window_sec: soon\n"},
		{"invalid loop mode", "loop_mode: fuzzy\n"},
		{"invalid grok upstream", "grok_upstream: ftp://example.com\n"},
		{"grok upstream with path", "grok_upstream: https://api.x.ai/v1\n"},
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

func TestLoadFileOntoOnlyOverridesPresentKeys(t *testing.T) {
	base := Default()
	base.BudgetUSD = 1.00
	base.DailyBudgetUSD = 2.00
	base.Mode = "block"
	base.Port = 8080
	base.LoopThreshold = 4
	base.LoopMode = "exact"
	base.CustomUpstreams = map[string]string{
		"litellm": "http://127.0.0.1:4000",
		"keep":    "https://keep.example",
	}
	base.ModelPricing = map[string]ModelPricing{
		"gpt-5.4": {Input: 1, Output: 2},
		"keep":    {Input: 3},
	}
	base.Allowlist = []string{"global-fixture"}

	path := filepath.Join(t.TempDir(), ProjectFileName)
	content := `budget: 3.50
loop_threshold: 7
loop_mode: smart
custom_upstreams:
  litellm: http://127.0.0.1:5000
  extra: https://extra.example
model_pricing:
  gpt-5.4:
    input: 5
  new-model:
    output: 6
allowlist:
  - local-fixture
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFileOnto(path, base)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 3.50 || cfg.LoopThreshold != 7 || cfg.LoopMode != "smart" {
		t.Fatalf("project overrides = %+v", cfg)
	}
	if cfg.DailyBudgetUSD != 2.00 || cfg.Mode != "block" || cfg.Port != 8080 {
		t.Fatalf("unset keys were reset: %+v", cfg)
	}
	if cfg.CustomUpstreams["litellm"] != "http://127.0.0.1:5000" ||
		cfg.CustomUpstreams["keep"] != "https://keep.example" ||
		cfg.CustomUpstreams["extra"] != "https://extra.example" {
		t.Fatalf("custom upstreams = %v", cfg.CustomUpstreams)
	}
	if pricing := cfg.ModelPricing["gpt-5.4"]; pricing.Input != 5 || pricing.Output != 0 {
		t.Fatalf("model pricing override = %+v", pricing)
	}
	if _, ok := cfg.ModelPricing["keep"]; !ok {
		t.Fatalf("global model pricing was dropped: %v", cfg.ModelPricing)
	}
	if _, ok := cfg.ModelPricing["new-model"]; !ok {
		t.Fatalf("new model pricing was not added: %v", cfg.ModelPricing)
	}
	if !slices.Equal(cfg.Allowlist, []string{"global-fixture", "local-fixture"}) {
		t.Fatalf("allowlist = %v", cfg.Allowlist)
	}
	if base.CustomUpstreams["litellm"] != "http://127.0.0.1:4000" || len(base.ModelPricing) != 2 {
		t.Fatalf("base config was mutated: %+v", base)
	}
}

func TestLoadFileOntoRejectsInvalidProjectConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), ProjectFileName)
	if err := os.WriteFile(path, []byte("loop_threshold: many\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFileOnto(path, Default()); err == nil {
		t.Fatal("invalid project config was accepted")
	} else if !strings.Contains(err.Error(), ProjectFileName) {
		t.Fatalf("error %q does not name the project config", err)
	}
}

func TestFindLocalPathStopsAtGitRoot(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(repo, "service", "app")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := FindLocalPath(nested); got != "" {
		t.Fatalf("FindLocalPath without a file = %q", got)
	}

	rootFile := filepath.Join(repo, ProjectFileName)
	if err := os.WriteFile(rootFile, []byte("budget: 1.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := FindLocalPath(nested); got != rootFile {
		t.Fatalf("FindLocalPath = %q, want %q", got, rootFile)
	}

	nearFile := filepath.Join(repo, "service", ProjectFileName)
	if err := os.WriteFile(nearFile, []byte("budget: 2.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := FindLocalPath(nested); got != nearFile {
		t.Fatalf("FindLocalPath did not prefer the nearest file: %q", got)
	}

	// A config above the repository root must never be picked up. This fixture
	// is self-contained, so the boundary rule is checked on every platform
	// regardless of where %TEMP% lives.
	outer := t.TempDir()
	inner := filepath.Join(outer, "inner")
	if err := os.MkdirAll(filepath.Join(inner, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(inner, "deep")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outer, ProjectFileName), []byte("budget: 9.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := FindLocalPath(deep); got != "" {
		t.Fatalf("FindLocalPath escaped the repository root to %q", got)
	}

	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, ProjectFileName), []byte("budget: 3.00\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(outside, "child")
	if err := os.Mkdir(child, 0o700); err != nil {
		t.Fatal(err)
	}
	if root := nearestGitRoot(outside); root != "" {
		// The temporary directory can live inside an existing repository (for
		// example a dotfiles repository in $HOME on Windows). The documented
		// search then stops at that repository root, so the no-repository case
		// cannot be exercised from here.
		t.Logf("skipping the no-repository assertion: %s is inside the git repository %s", outside, root)
	} else if got := FindLocalPath(child); got != "" {
		t.Fatalf("FindLocalPath escaped the working directory without a git repo: %q", got)
	}
}

// nearestGitRoot reports the nearest directory at or above start that contains
// a .git entry, or "" when start is outside every repository.
func nearestGitRoot(start string) string {
	dir, err := filepath.Abs(start)
	if err != nil {
		return ""
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func TestLoadLayersProjectOverGlobalConfig(t *testing.T) {
	home := setTempHome(t)
	globalDir := filepath.Join(home, ".kfuse")
	if err := os.MkdirAll(globalDir, 0o700); err != nil {
		t.Fatal(err)
	}
	globalFile := filepath.Join(globalDir, "config.yaml")
	if err := os.WriteFile(globalFile, []byte(
		"budget: 1.00\ndaily_budget: 2.00\nmode: block\nport: 8080\nloop_threshold: 4\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}

	// Global-only: no project file present.
	project := t.TempDir()
	cfg, err := loadFrom(project)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 1.00 || cfg.DailyBudgetUSD != 2.00 || cfg.Mode != "block" || cfg.Port != 8080 {
		t.Fatalf("global-only config = %+v", cfg)
	}

	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(repo, "pkg", "agent")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ProjectFileName), []byte(
		"budget: 3.00\nloop_threshold: 9\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadFrom(nested)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 3.00 || cfg.LoopThreshold != 9 {
		t.Fatalf("project overrides = %+v", cfg)
	}
	if cfg.DailyBudgetUSD != 2.00 || cfg.Mode != "block" || cfg.Port != 8080 {
		t.Fatalf("project file reset global values: %+v", cfg)
	}

	// Environment overrides both files; explicit CLI flags then override env.
	t.Setenv(EnvBudget, "4.00")
	t.Setenv(EnvMode, "shadow")
	cfg, err = loadFrom(nested)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BudgetUSD != 4.00 || cfg.Mode != "shadow" || cfg.LoopThreshold != 9 {
		t.Fatalf("env/project layering = %+v", cfg)
	}
}

func TestLoadRejectsInvalidProjectConfig(t *testing.T) {
	setTempHome(t)
	project := t.TempDir()
	path := filepath.Join(project, ProjectFileName)
	if err := os.WriteFile(path, []byte("budget 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := loadFrom(project)
	if err == nil {
		t.Fatal("invalid project config was accepted")
	}
	if !strings.Contains(err.Error(), path) {
		t.Fatalf("error %q does not name %s", err, path)
	}
}

func TestNightModeOverrides(t *testing.T) {
	tests := []struct {
		name    string
		in      Config
		budget  float64
		loop    int
		guard   bool
		onLimit string
	}{
		{name: "off", in: Config{BudgetUSD: 2, LoopThreshold: 5, Guardrails: false, OnLimit: OnLimitAsk}, budget: 2, loop: 5, guard: false, onLimit: OnLimitAsk},
		{name: "raises low budget", in: Config{NightMode: true, BudgetUSD: 2, LoopThreshold: 5, Guardrails: false, OnLimit: OnLimitAsk}, budget: 50, loop: 2, guard: true, onLimit: OnLimitBlock},
		{name: "keeps higher budget", in: Config{NightMode: true, BudgetUSD: 80, LoopThreshold: 4, OnLimit: OnLimitAsk}, budget: 80, loop: 2, guard: true, onLimit: OnLimitBlock},
		{name: "zero budget stays", in: Config{NightMode: true, BudgetUSD: 0, LoopThreshold: 1}, budget: 0, loop: 2, guard: true, onLimit: OnLimitBlock},
		{name: "empty on_limit becomes block", in: Config{NightMode: true, BudgetUSD: 5, LoopThreshold: 5, OnLimit: ""}, budget: 50, loop: 2, guard: true, onLimit: OnLimitBlock},
		{name: "block stays block", in: Config{NightMode: true, BudgetUSD: 5, LoopThreshold: 5, OnLimit: OnLimitBlock}, budget: 50, loop: 2, guard: true, onLimit: OnLimitBlock},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := ApplyNightMode(test.in)
			if got.BudgetUSD != test.budget || got.LoopThreshold != test.loop || got.Guardrails != test.guard {
				t.Fatalf("night mode = budget %v loop %d guardrails %v", got.BudgetUSD, got.LoopThreshold, got.Guardrails)
			}
			wantDaily := test.in.DailyBudgetUSD
			if test.in.NightMode && wantDaily <= 0 {
				wantDaily = DefaultDailyBudgetUSD
			}
			if got.DailyBudgetUSD != wantDaily {
				t.Fatalf("night mode daily = %v, want %v", got.DailyBudgetUSD, wantDaily)
			}
			if got.OnLimit != test.onLimit {
				t.Fatalf("night mode on_limit = %q, want %q", got.OnLimit, test.onLimit)
			}
		})
	}
}

// TestNightModeForcesBlockOverAsk pins the rule that night_mode wins over an
// explicit on_limit: ask, so an interactive TTY or tmux session still hard
// stops at the cap instead of waiting on a prompt.
func TestNightModeForcesBlockOverAsk(t *testing.T) {
	interactive := Config{
		NightMode:     true,
		BudgetUSD:     4,
		LoopThreshold: 9,
		OnLimit:       OnLimitAsk,
	}
	got := ApplyNightMode(interactive)
	if got.OnLimit != OnLimitBlock {
		t.Fatalf("on_limit = %q, want %q", got.OnLimit, OnLimitBlock)
	}
	if got.BudgetUSD != NightModeMinBudgetUSD || got.LoopThreshold != NightModeLoopThreshold || !got.Guardrails {
		t.Fatalf("night mode floors = %+v", got)
	}
	// The input value must not be mutated by the caller's copy.
	if interactive.OnLimit != OnLimitAsk {
		t.Fatalf("input mutated: on_limit = %q", interactive.OnLimit)
	}

	// Reapplying is idempotent, which matters for layered config and
	// environment overrides.
	again := ApplyNightMode(got)
	if again.OnLimit != OnLimitBlock || again.BudgetUSD != got.BudgetUSD || again.LoopThreshold != got.LoopThreshold {
		t.Fatalf("reapplied = %+v", again)
	}
}

func TestWebhookOnLimitAndNightModeParse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := "night_mode: true\nbudget: 4\nloop_threshold: 9\nguardrails: false\non_limit: ask\nwebhook_url: https://hooks.slack.com/services/T/B/X\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.NightMode || cfg.BudgetUSD != 4 || cfg.LoopThreshold != 9 || cfg.Guardrails || cfg.OnLimit != OnLimitAsk {
		t.Fatalf("parsed = %+v", cfg)
	}
	if cfg.WebhookURL != "https://hooks.slack.com/services/T/B/X" {
		t.Fatalf("webhook = %q", cfg.WebhookURL)
	}
	got := ApplyNightMode(cfg)
	if got.BudgetUSD != NightModeMinBudgetUSD || got.LoopThreshold != NightModeLoopThreshold || !got.Guardrails {
		t.Fatalf("applied = %+v", got)
	}
	if got.OnLimit != OnLimitBlock {
		t.Fatalf("applied on_limit = %q, want %q", got.OnLimit, OnLimitBlock)
	}

	for _, bad := range []string{"on_limit: pause\n", "webhook_url: not-a-url\n", "night_mode: maybe\n"} {
		badPath := filepath.Join(t.TempDir(), "bad.yaml")
		if err := os.WriteFile(badPath, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFile(badPath); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
