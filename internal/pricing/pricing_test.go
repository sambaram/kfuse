package pricing

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestParseCanonicalizesProvidersAndPreservesFallbacks(t *testing.T) {
	body := []byte(`{
	  "version": 1,
	  "generated_at": "2026-12-04T00:00:00Z",
	  "source": "https://openrouter.ai/api/v1/models",
	  "providers": {
	    "google": {"gemini-example": {"input": 1.25, "output": 10, "cache_read": 0.125, "cache_write": 0}},
	    "x-ai": {"grok-example": {"input": 3, "output": 15, "cache_read": 0.75, "cache_write": 0}}
	  },
	  "fallbacks": {
	    "anthropic": {"input": 15, "output": 75, "cache_read": 1.5, "cache_write": 18.75}
	  }
	}`)
	catalog, err := Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := catalog.Providers["gemini"]["gemini-example"]; !ok {
		t.Fatalf("gemini provider not canonicalized: %+v", catalog.Providers)
	}
	if _, ok := catalog.Providers["grok"]["grok-example"]; !ok {
		t.Fatalf("grok provider not canonicalized: %+v", catalog.Providers)
	}
	if catalog.Fallbacks["anthropic"].CacheWrite != 18.75 {
		t.Fatalf("fallback missing: %+v", catalog.Fallbacks)
	}
}

func TestParseRejectsUnsafeCatalogs(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"missing version", `{"providers":{"openai":{"m":{"input":1}}}}`},
		{"wrong version", `{"version":2,"providers":{"openai":{"m":{"input":1}}}}`},
		{"no rates", `{"version":1,"providers":{}}`},
		{"empty model", `{"version":1,"providers":{"openai":{"":{"input":1}}}}`},
		{"negative rate", `{"version":1,"providers":{"openai":{"m":{"input":-1}}}}`},
		{"invalid JSON", `{"version":1,`},
		{"trailing JSON", `{"version":1,"providers":{"openai":{"m":{"input":1}}}} {}`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := Parse([]byte(test.body)); err == nil {
				t.Fatal("unsafe catalog was accepted")
			}
		})
	}
}

func TestEncodeIsDeterministicAndRoundTrips(t *testing.T) {
	catalog := Catalog{
		Version:     Version,
		GeneratedAt: "2026-12-04T00:00:00Z",
		Providers: map[string]map[string]Rate{
			"openai": {
				"model-b": {Input: 2, Output: 4},
				"model-a": {Input: 1, Output: 2},
			},
		},
	}
	first, err := Encode(catalog)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Encode(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("encoding is not deterministic")
	}
	parsed, err := Parse(first)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Providers["openai"]["model-a"].Input != 1 {
		t.Fatalf("round trip lost rates: %+v", parsed)
	}
	if !strings.HasSuffix(string(first), "\n") {
		t.Fatal("encoded catalog does not end with a newline")
	}
}

func TestDefaultCachePathEndsWithPricingJSON(t *testing.T) {
	path, err := DefaultCachePath()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != CacheFileName {
		t.Fatalf("path = %q", path)
	}
	if ETagPath(path) != path+".etag" {
		t.Fatalf("etag path = %q", ETagPath(path))
	}
}

func TestParseAcceptsZeroRatedFreeModels(t *testing.T) {
	body := []byte(`{"version":1,"providers":{"meta":{"muse-ember":{"input":0,"output":0}}}}`)
	catalog, err := Parse(body)
	if err != nil {
		t.Fatalf("zero-rated free model was rejected: %v", err)
	}
	if _, ok := catalog.Providers["meta"]["muse-ember"]; !ok {
		t.Fatalf("free model was dropped: %+v", catalog.Providers)
	}
}

func TestEmbeddedCatalogLoadsAndMatchesRepository(t *testing.T) {
	embedded, err := Embedded()
	if err != nil {
		t.Fatalf("embedded pricing.json is invalid: %v", err)
	}
	if len(embedded.Providers) == 0 {
		t.Fatal("embedded pricing.json has no providers")
	}
	repository, err := Load(filepath.Join("..", "..", "pricing.json"))
	if err != nil {
		t.Fatalf("repository pricing.json is invalid: %v", err)
	}
	if modelCount(embedded) != modelCount(repository) {
		t.Fatalf("embedded models = %d, repository models = %d; regenerate the embedded catalog",
			modelCount(embedded), modelCount(repository))
	}
}

func TestNormalizeModelIDStripsProviderAndSnapshotNoise(t *testing.T) {
	tests := []struct {
		provider string
		raw      string
		want     string
	}{
		{"openrouter", "anthropic/claude-sonnet-4.5:thinking", "claude-sonnet-4-5"},
		{"openrouter", "openai/gpt-6.3-astra:free", "gpt-6.3-astra"},
		{"openrouter", "deepseek/deepseek-chat", "deepseek-chat"},
		{"openrouter", "qwen/qwen4-35b-a3b:tee", "qwen4-35b-a3b"},
		{"openrouter", "minimax/minimax-m2.7", "minimax-m2.7"},
		{"openrouter", "x-ai/grok-4.20", "grok-4.20"},
		{"anthropic", "us.anthropic.claude-3-5-sonnet-20241022-v2:0", "claude-3-5-sonnet"},
		{"anthropic", "global.anthropic.claude-sonnet-4-5-20250929-v1:0", "claude-sonnet-4-5"},
		{"anthropic", "publishers/anthropic/models/claude-3-5-sonnet@20240620", "claude-3-5-sonnet"},
		{"gemini", "publishers/google/models/gemini-2.5-pro", "gemini-2.5-pro"},
		{"openai", "openai/gpt-4o-2024-08-06", "gpt-4o"},
		{"openai", "gpt-5.4-2026-11-09", "gpt-5.4"},
	}
	for _, test := range tests {
		if got := NormalizeModelID(test.provider, test.raw); got != test.want {
			t.Fatalf("NormalizeModelID(%q, %q) = %q, want %q", test.provider, test.raw, got, test.want)
		}
	}
}
