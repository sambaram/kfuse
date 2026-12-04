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
		{"zero rate", `{"version":1,"providers":{"openai":{"m":{"input":0}}}}`},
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

func TestRepositoryCatalogLoads(t *testing.T) {
	catalog, err := Load(filepath.Join("..", "..", "pricing.json"))
	if err != nil {
		t.Fatalf("repository pricing.json is invalid: %v", err)
	}
	if len(catalog.Providers) == 0 {
		t.Fatal("repository pricing.json has no providers")
	}
}
