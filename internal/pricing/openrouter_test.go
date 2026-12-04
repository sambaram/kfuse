package pricing

import (
	"math"
	"strings"
	"testing"
	"time"
)

const openRouterFixture = `{
  "data": [
    {
      "id": "anthropic/claude-3.5-sonnet",
      "pricing": {
        "prompt": "0.000003",
        "completion": "0.000015",
        "input_cache_read": "0.0000003",
        "input_cache_write": "0.00000375"
      }
    },
    {
      "id": "openai/gpt-4o-2024-08-06",
      "pricing": {
        "prompt": "0.0000025",
        "completion": "0.00001",
        "input_cache_read": "0.00000125"
      }
    },
    {
      "id": "google/gemini-2.5-pro",
      "pricing": {
        "prompt": 0.00000125,
        "completion": 0.00001,
        "input_cache_read": 0.000000125
      }
    },
    {
      "id": "x-ai/grok-4",
      "pricing": {
        "prompt": "0.000003",
        "completion": "0.000015",
        "input_cache_read": "0.00000075"
      }
    },
    {
      "id": "anthropic/claude-3.5-sonnet:free",
      "pricing": {
        "prompt": "0",
        "completion": "0"
      }
    },
    {
      "id": "meta/llama-example",
      "pricing": {
        "prompt": "0.000001",
        "completion": "0.000002"
      }
    },
    {
      "id": "openai/unpriced-example",
      "pricing": {}
    }
  ]
}`

func TestBuildOpenRouterCatalogNormalizesSupportedProviders(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	catalog, err := BuildOpenRouterCatalog([]byte(openRouterFixture), Catalog{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if catalog.GeneratedAt != "2026-12-04T12:00:00Z" {
		t.Fatalf("generated_at = %q", catalog.GeneratedAt)
	}
	if catalog.Source != OpenRouterSource || catalog.Currency != "USD" {
		t.Fatalf("metadata = %+v", catalog)
	}
	anthropic, ok := catalog.Providers["anthropic"]["claude-3-5-sonnet"]
	if !ok {
		t.Fatalf("dotted Anthropic model was not normalized: %+v", catalog.Providers["anthropic"])
	}
	assertRate(t, anthropic, 3, 15, 0.3, 3.75)
	assertRate(t, catalog.Providers["openai"]["gpt-4o"], 2.5, 10, 1.25, 0)
	assertRate(t, catalog.Providers["gemini"]["gemini-2.5-pro"], 1.25, 10, 0.125, 0)
	assertRate(t, catalog.Providers["grok"]["grok-4"], 3, 15, 0.75, 0)

	for provider, models := range catalog.Providers {
		for model := range models {
			if model == "" || strings.Contains(model, ":") {
				t.Fatalf("unclean model %q under %q", model, provider)
			}
		}
	}
	if _, ok := catalog.Providers["anthropic"]["claude-3-5-sonnet-free"]; ok {
		t.Fatal("variant model was included")
	}
	if _, ok := catalog.Providers["openai"]["unpriced-example"]; ok {
		t.Fatal("zero-priced model was included")
	}
}

func TestBuildOpenRouterCatalogPreservesFallbacksAndStableTimestamp(t *testing.T) {
	firstAt := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	first, err := BuildOpenRouterCatalog([]byte(openRouterFixture), Catalog{}, firstAt)
	if err != nil {
		t.Fatal(err)
	}
	first.Fallbacks = map[string]Rate{
		"anthropic": {Input: 15, Output: 75, CacheRead: 1.5, CacheWrite: 18.75},
	}
	second, err := BuildOpenRouterCatalog([]byte(openRouterFixture), first, firstAt.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if second.GeneratedAt != first.GeneratedAt {
		t.Fatalf("timestamp churned without price changes: %q -> %q", first.GeneratedAt, second.GeneratedAt)
	}
	if second.Fallbacks["anthropic"].CacheWrite != 18.75 {
		t.Fatalf("custom fallback was not preserved: %+v", second.Fallbacks)
	}

	changedData := strings.Replace(openRouterFixture, `"0.000003"`, `"0.000004"`, 1)
	third, err := BuildOpenRouterCatalog([]byte(changedData), second, firstAt.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if third.GeneratedAt != "2026-12-04T14:00:00Z" {
		t.Fatalf("timestamp did not advance after a price change: %q", third.GeneratedAt)
	}
}

func TestBuildOpenRouterCatalogRejectsEmptyCatalog(t *testing.T) {
	if _, err := BuildOpenRouterCatalog([]byte(`{"data":[]}`), Catalog{}, time.Now()); err == nil {
		t.Fatal("empty OpenRouter response was accepted")
	}
	if _, err := BuildOpenRouterCatalog([]byte(`{"data":[{"id":"meta/llama","pricing":{"prompt":"0.1"}}]}`), Catalog{}, time.Now()); err == nil {
		t.Fatal("catalog without supported providers was accepted")
	}
}

func assertRate(t *testing.T, rate Rate, input, output, cacheRead, cacheWrite float64) {
	t.Helper()
	for name, pair := range map[string][2]float64{
		"input":       {rate.Input, input},
		"output":      {rate.Output, output},
		"cache_read":  {rate.CacheRead, cacheRead},
		"cache_write": {rate.CacheWrite, cacheWrite},
	} {
		if math.Abs(pair[0]-pair[1]) > 1e-9 {
			t.Fatalf("%s = %v, want %v (rate %+v)", name, pair[0], pair[1], rate)
		}
	}
}
