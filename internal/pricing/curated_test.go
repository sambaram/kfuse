package pricing

import (
	"path/filepath"
	"testing"
	"time"
)

// DeepSeek is priced from its own published card and never appears under the
// four vendors the sync generator accepts, so a refresh must preserve it.
func TestBuildCatalogPreservesCuratedProviders(t *testing.T) {
	now := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	existing := Catalog{
		Version: Version,
		Providers: map[string]map[string]Rate{
			"deepseek": {
				"deepseek-chat":     {Input: 0.28, Output: 0.42, CacheRead: 0.028},
				"deepseek-reasoner": {Input: 0.28, Output: 0.42, CacheRead: 0.028},
			},
		},
	}
	catalog, err := BuildOpenRouterCatalog([]byte(openRouterFixture), existing, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := catalog.Providers["openai"]["gpt-4o"]; !ok {
		t.Fatalf("generated providers missing: %+v", catalog.Providers["openai"])
	}
	rate, ok := catalog.Providers["deepseek"]["deepseek-chat"]
	if !ok {
		t.Fatalf("curated deepseek block was dropped: %+v", catalog.Providers)
	}
	if rate.CacheRead != 0.028 {
		t.Fatalf("curated rate = %+v", rate)
	}

	// A second refresh over the generated catalog must be a no-op.
	second, err := BuildOpenRouterCatalog([]byte(openRouterFixture), catalog, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if second.GeneratedAt != catalog.GeneratedAt {
		t.Fatalf("generated_at moved on an unchanged catalog: %q -> %q", catalog.GeneratedAt, second.GeneratedAt)
	}
}

func TestRepositoryCatalogIncludesDeepSeekCard(t *testing.T) {
	catalog, err := Load(filepath.Join("..", "..", "pricing.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, model := range []string{"deepseek-chat", "deepseek-reasoner"} {
		rate, ok := catalog.Providers["deepseek"][model]
		if !ok {
			t.Fatalf("%s missing from pricing.json", model)
		}
		if rate.Input <= 0 || rate.Output <= 0 || rate.CacheRead <= 0 {
			t.Fatalf("%s rates = %+v", model, rate)
		}
	}
}
