package budget

import (
	"math"
	"testing"

	pricingcatalog "github.com/sambaram/kfuse/internal/pricing"
)

func TestPricingIndexDrivesExactAndMultiVendorLookups(t *testing.T) {
	tracker, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	index := pricingcatalog.NewIndex(pricingcatalog.Catalog{
		Version: pricingcatalog.Version,
		Providers: map[string]map[string]pricingcatalog.Rate{
			"openai":    {"gpt-indexed": {Input: 3, Output: 4}},
			"anthropic": {"claude-indexed": {Input: 5, Output: 6}},
		},
	})
	tracker.SetPricingIndex(index)
	tracker.Charge(ProviderOpenAI, "gpt-indexed", Usage{Input: 1_000_000})
	tracker.Charge(ProviderOpenRouter, "claude-indexed", Usage{Input: 1_000_000})
	if got := tracker.SpentUSD(); math.Abs(got-8) > epsilon {
		t.Fatalf("indexed spend = %v, want 8", got)
	}
	if err := tracker.SetPricingCache(nil, nil); err != nil {
		t.Fatal(err)
	}
	if tracker.cachedIndex != nil {
		t.Fatal("SetPricingCache did not clear the attached index")
	}
}
