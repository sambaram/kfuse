package pricing

// Index is an immutable flattened view of a validated pricing catalog.
type Index struct {
	catalog Catalog
	rates   map[string]Rate
}

// NewIndex builds an O(1) lookup map keyed by canonical provider and model.
func NewIndex(catalog Catalog) *Index {
	count := 0
	for _, models := range catalog.Providers {
		count += len(models)
	}
	rates := make(map[string]Rate, count)
	for rawProvider, models := range catalog.Providers {
		provider := NormalizeProvider(rawProvider)
		for rawModel, rate := range models {
			model := NormalizeModelID(provider, rawModel)
			if provider == "" || model == "" {
				continue
			}
			rates[indexKey(provider, model)] = rate
		}
	}
	return &Index{catalog: catalog, rates: rates}
}

// Catalog returns the validated catalog backing the index. Callers must not
// mutate its maps.
func (i *Index) Catalog() Catalog {
	if i == nil {
		return Catalog{}
	}
	return i.catalog
}

// Lookup returns an exact rate after normalizing the provider and model ID.
func (i *Index) Lookup(provider, model string) (Rate, bool) {
	if i == nil {
		return Rate{}, false
	}
	canonical := NormalizeProvider(provider)
	return i.LookupCanonical(canonical, NormalizeModelID(canonical, model))
}

// LookupCanonical returns an exact rate when provider and model are already in
// canonical form.
func (i *Index) LookupCanonical(provider, model string) (Rate, bool) {
	if i == nil || provider == "" || model == "" {
		return Rate{}, false
	}
	rate, ok := i.rates[indexKey(provider, model)]
	return rate, ok
}

// Len reports the number of indexed provider/model entries.
func (i *Index) Len() int {
	if i == nil {
		return 0
	}
	return len(i.rates)
}

func indexKey(provider, model string) string {
	return provider + "\x00" + model
}
