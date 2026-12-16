package pricing

import (
	"fmt"
	"sync"

	kfusepreset "github.com/sambaram/kfuse"
)

var (
	embeddedOnce  sync.Once
	embeddedIndex *Index
	embeddedErr   error
)

// Embedded parses the pricing.json catalog compiled into the binary. It is
// loaded synchronously at startup (no disk or network wait) and then overlaid
// by ~/.kfuse/pricing.json and any background refresh.
func Embedded() (Catalog, error) {
	index, err := EmbeddedIndex()
	if err != nil {
		return Catalog{}, err
	}
	return index.Catalog(), nil
}

// EmbeddedIndex parses and flattens the embedded catalog once per process.
func EmbeddedIndex() (*Index, error) {
	embeddedOnce.Do(func() {
		catalog, err := Parse(kfusepreset.PricingCatalogJSON())
		if err != nil {
			embeddedErr = fmt.Errorf("embedded pricing catalog: %w", err)
			return
		}
		embeddedIndex = NewIndex(catalog)
	})
	return embeddedIndex, embeddedErr
}

// EmbeddedJSON returns a copy of the embedded pricing.json bytes.
func EmbeddedJSON() []byte {
	return kfusepreset.PricingCatalogJSON()
}
