package pricing

import (
	"fmt"

	kfusepreset "github.com/sambaram/kfuse"
)

// Embedded parses the pricing.json catalog compiled into the binary. It is
// loaded synchronously at startup (no disk or network wait) and then overlaid
// by ~/.kfuse/pricing.json and any background refresh.
func Embedded() (Catalog, error) {
	catalog, err := Parse(kfusepreset.PricingCatalogJSON())
	if err != nil {
		return Catalog{}, fmt.Errorf("embedded pricing catalog: %w", err)
	}
	return catalog, nil
}

// EmbeddedJSON returns a copy of the embedded pricing.json bytes.
func EmbeddedJSON() []byte {
	return kfusepreset.PricingCatalogJSON()
}
