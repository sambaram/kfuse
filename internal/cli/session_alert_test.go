package cli

import (
	"time"

	"github.com/sambaram/kfuse/internal/budget"
)

func budgetSnapshot(reason string) budget.Snapshot {
	return budget.Snapshot{TripReason: reason, SpentUSD: 2, LimitUSD: 2}
}

func timeAfter(seconds int) <-chan time.Time {
	return time.After(time.Duration(seconds) * time.Second)
}

func mapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	return keys
}
