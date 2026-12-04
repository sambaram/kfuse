package budget

import "testing"

func BenchmarkPreflightPrice(b *testing.B) {
	tracker, err := NewTracker(10)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		reservation, ok := tracker.PreflightPrice(ProviderOpenAI, "gpt-5.4", 1024)
		if !ok {
			b.Fatal("preflight rejected")
		}
		tracker.ReleasePreflight(reservation)
	}
}
