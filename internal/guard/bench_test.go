package guard

import "testing"

func BenchmarkObserveCanonicalPayload(b *testing.B) {
	detector := New(Config{Threshold: DefaultThreshold, Window: DefaultWindow})
	body := []byte(`{"model":"gpt-5.4","messages":[{"role":"tool","content":"Error at 2026-12-04T12:00:00Z retry_count=7: same failure"}]}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		detector.Observe(body)
	}
}
