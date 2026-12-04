package scanner

import (
	"io"
	"testing"
)

func BenchmarkScanCleanJSON(b *testing.B) {
	s, err := New(ModeRedact, io.Discard)
	if err != nil {
		b.Fatal(err)
	}
	body := []byte(`{"model":"claude-sonnet","messages":[{"role":"user","content":"Fix the failing unit test without changing public behavior."}]}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.ScanJSON(body); err != nil {
			b.Fatal(err)
		}
	}
}
