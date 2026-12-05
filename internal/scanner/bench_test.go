package scanner

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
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

func BenchmarkScanCleanJSONWithEnvCanary(b *testing.B) {
	s, err := New(ModeRedact, io.Discard)
	if err != nil {
		b.Fatal(err)
	}
	var env strings.Builder
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&env, "CANARY_%02d=distinct-workspace-value-%02d\n", i, i)
	}
	dir := b.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env.String()), 0o600); err != nil {
		b.Fatal(err)
	}
	if _, err := s.LoadEnvCanaryFromDir(dir); err != nil {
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
