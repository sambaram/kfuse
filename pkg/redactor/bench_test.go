package redactor

import (
	"bytes"
	"io"
	"testing"
)

// benchmarkRedactor is a realistic rule set: a few dozen harvested values plus
// the built-in prefix rules.
func benchmarkRedactor() *Redactor {
	secrets := make([]string, 0, 32)
	for i := 0; i < 32; i++ {
		secrets = append(secrets, "harvested-secret-value-"+uintToString(uint64(i))+"-0123456789")
	}
	return New(Options{Secrets: secrets})
}

func BenchmarkStreamRedactor(b *testing.B) {
	line := []byte("2026-01-01T00:00:00Z INFO tool=read_file path=internal/proxy/server.go latency=12ms ok\n")
	payload := bytes.Repeat(line, (4<<20)/len(line))
	redactor := benchmarkRedactor()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := io.Copy(io.Discard, NewStreamReader(bytes.NewReader(payload), redactor)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStreamRedactorWithHits(b *testing.B) {
	line := []byte("2026-01-01T00:00:00Z INFO auth harvested-secret-value-17-0123456789 retry=1\n")
	payload := bytes.Repeat(line, (4<<20)/len(line))
	redactor := benchmarkRedactor()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := io.Copy(io.Discard, NewStreamReader(bytes.NewReader(payload), redactor)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRedactBytes(b *testing.B) {
	payload := []byte("prefix " + "harvested-secret-value-7-0123456789" + " suffix")
	redactor := benchmarkRedactor()
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = redactor.RedactBytes(payload)
	}
}

func BenchmarkSecretRedactionBlockRate(b *testing.B) {
	redactor := benchmarkRedactor()
	secrets := []string{
		"harvested-secret-value-0-0123456789",
		"harvested-secret-value-5-0123456789",
		"harvested-secret-value-17-0123456789",
		"harvested-secret-value-31-0123456789",
	}
	cases := make([][]byte, 0, len(secrets))
	for _, secret := range secrets {
		cases = append(cases, []byte(`{"message":"tool output `+secret+` finished"}`))
	}
	var total, blocked int64
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for index, payload := range cases {
			out := redactor.RedactBytes(payload)
			total++
			if bytes.Contains(out, []byte(secrets[index])) || bytes.Equal(out, payload) {
				b.Fatalf("secret case %d was not redacted", index)
			}
			blocked++
		}
	}
	b.SetBytes(int64(len(cases[0])))
	b.ReportMetric(float64(blocked)*100/float64(total), "%blocked")
}
