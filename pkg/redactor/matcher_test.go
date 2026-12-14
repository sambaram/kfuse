package redactor

import (
	"strings"
	"testing"
)

func TestMatcherFindsEveryOccurrence(t *testing.T) {
	m := BuildMatcher([]string{"abcd", "bc", "xy"})
	matches := m.FindAll([]byte("zabcdzxy"))
	if len(matches) != 2 {
		t.Fatalf("matches = %+v, want 2", matches)
	}
	if got := "zabcdzxy"[matches[0].Start:matches[0].End]; got != "abcd" {
		t.Fatalf("first match = %q, want abcd", got)
	}
	if got := "zabcdzxy"[matches[1].Start:matches[1].End]; got != "xy" {
		t.Fatalf("second match = %q, want xy", got)
	}
}

func TestMatcherPrefersLongestAtSameStart(t *testing.T) {
	m := BuildMatcher([]string{"secret", "secret-extended"})
	matches := m.FindAll([]byte("a secret-extended b"))
	if len(matches) != 1 {
		t.Fatalf("matches = %+v, want 1", matches)
	}
	if got := matches[0].End - matches[0].Start; got != len("secret-extended") {
		t.Fatalf("longest match length = %d, want %d", got, len("secret-extended"))
	}
}

func TestMatcherHandlesSparseFallback(t *testing.T) {
	var patterns []string
	for i := 0; i < maxDenseNodes+10; i++ {
		patterns = append(patterns, "value-"+strings.Repeat("x", i%7+1)+"-"+uintToString(uint64(i)))
	}
	m := BuildMatcher(patterns)
	if m.Len() != len(patterns) {
		t.Fatalf("len = %d, want %d", m.Len(), len(patterns))
	}
	if !m.Contains([]byte("prefix value-xx-17 suffix")) {
		t.Fatal("sparse matcher missed a pattern")
	}
}

func TestMatcherNilAndEmpty(t *testing.T) {
	m := BuildMatcher(nil)
	if m.Len() != 0 || m.Longest() != 0 || m.Contains([]byte("x")) {
		t.Fatalf("empty matcher misbehaved: %+v", m)
	}
}

func TestHarvestEnvKeepsSensitiveKeys(t *testing.T) {
	values := HarvestEnv([]string{
		"API_KEY=short1",
		"API_KEY=correct-horse-battery",
		"PATH=/usr/bin:/bin",
		"RANDOM_VAR=another-long-random-value",
	})
	joined := strings.Join(values, "|")
	if !strings.Contains(joined, "correct-horse-battery") {
		t.Fatalf("sensitive key value missing: %v", values)
	}
	if strings.Contains(joined, "/usr/bin") {
		t.Fatalf("path value should not be harvested: %v", values)
	}
}

func TestHarvestDirSkipsExample(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir+"/.env", "TOKEN=abcdefgh12345678\n")
	writeTestFile(t, dir+"/.env.example", "TOKEN=exampleplaceholder\n")
	values, err := HarvestDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(values) != 1 || values[0] != "abcdefgh12345678" {
		t.Fatalf("values = %v, want only the .env value", values)
	}
}
