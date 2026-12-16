package redactor

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
)

func TestRedactDeterministicTokensAndIdempotence(t *testing.T) {
	secret := "S3cr3t-Value-123456"
	r := New(Options{Secrets: []string{secret}})
	first := r.RedactString("token=" + secret + " again=" + secret)
	if strings.Contains(first, secret) {
		t.Fatalf("secret leaked: %q", first)
	}
	token := TokenPrefix + "1" + TokenSuffix
	if strings.Count(first, token) != 2 {
		t.Fatalf("same secret did not reuse token: %q", first)
	}
	if second := r.RedactString(first); second != first {
		t.Fatalf("redaction is not idempotent: %q vs %q", first, second)
	}
}

func TestRedactPrefixRuleRequiresEntropy(t *testing.T) {
	r := New(Options{})
	highEntropy := "sk-ant-api03-Zx9Qv2Lm7Rt4Yb8Nc1Kd6Hs"
	if out := r.RedactString(highEntropy); strings.Contains(out, highEntropy) {
		t.Fatalf("high-entropy key not redacted: %q", out)
	}
	lowEntropy := "sk-aaaaaaaaaaaaaaaaaaaaaaaa"
	if out := r.RedactString(lowEntropy); out != lowEntropy {
		t.Fatalf("low-entropy placeholder was redacted: %q", out)
	}
}

func TestRedactEveryPrefixFamily(t *testing.T) {
	cases := map[string]struct{}{
		"sk-ant-":     {},
		"sk-proj-":    {},
		"sk-":         {},
		"ghp_":        {},
		"gho_":        {},
		"ghu_":        {},
		"ghs_":        {},
		"github_pat_": {},
		"AKIA":        {},
		"ASIA":        {},
		"xoxb-":       {},
		"xoxp-":       {},
		"glpat-":      {},
		"AIza":        {},
		"npm_":        {},
		"r8_":         {},
	}
	if len(cases) != len(prefixFamilies) {
		t.Fatalf("prefix test cases = %d, want %d", len(cases), len(prefixFamilies))
	}

	for _, family := range prefixFamilies {
		if _, ok := cases[family.prefix]; !ok {
			t.Fatalf("missing prefix test case for %s", family.prefix)
		}
		t.Run(family.prefix, func(t *testing.T) {
			bodyLen := family.minLen
			if bodyLen < 20 {
				bodyLen = 20
			}
			if family.exactLen > 0 {
				bodyLen = family.exactLen
			}
			alphabet := "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
			if family.prefix == "AKIA" || family.prefix == "ASIA" {
				alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			}
			highBody := make([]byte, bodyLen)
			for i := range highBody {
				highBody[i] = alphabet[i%len(alphabet)]
			}
			candidate := family.prefix + string(highBody)
			r := New(Options{})
			redacted := r.RedactString(candidate)
			if strings.Contains(redacted, string(highBody)) {
				t.Fatalf("high-entropy body survived redaction for %s", family.prefix)
			}
			if !strings.Contains(redacted, TokenPrefix) {
				t.Fatalf("redaction token missing for %s", family.prefix)
			}

			lowBody := "a"
			if family.prefix == "AKIA" || family.prefix == "ASIA" {
				lowBody = "A"
			}
			lowCandidate := family.prefix + strings.Repeat(lowBody, bodyLen)
			if got := r.RedactString(lowCandidate); got != lowCandidate {
				t.Fatalf("low-entropy placeholder was redacted for %s", family.prefix)
			}

			embedded := "x" + candidate
			if got := r.RedactString(embedded); got != embedded {
				t.Fatalf("prefix inside identifier was redacted for %s", family.prefix)
			}
		})
	}
}

func TestRedactJSONStaysValid(t *testing.T) {
	secret := "jsonSecretValue9876543210"
	r := New(Options{Secrets: []string{secret}})
	body := []byte(`{"message":"run with ` + secret + ` now"}`)
	out := r.RedactBytes(body)
	if bytes.Contains(out, []byte(secret)) {
		t.Fatal("secret leaked in JSON")
	}
	var decoded map[string]string
	if err := json.Unmarshal(out, &decoded); err != nil {
		t.Fatalf("redacted JSON is invalid: %v (%s)", err, out)
	}
	if !strings.Contains(decoded["message"], TokenPrefix) {
		t.Fatalf("token missing: %q", decoded["message"])
	}
}

func TestBinaryPassthrough(t *testing.T) {
	binary := []byte{0x00, 0x01, 0x02, 0x03, 0xff, 0xfe}
	r := New(Options{Secrets: []string{"irrelevant-secret"}})
	out, err := io.ReadAll(NewStreamReader(bytes.NewReader(binary), r))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, binary) {
		t.Fatalf("binary stream was modified: %v", out)
	}
}

func TestStreamReaderSplitEveryBoundary(t *testing.T) {
	secret := "split-secret-ABCDEFGH12345678"
	r := New(Options{Secrets: []string{secret}})
	payload := []byte("pre " + secret + " post " + secret + " end")
	for size := 1; size <= len(secret)+8; size++ {
		out, err := io.ReadAll(NewStreamReader(&chunkReader{data: payload, size: size}, r))
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if bytes.Contains(out, []byte(secret)) {
			t.Fatalf("size %d leaked secret: %q", size, out)
		}
		if bytes.Count(out, []byte(TokenPrefix)) != 2 {
			t.Fatalf("size %d tokens = %q", size, out)
		}
	}
}

func TestStreamWriterSplitEveryBoundary(t *testing.T) {
	secret := "writer-secret-ZYXWVUT987654321"
	r := New(Options{Secrets: []string{secret}})
	payload := []byte("a" + secret + "b" + secret + "c")
	for size := 1; size <= len(secret); size++ {
		var sink bytes.Buffer
		w := NewStreamWriter(&sink, r)
		for offset := 0; offset < len(payload); offset += size {
			end := offset + size
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := w.Write(payload[offset:end]); err != nil {
				t.Fatalf("size %d: %v", size, err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatalf("size %d: close: %v", size, err)
		}
		if bytes.Contains(sink.Bytes(), []byte(secret)) {
			t.Fatalf("size %d leaked: %q", size, sink.String())
		}
		if bytes.Count(sink.Bytes(), []byte(TokenPrefix)) != 2 {
			t.Fatalf("size %d tokens = %q", size, sink.String())
		}
	}
}

func TestTokenStoreConcurrent(t *testing.T) {
	store := NewTokenStore()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				store.Token([]byte("shared-secret-value"))
			}
		}()
	}
	wg.Wait()
	if store.Len() != 1 {
		t.Fatalf("distinct tokens = %d, want 1", store.Len())
	}
}

// chunkReader returns the payload in fixed-size reads.
type chunkReader struct {
	data []byte
	size int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := c.size
	if n > len(c.data) {
		n = len(c.data)
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
