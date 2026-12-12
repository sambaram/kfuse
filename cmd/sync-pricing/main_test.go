package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/pricing"
)

const syncFixture = `{
  "data": [
    {
      "id": "anthropic/claude-3.5-sonnet",
      "pricing": {"prompt": "0.000003", "completion": "0.000015", "input_cache_read": "0.0000003", "input_cache_write": "0.00000375"}
    },
    {
      "id": "openai/gpt-4o",
      "pricing": {"prompt": "0.0000025", "completion": "0.00001"}
    },
    {
      "id": "meta/llama",
      "pricing": {"prompt": "0.000001", "completion": "0.000002"}
    }
  ]
}`

func TestRunRegeneratesCatalogAndPreservesFallbacks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(syncFixture))
	}))
	defer server.Close()

	output := filepath.Join(t.TempDir(), "pricing.json")
	seed, err := pricing.Encode(pricing.Catalog{
		Version:     pricing.Version,
		GeneratedAt: "2026-01-01T00:00:00Z",
		Fallbacks: map[string]pricing.Rate{
			"anthropic": {Input: 15, Output: 75, CacheRead: 1.5, CacheWrite: 18.75},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(output, seed, 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-source", server.URL, "-output", output}, &stdout, &stderr); code != 0 {
		t.Fatalf("run = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "updated") {
		t.Fatalf("missing update notice: %s", stdout.String())
	}
	catalog, err := pricing.Load(output)
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Providers["anthropic"]["claude-3-5-sonnet"].Input != 3 {
		t.Fatalf("anthropic rates = %+v", catalog.Providers["anthropic"])
	}
	if catalog.Fallbacks["anthropic"].CacheWrite != 18.75 {
		t.Fatalf("fallbacks = %+v", catalog.Fallbacks)
	}
	if catalog.Providers["meta"]["llama"].Input != 1 {
		t.Fatalf("meta rates = %+v", catalog.Providers["meta"])
	}

	first, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"-source", server.URL, "-output", output}, &stdout, &stderr); code != 0 {
		t.Fatalf("second run = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "unchanged") {
		t.Fatalf("missing unchanged notice: %s", stdout.String())
	}
	second, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("unchanged prices rewrote the catalog")
	}
}
