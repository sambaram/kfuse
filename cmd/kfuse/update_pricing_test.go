package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sambaram/kfuse/internal/pricing"
)

func TestRunPricingUpdateWritesCacheAndHandles304(t *testing.T) {
	body, err := pricing.Encode(pricing.Catalog{
		Version:     pricing.Version,
		GeneratedAt: "2026-12-04T00:00:00Z",
		Source:      pricing.OpenRouterSource,
		Providers: map[string]map[string]pricing.Rate{
			"openai": {"gpt-test": {Input: 1, Output: 2}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		if r.Header.Get("If-None-Match") == `"cache-v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"cache-v1"`)
		_, _ = w.Write(body)
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "pricing.json")
	var stdout, stderr bytes.Buffer
	if code := runPricingUpdate(context.Background(), path, server.URL, server.Client(), &stdout, &stderr); code != 0 {
		t.Fatalf("first update = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Updated pricing cache") {
		t.Fatalf("missing update notice: %s", stdout.String())
	}
	catalog, err := pricing.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Providers["openai"]["gpt-test"].Input != 1 {
		t.Fatalf("catalog = %+v", catalog)
	}

	stdout.Reset()
	stderr.Reset()
	if code := runPricingUpdate(context.Background(), path, server.URL, server.Client(), &stdout, &stderr); code != 0 {
		t.Fatalf("second update = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "up to date") {
		t.Fatalf("missing 304 notice: %s", stdout.String())
	}
	if atomic.LoadInt32(&requests) != 2 {
		t.Fatalf("requests = %d, want 2", requests)
	}
}
