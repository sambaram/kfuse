package pricing

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func testCatalogJSON(t *testing.T) []byte {
	t.Helper()
	data, err := Encode(Catalog{
		Version:     Version,
		GeneratedAt: "2026-12-04T00:00:00Z",
		Source:      OpenRouterSource,
		Providers: map[string]map[string]Rate{
			"openai": {"gpt-test": {Input: 2.5, Output: 10, CacheRead: 1.25}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRefreshHonorsETagAndKeepsCache(t *testing.T) {
	body := testCatalogJSON(t)
	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requests, 1)
		if got := r.Header.Get("User-Agent"); got != "" {
			t.Errorf("telemetry User-Agent was sent: %q", got)
		}
		if got := r.Header.Get("Accept"); got != "application/json" {
			t.Errorf("Accept = %q", got)
		}
		if r.Header.Get("If-None-Match") == `"pricing-v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"pricing-v1"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "pricing.json")
	client := server.Client()
	first, err := Refresh(context.Background(), Options{Path: path, URL: server.URL, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if !first.Updated || first.Models != 1 {
		t.Fatalf("first refresh = %+v", first)
	}
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, body) {
		t.Fatalf("cache contents changed:\n%s", original)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("cache mode = %o, want 600", info.Mode().Perm())
		}
	}
	if got := readETag(path); got != `"pricing-v1"` {
		t.Fatalf("stored etag = %q", got)
	}

	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	second, err := Refresh(context.Background(), Options{Path: path, URL: server.URL, Client: client})
	if err != nil {
		t.Fatal(err)
	}
	if !second.NotModified || second.Updated || second.StatusCode != http.StatusNotModified {
		t.Fatalf("second refresh = %+v", second)
	}
	if atomic.LoadInt32(&requests) != 2 {
		t.Fatalf("requests = %d, want 2", requests)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, body) {
		t.Fatal("304 modified the cached catalog")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().After(old.Add(time.Hour)) {
		t.Fatalf("304 did not refresh cache mtime: %v", info.ModTime())
	}
	assertNoTempFiles(t, filepath.Dir(path))
}

func TestRefreshKeepsOldCacheWhenDownloadInvalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pricing.json")
	original := testCatalogJSON(t)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"version":1,"providers":{"openai":{"bad":{"input":-1}}}}`)
	}))
	defer server.Close()

	if _, err := Refresh(context.Background(), Options{Path: path, URL: server.URL, Client: server.Client()}); err == nil {
		t.Fatal("invalid download was accepted")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, original) {
		t.Fatal("invalid download replaced the existing cache")
	}
	assertNoTempFiles(t, dir)
}

func TestRefreshIfStaleAsyncReturnsBeforeOfflineFetch(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "pricing.json")
	done := make(chan error, 1)
	start := time.Now()
	started := RefreshIfStaleAsync(Options{
		Path:   path,
		URL:    "http://" + addr + "/pricing.json",
		Client: &http.Client{Timeout: 2 * time.Second},
	}, func(_ Result, err error) {
		done <- err
	})
	elapsed := time.Since(start)
	if !started {
		t.Fatal("missing cache was not considered stale")
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("stale refresh blocked startup for %v", elapsed)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("offline refresh unexpectedly succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("background refresh did not finish")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("offline refresh created a cache file")
	}
}

func TestNeedsRefreshUsesTwelveHourWindow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pricing.json")
	if err := os.WriteFile(path, testCatalogJSON(t), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if err := os.Chtimes(path, now.Add(-time.Hour), now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if NeedsRefresh(path, now, RefreshInterval) {
		t.Fatal("fresh cache was marked stale")
	}
	if err := os.Chtimes(path, now.Add(-13*time.Hour), now.Add(-13*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !NeedsRefresh(path, now, RefreshInterval) {
		t.Fatal("13-hour-old cache was treated as fresh")
	}
}

func assertNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".pricing-*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary files remain: %v", matches)
	}
}
