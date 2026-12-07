package cloud

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPolicyCacheRoundTripIncludesPricingOverrides(t *testing.T) {
	path := filepath.Join(t.TempDir(), PolicyCacheFileName)
	policy := Policy{
		Version: 4,
		Mode:    "block",
		PricingOverrides: map[string]map[string]ModelRate{
			"anthropic": {"claude-3-haiku": {Input: 1.5, Output: 2.5, CacheRead: 0.3, CacheWrite: 0.4}},
		},
	}
	if err := SavePolicyCache(path, policy); err != nil {
		t.Fatalf("SavePolicyCache: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("cache mode = %v, want 0600", info.Mode().Perm())
		}
	}

	loaded, err := LoadPolicyCache(path)
	if err != nil {
		t.Fatalf("LoadPolicyCache: %v", err)
	}
	rate := loaded.PricingOverrides["anthropic"]["claude-3-haiku"]
	if loaded.Version != 4 || loaded.Mode != "block" ||
		rate.Input != 1.5 || rate.Output != 2.5 || rate.CacheRead != 0.3 || rate.CacheWrite != 0.4 {
		t.Fatalf("round-tripped policy = %+v", loaded)
	}
}

func TestLoadPolicyCacheMissing(t *testing.T) {
	_, err := LoadPolicyCache(filepath.Join(t.TempDir(), "absent.json"))
	if err != ErrNoCachedPolicy {
		t.Fatalf("missing cache err = %v, want ErrNoCachedPolicy", err)
	}
}

func TestFetchPolicyDecodesPricingOverrides(t *testing.T) {
	// FetchPolicy must decode an optional pricing_overrides block pushed by an
	// enterprise admin alongside the existing policy fields.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":1,"mode":"redact","pricing_overrides":{"openai":{"gpt-x":{"input":9}}}}`))
	}))
	defer server.Close()
	client, err := NewClient(Credentials{CloudURL: server.URL, Token: "tok"}, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	policy, err := client.FetchPolicy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := policy.PricingOverrides["openai"]["gpt-x"].Input; got != 9 {
		t.Fatalf("decoded pricing override input = %v, want 9", got)
	}
}
