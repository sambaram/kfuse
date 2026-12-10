package proxy

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/budget"
)

func TestMatchDynamicUpstreamResolvesSchemeAndPath(t *testing.T) {
	router, err := NewRouter("", "")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		path   string
		host   string
		scheme string
		suffix string
	}{
		{"/upstream/api.groq.com/v1/chat/completions", "api.groq.com", "https", "/v1/chat/completions"},
		{"/upstream/API.Groq.com/v1/models", "api.groq.com", "https", "/v1/models"},
		{"/upstream/api.together.xyz/chat/completions", "api.together.xyz", "https", "/v1/chat/completions"},
		{"/upstream/localhost:11434/v1/chat/completions", "localhost:11434", "http", "/v1/chat/completions"},
		{"/upstream/127.0.0.1:8000/chat/completions", "127.0.0.1:8000", "http", "/v1/chat/completions"},
		{"/upstream/127.0.0.1:8000/api/chat", "127.0.0.1:8000", "http", "/api/chat"},
		{"/upstream/api.mistral.ai", "api.mistral.ai", "https", "/"},
		{"/upstream/api.mistral.ai/v1", "api.mistral.ai", "https", "/v1"},
	}
	for _, test := range tests {
		route, suffix, err := router.Match(test.path)
		if err != nil {
			t.Fatalf("%s: %v", test.path, err)
		}
		if !route.Dynamic {
			t.Fatalf("%s: route is not dynamic", test.path)
		}
		if route.Provider != budget.ProviderOpenAI {
			t.Fatalf("%s: provider = %q, want openai", test.path, route.Provider)
		}
		if route.Name != "upstream/"+test.host {
			t.Fatalf("%s: name = %q, want %q", test.path, route.Name, "upstream/"+test.host)
		}
		if route.Target.Scheme != test.scheme {
			t.Fatalf("%s: scheme = %q, want %q", test.path, route.Target.Scheme, test.scheme)
		}
		if route.Target.Host != test.host {
			t.Fatalf("%s: host = %q, want %q", test.path, route.Target.Host, test.host)
		}
		if suffix != test.suffix {
			t.Fatalf("%s: suffix = %q, want %q", test.path, suffix, test.suffix)
		}
	}
}

func TestDynamicUpstreamUsesOpenAIStreamSemantics(t *testing.T) {
	router, err := NewRouter("", "")
	if err != nil {
		t.Fatal(err)
	}
	route, suffix, err := router.Match("/upstream/api.groq.com/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	if !route.IsChatCompletionsPath(suffix) {
		t.Fatalf("dynamic chat completions path %q must accept stream_options", suffix)
	}
	if strings.HasPrefix(route.Name, "custom") {
		t.Fatalf("dynamic routes must not be treated as custom routes: %q", route.Name)
	}
}

func TestMatchDynamicUpstreamBlocksPrivateTargets(t *testing.T) {
	router, err := NewRouter("", "")
	if err != nil {
		t.Fatal(err)
	}
	blocked := []string{
		"/upstream/169.254.169.254/latest/meta-data",
		"/upstream/10.0.0.5/v1/models",
		"/upstream/172.20.1.5/v1/models",
		"/upstream/192.168.1.9/v1/models",
		"/upstream/100.64.0.1/v1/models",
		"/upstream/0.0.0.0/v1/models",
		"/upstream/127.0.0.2/v1/models",
		"/upstream/224.0.0.1/v1/models",
		"/upstream/llm.corp.internal/v1/models",
		"/upstream/printer.local/v1/models",
	}
	for _, path := range blocked {
		if _, _, err := router.Match(path); !errors.Is(err, ErrUpstreamBlocked) {
			t.Fatalf("%s: err = %v, want ErrUpstreamBlocked", path, err)
		}
	}
}

func TestMatchDynamicUpstreamRejectsMalformedHosts(t *testing.T) {
	router, err := NewRouter("", "")
	if err != nil {
		t.Fatal(err)
	}
	invalid := []string{
		"/upstream/",
		"/upstream//v1/models",
		"/upstream/localhost:abc/v1/models",
		"/upstream/localhost:70000/v1/models",
		"/upstream/-bad.example.com/v1/models",
		"/upstream/bad_host.example.com/v1/models",
		"/upstream/user@host.example.com/v1/models",
		"/upstream/[::1]/v1/models",
	}
	for _, path := range invalid {
		if _, _, err := router.Match(path); !errors.Is(err, ErrUpstreamInvalid) {
			t.Fatalf("%s: err = %v, want ErrUpstreamInvalid", path, err)
		}
	}
}

func TestUnknownPathReturnsRouteNotFound(t *testing.T) {
	router, err := NewRouter("", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := router.Match("/not-a-route"); !errors.Is(err, ErrRouteNotFound) {
		t.Fatalf("err = %v, want ErrRouteNotFound", err)
	}
}

func TestCheckUpstreamIPAllowsOnlyPublicUnicastAndLoopback(t *testing.T) {
	allowed := []string{"127.0.0.1", "::1", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"}
	for _, raw := range allowed {
		if err := checkUpstreamIP(net.ParseIP(raw)); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	blocked := []string{
		"0.0.0.0", "::", "10.1.2.3", "172.16.0.9", "192.168.0.1", "169.254.1.1",
		"100.64.0.1", "127.0.0.2", "192.0.2.10", "198.18.0.1", "198.51.100.7",
		"203.0.113.9", "224.0.0.1", "255.255.255.255", "fe80::1", "fd00::1",
	}
	for _, raw := range blocked {
		if err := checkUpstreamIP(net.ParseIP(raw)); !errors.Is(err, ErrUpstreamBlocked) {
			t.Fatalf("%s: err = %v, want ErrUpstreamBlocked", raw, err)
		}
	}
}

func TestDeepSeekRouteSupportsVersionedAndUnversionedPaths(t *testing.T) {
	router, err := NewRouterWithConfig(RouterConfig{DeepSeekTarget: "https://api.deepseek.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/deepseek/chat/completions", "/deepseek/v1/chat/completions"} {
		route, suffix, err := router.Match(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if route.Name != "deepseek" || route.Provider != budget.ProviderOpenAI {
			t.Fatalf("%s: route = %+v", path, route)
		}
		if route.Target.Scheme != "https" || route.Target.Host != "api.deepseek.com" {
			t.Fatalf("%s: target = %s", path, route.Target)
		}
		if suffix != "/v1/chat/completions" {
			t.Fatalf("%s: suffix = %q", path, suffix)
		}
		if !route.IsChatCompletionsPath(suffix) {
			t.Fatalf("%s: stream_options must be accepted", path)
		}
	}
}

func TestConfiguredUpstreamAliasesBecomeOpenAIRoutes(t *testing.T) {
	router, err := NewRouterWithConfig(RouterConfig{Upstreams: map[string]string{
		"my-vllm": "http://127.0.0.1:8000",
		"groq":    "https://api.groq.com",
	}})
	if err != nil {
		t.Fatal(err)
	}
	route, suffix, err := router.Match("/my-vllm/v1/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	if route.Name != "my-vllm" || route.Prefix != "/my-vllm" || route.Provider != budget.ProviderOpenAI {
		t.Fatalf("alias route = %+v", route)
	}
	if route.Target.Scheme != "http" || route.Target.Host != "127.0.0.1:8000" || suffix != "/v1/chat/completions" {
		t.Fatalf("alias target = %s suffix = %q", route.Target, suffix)
	}

	route, suffix, err = router.Match("/groq/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	if route.Target.Scheme != "https" || route.Target.Host != "api.groq.com" || suffix != "/v1/chat/completions" {
		t.Fatalf("groq alias target = %s suffix = %q", route.Target, suffix)
	}

	// A longer path that only shares leading characters must not match.
	if _, _, err := router.Match("/my-vllm-admin/v1/models"); !errors.Is(err, ErrRouteNotFound) {
		t.Fatalf("alias prefix leaked: %v", err)
	}
}

func TestConfiguredAliasMayNotShadowBuiltInRoute(t *testing.T) {
	for _, alias := range []string{"openai", "upstream", "deepseek", "custom"} {
		if _, err := NewRouterWithConfig(RouterConfig{Upstreams: map[string]string{
			alias: "https://example.com",
		}}); err == nil {
			t.Fatalf("reserved alias %q must be rejected", alias)
		}
	}
}
