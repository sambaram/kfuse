package proxy

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/sambaram/kfuse/internal/budget"
)

const (
	AnthropicPrefix = "/anthropic"
	OpenAIPrefix    = "/openai"
)

// Route maps a local prefix to one upstream API family.
type Route struct {
	Provider budget.Provider
	Prefix   string
	Target   *url.URL
}

// Router resolves local request paths to provider routes.
type Router struct {
	routes []Route
}

// NewRouter validates upstream URLs and builds the local route table.
func NewRouter(anthropicTarget, openAITarget string) (*Router, error) {
	anthropicURL, err := parseTarget("anthropic", anthropicTarget)
	if err != nil {
		return nil, err
	}
	openAIURL, err := parseTarget("openai", openAITarget)
	if err != nil {
		return nil, err
	}
	return &Router{routes: []Route{
		{Provider: budget.ProviderAnthropic, Prefix: AnthropicPrefix, Target: anthropicURL},
		{Provider: budget.ProviderOpenAI, Prefix: OpenAIPrefix, Target: openAIURL},
	}}, nil
}

// Routes returns a copy of the route table.
func (r *Router) Routes() []Route {
	out := make([]Route, len(r.routes))
	copy(out, r.routes)
	return out
}

// Match strips a local route prefix and returns the remaining upstream path.
// OpenAI clients disagree about whether the base URL includes /v1, so both
// /openai/v1/... and /openai/... are accepted; the latter gets /v1 prepended.
func (r *Router) Match(path string) (Route, string, bool) {
	for _, route := range r.routes {
		suffix, ok := stripPrefix(path, route.Prefix)
		if !ok {
			continue
		}
		if route.Provider == budget.ProviderOpenAI {
			suffix = normalizeOpenAIPath(suffix)
		}
		if suffix == "" {
			suffix = "/"
		}
		return route, suffix, true
	}
	return Route{}, "", false
}

func stripPrefix(path, prefix string) (string, bool) {
	if path == prefix {
		return "/", true
	}
	if strings.HasPrefix(path, prefix+"/") {
		return path[len(prefix):], true
	}
	return "", false
}

var openAIV1Prefixes = []string{
	"/chat/completions",
	"/completions",
	"/responses",
	"/embeddings",
	"/models",
	"/files",
	"/batches",
	"/fine_tuning",
	"/audio/",
	"/images/",
	"/moderations",
	"/vector_stores",
	"/evals/",
	"/uploads/",
	"/containers/",
	"/realtime/",
}

func normalizeOpenAIPath(path string) string {
	if path == "" {
		return "/"
	}
	if path == "/v1" || strings.HasPrefix(path, "/v1/") {
		return path
	}
	for _, prefix := range openAIV1Prefixes {
		if path == strings.TrimSuffix(prefix, "/") || strings.HasPrefix(path, prefix) {
			return "/v1" + path
		}
	}
	return path
}

func parseTarget(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s upstream: %w", name, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%s upstream must use http or https", name)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("%s upstream is missing a host", name)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("%s upstream must be an origin URL without a path, query, fragment, or user info", name)
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}
