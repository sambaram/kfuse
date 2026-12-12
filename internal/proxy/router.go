package proxy

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/config"
)

const (
	AnthropicPrefix  = "/anthropic"
	OpenAIPrefix     = "/openai"
	GeminiPrefix     = "/gemini"
	OpenRouterPrefix = "/openrouter"
	GrokPrefix       = "/grok"
	DeepSeekPrefix   = "/deepseek"
	CustomPrefix     = "/custom"
	// UpstreamPrefix matches a dynamic OpenAI-compatible target encoded in the
	// path: /upstream/{host}/{path...}. The host is validated before any
	// connection is attempted.
	UpstreamPrefix = "/upstream"
)

// ErrRouteNotFound reports that no local route matches the request path.
var ErrRouteNotFound = errors.New("unknown kfuse route")

// Route maps a local prefix to one upstream API family.
type Route struct {
	Provider budget.Provider
	// Pricing names the vendor whose published rate card prices this route.
	// It differs from Provider when the wire protocol and the served vendor
	// are not the same: /deepseek speaks OpenAI's protocol while serving
	// DeepSeek models, and an Anthropic base URL pointed at DeepSeek speaks
	// Anthropic's protocol while serving DeepSeek models. Empty means
	// Provider.
	Pricing  budget.Provider
	Prefix   string
	// Name is a stable, human-readable identifier used in banners and audit
	// events. Custom routes are named "custom/<name>", configured aliases use
	// their own name, and dynamic targets are named "upstream/<host>".
	Name   string
	Target *url.URL
	// Dynamic marks a /upstream/{host} route whose origin comes from the
	// request path. Dynamic routes are never registered up front, so their
	// ReverseProxy is built on first use.
	Dynamic bool
}

// PriceProvider returns the provider whose rates price this route. It is the
// resolved pricing vendor, falling back to the wire provider.
func (route Route) PriceProvider() budget.Provider {
	if route.Pricing != "" {
		return route.Pricing
	}
	return route.Provider
}

// RouterConfig describes every local route and its upstream origin. Empty
// provider targets use the official API defaults.
type RouterConfig struct {
	AnthropicTarget  string
	OpenAITarget     string
	GeminiTarget     string
	OpenRouterTarget string
	GrokTarget       string
	DeepSeekTarget   string
	// CustomUpstreams maps a route name to an http(s) origin under
	// /custom/<name>.
	CustomUpstreams map[string]string
	// Upstreams maps a route alias to an http(s) origin served at /<alias>.
	// Every alias is treated as an OpenAI-compatible upstream.
	Upstreams map[string]string
}

// Router resolves local request paths to provider routes.
type Router struct {
	routes []Route
}

// NewRouter validates the two original upstream URLs and builds the route
// table with default Gemini/OpenRouter providers.
func NewRouter(anthropicTarget, openAITarget string) (*Router, error) {
	return NewRouterWithConfig(RouterConfig{
		AnthropicTarget: anthropicTarget,
		OpenAITarget:    openAITarget,
	})
}

// NewRouterWithConfig validates every upstream URL and builds the local route
// table.
func NewRouterWithConfig(cfg RouterConfig) (*Router, error) {
	if cfg.AnthropicTarget == "" {
		cfg.AnthropicTarget = config.DefaultAnthropic
	}
	if cfg.OpenAITarget == "" {
		cfg.OpenAITarget = config.DefaultOpenAI
	}
	if cfg.GeminiTarget == "" {
		cfg.GeminiTarget = config.DefaultGemini
	}
	if cfg.OpenRouterTarget == "" {
		cfg.OpenRouterTarget = config.DefaultOpenRouter
	}
	if cfg.GrokTarget == "" {
		cfg.GrokTarget = config.DefaultGrok
	}
	if cfg.DeepSeekTarget == "" {
		cfg.DeepSeekTarget = config.DefaultDeepSeek
	}

	anthropicURL, err := parseTarget("anthropic", cfg.AnthropicTarget)
	if err != nil {
		return nil, err
	}
	openAIURL, err := parseTarget("openai", cfg.OpenAITarget)
	if err != nil {
		return nil, err
	}
	geminiURL, err := parseTarget("gemini", cfg.GeminiTarget)
	if err != nil {
		return nil, err
	}
	openRouterURL, err := parseTarget("openrouter", cfg.OpenRouterTarget)
	if err != nil {
		return nil, err
	}
	grokURL, err := parseTarget("grok", cfg.GrokTarget)
	if err != nil {
		return nil, err
	}
	deepSeekURL, err := parseTarget("deepseek", cfg.DeepSeekTarget)
	if err != nil {
		return nil, err
	}

	routes := []Route{
		{Provider: budget.ProviderAnthropic, Pricing: pricingProvider(budget.ProviderAnthropic, anthropicURL), Prefix: AnthropicPrefix, Name: "anthropic", Target: anthropicURL},
		{Provider: budget.ProviderOpenAI, Pricing: pricingProvider(budget.ProviderOpenAI, openAIURL), Prefix: OpenAIPrefix, Name: "openai", Target: openAIURL},
		{Provider: budget.ProviderGemini, Pricing: pricingProvider(budget.ProviderGemini, geminiURL), Prefix: GeminiPrefix, Name: "gemini", Target: geminiURL},
		{Provider: budget.ProviderOpenRouter, Pricing: pricingProvider(budget.ProviderOpenRouter, openRouterURL), Prefix: OpenRouterPrefix, Name: "openrouter", Target: openRouterURL},
		{Provider: budget.ProviderGrok, Pricing: pricingProvider(budget.ProviderGrok, grokURL), Prefix: GrokPrefix, Name: "grok", Target: grokURL},
		// DeepSeek speaks the OpenAI Chat Completions dialect, so it reuses
		// the OpenAI route semantics (usage parsing, stream_options, tool
		// firewall) while keeping its own local prefix and price table. The
		// pricing provider is explicit so a fake or local target is still
		// billed from DeepSeek's published card.
		{Provider: budget.ProviderOpenAI, Pricing: budget.ProviderDeepSeek, Prefix: DeepSeekPrefix, Name: "deepseek", Target: deepSeekURL},
	}

	names := make([]string, 0, len(cfg.CustomUpstreams))
	for name := range cfg.CustomUpstreams {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		target, err := parseTarget("custom/"+name, cfg.CustomUpstreams[name])
		if err != nil {
			return nil, err
		}
		routes = append(routes, Route{
			Provider: budget.ProviderCustom,
			Pricing:  pricingProvider(budget.ProviderCustom, target),
			Prefix:   CustomPrefix + "/" + name,
			Name:     "custom/" + name,
			Target:   target,
		})
	}

	aliases := make([]string, 0, len(cfg.Upstreams))
	for name := range cfg.Upstreams {
		aliases = append(aliases, name)
	}
	sort.Strings(aliases)
	for _, name := range aliases {
		if config.IsReservedRouteName(name) {
			return nil, fmt.Errorf("upstream alias %q is reserved for a built-in route", name)
		}
		target, err := parseTarget("upstream "+name, cfg.Upstreams[name])
		if err != nil {
			return nil, err
		}
		routes = append(routes, Route{
			Provider: budget.ProviderOpenAI,
			Pricing:  pricingProvider(budget.ProviderOpenAI, target),
			Prefix:   "/" + name,
			Name:     name,
			Target:   target,
		})
	}

	return &Router{routes: routes}, nil
}

// pricingProvider resolves the vendor whose published rates price a route.
// A host that names a known vendor wins so a custom ANTHROPIC_BASE_URL (or a
// configured alias) pointed at api.deepseek.com bills DeepSeek rates instead
// of charging Claude rates for a client's hardcoded Anthropic model name.
// Loopback and unrecognized hosts keep the route's own provider.
func pricingProvider(provider budget.Provider, target *url.URL) budget.Provider {
	if target != nil {
		if inferred, ok := budget.ProviderForHost(target.Host); ok {
			return inferred
		}
	}
	return provider
}

// Routes returns a copy of the route table.
func (r *Router) Routes() []Route {
	out := make([]Route, len(r.routes))
	copy(out, r.routes)
	return out
}

// Match strips a local route prefix and returns the remaining upstream path.
// OpenAI and OpenRouter clients disagree about whether the base URL includes
// /v1, so both versioned and unversioned forms are accepted. OpenRouter paths
// are rooted at its /api prefix. A /upstream/{host}/... path resolves to a
// dynamic OpenAI-compatible route after its host is validated.
//
// It returns ErrRouteNotFound when no route matches and ErrUpstreamInvalid or
// ErrUpstreamBlocked when a dynamic target is malformed or points at a
// private, link-local, or otherwise non-public address.
func (r *Router) Match(path string) (Route, string, error) {
	for _, route := range r.routes {
		suffix, ok := stripPrefix(path, route.Prefix)
		if !ok {
			continue
		}
		suffix = route.UpstreamPath(suffix)
		if suffix == "" {
			suffix = "/"
		}
		return route, suffix, nil
	}
	if _, ok := stripPrefix(path, UpstreamPrefix); ok {
		return matchDynamicUpstream(path)
	}
	return Route{}, "", ErrRouteNotFound
}

// UpstreamPath maps a local suffix to the target path for this route.
func (route Route) UpstreamPath(suffix string) string {
	switch route.Provider {
	case budget.ProviderOpenAI, budget.ProviderGrok:
		return normalizeOpenAIPath(suffix)
	case budget.ProviderOpenRouter:
		suffix = normalizeOpenAIPath(suffix)
		if suffix == "/api" || strings.HasPrefix(suffix, "/api/") {
			return suffix
		}
		return "/api" + suffix
	default:
		return suffix
	}
}

// IsChatCompletionsPath reports whether an already-mapped upstream path is the
// Chat Completions endpoint. Only that endpoint accepts stream_options.
func (route Route) IsChatCompletionsPath(upstreamPath string) bool {
	switch route.Provider {
	case budget.ProviderOpenAI, budget.ProviderGrok:
		return strings.TrimSuffix(upstreamPath, "/") == "/v1/chat/completions"
	case budget.ProviderOpenRouter:
		path := strings.TrimPrefix(upstreamPath, "/api")
		return strings.TrimSuffix(path, "/") == "/v1/chat/completions"
	default:
		return false
	}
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
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("%s upstream must not contain a query, fragment, or user info", name)
	}
	// Keep a path prefix so an inherited base such as
	// https://api.deepseek.com/anthropic is not flattened to the origin.
	basePath := strings.TrimSuffix(u.EscapedPath(), "/")
	if basePath == "/" {
		basePath = ""
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host, Path: basePath}, nil
}
