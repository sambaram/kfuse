// Package budget prices model usage and enforces a session-level USD circuit
// breaker while parsing provider SSE streams incrementally.
package budget

import (
	"net"
	"sort"
	"strings"

	pricingcatalog "github.com/sambaram/kfuse/internal/pricing"
)

// Provider identifies an upstream API family.
type Provider string

const (
	ProviderAnthropic  Provider = "anthropic"
	ProviderOpenAI     Provider = "openai"
	ProviderGemini     Provider = "gemini"
	ProviderOpenRouter Provider = "openrouter"
	ProviderGrok       Provider = "grok"
	ProviderQwen       Provider = "qwen"
	ProviderMiniMax    Provider = "minimax"
	// ProviderDeepSeek selects DeepSeek's published rate card. DeepSeek
	// serves both OpenAI-compatible and Anthropic-compatible endpoints, so
	// this provider only changes pricing: SSE/JSON usage parsing still
	// follows the route's wire provider.
	ProviderDeepSeek Provider = "deepseek"
	// ProviderCustom covers user-defined /custom/<name> routes. Usage from a
	// custom gateway is auto-detected as Anthropic, OpenAI, Gemini, or
	// OpenRouter shaped.
	ProviderCustom Provider = "custom"
)

// ModelPrice is the standard, non-batch USD price per million tokens.
//
// CacheWrite is the 5-minute prompt-cache write rate. CacheRead is the prompt
// cache hit rate. OpenAI does not charge separately for cache writes.
type ModelPrice struct {
	Input      float64
	Output     float64
	CacheWrite float64
	CacheRead  float64
}

// pricing is intentionally kept in one place. Rates are standard first-party
// Anthropic, OpenAI, Google Gemini, xAI Grok, and DeepSeek API prices verified
// on 2026-12-04:
// https://www.anthropic.com/pricing, https://openai.com/api/pricing,
// https://ai.google.dev/gemini-api/docs/pricing, https://docs.x.ai/docs/models,
// and https://api-docs.deepseek.com/quick_start/pricing. OpenRouter is billed
// from the provider-reported usage.cost field when present; this table is only
// its fallback. DeepSeek is OpenAI-compatible, so /deepseek, configured
// upstreams aliases, and /upstream/{host} share the OpenAI usage parser. Batch,
// fast-mode, data-residency, long-context premiums, and provider-specific cloud
// pricing are not modeled.
var pricing = map[string]ModelPrice{
	// Anthropic (USD / MTok): input, output, 5m cache write, cache read.
	"claude-fable-5-2":  {8, 40, 10, 0.20},
	"claude-mythos-5-2": {8, 40, 10, 0.20},
	"claude-fable-5-1":  {10, 50, 12.50, 0.25},
	"claude-mythos-5-1": {10, 50, 12.50, 0.25},
	"claude-fable-5":    {10, 50, 12.50, 1.00},
	"claude-mythos-5":   {10, 50, 12.50, 1.00},
	"claude-opus-5-5":   {4, 20, 5, 0.20},
	"claude-opus-5":     {5, 25, 6.25, 0.50},
	"claude-opus-4-8":   {5, 25, 6.25, 0.50},
	"claude-opus-4-7":   {5, 25, 6.25, 0.50},
	"claude-opus-4-6":   {5, 25, 6.25, 0.50},
	"claude-opus-4-5":   {5, 25, 6.25, 0.50},
	"claude-opus-4-1":   {15, 75, 18.75, 1.50},
	"claude-opus-4":     {15, 75, 18.75, 1.50},
	"claude-sonnet-5-5": {2, 10, 2.50, 0.10},
	"claude-sonnet-5":   {2, 10, 2.50, 0.20},
	"claude-sonnet-4-6": {3, 15, 3.75, 0.30},
	"claude-sonnet-4-5": {3, 15, 3.75, 0.30},
	"claude-sonnet-4":   {3, 15, 3.75, 0.30},
	"claude-haiku-5-5":  {0.10, 0.50, 0.125, 0.01},
	"claude-haiku-4-5":  {1, 5, 1.25, 0.10},
	"claude-3-7-sonnet": {3, 15, 3.75, 0.30},
	"claude-3-5-sonnet": {3, 15, 3.75, 0.30},
	"claude-3-5-haiku":  {0.80, 4, 1.00, 0.08},
	"claude-3-opus":     {15, 75, 18.75, 1.50},
	"claude-3-haiku":    {0.25, 1.25, 0.30, 0.03},
	"claude-3-sonnet":   {3, 15, 3.75, 0.30},

	// OpenAI (USD / MTok): input, output, no cache-write charge, cached input.
	"gpt-6.2-astra": {8, 40, 0, 0.40},
	"gpt-6.2-sol":   {2, 10, 0, 0.10},
	"gpt-6-astra":   {10, 50, 0, 1.00},
	"gpt-6.1-sol":   {2, 10, 0, 0.10},
	"gpt-6.1-terra": {1, 5, 0, 0.05},
	"gpt-6-luna":    {0.10, 0.50, 0, 0.01},
	"gpt-6-sol":     {2, 10, 0, 0.20},
	"gpt-5.6-sol":   {5, 30, 0, 0.50},
	"gpt-5.6-terra": {2, 12, 0, 0.20},
	"gpt-5.6-luna":  {0.20, 1.20, 0, 0.02},
	"gpt-5.5":       {5, 30, 0, 0.50},
	"gpt-5.5-pro":   {30, 180, 0, 0},
	"gpt-5.4":       {2.50, 15, 0, 0.25},
	"gpt-5.4-pro":   {30, 180, 0, 0},
	"gpt-5.4-mini":  {0.75, 4.50, 0, 0.075},
	"gpt-5.4-nano":  {0.20, 1.25, 0, 0.02},
	"gpt-5.2":       {1.75, 14, 0, 0.175},
	"gpt-5.2-pro":   {21, 168, 0, 0},
	"gpt-5.1":       {1.25, 10, 0, 0.125},
	"gpt-5":         {1.25, 10, 0, 0.125},
	"gpt-5-mini":    {0.25, 2, 0, 0.025},
	"gpt-5-nano":    {0.05, 0.40, 0, 0.005},
	"gpt-5-pro":     {15, 120, 0, 0},
	"gpt-4.1":       {2, 8, 0, 0.50},
	"gpt-4.1-mini":  {0.40, 1.60, 0, 0.10},
	"gpt-4.1-nano":  {0.10, 0.40, 0, 0.025},
	"gpt-4o":        {2.50, 10, 0, 1.25},
	"gpt-4o-mini":   {0.15, 0.60, 0, 0.075},
	"gpt-4-turbo":   {10, 30, 0, 0},
	"gpt-3.5-turbo": {0.50, 1.50, 0, 0},
	"o3":            {2, 8, 0, 0.50},
	"o3-pro":        {20, 80, 0, 0},
	"o3-mini":       {1.10, 4.40, 0, 0.55},
	"o4-mini":       {1.10, 4.40, 0, 0.275},
	"o1":            {15, 60, 0, 7.50},
	"o1-mini":       {1.10, 4.40, 0, 0.55},

	// Google Gemini (USD / MTok): input, output, no separate cache-write
	// charge, cached input. Thinking tokens are priced at the output rate.
	// cachedContentTokenCount is a subset of promptTokenCount.
	"gemini-2.5-pro":        {1.25, 10, 0, 0.125},
	"gemini-2.5-flash":      {0.30, 2.50, 0, 0.03},
	"gemini-2.5-flash-lite": {0.10, 0.40, 0, 0.01},
	"gemini-2.0-flash":      {0.10, 0.40, 0, 0.025},
	"gemini-2.0-flash-lite": {0.075, 0.30, 0, 0.01875},
	"gemini-1.5-pro":        {1.25, 5, 0, 0.3125},
	"gemini-1.5-flash":      {0.075, 0.30, 0, 0.01875},

	// xAI Grok (USD / MTok): input, output, no separate cache-write charge,
	// cached input. Rates verified on 2026-12-04 from
	// https://docs.x.ai/docs/models.
	"grok-4":      {3, 15, 0, 0.75},
	"grok-3":      {3, 15, 0, 0.75},
	"grok-3-mini": {0.30, 0.50, 0, 0.075},

	// DeepSeek (USD / MTok): cache-miss input, output, no cache-write charge,
	// cache-hit input. Chat and reasoner use the published card. Flash uses
	// the same card so an Anthropic-compatible gateway is not priced as unknown.
	"deepseek-chat":     {0.28, 0.42, 0, 0.028},
	"deepseek-reasoner": {0.28, 0.42, 0, 0.028},
	"deepseek-flash":    {0.28, 0.42, 0, 0.028},

	// Dotted OpenRouter/Anthropic aliases.
	"claude-3.7-sonnet": {3, 15, 3.75, 0.30},
	"claude-3.5-sonnet": {3, 15, 3.75, 0.30},
	"claude-3.5-haiku":  {0.80, 4, 1.00, 0.08},
}

// Fallbacks use the highest standard rates in the table so an unknown model
// name can never understate spend. This can trip early for a new cheap model;
// add the model to pricing above when it is released.
var fallbackPrices = map[Provider]ModelPrice{
	ProviderAnthropic:  {Input: 15, Output: 75, CacheWrite: 18.75, CacheRead: 1.50},
	ProviderOpenAI:     {Input: 30, Output: 180, CacheWrite: 0, CacheRead: 7.50},
	ProviderGemini:     {Input: 1.25, Output: 10, CacheWrite: 0, CacheRead: 0.125},
	ProviderOpenRouter: {Input: 30, Output: 180, CacheWrite: 0, CacheRead: 7.50},
	ProviderGrok:       {Input: 5, Output: 25, CacheWrite: 0, CacheRead: 1.25},
	ProviderQwen:       {Input: 4, Output: 12, CacheWrite: 0, CacheRead: 0.40},
	ProviderMiniMax:    {Input: 0.80, Output: 3.10, CacheWrite: 0, CacheRead: 0.08},
	// DeepSeek's own card is the only sane floor for a DeepSeek route: an
	// Anthropic model alias forwarded there must never be billed at Claude
	// rates. Its published cache-hit rate is used for prompt-cache reads.
	ProviderDeepSeek: {Input: 0.28, Output: 0.42, CacheWrite: 0, CacheRead: 0.028},
	ProviderCustom:   {Input: 30, Output: 180, CacheWrite: 18.75, CacheRead: 7.50},
}

// SavingsFallback is the mid-tier rate used only to estimate spend that a
// loop or budget stop kept off the wire when the model is not in the catalog.
// Charging an unknown model still uses fallbackPrices, which is intentionally
// higher so a new model cannot slip under the cap.
//
// Anthropic and custom routes fall back to Claude Sonnet (claude-sonnet-4).
// OpenAI and OpenRouter fall back to GPT-4o. Gemini and Grok use their
// current standard flash/grok-3 rates, which are the same kind of widely
// deployed default.
func SavingsFallback(provider Provider) ModelPrice {
	switch provider {
	case ProviderOpenAI, ProviderOpenRouter:
		return ModelPrice{Input: 2.50, Output: 10}
	case ProviderGemini:
		return ModelPrice{Input: 0.30, Output: 2.50}
	case ProviderGrok:
		return ModelPrice{Input: 3, Output: 15}
	case ProviderQwen:
		return ModelPrice{Input: 2, Output: 6}
	case ProviderMiniMax:
		return ModelPrice{Input: 0.60, Output: 1.80}
	case ProviderDeepSeek:
		return ModelPrice{Input: 0.28, Output: 0.42}
	default:
		return ModelPrice{Input: 3, Output: 15}
	}
}

// usablePrice reports whether a rate can produce a non-zero charge. The
// catalog keeps free tiers and unpriced previews for completeness, but the
// budget must never bill an all-zero rate.
func usablePrice(price ModelPrice) bool {
	return price.Input > 0 || price.Output > 0
}

// PriceFor returns pricing for a model and whether a rate was found. Exact
// built-in IDs win first. A brand-new version then inherits the longest known
// family prefix (claude-fable-5.3 -> claude-fable-5, gpt-6.4 -> gpt-6) before
// the conservative per-provider fallback is used, so an unknown model can
// never silently bypass the budget.
//
// The rate table is vendor-scoped for single-vendor providers: a client that
// hardcodes an Anthropic model ID while routed to DeepSeek must be priced from
// DeepSeek's card, never Claude's. Multi-vendor providers (OpenRouter, custom
// gateways, OpenAI-compatible aliases) still search the whole table because
// they may proxy any vendor.
func PriceFor(provider Provider, model string) (ModelPrice, bool) {
	key := normalizeModel(provider, model)
	if rateTableApplies(provider, key) {
		if p, ok := pricing[key]; ok && usablePrice(p) {
			return p, true
		}
		// The embedded table only matches multi-segment family prefixes. A
		// bare brand stem is too generic for the static table; the full
		// catalog uses it once the embedded/local OpenRouter data is loaded.
		if p, ok := familyPrice(pricing, key, false); ok {
			return p, true
		}
	}
	if p, ok := fallbackPrices[provider]; ok {
		return p, false
	}
	return ModelPrice{Input: 30, Output: 180, CacheWrite: 18.75, CacheRead: 7.50}, false
}

// PriceForServed returns pricing for a model ID the upstream response itself
// reported. That ID is authoritative even when it names another vendor's model
// because a self-hosted or OpenAI-compatible gateway may serve anything, so an
// exact table entry wins. Family and fallback resolution stays scoped to the
// route's provider: an unknown served model is still priced conservatively for
// the route that received it, never at a guessed cheaper family rate.
func PriceForServed(provider Provider, model string) (ModelPrice, bool) {
	key := normalizeModel(provider, model)
	if p, ok := pricing[key]; ok && usablePrice(p) {
		return p, true
	}
	return PriceFor(provider, model)
}

// rateTableApplies reports whether the shared rate table may price a model on
// behalf of a provider.
//
// Single-vendor providers only inherit their own published card. This is what
// stops an alias such as claude-sonnet-4-6 from being billed at Claude rates
// when the real upstream is DeepSeek. Models whose vendor cannot be identified
// keep the table lookup so a self-hosted or brand-new name can still match an
// operator entry; if nothing matches, the provider's conservative fallback
// applies.
func rateTableApplies(provider Provider, model string) bool {
	vendor := providerVendor(provider)
	if vendor == "" {
		return true
	}
	detected := modelVendor(model)
	return detected == "" || detected == vendor
}

// providerVendor returns the single vendor a provider publishes models for, or
// "" for routes that may proxy any vendor.
func providerVendor(provider Provider) Provider {
	switch provider {
	case ProviderAnthropic, ProviderGemini, ProviderGrok, ProviderQwen, ProviderMiniMax, ProviderDeepSeek:
		return provider
	default:
		return ""
	}
}

// modelVendor identifies the vendor that publishes a canonical model ID. It
// returns "" when the name does not clearly belong to a known vendor, so
// unknown models keep the catalog/family/fallback path.
func modelVendor(model string) Provider {
	name := strings.ToLower(strings.TrimSpace(model))
	if name == "" {
		return ""
	}
	// OpenRouter-style vendor/model IDs still carry the namespace here.
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		name = name[i+1:]
	}
	switch {
	case strings.HasPrefix(name, "claude"):
		return ProviderAnthropic
	case strings.HasPrefix(name, "gemini"), strings.HasPrefix(name, "palm"),
		strings.HasPrefix(name, "imagen"), strings.HasPrefix(name, "veo"):
		return ProviderGemini
	case strings.HasPrefix(name, "grok"):
		return ProviderGrok
	case strings.HasPrefix(name, "deepseek"):
		return ProviderDeepSeek
	case strings.HasPrefix(name, "qwen"), strings.HasPrefix(name, "qwq"):
		return ProviderQwen
	case strings.HasPrefix(name, "minimax"):
		return ProviderMiniMax
	case openAIModelName(name):
		return ProviderOpenAI
	default:
		return ""
	}
}

// openAIModelName matches GPT/o-series family names without matching an
// unrelated model that merely starts with the same letter.
func openAIModelName(name string) bool {
	for _, prefix := range []string{"gpt", "chatgpt", "davinci", "text-embedding", "text-davinci"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	if len(name) >= 2 && name[0] == 'o' && name[1] >= '1' && name[1] <= '9' {
		return len(name) == 2 || name[2] == '-' || name[2] == '.'
	}
	return false
}

// ProviderForHost maps an upstream host to the vendor whose published rates
// price its traffic. It recognizes the official API hosts and any host that
// names a known vendor, so a custom ANTHROPIC_BASE_URL pointed at
// api.deepseek.com bills DeepSeek rates instead of Claude rates.
//
// Loopback, private, IP-literal, and unrecognized hosts return false: an
// operator-configured gateway keeps its route's pricing because its traffic
// cannot be attributed to a public vendor card from the host alone.
func ProviderForHost(host string) (Provider, bool) {
	name := strings.ToLower(strings.TrimSpace(host))
	if name == "" {
		return "", false
	}
	if parsed, _, err := net.SplitHostPort(name); err == nil {
		name = parsed
	}
	name = strings.Trim(name, "[]")
	name = strings.TrimSuffix(name, ".")
	if name == "" || name == "localhost" || strings.HasSuffix(name, ".localhost") ||
		strings.HasSuffix(name, ".local") || strings.HasSuffix(name, ".internal") ||
		strings.HasSuffix(name, ".home.arpa") {
		return "", false
	}
	if net.ParseIP(name) != nil {
		return "", false
	}
	switch {
	case strings.Contains(name, "deepseek"):
		return ProviderDeepSeek, true
	case strings.Contains(name, "anthropic"), strings.Contains(name, "claude"):
		return ProviderAnthropic, true
	case strings.Contains(name, "openrouter"):
		return ProviderOpenRouter, true
	case strings.Contains(name, "openai"), strings.Contains(name, "azure"):
		return ProviderOpenAI, true
	case strings.Contains(name, "gemini"), strings.Contains(name, "googleapis"):
		return ProviderGemini, true
	case strings.Contains(name, "xai"), strings.Contains(name, "x.ai"), strings.Contains(name, "grok"):
		return ProviderGrok, true
	case strings.Contains(name, "dashscope"), strings.Contains(name, "alibaba"), strings.Contains(name, "qwen"):
		return ProviderQwen, true
	case strings.Contains(name, "minimax"):
		return ProviderMiniMax, true
	default:
		return "", false
	}
}

// normalizeModel canonicalizes a provider model ID for built-in and catalog
// lookups. The catalog generator uses the same function, so dashed OpenRouter
// IDs, Bedrock/Vertex prefixes, variant tags, and dated snapshots all resolve
// to one key.
func normalizeModel(provider Provider, model string) string {
	return pricingcatalog.NormalizeModelID(string(provider), model)
}

// familyPrefixes returns multi-segment family stems, longest first. A family
// stem must contain a separator so brand-only names (grok, gemini, claude) do
// not blanket-match every model from that vendor: gpt-6.4 -> gpt-6,
// claude-fable-5.3 -> claude-fable-5 -> claude-fable.
func familyPrefixes(model string) []string {
	if model == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var stems []string
	for i := len(model) - 1; i > 0; i-- {
		switch model[i] {
		case '-', '.', '_', '/':
		default:
			continue
		}
		stem := model[:i]
		if len(stem) < 3 || !strings.ContainsAny(stem, "-._/") {
			continue
		}
		if _, ok := seen[stem]; ok {
			continue
		}
		seen[stem] = struct{}{}
		stems = append(stems, stem)
	}
	return stems
}

// brandPrefixes returns the bare vendor family for a model: deepseek-v5 ->
// deepseek, qwen5 -> qwen, minimax-m3 -> minimax. The full OpenRouter catalog
// uses these only after every multi-segment stem has failed, so a brand-new
// version from a known vendor still inherits a sensible rate.
func brandPrefixes(model string) []string {
	if model == "" {
		return nil
	}
	var brands []string
	brand := model
	if index := strings.IndexAny(brand, "-._/"); index > 0 {
		brand = brand[:index]
	}
	trimmed := strings.TrimRightFunc(brand, func(r rune) bool { return r >= '0' && r <= '9' })
	if trimmed != "" {
		brand = trimmed
	}
	if len(brand) >= 3 {
		brands = append(brands, brand)
	}
	return brands
}

// familyPriceFromTable is the catalog variant: it tries multi-segment stems,
// then the vendor brand.
func familyPriceFromTable(table map[string]ModelPrice, model string) (ModelPrice, bool) {
	return familyPrice(table, model, true)
}

// familyPrice selects the most conservative rate among keys that extend a
// family prefix. Component-wise maximum keeps a merged or brand-new model from
// being under-billed relative to any known member of its family.
func familyPrice(table map[string]ModelPrice, model string, allowBrand bool) (ModelPrice, bool) {
	if len(table) == 0 || model == "" {
		return ModelPrice{}, false
	}
	stems := familyPrefixes(model)
	if allowBrand {
		stems = append(stems, brandPrefixes(model)...)
	}
	for _, stem := range stems {
		var best ModelPrice
		found := false
		for key, price := range table {
			if !usablePrice(price) || !isFamilyKey(key, stem) {
				continue
			}
			if !found || moreConservativePrice(price, best) {
				best = price
				found = true
			}
		}
		if found {
			return best, true
		}
	}
	return ModelPrice{}, false
}

// isFamilyKey reports whether key is the family stem itself or a member whose
// next character starts a version: a separator or a digit (qwen -> qwen4).
func isFamilyKey(key, stem string) bool {
	if key == stem {
		return true
	}
	if len(key) <= len(stem) || !strings.HasPrefix(key, stem) {
		return false
	}
	next := key[len(stem)]
	if next >= '0' && next <= '9' {
		return true
	}
	switch next {
	case '-', '.', '_', '/':
		return true
	default:
		return false
	}
}

func moreConservativePrice(candidate, current ModelPrice) bool {
	if candidate.Input != current.Input {
		return candidate.Input > current.Input
	}
	if candidate.Output != current.Output {
		return candidate.Output > current.Output
	}
	if candidate.CacheRead != current.CacheRead {
		return candidate.CacheRead > current.CacheRead
	}
	return candidate.CacheWrite > current.CacheWrite
}

// providerSearchOrder returns the provider tables to consult for a model,
// requested provider first. OpenRouter, custom gateways, and OpenAI-compatible
// aliases (local vLLM/Ollama, DashScope, MiniMax) may proxy any vendor.
func providerSearchOrder(prices map[Provider]map[string]ModelPrice, requested Provider) []Provider {
	if len(prices) == 0 {
		return nil
	}
	order := make([]Provider, 0, len(prices))
	seen := make(map[Provider]struct{}, len(prices))
	add := func(provider Provider) {
		if _, ok := prices[provider]; !ok {
			return
		}
		if _, ok := seen[provider]; ok {
			return
		}
		seen[provider] = struct{}{}
		order = append(order, provider)
	}
	add(requested)
	for _, provider := range []Provider{
		ProviderAnthropic, ProviderOpenAI, ProviderGemini, ProviderGrok,
		ProviderQwen, ProviderMiniMax, ProviderOpenRouter,
	} {
		add(provider)
	}
	rest := make([]string, 0, len(prices))
	for provider := range prices {
		if _, ok := seen[provider]; !ok {
			rest = append(rest, string(provider))
		}
	}
	sort.Strings(rest)
	for _, provider := range rest {
		add(Provider(provider))
	}
	return order
}

// multiVendorProvider reports whether a route can proxy models from any vendor
// and should therefore search every catalog provider block.
func multiVendorProvider(provider Provider) bool {
	switch provider {
	case ProviderOpenRouter, ProviderCustom, ProviderOpenAI:
		return true
	default:
		return false
	}
}
