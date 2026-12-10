// Package budget prices model usage and enforces a session-level USD circuit
// breaker while parsing provider SSE streams incrementally.
package budget

import (
	"regexp"
	"strings"
)

// Provider identifies an upstream API family.
type Provider string

const (
	ProviderAnthropic  Provider = "anthropic"
	ProviderOpenAI     Provider = "openai"
	ProviderGemini     Provider = "gemini"
	ProviderOpenRouter Provider = "openrouter"
	ProviderGrok       Provider = "grok"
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
	ProviderCustom:     {Input: 30, Output: 180, CacheWrite: 18.75, CacheRead: 7.50},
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
	default:
		return ModelPrice{Input: 3, Output: 15}
	}
}

var dateSuffixPattern = regexp.MustCompile(`(?:-\d{4}-\d{2}-\d{2}|-\d{8})$`)

// PriceFor returns pricing for a model and whether the exact model was found.
// Unknown models deliberately use a conservative fallback so a new model name
// cannot silently bypass the budget.
func PriceFor(provider Provider, model string) (ModelPrice, bool) {
	key := normalizeModel(provider, model)
	if p, ok := pricing[key]; ok {
		return p, true
	}
	if p, ok := fallbackPrices[provider]; ok {
		return p, false
	}
	return ModelPrice{Input: 30, Output: 180, CacheWrite: 18.75, CacheRead: 7.50}, false
}

func normalizeModel(provider Provider, model string) string {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return ""
	}
	if i := strings.IndexByte(m, '['); i > 0 {
		m = m[:i]
	}
	if i := strings.IndexByte(m, '@'); i > 0 {
		m = m[:i]
	}
	m = strings.TrimPrefix(m, "models/")
	// OpenRouter and OpenAI-compatible gateways prefix model IDs with a
	// vendor namespace (for example "anthropic/claude-3.5-sonnet").
	if provider == ProviderOpenRouter || provider == ProviderCustom {
		if i := strings.IndexByte(m, ':'); i > 0 {
			m = m[:i]
		}
		if i := strings.IndexByte(m, '/'); i > 0 {
			m = m[i+1:]
		}
	}
	for _, prefix := range []string{
		"us.anthropic.", "eu.anthropic.", "apac.anthropic.", "global.anthropic.", "anthropic.",
	} {
		if strings.HasPrefix(m, prefix) {
			m = strings.TrimPrefix(m, prefix)
			break
		}
	}
	m = strings.TrimSuffix(m, ":0")
	if i := strings.LastIndex(m, "-v"); i > 0 && isDigits(m[i+2:]) {
		m = m[:i]
	}
	m = strings.TrimSuffix(m, "-latest")
	for dateSuffixPattern.MatchString(m) {
		m = dateSuffixPattern.ReplaceAllString(m, "")
	}
	return m
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
