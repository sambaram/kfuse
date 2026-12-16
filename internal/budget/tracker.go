package budget

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"sync"

	pricingcatalog "github.com/sambaram/kfuse/internal/pricing"
)

const (
	tokensPerMillion = 1_000_000.0
	// maxSSELineBytes bounds memory retained for a single partial SSE line.
	// Usage events are tiny; large content/tool deltas are simply skipped.
	maxSSELineBytes = 1 << 20
)

// ErrBudgetExceeded is returned by the proxy body reader when the circuit
// breaker trips. Returning an error makes httputil.ReverseProxy abort the
// response instead of finishing it normally.
var ErrBudgetExceeded = errors.New("kfuse: session budget limit exceeded")

// Usage is a normalized, billable token delta.
//
// For Anthropic, Input excludes cache-write and cache-read tokens. For OpenAI,
// Input excludes cached prompt tokens; OpenAI usage reports cached tokens as a
// subset of prompt_tokens, so the parser subtracts them.
//
// Output includes reasoning/thinking tokens whenever the upstream folds them
// into completion/output counts (OpenAI, DeepSeek, Anthropic). Reasoning holds
// only the reasoning tokens a gateway reported *outside* completion counts; it
// is billed at the output rate so the same tokens are never counted twice.
type Usage struct {
	Input      int64
	CacheWrite int64
	CacheRead  int64
	Output     int64
	Reasoning  int64
}

func (u Usage) isZero() bool {
	return u.Input == 0 && u.CacheWrite == 0 && u.CacheRead == 0 && u.Output == 0 && u.Reasoning == 0
}

// Snapshot is a consistent read of the tracker state.
type Snapshot struct {
	LimitUSD      float64
	SpentUSD      float64
	Tripped       bool
	WouldTrip     bool
	ChargedEvents int64
	// DailyLimitUSD is zero when the daily cap is disabled.
	DailyLimitUSD float64
	DailySpentUSD float64
	// DailyError is non-empty when persistent daily state could not be read.
	DailyError string
	// TripReason is "session_budget", "daily_budget", "burn_rate", or
	// "state_error" once the breaker trips.
	TripReason   string
	LastProvider Provider
	LastModel    string
	LastCostUSD  float64
	// ShadowSavedUSD is the spend incurred after passive protection would
	// have stopped or blocked the request. It is zero outside shadow mode.
	ShadowSavedUSD float64
}

// SoftWarningRatio is the fraction of a configured limit that emits one
// sanitized warning.
const SoftWarningRatio = 0.80

// SoftWarning is a one-time crossing of SoftWarningRatio of a limit. Kind is
// "session" or "daily". It contains only numeric budget state.
type SoftWarning struct {
	Kind         string
	SpentUSD     float64
	LimitUSD     float64
	RemainingUSD float64
	Ratio        float64
}

// RemainingUSD returns the non-negative USD left under a limit.
func RemainingUSD(limit, spent float64) float64 {
	remaining := limit - spent
	if remaining < 0 {
		return 0
	}
	return remaining
}

// DailyMeter records spend for the local calendar day. Implementations must be
// safe for concurrent use and shared across kfuse processes. AddSpend returns
// the persisted total for today.
type DailyMeter interface {
	AddSpend(costUSD float64) (spentUSD float64, err error)
	DailySpent() (float64, error)
}

// TopUpMeter reports extra allowance granted through `kfuse topup`.
// Implementations must be safe for concurrent use and shared across kfuse
// processes. The session amount applies to this process's active session; the
// daily amount raises the persistent daily cap for the current local day.
type TopUpMeter interface {
	TopUps() (sessionUSD, dailyUSD float64, err error)
}

// TopUpRefresher is an optional TopUpMeter capability. The tracker calls it
// when the breaker is tripped so a synchronous `kfuse topup` is visible
// immediately without polling the state file on every request.
type TopUpRefresher interface {
	RefreshTopUps() error
}

// ChargeObserver is an optional DailyMeter capability used by the in-memory
// ledger to attribute completed charges to sanitized model labels.
type ChargeObserver interface {
	ObserveCharge(provider Provider, model string, costUSD float64)
}

// Tracker is a concurrency-safe cumulative USD counter and circuit breaker.
type Tracker struct {
	mu             sync.Mutex
	limitUSD       float64
	spentUSD       float64
	reservedUSD    float64
	tripped        bool
	chargedEvents  int64
	dailyMeter     DailyMeter
	topUpMeter     TopUpMeter
	shadow         bool
	shadowSavings  bool
	shadowSavedUSD float64
	dailyLimitUSD  float64
	tripReason     string
	lastProvider   Provider
	lastModel      string
	lastCostUSD    float64
	customPrices   map[string]ModelPrice
	cloudPrices    map[Provider]map[string]ModelPrice
	cachedPrices   map[Provider]map[string]ModelPrice
	cachedFallback map[Provider]ModelPrice
	cachedIndex    *pricingcatalog.Index
	// cachedProviderMax and cachedGlobalMax are the highest rates the loaded
	// catalog offers per provider (and across all providers). They price a
	// newly released model conservatively so it cannot bypass the budget with
	// a zero rate.
	cachedProviderMax  map[Provider]ModelPrice
	cachedGlobalMax    ModelPrice
	hasCachedGlobalMax bool
	// fallbackOverride replaces every built-in and catalog fallback rate for
	// unknown models. It is set from fallback_input_per_1m /
	// fallback_output_per_1m so a self-hosted OpenAI-compatible model can be
	// priced without editing model_pricing for every ID.
	fallbackOverride *ModelPrice

	// warn receives a one-time notice when an unknown model is priced with a
	// conservative fallback. nil disables the notice.
	warn         io.Writer
	warnedModels map[string]struct{}

	sessionWarnAt float64
	sessionWarned bool
	dailyWarned   bool
	softWarnings  []SoftWarning

	// sessionExtension, when set, may raise the session ceiling instead of
	// tripping on session_budget. It runs without t.mu held.
	sessionExtension  func(spentUSD, limitUSD float64) float64
	extensionDeclined bool
	askMu             sync.Mutex

	maxHourlyRate        float64
	burnRateMultiplier   float64
	burnWindowSec        int
	burnBuckets          []burnBucket
	completedChargeRates []float64
	completedChargeCount int
	burnTestNow          int64
	lastChargeUnix       int64
}

// NewTracker creates a tracker with a positive USD session limit.
func NewTracker(limitUSD float64) (*Tracker, error) {
	return NewTrackerWithDaily(limitUSD, nil, 0)
}

// NewTrackerWithDaily adds a persistent daily meter and optional daily cap.
// dailyLimitUSD=0 keeps session-only enforcement while still recording spend
// through the meter. A positive daily cap requires a meter.
func NewTrackerWithDaily(limitUSD float64, meter DailyMeter, dailyLimitUSD float64) (*Tracker, error) {
	if limitUSD <= 0 || math.IsNaN(limitUSD) || math.IsInf(limitUSD, 0) {
		return nil, fmt.Errorf("budget must be a positive finite USD amount")
	}
	if dailyLimitUSD < 0 || math.IsNaN(dailyLimitUSD) || math.IsInf(dailyLimitUSD, 0) {
		return nil, fmt.Errorf("daily budget must be a non-negative finite USD amount")
	}
	if dailyLimitUSD > 0 && meter == nil {
		return nil, fmt.Errorf("daily budget requires persistent daily state")
	}
	return &Tracker{
		limitUSD:      limitUSD,
		dailyMeter:    meter,
		dailyLimitUSD: dailyLimitUSD,
		sessionWarnAt: 0.5,
		warnedModels:  make(map[string]struct{}),
	}, nil
}

// SetSessionWarnAt sets the session spend fraction that emits a one-time soft
// warning. Zero disables session warnings. Non-finite or negative values are
// treated as disabled.
func (t *Tracker) SetSessionWarnAt(ratio float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ratio <= 0 || math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio > 1 {
		t.sessionWarnAt = 0
		return
	}
	t.sessionWarnAt = ratio
}

// SetWarn installs a writer for one-time pricing notices, such as an unknown
// model falling back to conservative pricing. A nil writer disables notices.
func (t *Tracker) SetWarn(w io.Writer) {
	t.mu.Lock()
	t.warn = w
	t.mu.Unlock()
}

// SetCloudPricingOverrides installs pricing pushed by the control plane. Cloud
// overrides are applied on top of the loaded catalog and embedded rates but
// below explicit local config model_pricing overrides. An empty map clears them.
func (t *Tracker) SetCloudPricingOverrides(prices map[Provider]map[string]ModelPrice) error {
	clean := make(map[Provider]map[string]ModelPrice, len(prices))
	for provider, models := range prices {
		if strings.TrimSpace(string(provider)) == "" {
			return fmt.Errorf("cloud pricing override provider must not be empty")
		}
		converted := make(map[string]ModelPrice, len(models))
		for model, price := range models {
			key := strings.ToLower(strings.TrimSpace(model))
			if key == "" {
				return fmt.Errorf("cloud pricing override model under %q must not be empty", provider)
			}
			if _, duplicate := converted[key]; duplicate {
				return fmt.Errorf("duplicate cloud pricing override %q under %q", key, provider)
			}
			if err := validateModelPrice(price); err != nil {
				return fmt.Errorf("cloud pricing override %s/%s: %w", provider, key, err)
			}
			converted[key] = price
		}
		if len(converted) > 0 {
			clean[provider] = converted
		}
	}
	t.mu.Lock()
	t.cloudPrices = clean
	t.mu.Unlock()
	return nil
}

// SetPricingOverrides replaces custom per-model rates loaded from config.
// Keys are matched case-insensitively against the provider-normalized model ID
// and the raw model ID. An empty map clears all overrides.
func (t *Tracker) SetPricingOverrides(overrides map[string]ModelPrice) error {
	custom := make(map[string]ModelPrice, len(overrides))
	for model, price := range overrides {
		key := strings.ToLower(strings.TrimSpace(model))
		if key == "" {
			return fmt.Errorf("pricing override model must not be empty")
		}
		if _, duplicate := custom[key]; duplicate {
			return fmt.Errorf("duplicate pricing override %q", key)
		}
		if err := validateModelPrice(price); err != nil {
			return fmt.Errorf("pricing override %q: %w", key, err)
		}
		custom[key] = price
	}
	t.mu.Lock()
	t.customPrices = custom
	t.mu.Unlock()
	return nil
}

// SetFallbackPricing installs the USD/MTok rate used when a model is absent
// from every pricing source. A zero price clears the override and restores the
// built-in per-provider conservative fallback. An override replaces catalog
// fallbacks for unknown models only; exact matches always win.
func (t *Tracker) SetFallbackPricing(price ModelPrice) error {
	if err := validateModelPrice(price); err != nil {
		return fmt.Errorf("fallback pricing: %w", err)
	}
	if price.Input == 0 && price.Output == 0 && price.CacheRead == 0 && price.CacheWrite == 0 {
		t.mu.Lock()
		t.fallbackOverride = nil
		t.mu.Unlock()
		return nil
	}
	if price.Input <= 0 || price.Output <= 0 {
		// Understating either side would let an unknown model slip under the
		// session cap, which is the one thing the fallback must prevent.
		return fmt.Errorf("fallback pricing: input and output rates must both be positive")
	}
	override := price
	t.mu.Lock()
	t.fallbackOverride = &override
	t.mu.Unlock()
	return nil
}

func validateModelPrice(price ModelPrice) error {
	for _, value := range []float64{price.Input, price.Output, price.CacheRead, price.CacheWrite} {
		if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return fmt.Errorf("rates must be non-negative finite numbers")
		}
	}
	return nil
}

// SetPricingCache replaces the downloaded catalog rates. Config
// model_pricing overrides still win because priceFor consults them first.
// Empty maps clear the cached catalog and fallbacks.
func (t *Tracker) SetPricingCache(prices map[Provider]map[string]ModelPrice, fallbacks map[Provider]ModelPrice) error {
	cached := make(map[Provider]map[string]ModelPrice, len(prices))
	for provider, models := range prices {
		if strings.TrimSpace(string(provider)) == "" {
			return fmt.Errorf("pricing cache provider must not be empty")
		}
		clean := make(map[string]ModelPrice, len(models))
		for model, price := range models {
			key := strings.ToLower(strings.TrimSpace(model))
			if key == "" {
				return fmt.Errorf("pricing cache model under %q must not be empty", provider)
			}
			if _, duplicate := clean[key]; duplicate {
				return fmt.Errorf("duplicate pricing cache model %q under %q", key, provider)
			}
			if err := validateModelPrice(price); err != nil {
				return fmt.Errorf("pricing cache %s/%s: %w", provider, key, err)
			}
			clean[key] = price
		}
		if len(clean) > 0 {
			cached[provider] = clean
		}
	}
	cachedFallback := make(map[Provider]ModelPrice, len(fallbacks))
	for provider, price := range fallbacks {
		if strings.TrimSpace(string(provider)) == "" {
			return fmt.Errorf("pricing cache fallback provider must not be empty")
		}
		if err := validateModelPrice(price); err != nil {
			return fmt.Errorf("pricing cache fallback %s: %w", provider, err)
		}
		if !usablePrice(price) {
			return fmt.Errorf("pricing cache fallback %s: input and output rates must not both be zero", provider)
		}
		cachedFallback[provider] = price
	}

	providerMax := make(map[Provider]ModelPrice, len(cached))
	var globalMax ModelPrice
	haveGlobal := false
	for provider, models := range cached {
		maxed, ok := maxModelPriceOf(models)
		if !ok {
			continue
		}
		providerMax[provider] = maxed
		if !haveGlobal {
			globalMax = maxed
			haveGlobal = true
			continue
		}
		globalMax = componentWiseMax(globalMax, maxed)
	}

	t.mu.Lock()
	t.cachedPrices = cached
	t.cachedFallback = cachedFallback
	t.cachedProviderMax = providerMax
	t.cachedGlobalMax = globalMax
	t.hasCachedGlobalMax = haveGlobal
	t.cachedIndex = nil
	t.mu.Unlock()
	return nil
}

// SetPricingIndex attaches an O(1) exact-rate index for the catalog already
// installed by SetPricingCache. The next SetPricingCache call clears it.
func (t *Tracker) SetPricingIndex(index *pricingcatalog.Index) {
	t.mu.Lock()
	t.cachedIndex = index
	t.mu.Unlock()
}

func (t *Tracker) priceFor(provider Provider, model string) (ModelPrice, bool) {
	return t.resolvePrice(provider, model, false)
}

// resolvePrice selects a rate for a model. When served is true the model ID
// came from the upstream response and may name any vendor; otherwise it is a
// client-supplied alias and the route's vendor card is authoritative.
func (t *Tracker) resolvePrice(provider Provider, model string, served bool) (ModelPrice, bool) {
	normalized := normalizeModel(provider, model)
	raw := strings.ToLower(strings.TrimSpace(model))

	t.mu.Lock()
	custom := t.customPrices
	cloud := t.cloudPrices
	cached := t.cachedPrices
	cachedIndex := t.cachedIndex
	cachedFallback := t.cachedFallback
	providerMax := t.cachedProviderMax
	globalMax := t.cachedGlobalMax
	haveGlobal := t.hasCachedGlobalMax
	override := t.fallbackOverride
	t.mu.Unlock()

	if price, ok := lookupPricing(custom, normalized, raw); ok {
		return price, true
	}
	if price, ok := familyPriceFromTable(custom, normalized); ok {
		return price, true
	}
	if price, ok := lookupCachedPricing(cloud, provider, normalized, raw); ok {
		return price, true
	}
	if price, ok := lookupCachedFamily(cloud, provider, normalized); ok {
		return price, true
	}
	if price, ok := lookupIndexedPricing(cachedIndex, provider, normalized); ok {
		return price, true
	}
	if price, ok := lookupCachedPricing(cached, provider, normalized, raw); ok {
		return price, true
	}
	if price, ok := lookupCachedFamily(cached, provider, normalized); ok {
		return price, true
	}
	builtin, exact := PriceFor(provider, model)
	if served {
		builtin, exact = PriceForServed(provider, model)
	}
	if exact {
		return builtin, true
	}
	if served {
		// A served model may belong to any vendor, so search the whole catalog
		// (including resale blocks) before charging the route's conservative
		// fallback.
		if price, ok := lookupCachedPricing(cloud, ProviderOpenRouter, normalized, raw); ok {
			return price, true
		}
		if price, ok := lookupCachedFamily(cloud, ProviderOpenRouter, normalized); ok {
			return price, true
		}
		if price, ok := lookupCachedPricing(cached, ProviderOpenRouter, normalized, raw); ok {
			return price, true
		}
		if price, ok := lookupCachedFamily(cached, ProviderOpenRouter, normalized); ok {
			return price, true
		}
	}
	// A locally configured fallback is an explicit operator decision, so it
	// wins over catalog fallbacks while exact matches above still win over it.
	if override != nil {
		t.warnUnknownModel(model, *override)
		return *override, false
	}
	// Unknown model: use a conservative fallback so a newly released model can
	// never be priced at $0 and silently bypass the budget. An explicit catalog
	// fallback wins; otherwise use the highest rate the catalog offers for the
	// provider (or, for an unknown provider, across the whole catalog), never
	// lower than the embedded conservative floor.
	if price, ok := cachedFallback[provider]; ok {
		t.warnUnknownModel(model, price)
		return price, false
	}
	if price, ok := providerMax[provider]; ok {
		fallback := componentWiseMax(price, builtin)
		t.warnUnknownModel(model, fallback)
		return fallback, false
	}
	if _, standard := fallbackPrices[provider]; !standard && haveGlobal {
		fallback := componentWiseMax(globalMax, builtin)
		t.warnUnknownModel(model, fallback)
		return fallback, false
	}
	t.warnUnknownModel(model, builtin)
	return builtin, false
}

// warnUnknownModel emits one sanitized notice per model per process when an
// unknown model is priced with a conservative fallback. It never contains a
// secret and never blocks the caller.
func (t *Tracker) warnUnknownModel(model string, price ModelPrice) {
	name := strings.TrimSpace(model)
	if name == "" {
		return
	}
	t.mu.Lock()
	w := t.warn
	if w == nil {
		t.mu.Unlock()
		return
	}
	if t.warnedModels == nil {
		t.warnedModels = make(map[string]struct{})
	}
	if _, seen := t.warnedModels[name]; seen {
		t.mu.Unlock()
		return
	}
	t.warnedModels[name] = struct{}{}
	t.mu.Unlock()
	fmt.Fprintf(w, "[KFUSE] Unknown model '%s', using conservative fallback pricing (input $%g, output $%g per 1M tokens).\n",
		name, price.Input, price.Output)
}

// componentWiseMax returns the higher of each rate field. It never understates a
// price relative to either input.
func componentWiseMax(a, b ModelPrice) ModelPrice {
	return ModelPrice{
		Input:      math.Max(a.Input, b.Input),
		Output:     math.Max(a.Output, b.Output),
		CacheWrite: math.Max(a.CacheWrite, b.CacheWrite),
		CacheRead:  math.Max(a.CacheRead, b.CacheRead),
	}
}

// maxModelPriceOf returns the component-wise maximum across a provider's models.
func maxModelPriceOf(models map[string]ModelPrice) (ModelPrice, bool) {
	if len(models) == 0 {
		return ModelPrice{}, false
	}
	var maxed ModelPrice
	first := true
	for _, price := range models {
		if first {
			maxed = price
			first = false
			continue
		}
		maxed = componentWiseMax(maxed, price)
	}
	return maxed, true
}

func lookupCachedPricing(prices map[Provider]map[string]ModelPrice, provider Provider, normalized, raw string) (ModelPrice, bool) {
	if len(prices) == 0 {
		return ModelPrice{}, false
	}
	if price, ok := lookupPricing(prices[provider], normalized, raw); ok {
		return price, true
	}
	// OpenRouter, custom gateways, and OpenAI-compatible aliases (local
	// vLLM/Ollama, DashScope, MiniMax, and similar) may proxy any vendor.
	if !multiVendorProvider(provider) {
		return ModelPrice{}, false
	}
	for _, candidate := range providerSearchOrder(prices, provider) {
		if candidate == provider {
			continue
		}
		if price, ok := lookupPricing(prices[candidate], normalized, raw); ok {
			return price, true
		}
	}
	return ModelPrice{}, false
}

func lookupIndexedPricing(index *pricingcatalog.Index, provider Provider, normalized string) (ModelPrice, bool) {
	if index == nil {
		return ModelPrice{}, false
	}
	if price, ok := indexedModelPrice(index, string(provider), normalized); ok {
		return price, true
	}
	if !multiVendorProvider(provider) {
		return ModelPrice{}, false
	}
	for _, candidate := range []Provider{
		ProviderAnthropic, ProviderOpenAI, ProviderGemini, ProviderGrok,
		ProviderDeepSeek, ProviderQwen, ProviderMiniMax,
	} {
		if candidate == provider {
			continue
		}
		if price, ok := indexedModelPrice(index, string(candidate), normalized); ok {
			return price, true
		}
	}
	return ModelPrice{}, false
}

func indexedModelPrice(index *pricingcatalog.Index, provider, model string) (ModelPrice, bool) {
	rate, ok := index.LookupCanonical(provider, model)
	if !ok {
		return ModelPrice{}, false
	}
	price := ModelPrice{
		Input:      rate.Input,
		Output:     rate.Output,
		CacheWrite: rate.CacheWrite,
		CacheRead:  rate.CacheRead,
	}
	if !usablePrice(price) {
		return ModelPrice{}, false
	}
	return price, true
}

// lookupCachedFamily applies the longest-prefix family rule across the loaded
// catalog. It runs after exact matching so a published family rate covers a
// brand-new model version without overriding any exact entry.
func lookupCachedFamily(prices map[Provider]map[string]ModelPrice, provider Provider, normalized string) (ModelPrice, bool) {
	if len(prices) == 0 {
		return ModelPrice{}, false
	}
	if price, ok := familyPriceFromTable(prices[provider], normalized); ok {
		return price, true
	}
	if !multiVendorProvider(provider) {
		return ModelPrice{}, false
	}
	for _, candidate := range providerSearchOrder(prices, provider) {
		if candidate == provider {
			continue
		}
		if price, ok := familyPriceFromTable(prices[candidate], normalized); ok {
			return price, true
		}
	}
	return ModelPrice{}, false
}

func lookupPricing(prices map[string]ModelPrice, keys ...string) (ModelPrice, bool) {
	if len(prices) == 0 {
		return ModelPrice{}, false
	}
	for _, key := range keys {
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			continue
		}
		if price, ok := prices[key]; ok && usablePrice(price) {
			return price, true
		}
		if strings.Contains(key, ".") {
			if price, ok := prices[strings.ReplaceAll(key, ".", "-")]; ok && usablePrice(price) {
				return price, true
			}
		}
		if strings.Contains(key, "-") {
			if price, ok := prices[strings.ReplaceAll(key, "-", ".")]; ok && usablePrice(price) {
				return price, true
			}
		}
	}
	return ModelPrice{}, false
}

// SetDailyLimit replaces the persistent daily cap at runtime, as directed by
// an enterprise policy. Zero disables the cap while daily spend continues to
// be recorded. A positive cap requires a persistent meter.
func (t *Tracker) SetDailyLimit(limitUSD float64) error {
	if limitUSD < 0 || math.IsNaN(limitUSD) || math.IsInf(limitUSD, 0) {
		return fmt.Errorf("daily budget must be a non-negative finite USD amount")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if limitUSD > 0 && t.dailyMeter == nil {
		return fmt.Errorf("daily budget requires persistent daily state")
	}
	t.dailyLimitUSD = limitUSD
	// A new limit has a new threshold; warn again if it is crossed.
	t.dailyWarned = false
	return nil
}

// SetSessionExtension installs an interactive top-up callback. A positive
// return extends the session ceiling. Zero or a negative return keeps the
// hard stop. Daily-cap trips never call it.
func (t *Tracker) SetSessionExtension(fn func(spentUSD, limitUSD float64) float64) {
	t.mu.Lock()
	t.sessionExtension = fn
	t.extensionDeclined = false
	t.mu.Unlock()
}

// extendSessionFor prompts until the session ceiling covers neededUSD.
// It returns false when no extension is configured or the operator declines.
func (t *Tracker) extendSessionFor(neededUSD float64) bool {
	t.mu.Lock()
	fn := t.sessionExtension
	t.mu.Unlock()
	if fn == nil {
		return false
	}
	t.askMu.Lock()
	defer t.askMu.Unlock()
	for i := 0; i < 64; i++ {
		sessionLimit, _, _, _ := t.effectiveLimits()
		if neededUSD <= sessionLimit+1e-12 {
			t.clearSessionTripIfCovered()
			return true
		}
		t.mu.Lock()
		declined := t.extensionDeclined
		fn = t.sessionExtension
		spent := t.spentUSD
		t.mu.Unlock()
		if declined || fn == nil {
			return false
		}
		extra := fn(spent, sessionLimit)
		if extra <= 0 || math.IsNaN(extra) || math.IsInf(extra, 0) {
			t.mu.Lock()
			t.extensionDeclined = true
			t.mu.Unlock()
			return false
		}
		t.mu.Lock()
		t.limitUSD += extra
		t.mu.Unlock()
	}
	return false
}

func (t *Tracker) clearSessionTripIfCovered() {
	sessionLimit, _, _, _ := t.effectiveLimits()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.spentUSD+1e-12 < sessionLimit && (t.tripReason == "" || t.tripReason == "session_budget") {
		t.tripped = false
		t.tripReason = ""
		t.sessionWarned = false
	}
}

// blockSession records a session-cap stop. Shadow mode records the trip and
// does not reject. An extension that covers neededUSD also does not reject.
func (t *Tracker) blockSession(neededUSD float64) bool {
	if t.shadowMode() {
		t.trip("session_budget")
		return false
	}
	if t.extendSessionFor(neededUSD) {
		return false
	}
	t.trip("session_budget")
	return true
}

// SetTopUpMeter installs a persistent source of `kfuse topup` allowances.
// Admission, pre-flight pricing, headers, and snapshots consult it so a
// running proxy picks up a raised ceiling without a restart.
func (t *Tracker) SetTopUpMeter(meter TopUpMeter) {
	t.mu.Lock()
	t.topUpMeter = meter
	t.mu.Unlock()
}

// SetShadow enables passive accounting. The tracker still records spend and
// hypothetical trips, but Tripped and charge/parse return values remain false
// so streams and requests continue.
func (t *Tracker) SetShadow(enabled bool) {
	t.mu.Lock()
	t.shadow = enabled
	t.mu.Unlock()
}

// StartShadowSavings marks the current request for saved-spend accounting.
// The flag is consumed by its next charge unless a budget trip keeps shadow
// savings active for all subsequent requests.
func (t *Tracker) StartShadowSavings() {
	t.mu.Lock()
	t.shadowSavings = true
	t.mu.Unlock()
}

// WouldTrip reports a hypothetical trip even in shadow mode.
func (t *Tracker) WouldTrip() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.tripped
}

func (t *Tracker) shadowMode() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.shadow
}

// effectiveLimits layers persisted top-ups over the configured ceilings. A
// top-up read failure leaves the configured limits in place so unreadable
// state cannot grant extra allowance. Daily top-ups apply only while a daily
// cap is active.
func (t *Tracker) effectiveLimits() (sessionLimit, dailyLimit, sessionTopUp, dailyTopUp float64) {
	t.mu.Lock()
	sessionLimit = t.limitUSD
	dailyLimit = t.dailyLimitUSD
	meter := t.topUpMeter
	t.mu.Unlock()
	if meter == nil {
		return sessionLimit, dailyLimit, 0, 0
	}

	sessionTopUp, dailyTopUp, err := meter.TopUps()
	if err != nil {
		return sessionLimit, dailyLimit, 0, 0
	}
	if !isPositiveFinite(sessionTopUp) {
		sessionTopUp = 0
	}
	if !isPositiveFinite(dailyTopUp) || dailyLimit <= 0 {
		dailyTopUp = 0
	}
	return sessionLimit + sessionTopUp, dailyLimit + dailyTopUp, sessionTopUp, dailyTopUp
}

func isPositiveFinite(value float64) bool {
	return value > 0 && !math.IsNaN(value) && !math.IsInf(value, 0)
}

// AllowRequest rejects new API calls once the breaker has tripped. When a
// daily cap is configured it also consults persisted state so a cap exhausted
// by another kfuse process blocks this one too. A previously tripped breaker
// re-opens when a `kfuse topup` raises the relevant ceiling above spend.
func (t *Tracker) AllowRequest() bool {
	sessionLimit, dailyLimit, sessionTopUp, dailyTopUp := t.effectiveLimits()

	t.mu.Lock()
	tripped := t.tripped
	spent := t.spentUSD
	meter := t.dailyMeter
	shadow := t.shadow
	refresher, _ := t.topUpMeter.(TopUpRefresher)
	t.mu.Unlock()

	if tripped && sessionTopUp <= 0 && dailyTopUp <= 0 && refresher != nil {
		// A synchronous top-up should re-open the breaker on the very next
		// request, not after the ledger's periodic refresh.
		if err := refresher.RefreshTopUps(); err == nil {
			sessionLimit, dailyLimit, sessionTopUp, dailyTopUp = t.effectiveLimits()
		}
	}

	// The hard USD stop is the exact spend boundary: once cumulative actual
	// spend reaches the session ceiling, every further request is rejected with
	// HTTP 429 even if a concurrent charge has not yet recorded the trip flag.
	// Shadow mode records the hypothetical trip and keeps serving.
	if spent+1e-12 >= sessionLimit {
		t.trip("session_budget")
		return shadow
	}

	if tripped {
		// Without a top-up, a trip is terminal for this process, matching the
		// pre-flight and daily-state fail-closed behavior.
		if sessionTopUp <= 0 && dailyTopUp <= 0 {
			return shadow
		}
		if spent+1e-12 >= sessionLimit {
			return shadow
		}
		checkDaily := meter != nil && dailyLimit > 0
		dailySpent := 0.0
		if checkDaily {
			var err error
			dailySpent, err = meter.DailySpent()
			if err != nil {
				t.trip("state_error")
				return shadow
			}
			t.observeDailySpend(dailySpent, dailyLimit)
			if dailySpent+1e-12 >= dailyLimit {
				t.trip("daily_budget")
				return shadow
			}
		}
		return t.clearTrip(sessionLimit, dailyLimit, dailySpent, checkDaily) || shadow
	}

	if meter == nil || dailyLimit <= 0 {
		return true
	}
	spent, err := meter.DailySpent()
	if err != nil {
		t.trip("state_error")
		return shadow
	}
	t.observeDailySpend(spent, dailyLimit)
	if spent+1e-12 >= dailyLimit {
		t.trip("daily_budget")
		return shadow
	}
	return true
}

// clearTrip re-opens the breaker after a top-up only if current spend is still
// below the effective ceilings. The check is repeated under the tracker lock
// so a concurrent charge cannot be lost.
func (t *Tracker) clearTrip(sessionLimit, dailyLimit, dailySpent float64, checkDaily bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.tripped {
		return true
	}
	if t.spentUSD+1e-12 >= sessionLimit {
		return false
	}
	if checkDaily && dailySpent+1e-12 >= dailyLimit {
		return false
	}
	t.tripped = false
	t.tripReason = ""
	// A raised ceiling defines new warning thresholds.
	t.sessionWarned = false
	t.dailyWarned = false
	return true
}

// preflightOutputBufferTokens is the minimal completion allowance added to a
// pre-flight estimate. It is deliberately tiny: reserving a client's declared
// max_tokens ceiling would trip a healthy budget on turn one.
const preflightOutputBufferTokens int64 = 256

// PreflightPrice estimates the input-only cost for a request and reserves it
// against the active session cap. The reservation is included in concurrent
// admission checks and is reduced as actual response cost is charged. Callers
// must call ReleasePreflight with the returned amount once the request ends.
//
// The estimate uses only the actual input tokens plus a minimal output buffer,
// never the declared max_tokens ceiling, and it prices the model against the
// route's resolved provider (for example DeepSeek behind a Claude alias). A
// daily cap is also checked against persisted state. The returned false value
// means the request must not be sent upstream.
func (t *Tracker) PreflightPrice(provider Provider, model string, inputTokens int64) (float64, bool) {
	// A hot top-up can re-open a tripped breaker; let admission decide before
	// estimating the next request.
	if t.WouldTrip() && !t.AllowRequest() {
		return 0, false
	}
	if inputTokens <= 0 {
		return 0, !t.WouldTrip() || t.shadowMode()
	}
	cost := t.EstimatePreflightUSD(provider, model, inputTokens)
	if cost <= 0 {
		return 0, !t.WouldTrip() || t.shadowMode()
	}

	sessionLimit, dailyLimit, _, _ := t.effectiveLimits()

	// The output buffer is a hint, not an actual charge. When only the buffer
	// would cross the session ceiling, reserve the real input cost instead so
	// a small but healthy budget is never rejected before its first response
	// is billed. Actual usage still enforces the hard stop.
	if inputCost := t.EstimateInputUSD(provider, model, inputTokens); inputCost < cost {
		t.mu.Lock()
		available := sessionLimit - t.spentUSD - t.reservedUSD
		t.mu.Unlock()
		if cost > available+1e-12 && inputCost <= available+1e-12 {
			cost = inputCost
		}
	}

	t.mu.Lock()
	if t.tripped {
		t.mu.Unlock()
		if t.shadowMode() {
			return 0, true
		}
		return 0, false
	}
	projected := t.spentUSD + t.reservedUSD + cost
	if projected > sessionLimit+1e-12 {
		t.mu.Unlock()
		if t.blockSession(projected) {
			return 0, false
		}
		if t.shadowMode() {
			return 0, true
		}
		return t.PreflightPrice(provider, model, inputTokens)
	}
	meter := t.dailyMeter
	t.mu.Unlock()

	if meter != nil && dailyLimit > 0 {
		spent, err := meter.DailySpent()
		if err != nil {
			t.trip("state_error")
			return 0, t.shadowMode()
		}
		t.observeDailySpend(spent, dailyLimit)
		if spent+cost > dailyLimit+1e-12 {
			t.trip("daily_budget")
			return 0, t.shadowMode()
		}
	}

	t.mu.Lock()
	if t.burnFuseEnabledLocked() && t.burnWouldTripLocked(cost, t.nowUnixLocked()) {
		t.mu.Unlock()
		t.trip("burn_rate")
		if t.shadowMode() {
			return 0, true
		}
		return 0, false
	}
	t.mu.Unlock()

	t.mu.Lock()
	if t.tripped {
		shadow := t.shadow
		t.mu.Unlock()
		return 0, shadow
	}
	if t.spentUSD+t.reservedUSD+cost > sessionLimit+1e-12 {
		needed := t.spentUSD + t.reservedUSD + cost
		t.mu.Unlock()
		if t.blockSession(needed) {
			return 0, false
		}
		if t.shadowMode() {
			return 0, true
		}
		return t.PreflightPrice(provider, model, inputTokens)
	}
	t.reservedUSD += cost
	t.mu.Unlock()
	return cost, true
}

// EstimateInputUSD prices an input-token estimate without reserving budget or
// mutating breaker state. The proxy uses it to quantify a pre-flight stop.
func (t *Tracker) EstimateInputUSD(provider Provider, model string, inputTokens int64) float64 {
	if inputTokens <= 0 {
		return 0
	}
	price, _ := t.priceFor(provider, model)
	cost := float64(inputTokens) * price.Input / tokensPerMillion
	if cost <= 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0
	}
	return cost
}

// EstimatePreflightUSD prices the reservation a pre-flight check holds for a
// request: the actual input tokens plus a minimal output buffer. The declared
// max_tokens ceiling is never reserved, which keeps a small but healthy budget
// from tripping before the first response is billed.
func (t *Tracker) EstimatePreflightUSD(provider Provider, model string, inputTokens int64) float64 {
	if inputTokens <= 0 {
		return 0
	}
	price, _ := t.priceFor(provider, model)
	cost := (float64(inputTokens)*price.Input +
		float64(preflightOutputBufferTokens)*price.Output) / tokensPerMillion
	if cost <= 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0
	}
	return cost
}

// EstimateAvoidedUSD prices input and output tokens for a request that a loop
// or budget stop never sent upstream. Matched catalog, override, and built-in
// rates are used when the model is known. An unmatched model uses
// SavingsFallback (Claude Sonnet or GPT-4o) so a receipt still shows the
// avoided cost when earlier attempts recorded no usage, without applying the
// higher charging fallback or warning about it.
func (t *Tracker) EstimateAvoidedUSD(provider Provider, model string, inputTokens, outputTokens int64) float64 {
	if t == nil {
		return 0
	}
	if inputTokens < 0 {
		inputTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	if inputTokens == 0 && outputTokens == 0 {
		return 0
	}
	price, matched := t.matchedPrice(provider, model)
	if !matched || (price.Input <= 0 && price.Output <= 0) {
		price = SavingsFallback(provider)
	}
	cost := (float64(inputTokens)*price.Input + float64(outputTokens)*price.Output) / tokensPerMillion
	if cost <= 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0
	}
	return cost
}

// matchedPrice returns a catalog, override, or built-in rate only when the
// model is known. It does not apply charging fallbacks and does not warn.
func (t *Tracker) matchedPrice(provider Provider, model string) (ModelPrice, bool) {
	normalized := normalizeModel(provider, model)
	raw := strings.ToLower(strings.TrimSpace(model))

	t.mu.Lock()
	custom := t.customPrices
	cloud := t.cloudPrices
	cached := t.cachedPrices
	cachedIndex := t.cachedIndex
	t.mu.Unlock()

	if price, ok := lookupPricing(custom, normalized, raw); ok {
		return price, true
	}
	if price, ok := familyPriceFromTable(custom, normalized); ok {
		return price, true
	}
	if price, ok := lookupCachedPricing(cloud, provider, normalized, raw); ok {
		return price, true
	}
	if price, ok := lookupCachedFamily(cloud, provider, normalized); ok {
		return price, true
	}
	if price, ok := lookupIndexedPricing(cachedIndex, provider, normalized); ok {
		return price, true
	}
	if price, ok := lookupCachedPricing(cached, provider, normalized, raw); ok {
		return price, true
	}
	if price, ok := lookupCachedFamily(cached, provider, normalized); ok {
		return price, true
	}
	builtin, exact := PriceFor(provider, model)
	if exact {
		return builtin, true
	}
	return ModelPrice{}, false
}

// SpentUSD returns the in-memory session spend without consulting daily state.
// It is used by the quota-lease manager to measure utilization without
// re-entering the top-up provider.
func (t *Tracker) SpentUSD() float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.spentUSD
}

// ReleasePreflight returns an unused input-cost reservation. Some or all of
// it may already have been consumed by actual response charges.
func (t *Tracker) ReleasePreflight(reservedCost float64) {
	if reservedCost <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if reservedCost >= t.reservedUSD {
		t.reservedUSD = 0
		return
	}
	t.reservedUSD -= reservedCost
}

// observeDailySpend records or re-arms the daily 80% warning. Re-arming when
// spend falls below the threshold handles midnight rollover in a long-running
// `kfuse serve`.
func (t *Tracker) observeDailySpend(spent, limit float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.recordDailyWarningLocked(spent, limit)
}

func (t *Tracker) recordDailyWarningLocked(spent, limit float64) {
	if limit <= 0 {
		return
	}
	if spent+1e-12 < limit*SoftWarningRatio {
		t.dailyWarned = false
		return
	}
	if t.dailyWarned {
		return
	}
	t.dailyWarned = true
	t.softWarnings = append(t.softWarnings, SoftWarning{
		Kind:         "daily",
		SpentUSD:     spent,
		LimitUSD:     limit,
		RemainingUSD: RemainingUSD(limit, spent),
		Ratio:        SoftWarningRatio,
	})
}

func (t *Tracker) recordSessionWarningLocked(limit float64) {
	if limit <= 0 {
		return
	}
	warnAt := t.sessionWarnAt
	if warnAt <= 0 {
		return
	}
	spent := t.spentUSD
	threshold := limit * warnAt
	if spent+1e-12 < threshold {
		t.sessionWarned = false
		return
	}
	if spent+1e-12 >= limit {
		return
	}
	if t.sessionWarned {
		return
	}
	t.sessionWarned = true
	t.softWarnings = append(t.softWarnings, SoftWarning{
		Kind:         "session",
		SpentUSD:     spent,
		LimitUSD:     limit,
		RemainingUSD: RemainingUSD(limit, spent),
		Ratio:        warnAt,
	})
}

// TakeSoftWarnings drains budget threshold warnings detected so far. Each
// session and daily threshold produces at most one warning until it re-arms.
func (t *Tracker) TakeSoftWarnings() []SoftWarning {
	t.mu.Lock()
	defer t.mu.Unlock()
	warnings := t.softWarnings
	t.softWarnings = nil
	return warnings
}

// Tripped reports whether the session or daily budget has been exhausted.
func (t *Tracker) Tripped() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.tripped && !t.shadow
}

func (t *Tracker) trip(reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.tripped {
		t.tripped = true
	}
	if t.tripReason == "" {
		t.tripReason = reason
	}
}

// Charge adds a token delta at the model's price and trips the breaker when
// the cumulative spend reaches or exceeds the configured limit. It returns the
// post-charge breaker state. The model is treated as authoritative for pricing
// (an upstream-reported model ID), so an exact rate is used when one exists.
func (t *Tracker) Charge(provider Provider, model string, usage Usage) bool {
	return t.chargeWithPricing(provider, provider, model, usage, true)
}

// ChargeWithPricing bills a token delta using pricingProvider rates while
// attributing the charge to provider. The proxy uses it when the wire protocol
// and the published rate card differ, such as an Anthropic-shaped response
// served by DeepSeek.
func (t *Tracker) ChargeWithPricing(provider, pricingProvider Provider, model string, usage Usage) bool {
	return t.chargeWithPricing(provider, pricingProvider, model, usage, true)
}

// chargeWithPricing is the shared billing path. served marks a model ID that
// the upstream response reported; a client-supplied alias must be priced
// against the route's vendor card instead.
func (t *Tracker) chargeWithPricing(provider, pricingProvider Provider, model string, usage Usage, served bool) bool {
	if usage.isZero() {
		return t.Tripped()
	}
	price, _ := t.resolvePrice(pricingProvider, model, served)
	cacheWriteRate := price.CacheWrite
	if cacheWriteRate == 0 && usage.CacheWrite > 0 {
		// Rate cards without a separate cache-write line (OpenAI, DeepSeek,
		// Gemini) still had to ingest those tokens, so bill them as input.
		cacheWriteRate = price.Input
	}
	cost := (float64(usage.Input)*price.Input +
		float64(usage.Output)*price.Output +
		float64(usage.CacheWrite)*cacheWriteRate +
		float64(usage.CacheRead)*price.CacheRead +
		float64(usage.Reasoning)*price.Output) / tokensPerMillion
	return t.chargeCost(provider, model, cost)
}

// ChargeUSD charges a cost already reported by the provider, such as
// OpenRouter's usage.cost. It shares the same session and daily limits.
func (t *Tracker) ChargeUSD(provider Provider, model string, costUSD float64) bool {
	if costUSD <= 0 || math.IsNaN(costUSD) || math.IsInf(costUSD, 0) {
		return t.Tripped()
	}
	return t.chargeCost(provider, model, costUSD)
}

func (t *Tracker) chargeCost(provider Provider, model string, cost float64) bool {
	sessionLimit, dailyLimit, _, _ := t.effectiveLimits()
	t.mu.Lock()
	if t.tripped && !t.shadow {
		// A concurrent stream may already have observed usage and reached this
		// point before another charge tripped the breaker. Never move the local
		// accounting past the hard limit after the stop decision is made.
		t.mu.Unlock()
		return true
	}
	countAsSaved := t.shadow && (t.tripped || t.shadowSavings)

	dailyTrip := false
	stateError := false
	if t.dailyMeter != nil {
		spent, err := t.dailyMeter.AddSpend(cost)
		if err != nil {
			// A daily cap that cannot be persisted cannot be enforced. Fail
			// closed only when the user asked for that cap; otherwise keep
			// serving and leave the meter's own warning as the audit trail.
			if dailyLimit > 0 {
				dailyTrip = true
				stateError = true
			}
		} else {
			t.recordDailyWarningLocked(spent, dailyLimit)
			if dailyLimit > 0 && spent+1e-12 >= dailyLimit {
				dailyTrip = true
			}
		}
	}

	t.spentUSD += cost
	nowSec := t.nowUnixLocked()
	t.addBurnChargeLocked(cost, nowSec)
	burnTrip := t.burnWouldTripLocked(0, nowSec)
	if countAsSaved {
		t.shadowSavedUSD += cost
	}
	if t.shadowSavings && !t.tripped {
		// A secret/loop shadow stop applies to the current request only.
		t.shadowSavings = false
	}
	if t.reservedUSD > 0 {
		consumed := cost
		if consumed > t.reservedUSD {
			consumed = t.reservedUSD
		}
		t.reservedUSD -= consumed
	}
	t.chargedEvents++
	t.lastProvider = provider
	t.lastModel = model
	t.lastCostUSD = cost
	t.recordSessionWarningLocked(sessionLimit)
	if observer, ok := t.dailyMeter.(ChargeObserver); ok {
		observer.ObserveCharge(provider, model, cost)
	}

	reason := ""
	sessionOver := t.spentUSD+1e-12 >= sessionLimit
	if dailyTrip {
		if stateError {
			reason = "state_error"
		} else {
			reason = "daily_budget"
		}
	} else if sessionOver {
		reason = "session_budget"
	} else if burnTrip {
		reason = "burn_rate"
	}
	ask := reason == "session_budget" && !t.shadow && t.sessionExtension != nil
	spentNow := t.spentUSD
	if reason != "" && !ask {
		t.tripped = true
		if t.tripReason == "" {
			t.tripReason = reason
		}
	}
	tripped := t.tripped && !t.shadow
	t.mu.Unlock()
	if !ask {
		return tripped
	}
	if t.extendSessionFor(spentNow) {
		return t.Tripped()
	}
	t.trip("session_budget")
	return true
}

// ChargeJSONResponse prices usage reported in a complete, non-streaming
// provider response body and returns the post-charge breaker state. Bodies
// without a usable usage object, including error payloads, are ignored.
func (t *Tracker) ChargeJSONResponse(provider Provider, body []byte) bool {
	return t.ChargeJSONResponseWithModel(provider, "", body)
}

// ChargeJSONResponseWithModel is ChargeJSONResponse with a model identifier
// learned from the request path (for example Gemini's /models/<id> URL).
func (t *Tracker) ChargeJSONResponseWithModel(provider Provider, modelHint string, body []byte) bool {
	return t.ChargeJSONResponseWithPricing(provider, provider, modelHint, body)
}

// ChargeJSONResponseWithPricing prices usage reported in a complete,
// non-streaming provider response body using pricingProvider rates while
// attributing the charge to provider.
//
// The model named by the upstream response always wins. modelHint (usually the
// client's request model) is used only when the response omits one, so a
// hardcoded Claude model ID forwarded to DeepSeek bills DeepSeek rates.
func (t *Tracker) ChargeJSONResponseWithPricing(provider, pricingProvider Provider, modelHint string, body []byte) bool {
	usage, model, cost, ok := parseJSONUsage(provider, body)
	if !ok {
		return t.Tripped()
	}
	// A response model that differs from the request model is an authoritative
	// served-model identifier; an identical ID may simply be an echo.
	served := model != "" && !strings.EqualFold(model, modelHint)
	if model == "" {
		model = modelHint
	}
	if model == "" {
		model = "unknown"
	}
	if cost != nil {
		return t.ChargeUSD(provider, model, *cost)
	}
	return t.chargeWithPricing(provider, pricingProvider, model, usage, served)
}

// BudgetStatus is a lightweight view for response headers. Persistent daily
// state is read only when a daily cap is active.
type BudgetStatus struct {
	LimitUSD      float64
	SpentUSD      float64
	ReservedUSD   float64
	DailyLimitUSD float64
	DailySpentUSD float64
	DailyError    string
}

// BudgetStatus returns the values needed for remaining-budget headers without
// reading daily state when no daily cap is configured.
func (t *Tracker) BudgetStatus() BudgetStatus {
	sessionLimit, dailyLimit, _, _ := t.effectiveLimits()
	t.mu.Lock()
	status := BudgetStatus{
		LimitUSD:      sessionLimit,
		SpentUSD:      t.spentUSD,
		ReservedUSD:   t.reservedUSD,
		DailyLimitUSD: dailyLimit,
	}
	meter := t.dailyMeter
	t.mu.Unlock()

	if meter != nil && dailyLimit > 0 {
		if spent, err := meter.DailySpent(); err != nil {
			status.DailyError = err.Error()
		} else {
			status.DailySpentUSD = spent
		}
	}
	return status
}

// Snapshot returns the current breaker/counter state.
func (t *Tracker) Snapshot() Snapshot {
	sessionLimit, dailyLimit, _, _ := t.effectiveLimits()
	t.mu.Lock()
	snapshot := Snapshot{
		LimitUSD:       sessionLimit,
		SpentUSD:       t.spentUSD,
		Tripped:        t.tripped && !t.shadow,
		WouldTrip:      t.tripped,
		ChargedEvents:  t.chargedEvents,
		DailyLimitUSD:  dailyLimit,
		TripReason:     t.tripReason,
		LastProvider:   t.lastProvider,
		LastModel:      t.lastModel,
		LastCostUSD:    t.lastCostUSD,
		ShadowSavedUSD: t.shadowSavedUSD,
	}
	meter := t.dailyMeter
	t.mu.Unlock()

	if meter != nil {
		if spent, err := meter.DailySpent(); err != nil {
			snapshot.DailyError = err.Error()
		} else {
			snapshot.DailySpentUSD = spent
		}
	}
	return snapshot
}

// StreamParser incrementally parses Claude and OpenAI SSE chunks. It keeps only
// one partial line in memory, so it never buffers a whole response stream.
// Each parser belongs to one response and is not safe for concurrent use.
type StreamParser struct {
	provider Provider
	// pricing selects the published rate card. It differs from provider when a
	// route speaks one vendor's wire format while serving another (for
	// example Claude Code talking to DeepSeek through an Anthropic-compatible
	// base URL).
	pricing Provider
	tracker *Tracker
	model   string
	// requestModel is the client-supplied model seeded at construction. A
	// response model identical to it may be an echo, so it is not trusted as
	// an authoritative cross-vendor identifier.
	requestModel string
	// modelFromResponse records that model came from the upstream response
	// rather than the client payload. Until it is set, every chunk that may
	// name the served model is inspected.
	modelFromResponse bool
	seen              Usage
	lineBuf           []byte
	discard           bool
	tripped           bool
	// reportedCostHigh tracks cumulative usage.cost from gateways such as
	// OpenRouter so repeated usage events are charged only once.
	reportedCostHigh float64
	sawReportedCost  bool
}

// NewStreamParser returns a parser for one upstream response stream.
func NewStreamParser(provider Provider, tracker *Tracker) *StreamParser {
	return NewStreamParserForPricing(provider, provider, tracker, "")
}

// NewStreamParserWithModel seeds the model from the request path so pricing is
// accurate before the first usage event reveals it.
func NewStreamParserWithModel(provider Provider, tracker *Tracker, model string) *StreamParser {
	return NewStreamParserForPricing(provider, provider, tracker, model)
}

// NewStreamParserForPricing returns a parser that reads usage in provider's
// wire format while pricing it with pricingProvider. The model named by the
// upstream response always replaces the seeded request model.
func NewStreamParserForPricing(provider, pricingProvider Provider, tracker *Tracker, model string) *StreamParser {
	if pricingProvider == "" {
		pricingProvider = provider
	}
	return &StreamParser{provider: provider, pricing: pricingProvider, tracker: tracker, model: model, requestModel: model}
}

// Model returns the most recently observed model identifier. Once the
// upstream response names a model, that served ID replaces any request model
// seeded by the proxy.
func (p *StreamParser) Model() string {
	return p.model
}

// observeModel records a model ID reported by the upstream response. An empty
// value is ignored so a usage-only chunk cannot erase a model learned earlier.
func (p *StreamParser) observeModel(model string) {
	if model == "" {
		return
	}
	p.model = model
	p.modelFromResponse = true
}

// Feed consumes a chunk of the SSE byte stream and returns true once the
// budget breaker has tripped. It does not block or buffer the full stream.
func (p *StreamParser) Feed(chunk []byte) bool {
	if p == nil || p.tripped {
		return true
	}
	if p.tracker.Tripped() {
		p.tripped = true
		return true
	}

	p.lineBuf = append(p.lineBuf, chunk...)
	for {
		i := bytes.IndexByte(p.lineBuf, '\n')
		if i < 0 {
			if len(p.lineBuf) > maxSSELineBytes {
				p.lineBuf = p.lineBuf[:0]
				p.discard = true
			}
			break
		}

		line := p.lineBuf[:i]
		p.lineBuf = p.lineBuf[i+1:]
		if p.discard {
			p.discard = false
			continue
		}
		if p.processLine(line) || p.tracker.Tripped() {
			p.tripped = true
			return true
		}
	}
	if p.tracker.Tripped() {
		p.tripped = true
	}
	return p.tripped
}

func (p *StreamParser) processLine(line []byte) bool {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] == ':' {
		return false
	}
	if !bytes.HasPrefix(line, []byte("data:")) {
		return false
	}
	data := bytes.TrimSpace(line[len("data:"):])
	if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
		return false
	}
	// Content and tool-input deltas dominate a stream but cannot contain
	// usage. Skip JSON decoding for them so chunk forwarding stays cheap. The
	// first chunk that can name the served model is parsed even when the
	// request payload already seeded a model: the upstream's own model ID has
	// to win over a client alias such as claude-sonnet-4-6 routed to DeepSeek.
	needsModel := !p.modelFromResponse
	if !bytes.Contains(data, []byte(`"usage"`)) &&
		!bytes.Contains(data, []byte(`"usageMetadata"`)) &&
		!bytes.Contains(data, []byte(`"cost"`)) &&
		!bytes.Contains(data, []byte(`"message_start"`)) &&
		!bytes.Contains(data, []byte(`"response.completed"`)) &&
		!(needsModel && (bytes.Contains(data, []byte(`"model"`)) ||
			bytes.Contains(data, []byte(`"modelVersion"`)))) {
		return false
	}

	var event sseEvent
	if err := json.Unmarshal(data, &event); err != nil {
		// SSE comments, keepalives, and provider-specific event types are
		// deliberately ignored rather than treated as a stream failure.
		return false
	}

	var usage *usageFields
	switch p.provider {
	case ProviderAnthropic:
		if event.Message != nil {
			p.observeModel(event.Message.Model)
			usage = event.Message.Usage
		}
		if event.Usage != nil {
			usage = event.Usage
		}
		if event.UsageMetadata != nil {
			usage = event.UsageMetadata
		}
	case ProviderGemini:
		p.observeModel(event.ModelVersion)
		p.observeModel(event.Model)
		usage = event.UsageMetadata
		if usage == nil {
			usage = event.Usage
		}
	case ProviderOpenAI, ProviderOpenRouter, ProviderGrok, ProviderDeepSeek:
		p.observeModel(event.Model)
		p.observeModel(event.ModelVersion)
		if event.Response != nil {
			p.observeModel(event.Response.Model)
			usage = event.Response.Usage
		}
		if event.Usage != nil {
			usage = event.Usage
		}
		if event.UsageMetadata != nil {
			usage = event.UsageMetadata
		}
	case ProviderCustom:
		// Auto-detect Anthropic, OpenAI, Gemini, and OpenRouter event shapes.
		p.observeModel(event.Model)
		p.observeModel(event.ModelVersion)
		if event.Message != nil {
			p.observeModel(event.Message.Model)
			if event.Message.Usage != nil {
				usage = event.Message.Usage
			}
		}
		if event.Response != nil {
			p.observeModel(event.Response.Model)
			if event.Response.Usage != nil {
				usage = event.Response.Usage
			}
		}
		if event.Usage != nil {
			usage = event.Usage
		}
		if event.UsageMetadata != nil {
			usage = event.UsageMetadata
		}
	default:
		return false
	}

	reportedCost, hasReportedCost := validReportedCost(event.Cost)
	if usage != nil {
		if nestedCost, ok := usage.reportedCost(); ok {
			reportedCost, hasReportedCost = nestedCost, true
		}
	}
	if hasReportedCost {
		p.sawReportedCost = true
		delta := reportedCost - p.reportedCostHigh
		if delta < 0 {
			delta = 0
		}
		if reportedCost > p.reportedCostHigh {
			p.reportedCostHigh = reportedCost
		}
		if delta == 0 {
			return p.tracker.Tripped()
		}
		model := p.model
		if model == "" {
			model = "unknown"
		}
		return p.tracker.ChargeUSD(p.provider, model, delta)
	}
	if p.sawReportedCost {
		// Once a gateway reports authoritative USD cost, never also charge
		// token estimates for the same stream.
		return p.tracker.Tripped()
	}
	if usage == nil {
		return false
	}
	normalized, ok := normalizeUsage(p.provider, usage)
	if !ok {
		return false
	}

	delta := nonNegativeDelta(normalized, p.seen)
	p.seen = maxUsage(p.seen, normalized)
	if delta.isZero() {
		return p.tracker.Tripped()
	}
	model := p.model
	if model == "" {
		model = "unknown"
	}
	// A response model that merely repeats the client's alias may be an echo;
	// only a different upstream-reported ID is trusted as cross-vendor.
	served := p.modelFromResponse && !strings.EqualFold(model, p.requestModel)
	return p.tracker.chargeWithPricing(p.provider, p.pricing, model, delta, served)
}

type sseEvent struct {
	Type          string       `json:"type"`
	Model         string       `json:"model"`
	ModelVersion  string       `json:"modelVersion"`
	Cost          *float64     `json:"cost"`
	Usage         *usageFields `json:"usage"`
	UsageMetadata *usageFields `json:"usageMetadata"`
	Message       *sseMessage  `json:"message"`
	Response      *sseResponse `json:"response"`
}

type sseMessage struct {
	Model string       `json:"model"`
	Usage *usageFields `json:"usage"`
}

type sseResponse struct {
	Model string       `json:"model"`
	Usage *usageFields `json:"usage"`
}

// usageFields accepts both Anthropic token names and OpenAI Chat/Responses
// token names. Missing fields decode to zero.
type usageFields struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`

	PromptTokens        int64 `json:"prompt_tokens"`
	CompletionTokens    int64 `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	InputTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	// CompletionTokensDetails carries reasoning/thinking tokens. OpenAI and
	// DeepSeek include them in completion_tokens already, so they are only
	// used as a floor when a gateway reports them separately.
	CompletionTokensDetails *struct {
		ReasoningTokens int64 `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`

	// DeepSeek reports prompt cache hits and misses directly instead of the
	// OpenAI prompt_tokens_details object. prompt_cache_hit_tokens is a subset
	// of prompt_tokens, exactly like cached_tokens.
	PromptCacheHitTokens  int64 `json:"prompt_cache_hit_tokens"`
	PromptCacheMissTokens int64 `json:"prompt_cache_miss_tokens"`

	// Google Gemini usageMetadata.
	PromptTokenCount        int64 `json:"promptTokenCount"`
	CandidatesTokenCount    int64 `json:"candidatesTokenCount"`
	CachedContentTokenCount int64 `json:"cachedContentTokenCount"`
	ThoughtsTokenCount      int64 `json:"thoughtsTokenCount"`

	// OpenRouter reports authoritative USD cost in usage.cost.
	Cost *float64 `json:"cost"`
}

// reportedCost returns a valid provider-reported USD cost.
func (u *usageFields) reportedCost() (float64, bool) {
	if u == nil || u.Cost == nil {
		return 0, false
	}
	return validReportedCost(u.Cost)
}

func validReportedCost(raw *float64) (float64, bool) {
	if raw == nil {
		return 0, false
	}
	cost := *raw
	if cost < 0 || math.IsNaN(cost) || math.IsInf(cost, 0) {
		return 0, false
	}
	return cost, true
}

func normalizeUsage(provider Provider, u *usageFields) (Usage, bool) {
	if u == nil {
		return Usage{}, false
	}
	switch provider {
	case ProviderAnthropic:
		return normalizeAnthropicUsage(u)
	case ProviderGemini:
		return normalizeGeminiUsage(u)
	case ProviderOpenRouter, ProviderOpenAI, ProviderGrok, ProviderDeepSeek:
		return normalizeOpenAIUsage(u)
	case ProviderCustom:
		// Custom gateways may proxy any supported API shape.
		if u.PromptTokenCount != 0 || u.CandidatesTokenCount != 0 ||
			u.CachedContentTokenCount != 0 || u.ThoughtsTokenCount != 0 {
			return normalizeGeminiUsage(u)
		}
		if u.CacheCreationInputTokens != 0 || u.CacheReadInputTokens != 0 {
			return normalizeAnthropicUsage(u)
		}
		return normalizeOpenAIUsage(u)
	default:
		return normalizeOpenAIUsage(u)
	}
}

// normalizeAnthropicUsage maps Anthropic's four disjoint buckets. input_tokens
// already excludes cache writes and cache reads, so nothing is subtracted.
func normalizeAnthropicUsage(u *usageFields) (Usage, bool) {
	usage := Usage{
		Input:      u.InputTokens,
		CacheWrite: u.CacheCreationInputTokens,
		CacheRead:  u.CacheReadInputTokens,
		Output:     u.OutputTokens,
	}
	return usage, !usage.isZero()
}

func normalizeGeminiUsage(u *usageFields) (Usage, bool) {
	cached := u.CachedContentTokenCount
	if cached > u.PromptTokenCount {
		cached = u.PromptTokenCount
	}
	usage := Usage{
		Input:     u.PromptTokenCount - cached,
		CacheRead: cached,
		// Thinking tokens are billed at the output rate.
		Output: u.CandidatesTokenCount + u.ThoughtsTokenCount,
	}
	return usage, !usage.isZero()
}

func normalizeOpenAIUsage(u *usageFields) (Usage, bool) {
	// Cached prompt tokens are reported as a subset of prompt_tokens (OpenAI
	// prompt_tokens_details.cached_tokens, input_tokens_details.cached_tokens)
	// or directly as DeepSeek's prompt_cache_hit_tokens. Some gateways also
	// emit Anthropic-style cache_read_input_tokens for the same subset.
	cached := int64(0)
	if u.PromptTokensDetails != nil {
		cached = u.PromptTokensDetails.CachedTokens
	}
	if u.InputTokensDetails != nil && u.InputTokensDetails.CachedTokens > cached {
		cached = u.InputTokensDetails.CachedTokens
	}
	if cached == 0 && u.PromptCacheHitTokens > 0 {
		cached = u.PromptCacheHitTokens
	}
	if cached == 0 && u.CacheReadInputTokens > 0 {
		cached = u.CacheReadInputTokens
	}

	prompt := u.PromptTokens
	if prompt == 0 && u.InputTokens != 0 {
		prompt = u.InputTokens
	}
	if prompt == 0 && (u.PromptCacheHitTokens > 0 || u.PromptCacheMissTokens > 0) {
		prompt = u.PromptCacheHitTokens + u.PromptCacheMissTokens
	}

	output := u.CompletionTokens
	if output == 0 && u.OutputTokens != 0 {
		output = u.OutputTokens
	}
	// OpenAI and DeepSeek fold reasoning tokens into completion_tokens, so a
	// smaller reasoning count is a subset and is billed once via Output. A
	// reasoning count above completion means a gateway reported them
	// separately; the excess is billed at the output rate via Reasoning.
	reasoning := int64(0)
	if u.CompletionTokensDetails != nil {
		if reported := u.CompletionTokensDetails.ReasoningTokens; reported > output {
			reasoning = reported - output
		}
	}
	cacheWrite := u.CacheCreationInputTokens

	// Never price more cached tokens than prompt tokens: the cached count is
	// a subset, and subtracting more would go negative.
	if cached > prompt {
		cached = prompt
	}
	usage := Usage{
		Input:      prompt - cached,
		CacheWrite: cacheWrite,
		CacheRead:  cached,
		Output:     output,
		Reasoning:  reasoning,
	}
	return usage, !usage.isZero()
}

// parseJSONUsage extracts normalized billable usage and the model identifier
// from a non-streaming provider response. Anthropic Messages and both OpenAI
// response shapes report usage at the top level.
func parseJSONUsage(provider Provider, body []byte) (Usage, string, *float64, bool) {
	var payload struct {
		Model         string       `json:"model"`
		ModelVersion  string       `json:"modelVersion"`
		Cost          *float64     `json:"cost"`
		Usage         *usageFields `json:"usage"`
		UsageMetadata *usageFields `json:"usageMetadata"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return Usage{}, "", nil, false
	}
	model := payload.Model
	if model == "" {
		model = payload.ModelVersion
	}
	if cost, ok := validReportedCost(payload.Cost); ok {
		return Usage{}, model, &cost, true
	}
	raw := payload.Usage
	if provider == ProviderGemini || raw == nil {
		if payload.UsageMetadata != nil {
			raw = payload.UsageMetadata
		}
	}
	if raw == nil {
		return Usage{}, "", nil, false
	}
	if cost, ok := raw.reportedCost(); ok {
		return Usage{}, model, &cost, true
	}
	normalized, ok := normalizeUsage(provider, raw)
	if !ok {
		return Usage{}, "", nil, false
	}
	return normalized, model, nil, true
}

func nonNegativeDelta(current, previous Usage) Usage {
	return Usage{
		Input:      maxInt64(current.Input-previous.Input, 0),
		CacheWrite: maxInt64(current.CacheWrite-previous.CacheWrite, 0),
		CacheRead:  maxInt64(current.CacheRead-previous.CacheRead, 0),
		Output:     maxInt64(current.Output-previous.Output, 0),
		Reasoning:  maxInt64(current.Reasoning-previous.Reasoning, 0),
	}
}

func maxUsage(a, b Usage) Usage {
	return Usage{
		Input:      maxInt64(a.Input, b.Input),
		CacheWrite: maxInt64(a.CacheWrite, b.CacheWrite),
		CacheRead:  maxInt64(a.CacheRead, b.CacheRead),
		Output:     maxInt64(a.Output, b.Output),
		Reasoning:  maxInt64(a.Reasoning, b.Reasoning),
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
