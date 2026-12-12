package pricing

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

const maxOpenRouterBytes = 8 << 20

type openRouterResponse struct {
	Data []openRouterModel `json:"data"`
}

type openRouterModel struct {
	ID      string            `json:"id"`
	Pricing openRouterPricing `json:"pricing"`
}

type openRouterPricing struct {
	Prompt          flexibleFloat `json:"prompt"`
	Completion      flexibleFloat `json:"completion"`
	Input           flexibleFloat `json:"input"`
	Output          flexibleFloat `json:"output"`
	InputCacheRead  flexibleFloat `json:"input_cache_read"`
	InputCacheWrite flexibleFloat `json:"input_cache_write"`
	CacheRead       flexibleFloat `json:"cache_read"`
	CacheWrite      flexibleFloat `json:"cache_write"`
}

// FetchOpenRouter downloads the public OpenRouter catalog with a bounded body
// and no identifying telemetry headers.
func FetchOpenRouter(ctx context.Context, client *http.Client, source string) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	if source == "" {
		source = OpenRouterSource
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, fmt.Errorf("build OpenRouter request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	// An explicitly empty User-Agent suppresses Go's default client identity.
	req.Header["User-Agent"] = []string{""}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch OpenRouter models: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch OpenRouter models: unexpected HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxOpenRouterBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read OpenRouter models: %w", err)
	}
	if len(data) > maxOpenRouterBytes {
		return nil, fmt.Errorf("OpenRouter models exceed %d bytes", maxOpenRouterBytes)
	}
	return data, nil
}

// BuildOpenRouterCatalog converts an OpenRouter /models response into a kfuse
// pricing catalog. Every model is kept except :batch endpoints: all vendors,
// free tiers, previews, aliases, and dated snapshots are represented by their
// canonical family name. Existing fallbacks are preserved, and generated_at is
// kept when all provider rates are unchanged so the daily sync only commits
// real price changes.
func BuildOpenRouterCatalog(data []byte, existing Catalog, now time.Time) (Catalog, error) {
	payload, err := parseOpenRouter(data)
	if err != nil {
		return Catalog{}, err
	}
	providers := make(map[string]map[string]Rate)
	for _, model := range payload.Data {
		provider, modelID, ok := splitOpenRouterModel(model.ID)
		if !ok {
			continue
		}
		rate, ok := model.Pricing.rate()
		if !ok {
			continue
		}
		models := providers[provider]
		if models == nil {
			models = make(map[string]Rate)
			providers[provider] = models
		}
		// Dated snapshots, aliases, and variant endpoints can collapse onto
		// the same family key. Keep the most conservative component rate so a
		// merged entry never understates a member of that family.
		if previous, exists := models[modelID]; exists {
			models[modelID] = maxRate(previous, rate)
			continue
		}
		models[modelID] = rate
	}
	if len(providers) == 0 {
		return Catalog{}, fmt.Errorf("OpenRouter response contained no model pricing")
	}

	// Curated provider blocks and hand-verified model cards are preserved. A
	// generated entry always wins on a collision, but curated-only models
	// (DeepSeek's published reasoner card, for example) survive a refresh even
	// when OpenRouter now emits the same provider under different IDs.
	for rawProvider, models := range existing.Providers {
		provider := NormalizeProvider(rawProvider)
		generated := providers[provider]
		if generated == nil {
			generated = make(map[string]Rate)
			providers[provider] = generated
		}
		for rawModel, rate := range models {
			model := NormalizeModelID(provider, rawModel)
			if model == "" || validateRate(rate) != nil {
				continue
			}
			if _, exists := generated[model]; exists {
				continue
			}
			generated[model] = rate
		}
		if len(generated) == 0 {
			delete(providers, provider)
		}
	}

	catalog := Catalog{
		Version:   Version,
		Source:    OpenRouterSource,
		Currency:  "USD",
		Unit:      "USD per 1M tokens",
		Providers: providers,
		Fallbacks: existing.Fallbacks,
	}
	if sameProviderRates(existing.Providers, providers) && existing.GeneratedAt != "" {
		catalog.GeneratedAt = existing.GeneratedAt
	} else {
		catalog.GeneratedAt = now.UTC().Format(time.RFC3339)
	}
	if err := Validate(catalog); err != nil {
		return Catalog{}, err
	}
	return catalog, nil
}

// maxRate returns the component-wise maximum of two rates. It is used when
// multiple source IDs collapse onto one canonical family key.
func maxRate(a, b Rate) Rate {
	return Rate{
		Input:      math.Max(a.Input, b.Input),
		Output:     math.Max(a.Output, b.Output),
		CacheRead:  math.Max(a.CacheRead, b.CacheRead),
		CacheWrite: math.Max(a.CacheWrite, b.CacheWrite),
	}
}

func parseOpenRouter(data []byte) (openRouterResponse, error) {
	var payload openRouterResponse
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&payload); err != nil {
		return openRouterResponse{}, fmt.Errorf("decode OpenRouter response: %w", err)
	}
	if len(payload.Data) == 0 {
		return openRouterResponse{}, fmt.Errorf("OpenRouter response contained no models")
	}
	return payload, nil
}

func splitOpenRouterModel(id string) (provider, model string, ok bool) {
	vendor, rawModel, found := strings.Cut(strings.TrimSpace(id), "/")
	if !found || rawModel == "" {
		return "", "", false
	}
	// Every endpoint is catalogued except batch billing routes. Free, tee,
	// thinking, preview, and dated variants share their canonical model key.
	if hasBatchVariant(rawModel) {
		return "", "", false
	}
	// Hidden/stealth aliases use a leading ~vendor namespace. The tilde is a
	// routing detail, not a different provider.
	vendor = strings.TrimPrefix(vendor, "~")
	provider = NormalizeProvider(vendor)
	if provider == "" {
		return "", "", false
	}
	model = NormalizeModelID(provider, rawModel)
	if model == "" {
		return "", "", false
	}
	return provider, model, true
}

// hasBatchVariant reports whether the endpoint is a :batch billing route.
// OpenRouter suffixes these IDs with :batch, possibly alongside other tags.
func hasBatchVariant(rawModel string) bool {
	parts := strings.Split(rawModel, ":")
	for _, part := range parts[1:] {
		if strings.EqualFold(part, "batch") {
			return true
		}
	}
	return false
}

func (p openRouterPricing) rate() (Rate, bool) {
	prompt := float64(p.Prompt)
	if prompt == 0 {
		prompt = float64(p.Input)
	}
	completion := float64(p.Completion)
	if completion == 0 {
		completion = float64(p.Output)
	}
	cacheRead := float64(p.InputCacheRead)
	if cacheRead == 0 {
		cacheRead = float64(p.CacheRead)
	}
	cacheWrite := float64(p.InputCacheWrite)
	if cacheWrite == 0 {
		cacheWrite = float64(p.CacheWrite)
	}
	rate := Rate{
		Input:      perMillion(prompt),
		Output:     perMillion(completion),
		CacheRead:  perMillion(cacheRead),
		CacheWrite: perMillion(cacheWrite),
	}
	if err := validateRate(rate); err != nil {
		return Rate{}, false
	}
	return rate, true
}

func perMillion(tokens float64) float64 {
	if tokens <= 0 || math.IsNaN(tokens) || math.IsInf(tokens, 0) {
		return 0
	}
	return math.Round(tokens*1_000_000*1_000_000_000) / 1_000_000_000
}

func sameProviderRates(a, b map[string]map[string]Rate) bool {
	if len(a) != len(b) {
		return false
	}
	for rawProvider, models := range a {
		provider := NormalizeProvider(rawProvider)
		other, ok := b[provider]
		if !ok || len(models) != len(other) {
			return false
		}
		for model, rate := range models {
			otherRate, ok := other[strings.ToLower(strings.TrimSpace(model))]
			if !ok || !sameRate(rate, otherRate) {
				return false
			}
		}
	}
	return true
}

func sameRate(a, b Rate) bool {
	return a.Input == b.Input && a.Output == b.Output &&
		a.CacheRead == b.CacheRead && a.CacheWrite == b.CacheWrite
}
