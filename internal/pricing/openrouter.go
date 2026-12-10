package pricing

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const maxOpenRouterBytes = 8 << 20

var catalogDateSuffix = regexp.MustCompile(`(?:-\d{4}-\d{2}-\d{2}|-\d{8})$`)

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

type generatedModel struct {
	rate Rate
	id   string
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
// pricing catalog. Existing fallbacks are preserved, and generated_at is kept
// when all provider rates are unchanged so the sync workflow only commits real
// price changes.
func BuildOpenRouterCatalog(data []byte, existing Catalog, now time.Time) (Catalog, error) {
	payload, err := parseOpenRouter(data)
	if err != nil {
		return Catalog{}, err
	}
	candidates := make(map[string]map[string]generatedModel)
	for _, model := range payload.Data {
		provider, modelID, ok := splitOpenRouterModel(model.ID)
		if !ok {
			continue
		}
		rate, ok := model.Pricing.rate()
		if !ok {
			continue
		}
		models := candidates[provider]
		if models == nil {
			models = make(map[string]generatedModel)
			candidates[provider] = models
		}
		if previous, exists := models[modelID]; !exists || model.ID > previous.id {
			models[modelID] = generatedModel{rate: rate, id: model.ID}
		}
	}

	providers := make(map[string]map[string]Rate, len(candidates))
	for provider, models := range candidates {
		if len(models) == 0 {
			continue
		}
		out := make(map[string]Rate, len(models))
		for modelID, generated := range models {
			out[modelID] = generated.rate
		}
		providers[provider] = out
	}
	if len(providers) == 0 {
		return Catalog{}, fmt.Errorf("OpenRouter response contained no supported provider pricing")
	}

	// Curated provider blocks are carried over unchanged when the generator
	// does not produce them. DeepSeek is the motivating case: it is priced
	// from its own published card and never appears under the four vendors
	// this generator accepts, so a scheduled refresh must not delete it.
	for rawProvider, models := range existing.Providers {
		provider := NormalizeProvider(rawProvider)
		if _, generated := providers[provider]; generated {
			continue
		}
		clean := make(map[string]Rate, len(models))
		for rawModel, rate := range models {
			model := strings.ToLower(strings.TrimSpace(rawModel))
			if model == "" || validateRate(rate) != nil {
				continue
			}
			clean[model] = rate
		}
		if len(clean) > 0 {
			providers[provider] = clean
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
	// Variant suffixes such as :free, :extended, and :thinking have different
	// billing and must not overwrite the canonical model entry.
	if strings.Contains(rawModel, ":") {
		return "", "", false
	}
	provider = NormalizeProvider(vendor)
	switch provider {
	case "anthropic", "openai", "gemini", "grok":
	default:
		return "", "", false
	}
	model = normalizeCatalogModel(provider, rawModel)
	if model == "" {
		return "", "", false
	}
	return provider, model, true
}

func normalizeCatalogModel(provider, model string) string {
	model = strings.ToLower(strings.TrimSpace(model))
	if i := strings.IndexByte(model, '['); i > 0 {
		model = model[:i]
	}
	if i := strings.IndexByte(model, '@'); i > 0 {
		model = model[:i]
	}
	model = strings.TrimPrefix(model, "models/")
	// Anthropic's public API reports hyphens while OpenRouter uses dots.
	if provider == "anthropic" {
		model = strings.ReplaceAll(model, ".", "-")
	}
	model = strings.TrimSuffix(model, ":0")
	if i := strings.LastIndex(model, "-v"); i > 0 && digitsOnly(model[i+2:]) {
		model = model[:i]
	}
	model = strings.TrimSuffix(model, "-latest")
	for catalogDateSuffix.MatchString(model) {
		model = catalogDateSuffix.ReplaceAllString(model, "")
	}
	return model
}

func digitsOnly(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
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
