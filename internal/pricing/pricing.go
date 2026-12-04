// Package pricing loads, validates, and refreshes the optional provider
// pricing catalog cached at ~/.kfuse/pricing.json. The catalog is generated
// from OpenRouter's public model metadata and is never trusted without
// validation before it is applied to the budget tracker.
package pricing

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// Version is the pricing.json schema version understood by this build.
	Version = 1
	// CacheFileName is the per-user cache file name inside ~/.kfuse.
	CacheFileName = "pricing.json"
	// ETagFileName stores the validator for the last successful download.
	ETagFileName = "pricing.json.etag"
	// OpenRouterSource is the public catalog used by the sync workflow.
	OpenRouterSource = "https://openrouter.ai/api/v1/models"
	// DefaultRemoteURL is the published cache downloaded by kfuse.
	DefaultRemoteURL = "https://raw.githubusercontent.com/sambaram/kfuse/main/pricing.json"
	// RefreshInterval is how long a local pricing cache stays fresh.
	RefreshInterval = 12 * time.Hour
	// DefaultTimeout bounds a pricing refresh. Startup never waits for it.
	DefaultTimeout = 2 * time.Second
	// maxCatalogBytes bounds both downloaded and locally cached catalogs.
	maxCatalogBytes = 4 << 20
)

// Rate is a standard USD price per million tokens.
type Rate struct {
	Input      float64 `json:"input"`
	Output     float64 `json:"output"`
	CacheRead  float64 `json:"cache_read"`
	CacheWrite float64 `json:"cache_write"`
}

// Catalog is the on-disk pricing.json document.
//
// Providers maps "anthropic", "openai", "gemini", and "grok" to canonical
// model IDs. Fallbacks are optional per-provider conservative rates that are
// preserved by the sync workflow when a maintainer adds custom entries.
type Catalog struct {
	Version     int                        `json:"version"`
	GeneratedAt string                     `json:"generated_at,omitempty"`
	Source      string                     `json:"source,omitempty"`
	Currency    string                     `json:"currency,omitempty"`
	Unit        string                     `json:"unit,omitempty"`
	Providers   map[string]map[string]Rate `json:"providers"`
	Fallbacks   map[string]Rate            `json:"fallbacks,omitempty"`
}

// NormalizeProvider returns the canonical provider key used by the catalog.
func NormalizeProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "anthropic":
		return "anthropic"
	case "openai":
		return "openai"
	case "google", "gemini":
		return "gemini"
	case "x-ai", "xai", "grok":
		return "grok"
	default:
		return strings.ToLower(strings.TrimSpace(provider))
	}
}

// DefaultCachePath returns ~/.kfuse/pricing.json.
func DefaultCachePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", CacheFileName), nil
}

// ETagPath returns the validator sidecar path for a cache file.
func ETagPath(cachePath string) string {
	return cachePath + ".etag"
}

// Load reads and validates a local pricing catalog.
func Load(path string) (Catalog, error) {
	info, err := os.Stat(path)
	if err != nil {
		return Catalog{}, err
	}
	if info.IsDir() {
		return Catalog{}, fmt.Errorf("pricing cache %s is a directory", path)
	}
	if info.Size() > maxCatalogBytes {
		return Catalog{}, fmt.Errorf("pricing cache %s exceeds %d bytes", path, maxCatalogBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Catalog{}, err
	}
	catalog, err := Parse(data)
	if err != nil {
		return Catalog{}, fmt.Errorf("parse pricing cache %s: %w", path, err)
	}
	return catalog, nil
}

// Parse decodes and validates a pricing catalog. Unknown provider keys are
// retained for forward compatibility but never trusted by the client; at least
// one recognized provider or fallback entry is required.
func Parse(data []byte) (Catalog, error) {
	var catalog Catalog
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&catalog); err != nil {
		return Catalog{}, fmt.Errorf("invalid JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Catalog{}, errors.New("pricing catalog contains trailing JSON")
	}
	if catalog.Version != Version {
		return Catalog{}, fmt.Errorf("unsupported pricing schema version %d", catalog.Version)
	}
	providers, err := validateProviderMap(catalog.Providers)
	if err != nil {
		return Catalog{}, err
	}
	fallbacks, err := validateFallbackMap(catalog.Fallbacks)
	if err != nil {
		return Catalog{}, err
	}
	if len(providers) == 0 && len(fallbacks) == 0 {
		return Catalog{}, errors.New("pricing catalog contains no model rates")
	}
	catalog.Providers = providers
	catalog.Fallbacks = fallbacks
	return catalog, nil
}

func validateProviderMap(src map[string]map[string]Rate) (map[string]map[string]Rate, error) {
	if len(src) == 0 {
		return nil, nil
	}
	out := make(map[string]map[string]Rate, len(src))
	for rawProvider, models := range src {
		provider := NormalizeProvider(rawProvider)
		if provider == "" {
			return nil, errors.New("pricing catalog contains an empty provider name")
		}
		if _, duplicate := out[provider]; duplicate {
			return nil, fmt.Errorf("duplicate pricing provider %q", provider)
		}
		if len(models) == 0 {
			continue
		}
		clean := make(map[string]Rate, len(models))
		for rawModel, rate := range models {
			model := strings.ToLower(strings.TrimSpace(rawModel))
			if model == "" {
				return nil, fmt.Errorf("pricing provider %q contains an empty model ID", provider)
			}
			if _, duplicate := clean[model]; duplicate {
				return nil, fmt.Errorf("duplicate pricing model %q under %q", model, provider)
			}
			if err := validateRate(rate); err != nil {
				return nil, fmt.Errorf("pricing %s/%s: %w", provider, model, err)
			}
			clean[model] = rate
		}
		if len(clean) > 0 {
			out[provider] = clean
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func validateFallbackMap(src map[string]Rate) (map[string]Rate, error) {
	if len(src) == 0 {
		return nil, nil
	}
	out := make(map[string]Rate, len(src))
	for rawProvider, rate := range src {
		provider := NormalizeProvider(rawProvider)
		if provider == "" {
			return nil, errors.New("pricing fallback contains an empty provider name")
		}
		if _, duplicate := out[provider]; duplicate {
			return nil, fmt.Errorf("duplicate pricing fallback %q", provider)
		}
		if err := validateRate(rate); err != nil {
			return nil, fmt.Errorf("pricing fallback %s: %w", provider, err)
		}
		out[provider] = rate
	}
	return out, nil
}

func validateRate(rate Rate) error {
	positive := false
	for _, value := range []float64{rate.Input, rate.Output, rate.CacheRead, rate.CacheWrite} {
		if value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return errors.New("rates must be non-negative finite numbers")
		}
		if value > 0 {
			positive = true
		}
	}
	if !positive {
		// A silently zero-priced model would let it bypass the budget. The
		// generator skips free models for the same reason.
		return errors.New("at least one rate must be positive")
	}
	return nil
}

// Encode renders a catalog deterministically. encoding/json sorts map keys, so
// regenerating unchanged prices produces byte-identical output.
func Encode(catalog Catalog) ([]byte, error) {
	data, err := json.MarshalIndent(catalog, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Validate checks a catalog through the same rules used by Parse.
func Validate(catalog Catalog) error {
	if catalog.Version != Version {
		return fmt.Errorf("unsupported pricing schema version %d", catalog.Version)
	}
	providers, err := validateProviderMap(catalog.Providers)
	if err != nil {
		return err
	}
	fallbacks, err := validateFallbackMap(catalog.Fallbacks)
	if err != nil {
		return err
	}
	if len(providers) == 0 && len(fallbacks) == 0 {
		return errors.New("pricing catalog contains no model rates")
	}
	return nil
}

// flexibleFloat accepts both JSON strings and numbers, as OpenRouter has used
// both encodings for pricing fields.
type flexibleFloat float64

func (f *flexibleFloat) UnmarshalJSON(data []byte) error {
	text := strings.TrimSpace(string(data))
	if text == "" || text == "null" {
		*f = 0
		return nil
	}
	if strings.HasPrefix(text, `"`) {
		var value string
		if err := json.Unmarshal(data, &value); err != nil {
			return err
		}
		text = value
	}
	text = strings.TrimSpace(text)
	if text == "" {
		*f = 0
		return nil
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
		return fmt.Errorf("invalid pricing value %q", text)
	}
	*f = flexibleFloat(value)
	return nil
}
