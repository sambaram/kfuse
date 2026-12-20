// Package config loads kfuse defaults, the optional flat YAML config at
// ~/.kfuse/config.yaml, and the nearest project-local .kfuse.yaml. It
// deliberately avoids third-party YAML dependencies; only simple key/value
// lines are supported.
package config

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// DefaultBudgetUSD is the conservative session budget used when a config
	// file sets no value and no CLI flag is supplied.
	DefaultBudgetUSD = 2.00
	// ZeroConfigBudgetUSD is the session budget applied when no configuration
	// file exists at all, so `kfuse -- <command>` is useful before `kfuse init`.
	ZeroConfigBudgetUSD = 10.00
	// DefaultDailyBudgetUSD is the persistent local-day cap used when a config
	// file does not set daily_budget. Explicit 0 still disables the cap.
	DefaultDailyBudgetUSD = 15.00
	DefaultMode           = "redact"
	DefaultPort           = 8787
	DefaultAnthropic      = "https://api.anthropic.com"
	DefaultOpenAI         = "https://api.openai.com"
	DefaultGemini         = "https://generativelanguage.googleapis.com"
	DefaultOpenRouter     = "https://openrouter.ai"
	DefaultGrok           = "https://api.x.ai"
	DefaultDeepSeek       = "https://api.deepseek.com"
	// DefaultLoopThreshold is the number of identical outbound request
	// fingerprints that trips the semantic loop breaker. Zero disables it.
	DefaultLoopThreshold = 3
	// DefaultLoopWindowSec is the sliding window used by the loop breaker.
	DefaultLoopWindowSec = 60
	// DefaultBurnRateWindowSec is the burn-rate sliding window when unset.
	DefaultBurnRateWindowSec = 300
	// DefaultIncidentBufferSize is the per-session incident ring capacity.
	DefaultIncidentBufferSize = 15
	// DefaultReceipt prints the compact end-of-session receipt.
	DefaultReceipt = true
	// ProjectFileName is the per-project override file discovered by Load.
	ProjectFileName = ".kfuse.yaml"
	// OnLimitBlock hard-stops at the session cap.
	OnLimitBlock = "block"
	// OnLimitAsk pauses an interactive CLI session and offers a $5 extension.
	OnLimitAsk = "ask"
	// NightModeMinBudgetUSD is the session floor applied when night_mode is on
	// and the configured budget is positive but lower.
	NightModeMinBudgetUSD = 50.00
	// NightModeLoopThreshold is the loop breaker used while night_mode is on.
	NightModeLoopThreshold = 2
)

// Environment overrides applied by Load after the config file is parsed. CLI
// flags still win because they default from the resolved config.
const (
	EnvBudget      = "KFUSE_BUDGET"
	EnvDailyBudget = "KFUSE_DAILY_BUDGET"
	EnvMode        = "KFUSE_MODE"
	EnvPort        = "KFUSE_PORT"
	// EnvAnthropicUpstream and EnvOpenAIUpstream point the built-in routes at
	// an enterprise gateway (LiteLLM, Bedrock, Azure OpenAI, or a regional
	// proxy) without editing a config file.
	EnvAnthropicUpstream = "ANTHROPIC_UPSTREAM_URL"
	EnvOpenAIUpstream    = "OPENAI_UPSTREAM_URL"
)

// Config is the effective kfuse configuration before CLI overrides.
type Config struct {
	BudgetUSD          float64
	Mode               string
	Port               int
	AnthropicUpstream  string
	OpenAIUpstream     string
	GeminiUpstream     string
	OpenRouterUpstream string
	GrokUpstream       string
	DeepSeekUpstream   string
	// LoopThreshold is the number of identical request fingerprints inside
	// LoopWindowSec that trips the loop breaker. Zero disables detection.
	LoopThreshold int
	LoopWindowSec int
	// LoopMode is "smart" (default) or "exact". Smart mode collapses shell
	// flag variants and tracks repeated edits to the same file.
	LoopMode string
	// DailyBudgetUSD is the persistent local-day cap. Zero disables the cap
	// while daily spend is still recorded for `kfuse status`.
	DailyBudgetUSD float64
	// CustomUpstreams maps a route name to an http(s) origin. The local route
	// is /custom/<name>/....
	CustomUpstreams map[string]string
	// Upstreams maps a route alias to an http(s) origin for an
	// OpenAI-compatible gateway (vLLM, Ollama, LM Studio, LiteLLM, Groq,
	// Together, Mistral, or any other compatible host). The local route is
	// /<alias>/..., so a client base URL stays stable. An alias may not
	// shadow a built-in route prefix; use custom_upstreams for those.
	Upstreams map[string]string
	// FallbackInputPer1M and FallbackOutputPer1M replace the conservative
	// USD/MTok rate used when a model is absent from every pricing source.
	// Zero keeps the built-in per-provider fallback.
	FallbackInputPer1M  float64
	FallbackOutputPer1M float64
	// Allowlist holds user-supplied substrings or "re:" regular expressions
	// that suppress false-positive credential matches. The scanner always
	// applies its built-in documentation-example allowlist in addition.
	Allowlist []string
	// WarnAt is the fraction of the session budget that triggers a one-time
	// stderr soft warning. Zero disables session warnings.
	WarnAt float64
	// MaxHourlyRate is a hard USD/hour ceiling from recent spend. Zero disables.
	MaxHourlyRate float64
	// BurnRateMultiplier trips when projected USD/hour exceeds this multiple of
	// the median implied rate of the last completed charges. Zero disables.
	BurnRateMultiplier float64
	// BurnRateWindowSec is the sliding window for burn sampling. Defaults to 300.
	BurnRateWindowSec int
	// IncidentBufferSize is the fixed per-session incident ring. Zero disables.
	IncidentBufferSize int
	// DowngradeAt is the fraction of the session or daily budget at which
	// outbound model IDs switch to FallbackModel. Zero disables downgrades.
	DowngradeAt float64
	// FallbackModel is an optional cheaper model ID. It is inactive unless
	// DowngradeAt is positive.
	FallbackModel string
	// ModelPricing overrides or adds per-1M-token USD rates by model ID.
	ModelPricing map[string]ModelPricing
	// AutoUpdatePricing enables a best-effort daily background refresh of the
	// local pricing catalog when it is missing or older than 24 hours. The
	// refresh is a read-only GET to the public repository catalog with no user
	// data; use "kfuse update-pricing" for an on-demand refresh. The embedded
	// and existing cache catalogs are always used.
	AutoUpdatePricing bool
	// Offline disables the background pricing refresh while still loading the
	// embedded and local catalogs. It also lets `--offline` override a config
	// file that enables auto updates.
	Offline bool
	// Receipt prints the compact end-of-session receipt for `kfuse run`.
	Receipt bool
	// Guardrails turns on SSE tool-call denial. Empty deny lists use the
	// built-in shell verbs and protected-path prefixes.
	Guardrails bool
	DenyShell  []string
	DenyPaths  []string
	// AllowedDomains is the egress allowlist enforced by the built-in forward
	// proxy injected into the child environment. Empty uses the safe default
	// registry list.
	AllowedDomains []string
	// Sandbox is "auto", "off", "warn", or "enforce". Auto enforces on
	// platforms with a kernel backend and disables itself elsewhere.
	Sandbox string
	// NoNet blocks every non-loopback destination for the child.
	NoNet bool
	// ScrubEnv removes credential-like variables from the child environment.
	ScrubEnv bool
	// EnvAllowlist names variables that survive scrubbing.
	EnvAllowlist []string
	// CustomSecrets are additional regular expressions redacted at the tool
	// boundary in addition to harvested values.
	CustomSecrets []string
	// Audit runs the session in dry-run mode: violations are reported without
	// blocking execution.
	Audit bool
	// WebhookURL is an optional Slack or Discord incoming webhook. Empty
	// disables alerts. The URL is never logged.
	WebhookURL string
	// OnLimit is "block" (default) or "ask".
	OnLimit string
	// NightMode raises a positive session budget to at least $50, sets
	// loop_threshold to 2, forces guardrails on, and forces on_limit to
	// "block" so an unattended session never waits on a prompt.
	NightMode bool
	// VirtualKeys requires kfuse_vk_ authentication. Default install leaves
	// this false. --preset strict-prod turns it on.
	VirtualKeys bool
	// FailOpen keeps unsigned or unreachable team policy in Enforce mode.
	// False is strict enterprise: a missing or bad lease is DENY_ALL.
	FailOpen bool
}

// ModelPricing is a user-supplied USD per million token rate set.
type ModelPricing struct {
	Input      float64
	Output     float64
	CacheRead  float64
	CacheWrite float64
}

// Default returns the built-in configuration.
func Default() Config {
	return Config{
		BudgetUSD:          DefaultBudgetUSD,
		DailyBudgetUSD:     DefaultDailyBudgetUSD,
		Mode:               DefaultMode,
		Port:               DefaultPort,
		AnthropicUpstream:  DefaultAnthropic,
		OpenAIUpstream:     DefaultOpenAI,
		GeminiUpstream:     DefaultGemini,
		OpenRouterUpstream: DefaultOpenRouter,
		GrokUpstream:       DefaultGrok,
		DeepSeekUpstream:   DefaultDeepSeek,
		LoopThreshold:      DefaultLoopThreshold,
		LoopWindowSec:      DefaultLoopWindowSec,
		LoopMode:           "smart",
		WarnAt:             0.5,
		BurnRateWindowSec:  DefaultBurnRateWindowSec,
		IncidentBufferSize: DefaultIncidentBufferSize,
		DowngradeAt:        0,
		FallbackModel:      "",
		AutoUpdatePricing:  true,
		Receipt:            DefaultReceipt,
		// Guardrails are on with no config file. Empty deny lists resolve to
		// the built-in shell verbs and protected paths. An explicit
		// guardrails: false in a config file still turns them off.
		Guardrails: true,
		OnLimit:    OnLimitBlock,
		NightMode:  false,
		// Environment scrubbing is always on by default: it is cheap, local,
		// and removes the most common credential-leak path. Standard provider
		// API keys stay allowed so wrapped CLIs can authenticate to kfuse's
		// loopback proxy; users can remove one with a "!NAME" env_allowlist
		// entry or disable scrubbing entirely.
		Sandbox:      DefaultSandboxMode,
		ScrubEnv:     true,
		EnvAllowlist: defaultEnvAllowlist(),
		FailOpen:     true,
	}
}

// defaultEnvAllowlist names the credential variables wrapped child CLIs need
// to authenticate against kfuse's loopback proxy. The proxy forwards the
// client's auth header upstream, so scrubbing these values causes 401s for
// environment-based logins. Other credential-like variables are still
// scrubbed unless the user allowlists them.
func defaultEnvAllowlist() []string {
	return []string{
		"ANTHROPIC_API_KEY",
		"ANTHROPIC_AUTH_TOKEN",
		"OPENAI_API_KEY",
		"GEMINI_API_KEY",
		"DEEPSEEK_API_KEY",
		"OPENROUTER_API_KEY",
		"XAI_API_KEY",
		"GROK_API_KEY",
	}
}

// DefaultSandboxMode enforces the kernel sandbox where one exists and degrades
// to a warning elsewhere.
const DefaultSandboxMode = "auto"

// ApplyNightMode returns cfg with the night-mode floor applied. A session
// budget of zero is left unchanged. A session budget already at or above $50
// is left unchanged. A disabled daily cap is raised to DefaultDailyBudgetUSD
// so an unattended night cannot restart into a fresh unlimited day. Night
// mode also clears the interactive top-up prompt: on_limit is forced to
// "block" even when a config file asked for "ask", because an unattended run
// must stop at the cap instead of waiting on a TTY prompt that nobody will answer.
func ApplyNightMode(cfg Config) Config {
	if !cfg.NightMode {
		return cfg
	}
	if cfg.BudgetUSD > 0 && cfg.BudgetUSD < NightModeMinBudgetUSD {
		cfg.BudgetUSD = NightModeMinBudgetUSD
	}
	if cfg.DailyBudgetUSD <= 0 {
		cfg.DailyBudgetUSD = DefaultDailyBudgetUSD
	}
	cfg.LoopThreshold = NightModeLoopThreshold
	cfg.Guardrails = true
	cfg.OnLimit = OnLimitBlock
	return cfg
}

// DefaultPath returns ~/.kfuse/config.yaml, or an error if the home directory
// cannot be determined.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", "config.yaml"), nil
}

// FindLocalPath returns the nearest .kfuse.yaml in start or a parent directory
// up to and including the git repository root. Outside a git repository only
// start itself is checked, so an unrelated file in a parent directory can
// never silently change behavior.
func FindLocalPath(start string) string {
	dir, err := filepath.Abs(start)
	if err != nil {
		dir = start
	}
	// Locate the repository root first so the search never escapes the working
	// directory when there is no repository.
	root := ""
	for d := dir; ; {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			root = d
			break
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	for d := dir; ; {
		candidate := filepath.Join(d, ProjectFileName)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate
		}
		if root == "" || d == root {
			return ""
		}
		d = filepath.Dir(d)
	}
}

// Load resolves the built-in defaults, ~/.kfuse/config.yaml, the nearest
// project .kfuse.yaml, and finally KFUSE_* environment overrides. A missing
// file is not an error. CLI flags default from the resolved config, so an
// explicit flag still wins over every file and environment layer.
func Load() (Config, error) {
	cwd, err := os.Getwd()
	if err != nil {
		// Local discovery is optional; global config and env still apply.
		cwd = ""
	}
	return loadFrom(cwd)
}

// loadFrom is the testable core of Load. start is the directory used for
// project config discovery; an empty value skips that layer. When neither the
// global nor a project file exists, the zero-config defaults apply so
// `kfuse -- <command>` works before `kfuse init`.
func loadFrom(start string) (Config, error) {
	cfg := Default()
	configured := false
	if path, err := DefaultPath(); err == nil {
		if _, statErr := os.Stat(path); statErr == nil {
			configured = true
		}
		cfg, err = LoadFileOnto(path, cfg)
		if err != nil {
			return cfg, err
		}
	}
	if start != "" {
		if path := FindLocalPath(start); path != "" {
			configured = true
			var err error
			cfg, err = LoadFileOnto(path, cfg)
			if err != nil {
				return cfg, err
			}
		}
	}
	if !configured {
		cfg.BudgetUSD = ZeroConfigBudgetUSD
		cfg.Mode = DefaultMode
	}
	cfg, err := ApplyEnv(cfg)
	if err != nil {
		return cfg, err
	}
	cfg, err = ValidateBurnFuse(cfg)
	if err != nil {
		return cfg, err
	}
	return ApplyNightMode(cfg), nil
}

// ValidateBurnFuse rejects an invalid burn fuse window when a fuse is enabled.
func ValidateBurnFuse(cfg Config) (Config, error) {
	if cfg.MaxHourlyRate <= 0 && cfg.BurnRateMultiplier <= 0 {
		if cfg.BurnRateWindowSec == 0 {
			cfg.BurnRateWindowSec = DefaultBurnRateWindowSec
		}
		return cfg, nil
	}
	if cfg.BurnRateWindowSec < 1 {
		return cfg, fmt.Errorf("burn_rate_window_sec must be at least 1 when max_hourly_rate or burn_rate_multiplier is positive")
	}
	return cfg, nil
}

// ApplyEnv overlays validated KFUSE_* and upstream gateway values on cfg.
// Errors are safe to print at startup and never echo the supplied value.
func ApplyEnv(cfg Config) (Config, error) {
	return applyEnv(cfg, os.LookupEnv)
}

func applyEnv(cfg Config, lookup func(string) (string, bool)) (Config, error) {
	if raw, ok := lookup(EnvBudget); ok {
		value, err := parseEnvFloat(EnvBudget, raw, false)
		if err != nil {
			return cfg, err
		}
		cfg.BudgetUSD = value
	}
	if raw, ok := lookup(EnvDailyBudget); ok {
		value, err := parseEnvFloat(EnvDailyBudget, raw, true)
		if err != nil {
			return cfg, err
		}
		cfg.DailyBudgetUSD = value
	}
	if raw, ok := lookup(EnvMode); ok {
		mode, err := normalizeMode(raw)
		if err != nil {
			return cfg, fmt.Errorf("%s %v", EnvMode, err)
		}
		cfg.Mode = mode
	}
	if raw, ok := lookup(EnvPort); ok {
		port, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || port < 1 || port > 65535 {
			return cfg, fmt.Errorf("%s must be an integer between 1 and 65535", EnvPort)
		}
		cfg.Port = port
	}
	if raw, ok := lookup(EnvAnthropicUpstream); ok {
		target := strings.TrimSpace(raw)
		if err := validateUpstream(target); err != nil {
			return cfg, fmt.Errorf("%s %v", EnvAnthropicUpstream, err)
		}
		cfg.AnthropicUpstream = target
	}
	if raw, ok := lookup(EnvOpenAIUpstream); ok {
		target := strings.TrimSpace(raw)
		if err := validateUpstream(target); err != nil {
			return cfg, fmt.Errorf("%s %v", EnvOpenAIUpstream, err)
		}
		cfg.OpenAIUpstream = target
	}
	return cfg, nil
}

func parseEnvFloat(name, raw string, allowZero bool) (float64, error) {
	value, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || (!allowZero && value == 0) {
		if allowZero {
			return 0, fmt.Errorf("%s must be a non-negative finite USD amount", name)
		}
		return 0, fmt.Errorf("%s must be a positive finite USD amount", name)
	}
	return value, nil
}

// LoadFile reads a flat YAML config file on top of the built-in defaults. A
// missing file returns defaults.
func LoadFile(path string) (Config, error) {
	return LoadFileOnto(path, Default())
}

// LoadFileOnto reads a flat YAML config file on top of base. Only keys present
// in the file are applied, so a project .kfuse.yaml can override global values
// without resetting everything else. Map blocks merge per key and allowlist
// entries append to the base list.
func LoadFileOnto(path string, base Config) (Config, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cloneConfigOverlayBase(base), nil
		}
		return cloneConfigOverlayBase(base), fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()
	return loadReaderOnto(path, f, base)
}

// LoadBytesOnto parses flat YAML bytes on top of base. name is used only in
// error messages. It lets callers apply remote policy YAML with the same rules
// as a local config file without writing a temporary file.
func LoadBytesOnto(name string, data []byte, base Config) (Config, error) {
	return loadReaderOnto(name, bytes.NewReader(data), base)
}

func cloneConfigOverlayBase(base Config) Config {
	cfg := base
	cfg.CustomUpstreams = maps.Clone(base.CustomUpstreams)
	cfg.Upstreams = maps.Clone(base.Upstreams)
	cfg.ModelPricing = maps.Clone(base.ModelPricing)
	cfg.Allowlist = slices.Clone(base.Allowlist)
	cfg.DenyShell = slices.Clone(base.DenyShell)
	cfg.DenyPaths = slices.Clone(base.DenyPaths)
	cfg.AllowedDomains = slices.Clone(base.AllowedDomains)
	cfg.EnvAllowlist = slices.Clone(base.EnvAllowlist)
	cfg.CustomSecrets = slices.Clone(base.CustomSecrets)
	return cfg
}

func loadReaderOnto(path string, reader io.Reader, base Config) (Config, error) {
	cfg := cloneConfigOverlayBase(base)
	var err error

	sc := bufio.NewScanner(reader)
	lineNo := 0
	listName := ""
	mapBlock := ""
	inModelPricing := false
	pricingModel := ""
	pricingModelIndent := 0
	pricingRates := ModelPricing{}
	pricingRatesSeen := 0
	pricingSeenRates := make(map[string]bool)
	pricingModels := make(map[string]struct{})
	seenRoutes := make(map[string]struct{})
	seenFallbackRates := make(map[string]struct{})

	// finishPricingModel stores the model currently being parsed. The block
	// itself stays open so another model can follow at the same indentation.
	finishPricingModel := func() error {
		if pricingModel == "" {
			return nil
		}
		if pricingRatesSeen == 0 {
			return fmt.Errorf("model_pricing model %q must define input, output, cache_read, or cache_write", pricingModel)
		}
		if cfg.ModelPricing == nil {
			cfg.ModelPricing = make(map[string]ModelPricing)
		}
		cfg.ModelPricing[pricingModel] = pricingRates
		pricingModel = ""
		pricingRates = ModelPricing{}
		pricingRatesSeen = 0
		pricingSeenRates = make(map[string]bool)
		return nil
	}
	closePricingBlock := func() error {
		if !inModelPricing {
			return nil
		}
		if err := finishPricingModel(); err != nil {
			return err
		}
		inModelPricing = false
		return nil
	}

	for sc.Scan() {
		lineNo++
		rawLine := sc.Text()
		line := strings.TrimSpace(rawLine)
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))
		if line == "" || strings.HasPrefix(line, "#") || line == "---" {
			continue
		}

		// A non-indented line ends the model_pricing block.
		if inModelPricing && indent == 0 {
			if err := closePricingBlock(); err != nil {
				return cfg, fmt.Errorf("%s: %w", path, err)
			}
		}

		// model_pricing uses two levels: an indented model ID ending in ":"
		// followed by more-indented rate lines.
		if inModelPricing {
			if pricingModel == "" || indent <= pricingModelIndent {
				if err := finishPricingModel(); err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
				header := stripComment(line)
				if !strings.HasSuffix(header, ":") {
					return cfg, fmt.Errorf("%s:%d: model_pricing entries must end with ':'", path, lineNo)
				}
				name, err := unquote(strings.TrimSpace(strings.TrimSuffix(header, ":")))
				if err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
				if name == "" {
					return cfg, fmt.Errorf("%s:%d: model_pricing model ID must not be empty", path, lineNo)
				}
				if _, duplicate := pricingModels[name]; duplicate {
					return cfg, fmt.Errorf("%s:%d: duplicate model_pricing model %q", path, lineNo, name)
				}
				pricingModels[name] = struct{}{}
				pricingModel = name
				pricingModelIndent = indent
				continue
			}

			rateKey, rawRate, ok := strings.Cut(line, ":")
			if !ok {
				return cfg, fmt.Errorf("%s:%d: expected <rate>: <number> under model %q", path, lineNo, pricingModel)
			}
			rateKey = strings.ToLower(strings.TrimSpace(rateKey))
			if !isPricingRate(rateKey) {
				// Unknown rate keys are ignored for forward compatibility.
				continue
			}
			if pricingSeenRates[rateKey] {
				return cfg, fmt.Errorf("%s:%d: duplicate %s rate under model %q", path, lineNo, rateKey, pricingModel)
			}
			rawRate, err := unquote(stripComment(strings.TrimSpace(rawRate)))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			value, err := strconv.ParseFloat(rawRate, 64)
			if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
				return cfg, fmt.Errorf("%s:%d: model_pricing %s rate must be a non-negative number", path, lineNo, rateKey)
			}
			switch rateKey {
			case "input":
				pricingRates.Input = value
			case "output":
				pricingRates.Output = value
			case "cache_read":
				pricingRates.CacheRead = value
			case "cache_write":
				pricingRates.CacheWrite = value
			}
			pricingSeenRates[rateKey] = true
			pricingRatesSeen++
			continue
		}

		// Nested "name: origin" entries belong to the preceding
		// custom_upstreams: or upstreams: block. A non-indented line ends the
		// block.
		if mapBlock != "" && indent > 0 {
			name, target, ok := strings.Cut(line, ":")
			if !ok {
				return cfg, fmt.Errorf("%s:%d: expected <name>: <http-or-https-origin>", path, lineNo)
			}
			name = strings.TrimSpace(name)
			target, err = unquote(stripComment(strings.TrimSpace(target)))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			targets := cfg.CustomUpstreams
			validate := validateCustomUpstream
			if mapBlock == "upstreams" {
				targets = cfg.Upstreams
				validate = validateUpstreamAlias
			}
			if err := validate(name, target); err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			if targets == nil {
				targets = make(map[string]string)
			}
			// Duplicates are rejected within one block of one file only; a
			// project file may intentionally override a route inherited from
			// the global config.
			key := mapBlock + "/" + name
			if _, duplicate := seenRoutes[key]; duplicate {
				return cfg, fmt.Errorf("%s:%d: duplicate %s route %q", path, lineNo, strings.ReplaceAll(mapBlock, "_", " "), name)
			}
			seenRoutes[key] = struct{}{}
			targets[name] = target
			if mapBlock == "upstreams" {
				cfg.Upstreams = targets
			} else {
				cfg.CustomUpstreams = targets
			}
			continue
		}
		mapBlock = ""

		if strings.HasPrefix(line, "- ") || line == "-" {
			item, err := unquote(stripComment(strings.TrimSpace(strings.TrimPrefix(line, "-"))))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			switch listName {
			case "allowlist":
				if err := validateAllowlistEntry(item); err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
				cfg.Allowlist = append(cfg.Allowlist, item)
			case "deny_shell", "deny_paths", "denied_paths":
				if err := validateDenyEntry(item); err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
				switch listName {
				case "deny_shell":
					cfg.DenyShell = append(cfg.DenyShell, item)
				default:
					cfg.DenyPaths = append(cfg.DenyPaths, item)
				}
			case "allowed_domains":
				normalized, err := normalizeDomainEntry(item)
				if err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
				cfg.AllowedDomains = append(cfg.AllowedDomains, normalized)
			case "env_allowlist":
				var err error
				cfg, err = applyEnvAllowlistEntry(cfg, item)
				if err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
			case "custom_secrets":
				if err := validateSecretPattern(item); err != nil {
					return cfg, fmt.Errorf("%s:%d: %s", path, lineNo, err.Error())
				}
				cfg.CustomSecrets = append(cfg.CustomSecrets, item)
			default:
				return cfg, fmt.Errorf("%s:%d: list item outside allowlist", path, lineNo)
			}
			continue
		}
		listName = ""

		key, raw, ok := strings.Cut(line, ":")
		if !ok {
			return cfg, fmt.Errorf("%s:%d: expected key: value", path, lineNo)
		}
		key = strings.TrimSpace(key)
		raw = stripComment(strings.TrimSpace(raw))
		rawText := raw
		raw, err = unquote(raw)
		if err != nil {
			return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}

		switch strings.ToLower(key) {
		case "budget", "budget_usd":
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
				return cfg, fmt.Errorf("%s:%d: budget must be a positive number", path, lineNo)
			}
			cfg.BudgetUSD = v
		case "mode":
			mode, err := normalizeMode(raw)
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: %v", path, lineNo, err)
			}
			cfg.Mode = mode
		case "warn_at":
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
				return cfg, fmt.Errorf("%s:%d: warn_at must be a ratio between 0 and 1", path, lineNo)
			}
			cfg.WarnAt = v
		case "max_hourly_rate":
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				return cfg, fmt.Errorf("%s:%d: max_hourly_rate must be a non-negative number (0 disables)", path, lineNo)
			}
			cfg.MaxHourlyRate = v
		case "burn_rate_multiplier":
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				return cfg, fmt.Errorf("%s:%d: burn_rate_multiplier must be a non-negative number (0 disables)", path, lineNo)
			}
			cfg.BurnRateMultiplier = v
		case "burn_rate_window_sec":
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 {
				return cfg, fmt.Errorf("%s:%d: burn_rate_window_sec must be a non-negative integer", path, lineNo)
			}
			cfg.BurnRateWindowSec = v
		case "incident_buffer_size":
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 {
				return cfg, fmt.Errorf("%s:%d: incident_buffer_size must be a non-negative integer (0 disables)", path, lineNo)
			}
			cfg.IncidentBufferSize = v
		case "downgrade_at":
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1 {
				return cfg, fmt.Errorf("%s:%d: downgrade_at must be a ratio between 0 and 1", path, lineNo)
			}
			cfg.DowngradeAt = v
		case "fallback_model":
			cfg.FallbackModel = strings.TrimSpace(raw)
		case "port":
			v, err := strconv.Atoi(raw)
			if err != nil || v < 1 || v > 65535 {
				return cfg, fmt.Errorf("%s:%d: port must be between 1 and 65535", path, lineNo)
			}
			cfg.Port = v
		case "anthropic_upstream", "anthropic_base_url":
			if err := validateUpstream(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: anthropic_upstream: %w", path, lineNo, err)
			}
			cfg.AnthropicUpstream = raw
		case "openai_upstream", "openai_base_url":
			if err := validateUpstream(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: openai_upstream: %w", path, lineNo, err)
			}
			cfg.OpenAIUpstream = raw
		case "gemini_upstream", "gemini_base_url":
			if err := validateUpstream(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: gemini_upstream: %w", path, lineNo, err)
			}
			cfg.GeminiUpstream = raw
		case "openrouter_upstream", "openrouter_base_url":
			if err := validateUpstream(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: openrouter_upstream: %w", path, lineNo, err)
			}
			cfg.OpenRouterUpstream = raw
		case "grok_upstream", "grok_base_url":
			if err := validateUpstream(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: grok_upstream: %w", path, lineNo, err)
			}
			cfg.GrokUpstream = raw
		case "deepseek_upstream", "deepseek_base_url":
			if err := validateUpstream(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: deepseek_upstream: %w", path, lineNo, err)
			}
			cfg.DeepSeekUpstream = raw
		case "fallback_input_per_1m", "fallback_output_per_1m":
			// The pair must move together: a single overridden rate would
			// understate one side of an unknown model's cost.
			rate := strings.TrimPrefix(strings.ToLower(key), "fallback_")
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
				return cfg, fmt.Errorf("%s:%d: %s must be a positive USD per 1M token rate", path, lineNo, strings.ToLower(key))
			}
			if _, duplicate := seenFallbackRates[rate]; duplicate {
				return cfg, fmt.Errorf("%s:%d: duplicate %s", path, lineNo, strings.ToLower(key))
			}
			seenFallbackRates[rate] = struct{}{}
			if strings.HasPrefix(strings.ToLower(key), "fallback_input") {
				cfg.FallbackInputPer1M = v
			} else {
				cfg.FallbackOutputPer1M = v
			}
		case "loop_threshold":
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 {
				return cfg, fmt.Errorf("%s:%d: loop_threshold must be a non-negative integer (0 disables)", path, lineNo)
			}
			cfg.LoopThreshold = v
		case "loop_window_sec":
			v, err := strconv.Atoi(raw)
			if err != nil || v < 0 {
				return cfg, fmt.Errorf("%s:%d: loop_window_sec must be a non-negative integer (0 disables)", path, lineNo)
			}
			cfg.LoopWindowSec = v
		case "loop_mode":
			mode := strings.ToLower(strings.TrimSpace(raw))
			if mode != "smart" && mode != "content-free" && mode != "exact" {
				return cfg, fmt.Errorf("%s:%d: loop_mode must be smart, content-free, or exact", path, lineNo)
			}
			cfg.LoopMode = mode
		case "daily_budget", "daily_budget_usd":
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				return cfg, fmt.Errorf("%s:%d: daily_budget must be a non-negative number (0 disables)", path, lineNo)
			}
			cfg.DailyBudgetUSD = v
		case "custom_upstreams":
			if raw != "" {
				return cfg, fmt.Errorf("%s:%d: custom_upstreams must be an indented mapping block", path, lineNo)
			}
			mapBlock = "custom_upstreams"
		case "upstreams":
			if raw != "" {
				return cfg, fmt.Errorf("%s:%d: upstreams must be an indented mapping block", path, lineNo)
			}
			mapBlock = "upstreams"
		case "model_pricing":
			if raw != "" {
				return cfg, fmt.Errorf("%s:%d: model_pricing must be an indented mapping block", path, lineNo)
			}
			inModelPricing = true
			pricingModel = ""
			pricingModelIndent = 0
			pricingRates = ModelPricing{}
			pricingRatesSeen = 0
			pricingSeenRates = make(map[string]bool)
		case "auto_update_pricing":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: auto_update_pricing must be true or false", path, lineNo)
			}
			cfg.AutoUpdatePricing = value
		case "offline":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: offline must be true or false", path, lineNo)
			}
			cfg.Offline = value
		case "receipt":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: receipt must be true or false", path, lineNo)
			}
			cfg.Receipt = value
		case "guardrails":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: guardrails must be true or false", path, lineNo)
			}
			cfg.Guardrails = value
		case "webhook_url":
			if raw == "" {
				cfg.WebhookURL = ""
				continue
			}
			if err := validateWebhookURL(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: webhook_url: %w", path, lineNo, err)
			}
			cfg.WebhookURL = raw
		case "on_limit":
			mode := strings.ToLower(strings.TrimSpace(raw))
			if mode != OnLimitBlock && mode != OnLimitAsk {
				return cfg, fmt.Errorf("%s:%d: on_limit must be block or ask", path, lineNo)
			}
			cfg.OnLimit = mode
		case "night_mode":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: night_mode must be true or false", path, lineNo)
			}
			cfg.NightMode = value
		case "virtual_keys":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: virtual_keys must be true or false", path, lineNo)
			}
			cfg.VirtualKeys = value
		case "fail_open":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: fail_open must be true or false", path, lineNo)
			}
			cfg.FailOpen = value
		case "deny_shell", "deny_paths", "denied_paths":
			if rawText == "" {
				listName = strings.ToLower(key)
				if listName == "denied_paths" {
					listName = "deny_paths"
				}
				continue
			}
			if err := validateDenyEntry(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			if strings.EqualFold(key, "deny_shell") {
				cfg.DenyShell = append(cfg.DenyShell, raw)
			} else {
				cfg.DenyPaths = append(cfg.DenyPaths, raw)
			}
		case "allowed_domains", "env_allowlist", "custom_secrets":
			if rawText == "" {
				listName = strings.ToLower(key)
				continue
			}
			switch strings.ToLower(key) {
			case "allowed_domains":
				normalized, err := normalizeDomainEntry(raw)
				if err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
				cfg.AllowedDomains = append(cfg.AllowedDomains, normalized)
			case "env_allowlist":
				var err error
				cfg, err = applyEnvAllowlistEntry(cfg, raw)
				if err != nil {
					return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
				}
			case "custom_secrets":
				if err := validateSecretPattern(raw); err != nil {
					return cfg, fmt.Errorf("%s:%d: %s", path, lineNo, err.Error())
				}
				cfg.CustomSecrets = append(cfg.CustomSecrets, raw)
			}
		case "sandbox":
			sandboxMode := strings.ToLower(strings.TrimSpace(raw))
			switch sandboxMode {
			case "auto", "off", "warn", "enforce", "audit", "dry-run":
			default:
				return cfg, fmt.Errorf("%s:%d: sandbox must be auto, off, warn, or enforce", path, lineNo)
			}
			cfg.Sandbox = sandboxMode
		case "no_net":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: no_net must be true or false", path, lineNo)
			}
			cfg.NoNet = value
		case "scrub_env":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: scrub_env must be true or false", path, lineNo)
			}
			cfg.ScrubEnv = value
		case "audit", "dry_run":
			value, err := strconv.ParseBool(strings.ToLower(raw))
			if err != nil {
				return cfg, fmt.Errorf("%s:%d: audit must be true or false", path, lineNo)
			}
			cfg.Audit = value
		case "allowlist":
			if rawText == "" {
				// A bare "allowlist:" opens a block list of "- entry" lines.
				listName = "allowlist"
				continue
			}
			if err := validateAllowlistEntry(raw); err != nil {
				return cfg, fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			cfg.Allowlist = append(cfg.Allowlist, raw)
		default:
			// Unknown keys are ignored on purpose so newer config files remain
			// usable with older kfuse builds.
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	if err := closePricingBlock(); err != nil {
		return cfg, fmt.Errorf("%s: %w", path, err)
	}
	if _, in := seenFallbackRates["input_per_1m"]; in {
		if _, out := seenFallbackRates["output_per_1m"]; !out {
			return cfg, fmt.Errorf("%s: fallback_input_per_1m and fallback_output_per_1m must be set together", path)
		}
	}
	if _, out := seenFallbackRates["output_per_1m"]; out {
		if _, in := seenFallbackRates["input_per_1m"]; !in {
			return cfg, fmt.Errorf("%s: fallback_input_per_1m and fallback_output_per_1m must be set together", path)
		}
	}
	return cfg, nil
}

// ReservedRouteNames are the local prefixes owned by built-in routes. A custom
// upstream alias may not shadow one of them.
var ReservedRouteNames = []string{
	"anthropic", "openai", "gemini", "openrouter", "grok", "deepseek", "custom", "upstream",
}

// IsReservedRouteName reports whether name belongs to a built-in route prefix.
func IsReservedRouteName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, reserved := range ReservedRouteNames {
		if name == reserved {
			return true
		}
	}
	return false
}

func isPricingRate(key string) bool {
	switch key {
	case "input", "output", "cache_read", "cache_write":
		return true
	default:
		return false
	}
}

var customRouteNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func validateCustomUpstream(name, target string) error {
	if !customRouteNamePattern.MatchString(name) {
		return fmt.Errorf("custom route name must be 1-64 letters, digits, '-' or '_'")
	}
	if err := validateUpstream(target); err != nil {
		return fmt.Errorf("custom route %q: %w", name, err)
	}
	return nil
}

// validateUpstreamAlias validates a top-level upstreams: entry. The alias
// becomes a local route prefix, so it may not shadow a built-in route.
func validateUpstreamAlias(name, target string) error {
	if !customRouteNamePattern.MatchString(name) {
		return fmt.Errorf("upstream alias must be 1-64 letters, digits, '-' or '_'")
	}
	if IsReservedRouteName(name) {
		return fmt.Errorf("upstream alias %q is reserved for a built-in route", name)
	}
	if err := validateUpstream(target); err != nil {
		return fmt.Errorf("upstream alias %q: %w", name, err)
	}
	return nil
}

// validateWebhookURL allows a path because Slack and Discord webhook URLs
// embed their secret in the path. Fragments are rejected; the URL is sent as
// configured and is never logged.
func validateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("must be an absolute http(s) URL")
	}
	if u.User != nil {
		return fmt.Errorf("must not contain user info")
	}
	if u.Fragment != "" {
		return fmt.Errorf("must not contain a fragment")
	}
	return nil
}

func validateUpstream(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("must be an absolute http(s) URL")
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("must be an origin URL without a path, query, fragment, or user info")
	}
	return nil
}

// normalizeMode maps operator-friendly aliases onto the scanner modes.
func normalizeMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "enforce":
		return "block", nil
	case "audit", "dry-run":
		return "shadow", nil
	case "redact", "block", "shadow":
		return mode, nil
	default:
		return "", fmt.Errorf("mode must be redact, block, shadow, enforce, or audit")
	}
}

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// normalizeDomainEntry accepts "host", "host:port", or a full URL and returns a
// lowercase host or wildcard entry.
func normalizeDomainEntry(raw string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(raw))
	value = strings.TrimPrefix(strings.TrimPrefix(value, "https://"), "http://")
	value = strings.TrimSuffix(value, "/")
	if value == "" {
		return "", fmt.Errorf("allowed_domains entry must not be empty")
	}
	if len(value) > 253 {
		return "", fmt.Errorf("allowed_domains entry is too long")
	}
	if strings.IndexFunc(value, func(r rune) bool {
		return r == ' ' || r == '\t' || r < 0x20 || r == 0x7f || r == '/' || r == '@'
	}) >= 0 {
		return "", fmt.Errorf("allowed_domains entry must be a bare host or wildcard")
	}
	return value, nil
}

func validateDomainEntry(raw string) error {
	_, err := normalizeDomainEntry(raw)
	return err
}

func validateEnvName(raw string) error {
	if !envNamePattern.MatchString(strings.TrimSpace(raw)) {
		return fmt.Errorf("env_allowlist entries must be variable names")
	}
	return nil
}

// applyEnvAllowlistEntry adds NAME to the allowlist, or removes it when
// written as "!NAME" so a user can explicitly scrub a default provider key.
func applyEnvAllowlistEntry(cfg Config, raw string) (Config, error) {
	entry := strings.TrimSpace(raw)
	if strings.HasPrefix(entry, "!") {
		name := strings.TrimSpace(strings.TrimPrefix(entry, "!"))
		if err := validateEnvName(name); err != nil {
			return cfg, fmt.Errorf("invalid env_allowlist removal %q: %w", raw, err)
		}
		cfg.EnvAllowlist = slices.DeleteFunc(cfg.EnvAllowlist, func(existing string) bool {
			return strings.EqualFold(strings.TrimSpace(existing), name)
		})
		return cfg, nil
	}
	if err := validateEnvName(entry); err != nil {
		return cfg, err
	}
	cfg.EnvAllowlist = append(cfg.EnvAllowlist, entry)
	return cfg, nil
}

// validateSecretPattern checks a custom_secrets expression without echoing it:
// configuration errors are printed to stderr.
func validateSecretPattern(raw string) error {
	pattern := strings.TrimSpace(raw)
	if pattern == "" {
		return fmt.Errorf("custom_secrets entry must not be empty")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("custom_secrets entry is not a valid regular expression")
	}
	return nil
}

// validateDenyEntry keeps policy entries small and control-character free so
// they cannot inject terminal content through configuration errors.
func validateDenyEntry(entry string) error {
	if strings.TrimSpace(entry) == "" {
		return fmt.Errorf("guardrail entry must not be empty")
	}
	if strings.IndexFunc(entry, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return fmt.Errorf("guardrail entry contains control characters")
	}
	if len(entry) > 512 {
		return fmt.Errorf("guardrail entry is too long")
	}
	return nil
}

// validateAllowlistEntry rejects entries that would suppress every candidate or
// cannot be compiled. Entries are substrings by default, or regular expressions
// when prefixed with "re:".
func validateAllowlistEntry(entry string) error {
	if entry == "" {
		return fmt.Errorf("allowlist entry must not be empty")
	}
	const regexPrefix = "re:"
	if strings.HasPrefix(entry, regexPrefix) {
		pattern := strings.TrimPrefix(entry, regexPrefix)
		if pattern == "" {
			return fmt.Errorf("allowlist regex must not be empty")
		}
		if _, err := regexp.Compile(pattern); err != nil {
			// Do not echo the pattern: config errors are written to stderr.
			return fmt.Errorf("allowlist entry is not a valid regular expression")
		}
	}
	return nil
}

func stripComment(s string) string {
	inDouble, inSingle := false, false
	for i, r := range s {
		switch r {
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '#':
			if !inDouble && !inSingle && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}

func unquote(s string) (string, error) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		v, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("invalid quoted value: %w", err)
		}
		return v, nil
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	return s, nil
}
