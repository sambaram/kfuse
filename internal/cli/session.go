package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sambaram/kfuse/internal/alert"
	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/extensions"
	"github.com/sambaram/kfuse/internal/guard"
	"github.com/sambaram/kfuse/internal/policy"
	"github.com/sambaram/kfuse/internal/pricing"
	"github.com/sambaram/kfuse/internal/proxy"
	"github.com/sambaram/kfuse/internal/receipt"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/state"
	"github.com/sambaram/kfuse/internal/stats"
	"github.com/sambaram/kfuse/internal/vault"
	"github.com/sambaram/kfuse/pkg/redactor"
)

// sessionConfig is the shared configuration for a proxied kfuse session.
type sessionConfig struct {
	BudgetUSD          float64
	DailyBudgetUSD     float64
	Mode               scanner.Mode
	Stderr             io.Writer
	AnthropicUpstream  string
	OpenAIUpstream     string
	GeminiUpstream     string
	OpenRouterUpstream string
	GrokUpstream       string
	DeepSeekUpstream   string
	CustomUpstreams    map[string]string
	// Upstreams maps OpenAI-compatible aliases to origins served at /<alias>.
	Upstreams          map[string]string
	Allowlist          []string
	WarnAt             float64
	MaxHourlyRate      float64
	BurnRateMultiplier float64
	BurnRateWindowSec  int
	IncidentBufferSize int
	IncidentDir        string
	CustomSecrets      []string
	RedactHarvestDir   string
	DowngradeAt        float64
	FallbackModel      string
	// FallbackInputPer1M and FallbackOutputPer1M override the conservative
	// USD/MTok rate used for models missing from every pricing source.
	FallbackInputPer1M  float64
	FallbackOutputPer1M float64
	RulesDir            string
	// ModelPricing overrides or adds per-1M-token USD rates by model ID.
	ModelPricing map[string]budget.ModelPrice
	// PricingCachePath defaults to ~/.kfuse/pricing.json. PricingURL and
	// PricingClient are test/development overrides for the published catalog.
	PricingCachePath  string
	PricingURL        string
	PricingClient     *http.Client
	AutoUpdatePricing bool
	// Offline disables the background catalog refresh. The embedded and local
	// catalog are still loaded, so pricing remains fully functional.
	Offline bool
	// Loop detection is disabled when LoopThreshold or LoopWindowSec is zero.
	LoopThreshold int
	LoopWindowSec int
	LoopMode      string
	// Extension is an optional commercial hook. It may provide quota
	// allowances and receive sanitized events, but core enforcement stays local.
	Extension extensions.Hook
	AgentType string
	// Cloud is an optional kfuse-cloud client. It applies organization policy
	// as a floor and uploads sanitized metadata events off the request path.
	Cloud *cloud.Client
	// CloudPolicyTimeout and CloudRefreshInterval override the production
	// timings, which keeps tests fast and deterministic.
	CloudPolicyTimeout   time.Duration
	CloudRefreshInterval time.Duration
	// CloudPolicyCachePath overrides where the last known-good organization
	// policy is cached for offline resilience. Empty means
	// ~/.kfuse/cloud-policy.json.
	CloudPolicyCachePath string
	LogPath              string
	StatePath            string
	AuditPath            string
	Guardrails           bool
	DenyShell            []string
	DenyPaths            []string
	// WebhookURL receives sanitized rule alerts. Empty disables them.
	WebhookURL string
	// OnLimit is "block" or "ask". Ask is honored only for an interactive stdin.
	OnLimit string
	// Stdin is the operator terminal used by on_limit: ask.
	Stdin io.Reader
	// VirtualKeys requires kfuse_vk_ authentication. Default install leaves
	// this false; --preset strict-prod turns it on.
	VirtualKeys bool
	FailOpen    bool
	FailOpenSet bool
	DenyAll     bool
	Lease       policy.Lease
}

// session wires the tracker, scanner, proxy, live-alert log, persistent state,
// and audit log. Both `kfuse run` and `kfuse serve` build on it so live alerts
// never touch the child's terminal.
type session struct {
	ui        *lockedWriter
	tracker   *budget.Tracker
	scanner   *scanner.Scanner
	loop      *guard.Detector
	handler   *proxy.Server
	alerts    *alertLog
	live      io.Writer
	logPath   string
	logErr    string
	extension extensions.Hook
	// cloud uploads sanitized metadata when the user ran `kfuse login`.
	cloud       *cloud.Reporter
	cloudClient *cloud.Client
	cloudStop   chan struct{}
	// localMode and localDailyBudgetUSD are the locally configured settings a
	// cloud policy may only tighten.
	localMode           scanner.Mode
	localDailyBudgetUSD float64

	state     *state.Store
	ledger    *state.Ledger
	statePath string
	stateErr  string

	audit     *audit.Logger
	auditPath string
	auditErr  string
	queue     *audit.Queue
	vault     *vault.Store
	agentType string
	shipStop  chan struct{}
	teamStop  chan struct{}

	webhookURL string
	project    string
	hostname   string
	statsPath  string

	closeOnce     sync.Once
	warnStateOnce sync.Once
	warnAuditOnce sync.Once

	incidents        *incidentRing
	incidentRedactor *redactor.Redactor
	incidentDir      string
	incidentPath     atomic.Value
}

func newSession(cfg sessionConfig) (*session, error) {
	ui := &lockedWriter{w: cfg.Stderr}
	alerts, logPath, logErr := openAlertLog(cfg.LogPath)
	live := io.Writer(io.Discard)
	if alerts != nil {
		live = &lockedWriter{w: alerts}
	}
	logErrText := ""
	if logErr != nil {
		logErrText = logErr.Error()
	}

	// Team policy sync runs once at startup with a strict 1.5s timeout and
	// tightens local settings only; offline sessions keep the cached copy.
	cfg = applyTeamPolicy(cfg, live)
	if cfg.FailOpenSet && !cfg.FailOpen {
		cfg.Lease.FailOpen = false
		cfg.Lease.FailOpenSet = true
		if policy.Evaluate(cfg.Lease, loadPolicyPublicKey(), time.Now().UTC()) == policy.DenyAll {
			cfg.DenyAll = true
		}
	}

	project, hostname := alert.LocalContext()
	sess := &session{
		ui:                  ui,
		alerts:              alerts,
		live:                live,
		logPath:             logPath,
		logErr:              logErrText,
		extension:           cfg.Extension,
		localMode:           cfg.Mode,
		localDailyBudgetUSD: cfg.DailyBudgetUSD,
		webhookURL:          cfg.WebhookURL,
		project:             project,
		hostname:            hostname,
		agentType:           cfg.AgentType,
	}

	auditLog, err := audit.Open(cfg.AuditPath)
	if err != nil {
		sess.auditErr = err.Error()
		fmt.Fprintf(live, "[KFUSE] warning: audit log disabled: %v\n", err)
	} else {
		sess.audit = auditLog
		sess.auditPath = auditLog.Path()
	}
	if queue, qerr := audit.OpenQueue(""); qerr != nil {
		fmt.Fprintf(live, "[KFUSE] warning: audit queue disabled: %v\n", qerr)
	} else {
		sess.queue = queue
		_ = queue.Append(audit.Record{EventType: audit.EventSESSIONStart, Agent: cfg.AgentType})
	}
	sess.vault = vault.LoadFromEnv()
	for _, warning := range sess.vault.LockWarnings() {
		fmt.Fprintf(live, "[KFUSE] warning: %s\n", warning)
	}
	if cfg.VirtualKeys {
		sess.vault.RequireVirtual(true)
		if token, issueErr := sess.vault.IssueVirtual(); issueErr == nil {
			if dir, dirErr := state.DefaultDir(); dirErr == nil {
				_ = os.WriteFile(filepath.Join(dir, "virtual.key"), []byte(token+"\n"), 0o600)
			}
		}
	}

	stateStore, err := state.New(state.Options{Path: cfg.StatePath, LimitUSD: cfg.BudgetUSD})
	if err != nil {
		sess.stateErr = err.Error()
		if cfg.DailyBudgetUSD > 0 {
			sess.closeLocalLogs()
			return nil, fmt.Errorf("daily budget requires persistent state: %w", err)
		}
		fmt.Fprintf(live, "[KFUSE] warning: state persistence disabled: %v\n", err)
	} else if err := stateStore.BeginSession(); err != nil {
		sess.stateErr = err.Error()
		if cfg.DailyBudgetUSD > 0 {
			sess.closeLocalLogs()
			return nil, fmt.Errorf("start daily state: %w", err)
		}
		fmt.Fprintf(live, "[KFUSE] warning: state persistence disabled: %v\n", err)
	} else {
		sess.state = stateStore
		sess.statePath = stateStore.Path()
		if statsPath, statsErr := stats.PathNear(stateStore.Path()); statsErr == nil {
			sess.statsPath = statsPath
		}
	}

	var meter budget.DailyMeter
	if sess.state != nil {
		ledger, ledgerErr := state.NewLedger(sess.state, state.LedgerOptions{Warn: sess.warnState})
		if ledgerErr != nil {
			sess.stateErr = ledgerErr.Error()
			if cfg.DailyBudgetUSD > 0 {
				sess.closeLocalLogs()
				return nil, fmt.Errorf("start in-memory accounting: %w", ledgerErr)
			}
			fmt.Fprintf(live, "[KFUSE] warning: in-memory accounting disabled: %v\n", ledgerErr)
			meter = &warnedDailyMeter{meter: sess.state, warn: sess.warnState}
		} else {
			sess.ledger = ledger
			ledger.Start()
			meter = ledger
		}
	}
	tracker, err := budget.NewTrackerWithDaily(cfg.BudgetUSD, meter, cfg.DailyBudgetUSD)
	if err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.tracker = tracker
	tracker.SetSessionWarnAt(cfg.WarnAt)
	if err := tracker.SetBurnFuse(cfg.MaxHourlyRate, cfg.BurnRateMultiplier, cfg.BurnRateWindowSec); err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	// Unknown-model pricing notices are one-time and go to the terminal. Live
	// proxy alerts stay on the session log so a full-screen agent keeps stderr.
	tracker.SetWarn(sess.ui)
	sess.incidentDir = cfg.IncidentDir
	sess.incidents = newIncidentRing(cfg.IncidentBufferSize)
	if cfg.IncidentBufferSize > 0 {
		harvestDir := cfg.RedactHarvestDir
		if harvestDir == "" {
			harvestDir, _ = os.Getwd()
		}
		secrets := redactor.Harvest(harvestDir, nil)
		sess.incidentRedactor = redactor.New(redactor.Options{Secrets: secrets, Patterns: cfg.CustomSecrets})
	}
	if sess.ledger != nil {
		// Let a running session observe `kfuse topup` without a restart while
		// keeping the hot path entirely in memory.
		tracker.SetTopUpMeter(sess.ledger)
	} else if sess.state != nil {
		tracker.SetTopUpMeter(sess.state)
	}
	tracker.SetShadow(cfg.Mode == scanner.ModeShadow)
	if cfg.OnLimit == config.OnLimitAsk && IsInteractive(cfg.Stdin) {
		promptIn := cfg.Stdin
		tracker.SetSessionExtension(func(spentUSD, limitUSD float64) float64 {
			return PromptSessionTopUp(promptIn, ui, spentUSD, limitUSD)
		})
	}
	if err := tracker.SetPricingOverrides(cfg.ModelPricing); err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	// An explicit fallback rate replaces the built-in conservative floor for
	// models that no pricing source knows, which is what self-hosted
	// OpenAI-compatible models usually need.
	if err := tracker.SetFallbackPricing(budget.ModelPrice{
		Input:  cfg.FallbackInputPer1M,
		Output: cfg.FallbackOutputPer1M,
	}); err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.configurePricing(cfg)
	sess.loop = guard.New(guard.Config{
		Threshold: cfg.LoopThreshold,
		Window:    time.Duration(cfg.LoopWindowSec) * time.Second,
		Mode:      guard.Mode(cfg.LoopMode),
	})

	if alerts != nil {
		fmt.Fprintf(live, "[KFUSE] session started %s | budget $%.2f | mode %s\n",
			time.Now().Format(time.RFC3339), cfg.BudgetUSD, cfg.Mode)
		if cfg.DailyBudgetUSD > 0 {
			fmt.Fprintf(live, "[KFUSE] daily budget $%.2f\n", cfg.DailyBudgetUSD)
		}
	}

	secretScanner, err := scanner.NewWithOptions(scanner.Options{
		Mode:      cfg.Mode,
		Warn:      live,
		Allowlist: cfg.Allowlist,
	})
	if err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.scanner = secretScanner
	if _, err := secretScanner.LoadCustomRulesFromDir(cfg.RulesDir); err != nil {
		fmt.Fprintf(live, "[KFUSE] warning: custom secret rules disabled: %v\n", err)
	}

	extensionHook := cfg.Extension
	if extensionHook == nil {
		extensionHook, err = extensions.New(extensions.Config{
			AgentType:     cfg.AgentType,
			Mode:          string(cfg.Mode),
			SessionBudget: cfg.BudgetUSD,
			DailyBudget:   cfg.DailyBudgetUSD,
			AlertLog:      live,
			Spend:         tracker.SpentUSD,
			ApplyPolicy:   sess.applyExtensionPolicy,
		})
		if err != nil {
			fmt.Fprintf(live, "[KFUSE] warning: enterprise extension disabled: %v\n", err)
			extensionHook = nil
		}
	}
	sess.extension = extensionHook
	if extensionHook != nil {
		meters := make([]budget.TopUpMeter, 0, 2)
		if sess.ledger != nil {
			meters = append(meters, sess.ledger)
		} else if sess.state != nil {
			meters = append(meters, sess.state)
		}
		meters = append(meters, &extensionTopUpMeter{
			hook: extensionHook,
			warn: sess.warnState,
		})
		tracker.SetTopUpMeter(combinedTopUpMeter{meters: meters})
	}

	handler, err := proxy.New(proxy.Config{
		AnthropicTarget:  cfg.AnthropicUpstream,
		OpenAITarget:     cfg.OpenAIUpstream,
		GeminiTarget:     cfg.GeminiUpstream,
		OpenRouterTarget: cfg.OpenRouterUpstream,
		GrokTarget:       cfg.GrokUpstream,
		DeepSeekTarget:   cfg.DeepSeekUpstream,
		CustomUpstreams:  cfg.CustomUpstreams,
		Upstreams:        cfg.Upstreams,
		Tracker:          tracker,
		Scanner:          secretScanner,
		Loop:             sess.loop,
		DowngradeAt:      cfg.DowngradeAt,
		FallbackModel:    cfg.FallbackModel,
		Recorder:         sess,
		Stderr:           live,
		Policy: guard.Policy{
			Enabled:         cfg.Guardrails,
			DenyShell:       cfg.DenyShell,
			DenyPaths:       cfg.DenyPaths,
			AllowedTools:    cfg.Lease.AllowedTools,
			BlockedCommands: cfg.Lease.BlockedCommands,
		},
		Vault:          sess.vault,
		DenyAll:        cfg.DenyAll,
		StreamRedactor: secretScanner.StreamRedactor(),
		Lease:          cfg.Lease,
	})
	if err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.handler = handler

	// The optional control plane runs entirely off the proxy request path: one
	// bounded policy read at startup, a periodic refresh, and an async event
	// uploader. Any failure leaves local enforcement untouched.
	sess.startCloud(cfg)
	sess.startAuditShipper()
	sess.startTeamPolicyRefresh()

	return sess, nil
}

// combinedTopUpMeter layers local `kfuse topup` allowances with the active
// quota lease without disk I/O on the request path.
type combinedTopUpMeter struct {
	meters []budget.TopUpMeter
}

type extensionTopUpMeter struct {
	hook extensions.Hook
	warn func(error)
	once sync.Once
}

func (m *extensionTopUpMeter) TopUps() (float64, float64, error) {
	if m.hook == nil {
		return 0, 0, nil
	}
	sessionUSD, dailyUSD, err := m.hook.TopUps()
	if err != nil {
		m.once.Do(func() {
			if m.warn != nil {
				m.warn(fmt.Errorf("enterprise extension top-ups unavailable: %w", err))
			}
		})
		return 0, 0, nil
	}
	return sessionUSD, dailyUSD, nil
}

func (m combinedTopUpMeter) TopUps() (sessionUSD, dailyUSD float64, err error) {
	for _, meter := range m.meters {
		if meter == nil {
			continue
		}
		session, daily, meterErr := meter.TopUps()
		sessionUSD += session
		dailyUSD += daily
		if meterErr != nil && err == nil {
			err = meterErr
		}
	}
	return sessionUSD, dailyUSD, err
}

func (m combinedTopUpMeter) RefreshTopUps() error {
	for _, meter := range m.meters {
		if refresher, ok := meter.(budget.TopUpRefresher); ok {
			if err := refresher.RefreshTopUps(); err != nil {
				return err
			}
		}
	}
	return nil
}

// configurePricing loads the embedded catalog and then the validated local
// catalog synchronously at startup. When enabled, a missing, stale, or corrupt
// cache starts a detached daily refresh. The network call never runs on the
// proxy request path and carries no user data.
func (s *session) configurePricing(cfg sessionConfig) {
	// The embedded pricing.json guarantees full model coverage on a fresh
	// install with no disk or network wait.
	if index, err := pricing.EmbeddedIndex(); err == nil {
		if err := s.applyPricingCatalog(index.Catalog()); err != nil {
			fmt.Fprintf(s.live, "[KFUSE] warning: embedded pricing ignored: %v\n", err)
		} else {
			s.tracker.SetPricingIndex(index)
		}
	} else {
		fmt.Fprintf(s.live, "[KFUSE] warning: embedded pricing unavailable: %v\n", err)
	}

	cachePath := cfg.PricingCachePath
	if cachePath == "" {
		path, err := pricing.DefaultCachePath()
		if err != nil {
			fmt.Fprintf(s.live, "[KFUSE] warning: pricing cache disabled: %v\n", err)
			return
		}
		cachePath = path
	}
	if catalog, err := pricing.Load(cachePath); err == nil {
		if err := s.applyPricingCatalog(catalog); err != nil {
			fmt.Fprintf(s.live, "[KFUSE] warning: pricing cache ignored: %v\n", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(s.live, "[KFUSE] warning: pricing cache ignored: %v\n", err)
	}
	// A daily background refresh is a read-only GET to the public repository
	// catalog. It sends no prompts, paths, identity, or telemetry. Offline mode
	// and auto_update_pricing=false both disable it entirely.
	if cfg.Offline || !cfg.AutoUpdatePricing {
		return
	}
	pricing.RefreshIfStaleAsync(pricing.Options{
		Path:   cachePath,
		URL:    cfg.PricingURL,
		Client: cfg.PricingClient,
	}, func(result pricing.Result, err error) {
		if err != nil {
			fmt.Fprintf(s.live, "[KFUSE] warning: pricing update failed: %v\n", err)
			return
		}
		if !result.Updated {
			return
		}
		if err := s.applyPricingCatalog(result.Catalog); err != nil {
			fmt.Fprintf(s.live, "[KFUSE] warning: downloaded pricing ignored: %v\n", err)
			return
		}
		fmt.Fprintf(s.live, "[KFUSE] pricing cache updated: %d models\n", result.Models)
	})
}

// applyPricingCatalog converts the serialized provider names into the budget
// package's types. Catalog blocks that map onto the same budget provider (for
// example "deepseek" onto the OpenAI-compatible family) merge instead of
// overwriting each other, and the first entry for a model ID wins so a rebuild
// never flips a rate based on map order. Config model_pricing remains a
// separate, higher-precedence override map in the tracker.
func (s *session) applyPricingCatalog(catalog pricing.Catalog) error {
	prices := make(map[budget.Provider]map[string]budget.ModelPrice, len(catalog.Providers))
	names := make([]string, 0, len(catalog.Providers))
	for rawProvider := range catalog.Providers {
		names = append(names, rawProvider)
	}
	sort.Strings(names)
	for _, rawProvider := range names {
		provider, ok := budgetProvider(rawProvider)
		if !ok {
			continue
		}
		converted := prices[provider]
		if converted == nil {
			converted = make(map[string]budget.ModelPrice, len(catalog.Providers[rawProvider]))
		}
		for model, rate := range catalog.Providers[rawProvider] {
			if _, exists := converted[model]; exists {
				continue
			}
			converted[model] = budget.ModelPrice{
				Input:      rate.Input,
				Output:     rate.Output,
				CacheRead:  rate.CacheRead,
				CacheWrite: rate.CacheWrite,
			}
		}
		prices[provider] = converted
	}
	fallbacks := make(map[budget.Provider]budget.ModelPrice, len(catalog.Fallbacks))
	for rawProvider, rate := range catalog.Fallbacks {
		provider, ok := budgetProvider(rawProvider)
		if !ok {
			continue
		}
		fallbacks[provider] = budget.ModelPrice{
			Input:      rate.Input,
			Output:     rate.Output,
			CacheRead:  rate.CacheRead,
			CacheWrite: rate.CacheWrite,
		}
	}
	return s.tracker.SetPricingCache(prices, fallbacks)
}

func budgetProvider(raw string) (budget.Provider, bool) {
	provider := pricing.NormalizeProvider(raw)
	if provider == "" {
		return "", false
	}
	switch provider {
	case "anthropic":
		return budget.ProviderAnthropic, true
	case "openai":
		return budget.ProviderOpenAI, true
	case "deepseek":
		// DeepSeek's published card is billed through the OpenAI-compatible
		// route family, so its catalog entries join that price table. The
		// dedicated /deepseek route prices from the embedded direct-API card
		// (budget.ProviderDeepSeek) so OpenRouter's resale rates never bill a
		// direct DeepSeek call.
		return budget.ProviderOpenAI, true
	case "gemini":
		return budget.ProviderGemini, true
	case "grok":
		return budget.ProviderGrok, true
	case "qwen":
		return budget.ProviderQwen, true
	case "minimax":
		return budget.ProviderMiniMax, true
	default:
		// Every remaining OpenRouter vendor is kept under its own key. The
		// tracker searches all provider blocks for multi-vendor routes, so a
		// local vLLM, Ollama, or provider alias still finds the rate.
		return budget.Provider(provider), true
	}
}

// closeLocalLogs releases resources after a construction failure. It is safe
// to call before the handler exists.
// applyExtensionPolicy applies an organization policy supplied by an optional
// enterprise extension to the local scanner and daily cap. The local process
// remains authoritative; extension failures are fail-open.
func (s *session) applyExtensionPolicy(policy extensions.Policy) error {
	override := scanner.PolicyOverride{Allowlist: policy.Allowlist}
	if policy.Mode != "" {
		mode, err := scanner.ParseMode(policy.Mode)
		if err != nil {
			return err
		}
		override.Mode = mode
	}
	override.Rules = make([]scanner.RuleSpec, 0, len(policy.CustomPatterns))
	for _, pattern := range policy.CustomPatterns {
		override.Rules = append(override.Rules, scanner.RuleSpec{
			Type:    "ORG_SECRET_PATTERN",
			Pattern: pattern,
		})
	}
	if err := s.scanner.SetPolicyOverride(override); err != nil {
		return err
	}
	if policy.DailyBudgetUSD != nil {
		if err := s.tracker.SetDailyLimit(*policy.DailyBudgetUSD); err != nil {
			return err
		}
	}
	return nil
}

func (s *session) closeLocalLogs() {
	if s.ledger != nil {
		_ = s.ledger.Close()
		s.ledger = nil
	}
	if s.extension != nil {
		_ = s.extension.Close()
		s.extension = nil
	}
	if s.state != nil {
		_ = s.state.EndSession()
		s.state = nil
	}
	if s.audit != nil {
		_ = s.audit.Close()
		s.audit = nil
	}
	if s.alerts != nil {
		_ = s.alerts.Close()
		s.alerts = nil
	}
}

// announceLog prints persistence destinations to the terminal. It is safe to
// call before a child process or daemon banner owns the screen.
func (s *session) announceLog() {
	if s.alerts == nil {
		if s.logErr != "" {
			fmt.Fprintf(s.ui, "[KFUSE] warning: live alerts disabled: %s\n", s.logErr)
		}
	} else {
		fmt.Fprintf(s.ui, "[KFUSE] live alerts -> %s\n", s.logPath)
	}
	if s.state != nil {
		fmt.Fprintf(s.ui, "[KFUSE] daily state -> %s\n", s.statePath)
	} else if s.stateErr != "" {
		fmt.Fprintf(s.ui, "[KFUSE] warning: daily state disabled: %s\n", s.stateErr)
	}
	if s.audit != nil {
		fmt.Fprintf(s.ui, "[KFUSE] audit log   -> %s\n", s.auditPath)
	} else if s.auditErr != "" {
		fmt.Fprintf(s.ui, "[KFUSE] warning: audit log disabled: %s\n", s.auditErr)
	}
}

// RecordSecrets persists sanitized counts and appends audit events. It never
// receives or writes a candidate value.
func (s *session) RecordSecrets(provider string, findings []scanner.Finding, blocked bool) {
	if len(findings) == 0 {
		return
	}
	converted := make([]state.SecretFinding, 0, len(findings))
	for _, finding := range findings {
		converted = append(converted, state.SecretFinding{Type: finding.Type, Count: finding.Count})
	}
	if s.ledger != nil {
		s.ledger.RecordSecrets(converted, blocked)
	} else if s.state != nil {
		if err := s.state.RecordSecrets(converted, blocked); err != nil {
			s.warnState(err)
		}
	}
	eventType := audit.EventSecretRedacted
	action := "redacted"
	if blocked {
		eventType = audit.EventSecretBlocked
		action = "blocked"
	}
	if !blocked {
		redacted := 0
		for _, finding := range findings {
			redacted += finding.Count
		}
		s.addStats(stats.Delta{SecretsRedacted: redacted})
	}
	for _, finding := range findings {
		// Metadata-only team alert: event type and finding label, no value.
		cloud.SendAlertAsync(eventType, finding.Type, 0)
		// One event per occurrence so audit summaries count secrets, not
		// requests.
		for occurrence := 0; occurrence < finding.Count; occurrence++ {
			s.logAudit(audit.Event{
				EventType:   eventType,
				Provider:    provider,
				SecretType:  finding.Type,
				ActionTaken: action,
			})
		}
	}
}

// RecordShadowSecrets persists hypothetical secret blocks without mutating or
// rejecting the request.
func (s *session) RecordShadowSecrets(provider string, findings []scanner.Finding) {
	if len(findings) == 0 {
		return
	}
	converted := make([]state.SecretFinding, 0, len(findings))
	for _, finding := range findings {
		converted = append(converted, state.SecretFinding{Type: finding.Type, Count: finding.Count})
	}
	if s.ledger != nil {
		s.ledger.RecordShadowSecrets(converted)
	} else if s.state != nil {
		if err := s.state.RecordShadowSecrets(converted); err != nil {
			s.warnState(err)
		}
	}
	for _, finding := range findings {
		for occurrence := 0; occurrence < finding.Count; occurrence++ {
			s.logAudit(audit.Event{
				EventType:   audit.EventShadowBlock,
				Provider:    provider,
				SecretType:  finding.Type,
				ActionTaken: "would_block",
			})
		}
	}
}

// RecordShadowTrip persists a hypothetical budget or loop trip.
func (s *session) RecordShadowTrip(provider, model, reason string, snapshot budget.Snapshot) {
	if s.ledger != nil {
		s.ledger.RecordShadowTrip()
	} else if s.state != nil {
		if err := s.state.RecordShadowTrip(); err != nil {
			s.warnState(err)
		}
	}
	s.logAudit(audit.Event{
		EventType:        audit.EventShadowTrip,
		Provider:         provider,
		Model:            model,
		EstimatedCostUSD: snapshot.SpentUSD,
		RemainingUSD:     budget.RemainingUSD(snapshot.LimitUSD, snapshot.SpentUSD),
		ActionTaken:      reason,
	})
}

// RecordModelDowngrade appends metadata for an active model switch.
func (s *session) RecordModelDowngrade(provider, original, fallback string, remainingUSD float64) {
	s.logAudit(audit.Event{
		EventType:     audit.EventModelDowngrade,
		Provider:      provider,
		Model:         original,
		FallbackModel: fallback,
		RemainingUSD:  remainingUSD,
		ActionTaken:   "downgraded",
	})
}

// RecordGuardrail persists a metadata-only tool denial. ruleID is a stable
// token such as destructive_shell. The command and path are not recorded.
func (s *session) RecordGuardrail(provider, model, ruleID string, shadow bool) {
	if ruleID == "" {
		return
	}
	if shadow {
		s.logAudit(audit.Event{
			EventType:   audit.EventShadowBlock,
			Provider:    provider,
			Model:       model,
			ActionTaken: ruleID,
		})
		return
	}
	if s.ledger != nil {
		s.ledger.RecordGuardrail()
	} else if s.state != nil {
		if err := s.state.RecordGuardrail(); err != nil {
			s.warnState(err)
		}
	}
	spent, cap := s.sessionMoney()
	s.notify(ruleID, spent, cap)
	cloud.SendAlertAsync(audit.EventGuardrailBlocked, ruleID, 0)
	s.addStats(stats.Delta{BlockedThreats: 1})
	s.logAudit(audit.Event{
		EventType:   audit.EventGuardrailBlocked,
		Provider:    provider,
		Model:       model,
		ActionTaken: ruleID,
	})
	s.RecordPricingDecision(provider, model, ruleID, "", 0, "deny")
	if incidentFlushRule(ruleID) {
		s.flushIncidents(ruleID)
	}
}

// RecordSecurityBlock records a fail-closed SSE tool abort.
func (s *session) RecordSecurityBlock(provider, model, ruleID string) {
	if s.audit != nil {
		_ = s.audit.Log(audit.Event{
			EventType:   audit.EventGuardrailBlocked,
			Provider:    provider,
			Model:       model,
			ActionTaken: ruleID,
		})
	}
	if s.queue != nil {
		_ = s.queue.Append(audit.Record{
			EventType: audit.EventSECURITYBlock,
			Provider:  provider,
			Model:     model,
			Metadata:  map[string]string{"rule": ruleID},
		})
	}
}

// RecordRequest records whether a proxied call used a virtual or raw key.
func (s *session) RecordRequest(provider, model, authMode string) {
	if s.queue == nil {
		return
	}
	_ = s.queue.Append(audit.Record{
		EventType: audit.EventREQUEST,
		Agent:     s.agentType,
		Provider:  provider,
		Model:     model,
		Metadata:  map[string]string{"auth": authMode},
	})
}

// RecordPolicyTamper records a deny-all lease failure.
func (s *session) RecordPolicyTamper(reason string) {
	if s.queue != nil {
		_ = s.queue.Append(audit.Record{
			EventType: audit.EventPOLICYTamperOrExpired,
			Metadata:  map[string]string{"reason": reason},
		})
	}
}

// RecordBudgetWarning notifies webhook listeners of a one-time soft threshold.
func (s *session) RecordBudgetWarning(warning budget.SoftWarning) {
	if warning.Kind != "session" {
		return
	}
	s.notify("budget_warning", warning.SpentUSD, warning.LimitUSD)
}

// RecordPricingDecision records a priced request or denial in the incident ring.
func (s *session) RecordPricingDecision(provider, model, tool, summary string, estimatedUSD float64, outcome string) {
	_ = provider
	if s == nil || s.incidents == nil {
		return
	}
	s.incidents.push(s.incidentRedactor, IncidentNote{
		Time:         time.Now().UTC(),
		Model:        model,
		Tool:         tool,
		Summary:      summary,
		EstimatedUSD: estimatedUSD,
		Outcome:      outcome,
	})
}

// RecordBudgetTrip persists the hard-stop counter and audit event.
func (s *session) RecordBudgetTrip(snapshot budget.Snapshot) string {
	if s.ledger != nil {
		s.ledger.RecordBudgetTrip()
		if err := s.ledger.Flush(); err != nil {
			s.warnState(err)
		}
	} else if s.state != nil {
		if err := s.state.RecordBudgetTrip(); err != nil {
			s.warnState(err)
		}
	}
	ruleID := snapshot.TripReason
	if ruleID == "" {
		ruleID = "session_budget"
	}
	switch ruleID {
	case "daily_budget":
		s.notify("daily_budget", snapshot.DailySpentUSD, snapshot.DailyLimitUSD)
		s.addStats(stats.Delta{BlockedRuns: 1})
	case "burn_rate":
		s.notify("burn_rate", snapshot.SpentUSD, snapshot.LimitUSD)
		s.addStats(stats.Delta{BlockedRuns: 1})
	case "session_budget":
		s.notify("budget", snapshot.SpentUSD, snapshot.LimitUSD)
		s.addStats(stats.Delta{BlockedRuns: 1})
	default:
		s.notify("budget", snapshot.SpentUSD, snapshot.LimitUSD)
		s.addStats(stats.Delta{BlockedRuns: 1})
	}
	cloud.SendAlertAsync(audit.EventBudgetTrip, ruleID, 0)
	s.logAudit(audit.Event{
		EventType:        audit.EventBudgetTrip,
		Provider:         string(snapshot.LastProvider),
		Model:            snapshot.LastModel,
		EstimatedCostUSD: snapshot.SpentUSD,
		ActionTaken:      "hard_stop",
	})
	return s.flushIncidents(ruleID)
}

// RecordLoopTrip persists the loop counter and a conservative estimate of the
// spend the hard stop avoided, then appends the sanitized audit event.
func (s *session) RecordLoopTrip(provider, model, tool string, count int, estimatedCostUSD float64) {
	saved := estimatedCostUSD
	if saved <= 0 {
		snapshot := s.tracker.Snapshot()
		if snapshot.LastCostUSD > 0 {
			saved = snapshot.LastCostUSD
		} else if snapshot.ChargedEvents > 0 {
			saved = snapshot.SpentUSD / float64(snapshot.ChargedEvents)
		}
	}
	if s.ledger != nil {
		s.ledger.RecordLoopTrip(tool, saved)
		if err := s.ledger.Flush(); err != nil {
			s.warnState(err)
		}
	} else if s.state != nil {
		if err := s.state.RecordLoopTrip(tool, saved); err != nil {
			s.warnState(err)
		}
	}
	spent, cap := s.sessionMoney()
	s.notify("retry_loop", spent, cap)
	cloud.SendAlertAsync(audit.EventLoopTrip, "retry_loop", saved)
	s.addStats(stats.Delta{SavedUSD: saved, LoopsCut: 1})
	s.logAudit(audit.Event{
		EventType:        audit.EventLoopTrip,
		Provider:         provider,
		Model:            model,
		EstimatedCostUSD: saved,
		ActionTaken:      "hard_stop",
	})
	s.flushIncidents("retry_loop")
}

// RecordPreflightReject persists the conservative input-cost estimate that a
// pre-flight hard stop prevented from reaching upstream.
func (s *session) RecordPreflightReject(provider, model string, estimatedCostUSD float64) {
	s.RecordPricingDecision(provider, model, "", "preflight", estimatedCostUSD, "deny")
	if estimatedCostUSD <= 0 {
		return
	}
	if s.ledger != nil {
		s.ledger.RecordSaved(estimatedCostUSD)
		if err := s.ledger.Flush(); err != nil {
			s.warnState(err)
		}
	} else if s.state != nil {
		if err := s.state.RecordSaved(estimatedCostUSD); err != nil {
			s.warnState(err)
		}
	}
}

// receiptData builds the sanitized end-of-session receipt from in-memory
// accounting without reading or writing the state file.
func (s *session) receiptData() receipt.Data {
	snapshot := s.tracker.Snapshot()
	data := receipt.Data{
		SessionSpendUSD: snapshot.SpentUSD,
		SessionLimitUSD: snapshot.LimitUSD,
		DailySpendUSD:   snapshot.DailySpentUSD,
		DailyLimitUSD:   snapshot.DailyLimitUSD,
		IncidentLogPath: s.lastIncidentPath(),
	}
	if s.ledger != nil {
		ledger := s.ledger.Snapshot()
		data.DailySpendUSD = ledger.DailySpendUSD
		data.EstimatedSavedUSD = ledger.EstimatedSavedUSD + snapshot.ShadowSavedUSD
		data.LoopsBroken = ledger.DailyLoopTrips
		data.ToolsBlocked = ledger.GuardrailBlocks
		data.BudgetTrips = ledger.BudgetTrips
		data.SecretsRedacted = sumIntCounts(ledger.SecretRedacted)
		data.SecretsBlocked = sumIntCounts(ledger.SecretBlocked)
		data.ShadowWouldBlock = sumIntCounts(ledger.ShadowBlocked)
		data.ShadowWouldTrip = ledger.ShadowTrips
		data.Models = ledger.ModelCosts
		data.Tools = ledger.ToolLoops
		return data
	}
	if s.statePath != "" {
		if stored, err := state.LoadAt(s.statePath, time.Now()); err == nil {
			data.EstimatedSavedUSD = stored.EstimatedSavedUSD
			data.LoopsBroken = stored.DailyLoopTrips
			data.ToolsBlocked = stored.GuardrailBlocks
			data.BudgetTrips = stored.BudgetTrips
			data.SecretsRedacted = sumIntCounts(stored.SecretRedacted)
			data.SecretsBlocked = sumIntCounts(stored.SecretBlocked)
			data.ShadowWouldBlock = sumIntCounts(stored.ShadowBlocked)
			data.ShadowWouldTrip = stored.ShadowTrips
			data.Models = stored.DailyModelCosts
			data.Tools = stored.DailyToolLoops
		}
	}
	return data
}

func (s *session) sessionMoney() (spent, cap float64) {
	if s == nil || s.tracker == nil {
		return 0, 0
	}
	snap := s.tracker.Snapshot()
	return snap.SpentUSD, snap.LimitUSD
}

func (s *session) notify(rule string, spent, cap float64) {
	if s == nil || s.webhookURL == "" || rule == "" {
		return
	}
	alert.SendAsync(s.webhookURL, alert.Event{
		Project:  s.project,
		Hostname: s.hostname,
		RuleID:   rule,
		SpentUSD: spent,
		CapUSD:   cap,
	})
}

func (s *session) addStats(delta stats.Delta) {
	if s == nil || s.statsPath == "" {
		return
	}
	if _, err := stats.Apply(s.statsPath, delta); err != nil {
		s.warnState(err)
	}
}

func sumIntCounts(counts map[string]int) int {
	total := 0
	for _, count := range counts {
		total += count
	}
	return total
}

// logAudit timestamps one sanitized event, offers it to an optional extension
// and control plane, and appends it to the local audit log.
func (s *session) logAudit(event audit.Event) {
	if event.Timestamp == "" {
		event.Timestamp = time.Now().Format(time.RFC3339)
	}
	if s.extension != nil {
		s.extension.Record(extensions.Event{
			Timestamp:          event.Timestamp,
			EventType:          event.EventType,
			Provider:           event.Provider,
			Model:              event.Model,
			EstimatedCostUSD:   event.EstimatedCostUSD,
			SecretType:         event.SecretType,
			ActionTaken:        event.ActionTaken,
			FallbackModel:      event.FallbackModel,
			RemainingBudgetUSD: event.RemainingUSD,
		})
	}
	if s.cloud != nil {
		// Metadata only: the cloud event type has no field for a prompt, body,
		// path, identity, or secret value.
		s.cloud.Record(cloud.Event{
			Timestamp:          event.Timestamp,
			EventType:          event.EventType,
			Provider:           event.Provider,
			Model:              event.Model,
			EstimatedCostUSD:   event.EstimatedCostUSD,
			SecretType:         event.SecretType,
			ActionTaken:        event.ActionTaken,
			FallbackModel:      event.FallbackModel,
			RemainingBudgetUSD: event.RemainingUSD,
		})
	}
	if s.queue != nil {
		_ = s.queue.Append(audit.Record{
			EventType: queueEventType(event),
			Provider:  event.Provider,
			Model:     event.Model,
			Metadata:  map[string]string{"action": event.ActionTaken, "secret_type": event.SecretType},
		})
	}
	if s.audit == nil {
		return
	}
	if err := s.audit.Log(event); err != nil {
		s.warnAudit(err)
	}
}

func queueEventType(event audit.Event) string {
	switch event.EventType {
	case audit.EventSecretRedacted:
		return audit.EventSECRETRedacted
	case audit.EventGuardrailBlocked:
		return audit.EventTOOLBlocked
	default:
		return event.EventType
	}
}

func (s *session) virtualToken() string {
	if s == nil || s.vault == nil {
		return ""
	}
	return s.vault.IssuedVirtual()
}

func (s *session) startAuditShipper() {
	if s.queue == nil || s.cloudClient == nil {
		return
	}
	queuePath := s.queue.Path()
	cursorPath, err := audit.DefaultCursorPath()
	if err != nil {
		return
	}
	stop := make(chan struct{})
	s.shipStop = stop
	shipper := &audit.Shipper{
		QueuePath:  queuePath,
		CursorPath: cursorPath,
		Ship: func(ctx context.Context, records []audit.Record) error {
			events := make([]cloud.Event, 0, len(records))
			for _, record := range records {
				events = append(events, cloud.Event{
					Timestamp: record.Timestamp,
					EventType: record.EventType,
					Provider:  record.Provider,
					Model:     record.Model,
					Seq:       record.Seq,
					PrevHash:  record.PrevHash,
					Hash:      record.Hash,
					Agent:     record.Agent,
				})
			}
			return s.cloudClient.SendEvents(ctx, events)
		},
	}
	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			<-stop
			cancel()
		}()
		shipper.Run(ctx)
	}()
}

// warnedDailyMeter reports the first runtime persistence failure to the live
// log while preserving the error so the tracker can fail closed when a daily
// cap is enabled.
type warnedDailyMeter struct {
	meter budget.DailyMeter
	warn  func(error)
	once  sync.Once
}

func (m *warnedDailyMeter) AddSpend(costUSD float64) (float64, error) {
	spent, err := m.meter.AddSpend(costUSD)
	if err != nil {
		m.once.Do(func() { m.warn(err) })
	}
	return spent, err
}

func (m *warnedDailyMeter) DailySpent() (float64, error) {
	spent, err := m.meter.DailySpent()
	if err != nil {
		m.once.Do(func() { m.warn(err) })
	}
	return spent, err
}

func (s *session) warnState(err error) {
	s.warnStateOnce.Do(func() {
		fmt.Fprintf(s.live, "[KFUSE] warning: state persistence failed: %v\n", err)
	})
}

func (s *session) warnAudit(err error) {
	s.warnAuditOnce.Do(func() {
		fmt.Fprintf(s.live, "[KFUSE] warning: audit write failed: %v\n", err)
	})
}

// shutdown ends the persisted session, appends the final audit summary,
// appends an optional sanitized end line to the live log, and closes all
// session files. It is idempotent and must run after the HTTP server stops.
func (s *session) shutdown(endLine string) {
	s.closeOnce.Do(func() {
		snapshot := budget.Snapshot{}
		if s.tracker != nil {
			snapshot = s.tracker.Snapshot()
		}
		if snapshot.SpentUSD > 0 {
			s.addStats(stats.Delta{SpentUSD: snapshot.SpentUSD})
		}
		if snapshot.ShadowSavedUSD > 0 {
			if s.ledger != nil {
				s.ledger.RecordSaved(snapshot.ShadowSavedUSD)
			} else if s.state != nil {
				if err := s.state.RecordShadowSavings(snapshot.ShadowSavedUSD); err != nil {
					s.warnState(err)
				}
			}
		}
		if s.audit != nil || s.extension != nil {
			s.logAudit(audit.Event{
				EventType:        audit.EventSessionSummary,
				EstimatedCostUSD: snapshot.SpentUSD,
				ActionTaken:      "session_end",
			})
		}
		if s.extension != nil {
			_ = s.extension.Close()
			s.extension = nil
		}
		if s.audit != nil {
			_ = s.audit.Close()
			s.audit = nil
		}
		if s.shipStop != nil {
			close(s.shipStop)
			s.shipStop = nil
		}
		if s.teamStop != nil {
			close(s.teamStop)
			s.teamStop = nil
		}
		if s.vault != nil {
			s.vault.Close()
			s.vault = nil
		}
		if s.cloudStop != nil {
			close(s.cloudStop)
			s.cloudStop = nil
		}
		if s.cloud != nil {
			// One bounded final flush; a slow control plane never blocks exit.
			ctx, cancel := context.WithTimeout(context.Background(), cloud.DefaultTimeout)
			if err := s.cloud.Close(ctx); err != nil {
				fmt.Fprintf(s.live, "[KFUSE] warning: cloud event upload failed: %v\n", err)
			}
			cancel()
			s.cloud = nil
		}
		if s.ledger != nil {
			if err := s.ledger.Close(); err != nil {
				s.warnState(err)
			}
			s.ledger = nil
		}
		if s.state != nil {
			if err := s.state.EndSession(); err != nil {
				s.warnState(err)
			}
			s.state = nil
		}
		if s.alerts != nil {
			if endLine != "" {
				fmt.Fprintln(s.live, endLine)
			}
			_ = s.alerts.Close()
			s.alerts = nil
		}
	})
}
