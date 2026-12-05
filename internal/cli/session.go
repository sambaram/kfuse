package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/enterprise"
	"github.com/sambaram/kfuse/internal/guard"
	"github.com/sambaram/kfuse/internal/pricing"
	"github.com/sambaram/kfuse/internal/proxy"
	"github.com/sambaram/kfuse/internal/scanner"
	"github.com/sambaram/kfuse/internal/state"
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
	CustomUpstreams    map[string]string
	Allowlist          []string
	// ModelPricing overrides or adds per-1M-token USD rates by model ID.
	ModelPricing map[string]budget.ModelPrice
	// PricingCachePath defaults to ~/.kfuse/pricing.json. PricingURL and
	// PricingClient are test/development overrides for the published catalog.
	PricingCachePath  string
	PricingURL        string
	PricingClient     *http.Client
	AutoUpdatePricing bool
	// Loop detection is disabled when LoopThreshold or LoopWindowSec is zero.
	LoopThreshold int
	LoopWindowSec int
	// Optional enterprise features.
	ControlPlaneURL string
	TeamToken       string
	SlackWebhookURL string
	LogPath         string
	StatePath       string
	AuditPath       string
}

// session wires the tracker, scanner, proxy, live-alert log, persistent state,
// and audit log. Both `kfuse run` and `kfuse serve` build on it so live alerts
// never touch the child's terminal.
type session struct {
	ui      *lockedWriter
	tracker *budget.Tracker
	scanner *scanner.Scanner
	loop    *guard.Detector
	handler *proxy.Server
	alerts  *alertLog
	live    io.Writer
	logPath string
	logErr  string
	team    *enterprise.Client
	policy  context.CancelFunc

	state     *state.Store
	statePath string
	stateErr  string

	audit     *audit.Logger
	auditPath string
	auditErr  string

	closeOnce     sync.Once
	warnStateOnce sync.Once
	warnAuditOnce sync.Once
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

	sess := &session{
		ui:      ui,
		alerts:  alerts,
		live:    live,
		logPath: logPath,
		logErr:  logErrText,
	}

	auditLog, err := audit.Open(cfg.AuditPath)
	if err != nil {
		sess.auditErr = err.Error()
		fmt.Fprintf(live, "[KFUSE] warning: audit log disabled: %v\n", err)
	} else {
		sess.audit = auditLog
		sess.auditPath = auditLog.Path()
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
	}

	var meter budget.DailyMeter
	if sess.state != nil {
		meter = &warnedDailyMeter{meter: sess.state, warn: sess.warnState}
	}
	tracker, err := budget.NewTrackerWithDaily(cfg.BudgetUSD, meter, cfg.DailyBudgetUSD)
	if err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.tracker = tracker
	if sess.state != nil {
		// Let a running session observe `kfuse topup` without a restart.
		tracker.SetTopUpMeter(sess.state)
	}
	if err := tracker.SetPricingOverrides(cfg.ModelPricing); err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.configurePricing(cfg)
	sess.loop = guard.New(guard.Config{
		Threshold: cfg.LoopThreshold,
		Window:    time.Duration(cfg.LoopWindowSec) * time.Second,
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

	handler, err := proxy.New(proxy.Config{
		AnthropicTarget:  cfg.AnthropicUpstream,
		OpenAITarget:     cfg.OpenAIUpstream,
		GeminiTarget:     cfg.GeminiUpstream,
		OpenRouterTarget: cfg.OpenRouterUpstream,
		GrokTarget:       cfg.GrokUpstream,
		CustomUpstreams:  cfg.CustomUpstreams,
		Tracker:          tracker,
		Scanner:          secretScanner,
		Loop:             sess.loop,
		Recorder:         sess,
		Stderr:           live,
	})
	if err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.handler = handler

	teamClient, err := enterprise.New(enterprise.Options{
		ControlPlaneURL: cfg.ControlPlaneURL,
		TeamToken:       cfg.TeamToken,
		SlackWebhookURL: cfg.SlackWebhookURL,
		Warn:            live,
	})
	if err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.team = teamClient
	if teamClient != nil && cfg.ControlPlaneURL != "" {
		ctx, cancel := context.WithCancel(context.Background())
		sess.policy = cancel
		go teamClient.RunPolicySync(ctx, sess.applyRemotePolicy)
	}
	return sess, nil
}

// configurePricing applies the validated local catalog and, when enabled,
// starts a detached refresh for a missing, stale, or corrupt cache. The
// network call never runs on the proxy request path.
func (s *session) configurePricing(cfg sessionConfig) {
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
	if !cfg.AutoUpdatePricing {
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
// package's types. Config model_pricing remains a separate, higher-precedence
// override map in the tracker.
func (s *session) applyPricingCatalog(catalog pricing.Catalog) error {
	prices := make(map[budget.Provider]map[string]budget.ModelPrice, len(catalog.Providers))
	for rawProvider, models := range catalog.Providers {
		provider, ok := budgetProvider(rawProvider)
		if !ok {
			continue
		}
		converted := make(map[string]budget.ModelPrice, len(models))
		for model, rate := range models {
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
	switch pricing.NormalizeProvider(raw) {
	case "anthropic":
		return budget.ProviderAnthropic, true
	case "openai":
		return budget.ProviderOpenAI, true
	case "gemini":
		return budget.ProviderGemini, true
	case "grok":
		return budget.ProviderGrok, true
	default:
		return "", false
	}
}

// applyRemotePolicy atomically applies the org policy to the in-memory scanner
// and daily cap. Local config remains the fallback whenever a fetch fails.
func (s *session) applyRemotePolicy(policy enterprise.Policy) error {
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

	budgetText := "unchanged"
	if policy.DailyBudgetUSD != nil {
		budgetText = fmt.Sprintf("$%.2f", *policy.DailyBudgetUSD)
	}
	fmt.Fprintf(s.live, "[KFUSE] remote policy applied: daily=%s mode=%s allowlist=%d patterns=%d\n",
		budgetText, s.scanner.Mode(), len(policy.Allowlist), len(policy.CustomPatterns))
	return nil
}

// closeLocalLogs releases resources after a construction failure. It is safe
// to call before the handler exists.
func (s *session) closeLocalLogs() {
	if s.policy != nil {
		s.policy()
		s.policy = nil
	}
	if s.team != nil {
		s.team.Close()
		s.team = nil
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
	if s.state != nil {
		converted := make([]state.SecretFinding, 0, len(findings))
		for _, finding := range findings {
			converted = append(converted, state.SecretFinding{Type: finding.Type, Count: finding.Count})
		}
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
	for _, finding := range findings {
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

// RecordBudgetTrip persists the hard-stop counter and audit event.
func (s *session) RecordBudgetTrip(snapshot budget.Snapshot) {
	if s.state != nil {
		if err := s.state.RecordBudgetTrip(); err != nil {
			s.warnState(err)
		}
	}
	s.logAudit(audit.Event{
		EventType:        audit.EventBudgetTrip,
		Provider:         string(snapshot.LastProvider),
		Model:            snapshot.LastModel,
		EstimatedCostUSD: snapshot.SpentUSD,
		ActionTaken:      "hard_stop",
	})
}

// RecordLoopTrip appends the semantic-loop hard-stop event.
func (s *session) RecordLoopTrip(provider, model string) {
	s.logAudit(audit.Event{
		EventType:   audit.EventLoopTrip,
		Provider:    provider,
		Model:       model,
		ActionTaken: "hard_stop",
	})
}

// logAudit timestamps one sanitized event, fans it out to the enterprise
// control plane/webhook, and appends it to the local audit log. A nil audit
// logger or disabled enterprise client is fine.
func (s *session) logAudit(event audit.Event) {
	if event.Timestamp == "" {
		event.Timestamp = time.Now().Format(time.RFC3339)
	}
	if s.team != nil {
		s.team.Notify(event)
	}
	if s.audit == nil {
		return
	}
	if err := s.audit.Log(event); err != nil {
		s.warnAudit(err)
	}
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
		if s.policy != nil {
			s.policy()
			s.policy = nil
		}
		snapshot := budget.Snapshot{}
		if s.tracker != nil {
			snapshot = s.tracker.Snapshot()
		}
		if s.audit != nil || s.team != nil {
			s.logAudit(audit.Event{
				EventType:        audit.EventSessionSummary,
				EstimatedCostUSD: snapshot.SpentUSD,
				ActionTaken:      "session_end",
			})
		}
		if s.team != nil {
			s.team.Close()
			s.team = nil
		}
		if s.audit != nil {
			_ = s.audit.Close()
			s.audit = nil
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
