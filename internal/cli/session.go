package cli

import (
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/budget"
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
	CustomUpstreams    map[string]string
	Allowlist          []string
	LogPath            string
	StatePath          string
	AuditPath          string
}

// session wires the tracker, scanner, proxy, live-alert log, persistent state,
// and audit log. Both `kfuse run` and `kfuse serve` build on it so live alerts
// never touch the child's terminal.
type session struct {
	ui      *lockedWriter
	tracker *budget.Tracker
	handler *proxy.Server
	alerts  *alertLog
	live    io.Writer
	logPath string
	logErr  string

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

	handler, err := proxy.New(proxy.Config{
		AnthropicTarget:  cfg.AnthropicUpstream,
		OpenAITarget:     cfg.OpenAIUpstream,
		GeminiTarget:     cfg.GeminiUpstream,
		OpenRouterTarget: cfg.OpenRouterUpstream,
		CustomUpstreams:  cfg.CustomUpstreams,
		Tracker:          tracker,
		Scanner:          secretScanner,
		Recorder:         sess,
		Stderr:           live,
	})
	if err != nil {
		sess.closeLocalLogs()
		return nil, err
	}
	sess.handler = handler
	return sess, nil
}

// closeLocalLogs releases resources after a construction failure. It is safe
// to call before the handler exists.
func (s *session) closeLocalLogs() {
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
	if s.audit == nil {
		return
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
			if err := s.audit.Log(audit.Event{
				EventType:   eventType,
				Provider:    provider,
				SecretType:  finding.Type,
				ActionTaken: action,
			}); err != nil {
				s.warnAudit(err)
				return
			}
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
	if s.audit == nil {
		return
	}
	if err := s.audit.Log(audit.Event{
		EventType:        audit.EventBudgetTrip,
		Provider:         string(snapshot.LastProvider),
		Model:            snapshot.LastModel,
		EstimatedCostUSD: snapshot.SpentUSD,
		ActionTaken:      "hard_stop",
	}); err != nil {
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
		snapshot := budget.Snapshot{}
		if s.tracker != nil {
			snapshot = s.tracker.Snapshot()
		}
		if s.audit != nil {
			if err := s.audit.Log(audit.Event{
				EventType:        audit.EventSessionSummary,
				EstimatedCostUSD: snapshot.SpentUSD,
				ActionTaken:      "session_end",
			}); err != nil {
				s.warnAudit(err)
			}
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
