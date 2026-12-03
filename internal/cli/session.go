package cli

import (
	"fmt"
	"io"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
	"github.com/sambaram/kfuse/internal/proxy"
	"github.com/sambaram/kfuse/internal/scanner"
)

// sessionConfig is the shared configuration for a proxied kfuse session.
type sessionConfig struct {
	BudgetUSD         float64
	Mode              scanner.Mode
	Stderr            io.Writer
	AnthropicUpstream string
	OpenAIUpstream    string
	Allowlist         []string
	LogPath           string
}

// session wires the tracker, scanner, proxy, and live-alert log. Both
// `kfuse run` and `kfuse serve` build on it so live alerts never touch the
// child's terminal.
type session struct {
	ui      *lockedWriter
	tracker *budget.Tracker
	handler *proxy.Server
	alerts  *alertLog
	live    io.Writer
	logPath string
	logErr  string
}

func newSession(cfg sessionConfig) (*session, error) {
	ui := &lockedWriter{w: cfg.Stderr}
	tracker, err := budget.NewTracker(cfg.BudgetUSD)
	if err != nil {
		return nil, err
	}

	alerts, logPath, logErr := openAlertLog(cfg.LogPath)
	live := io.Writer(io.Discard)
	if alerts != nil {
		live = &lockedWriter{w: alerts}
		fmt.Fprintf(live, "[KFUSE] session started %s | budget $%.2f | mode %s\n",
			time.Now().Format(time.RFC3339), cfg.BudgetUSD, cfg.Mode)
	}
	logErrText := ""
	if logErr != nil {
		logErrText = logErr.Error()
	}

	secretScanner, err := scanner.NewWithOptions(scanner.Options{
		Mode:      cfg.Mode,
		Warn:      live,
		Allowlist: cfg.Allowlist,
	})
	if err != nil {
		if alerts != nil {
			_ = alerts.Close()
		}
		return nil, err
	}

	handler, err := proxy.New(proxy.Config{
		AnthropicTarget: cfg.AnthropicUpstream,
		OpenAITarget:    cfg.OpenAIUpstream,
		Tracker:         tracker,
		Scanner:         secretScanner,
		Stderr:          live,
	})
	if err != nil {
		if alerts != nil {
			_ = alerts.Close()
		}
		return nil, err
	}

	return &session{
		ui:      ui,
		tracker: tracker,
		handler: handler,
		alerts:  alerts,
		live:    live,
		logPath: logPath,
		logErr:  logErrText,
	}, nil
}

// announceLog prints the live-alert destination to the terminal. It is safe to
// call before a child process or daemon banner owns the screen.
func (s *session) announceLog() {
	if s.alerts == nil {
		if s.logErr != "" {
			fmt.Fprintf(s.ui, "[KFUSE] warning: live alerts disabled: %s\n", s.logErr)
		}
		return
	}
	fmt.Fprintf(s.ui, "[KFUSE] live alerts -> %s\n", s.logPath)
}

// shutdown appends an optional sanitized end line and closes the session log.
// It is idempotent and must run after the HTTP server has stopped.
func (s *session) shutdown(endLine string) {
	if s.alerts == nil {
		return
	}
	if endLine != "" {
		fmt.Fprintln(s.live, endLine)
	}
	_ = s.alerts.Close()
	s.alerts = nil
}
