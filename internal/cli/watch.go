package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sambaram/kfuse/internal/state"
)

// WatchEndpoint is one local route displayed by the monitor.
type WatchEndpoint struct {
	Name string
	URL  string
}

// WatchOptions configures the zero-dependency terminal monitor.
type WatchOptions struct {
	Out            io.Writer
	StatePath      string
	LogPath        string
	DailyBudgetUSD float64
	Endpoints      []WatchEndpoint
	// Refresh defaults to 500ms.
	Refresh time.Duration
	// AlertLines bounds recent sanitized alerts; defaults to 10.
	AlertLines int
	// Now and LoadState are test seams.
	Now       func() time.Time
	LoadState func(path string, now time.Time) (state.Snapshot, error)
}

const (
	watchBarWidth   = 36
	watchClear      = "\x1b[H\x1b[2J"
	watchHideCursor = "\x1b[?25l"
	watchShowCursor = "\x1b[0m\x1b[?25h\n"
)

// Watch refreshes a full-screen monitor until ctx is cancelled. The cursor is
// hidden for the duration and restored on every exit path, including Ctrl+C.
func Watch(ctx context.Context, opts WatchOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Refresh <= 0 {
		opts.Refresh = 500 * time.Millisecond
	}
	if opts.AlertLines <= 0 {
		opts.AlertLines = 10
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.LoadState == nil {
		opts.LoadState = func(path string, now time.Time) (state.Snapshot, error) {
			return state.LoadLiveAt(path, now, nil)
		}
	}

	fmt.Fprint(opts.Out, watchHideCursor)
	defer fmt.Fprint(opts.Out, watchShowCursor)

	renderWatchFrame(opts, opts.Now())
	ticker := time.NewTicker(opts.Refresh)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			renderWatchFrame(opts, opts.Now())
		}
	}
}

func renderWatchFrame(opts WatchOptions, now time.Time) {
	var frame strings.Builder
	frame.WriteString(watchClear)
	fmt.Fprintf(&frame, "[KFUSE] LIVE MONITOR  %s  (Ctrl+C to stop)\n\n",
		now.Format("2006-01-02 15:04:05"))

	snapshot, err := opts.LoadState(opts.StatePath, now)
	if err != nil {
		fmt.Fprintf(&frame, "STATE ERROR   %v\n", err)
	} else {
		dailyLimit := opts.DailyBudgetUSD + snapshot.DailyTopUpUSD
		if opts.DailyBudgetUSD > 0 {
			fmt.Fprintf(&frame, "DAILY BUDGET  %s %6.1f%%  $%.6f / $%.2f\n",
				progressBar(snapshot.DailySpendUSD, dailyLimit),
				percent(snapshot.DailySpendUSD, dailyLimit),
				snapshot.DailySpendUSD, dailyLimit)
		} else {
			fmt.Fprintf(&frame, "DAILY SPEND   $%.6f (no daily cap)\n", snapshot.DailySpendUSD)
		}

		activeSpent, activeLimit := 0.0, 0.0
		for _, session := range snapshot.ActiveSessions {
			activeSpent += session.SpendUSD
			activeLimit += session.LimitUSD + session.TopUpUSD
		}
		if activeLimit > 0 {
			fmt.Fprintf(&frame, "SESSIONS      %s %6.1f%%  $%.6f / $%.2f (%d active)\n",
				progressBar(activeSpent, activeLimit),
				percent(activeSpent, activeLimit),
				activeSpent, activeLimit, len(snapshot.ActiveSessions))
		} else {
			fmt.Fprintf(&frame, "SESSIONS      $%.6f (%d active)\n",
				activeSpent, len(snapshot.ActiveSessions))
		}
	}

	frame.WriteString("\nENDPOINTS\n")
	if len(opts.Endpoints) == 0 {
		frame.WriteString("  (none)\n")
	} else {
		for _, endpoint := range opts.Endpoints {
			fmt.Fprintf(&frame, "  %-12s %s\n", endpoint.Name, endpoint.URL)
		}
	}

	frame.WriteString("\nRECENT ALERTS (sanitized)\n")
	alerts, alertErr := tailLines(opts.LogPath, opts.AlertLines)
	switch {
	case alertErr != nil && os.IsNotExist(alertErr):
		frame.WriteString("  (no session log yet)\n")
	case alertErr != nil:
		fmt.Fprintf(&frame, "  (log error: %v)\n", alertErr)
	case len(alerts) == 0:
		frame.WriteString("  (none)\n")
	default:
		for _, line := range alerts {
			fmt.Fprintf(&frame, "  %s\n", line)
		}
	}

	fmt.Fprint(opts.Out, frame.String())
}

// progressBar renders an ASCII bar; only the clear/home sequences are ANSI.
func progressBar(spent, limit float64) string {
	ratio := 0.0
	if limit > 0 {
		ratio = spent / limit
	}
	if ratio < 0 {
		ratio = 0
	}
	if ratio > 1 {
		ratio = 1
	}
	filled := int(ratio*float64(watchBarWidth) + 0.5)
	if filled > watchBarWidth {
		filled = watchBarWidth
	}
	return "[" + strings.Repeat("#", filled) + strings.Repeat("-", watchBarWidth-filled) + "]"
}

func percent(spent, limit float64) float64 {
	if limit <= 0 {
		return 0
	}
	return spent / limit * 100
}

// tailLines returns at most max non-empty trailing lines while retaining only
// that tail in memory. latest.log is sanitized and safe to display.
func tailLines(path string, max int) ([]string, error) {
	if path == "" {
		return nil, os.ErrNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	lines := make([]string, 0, max)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), " \t\r")
		if line == "" {
			continue
		}
		lines = append(lines, line)
		if len(lines) > max {
			lines = lines[len(lines)-max:]
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return lines, nil
}
