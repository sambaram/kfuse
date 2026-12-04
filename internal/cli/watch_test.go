package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sambaram/kfuse/internal/state"
)

func TestRenderWatchFrameShowsBudgetEndpointsAndAlerts(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "latest.log")
	content := "[KFUSE] session started 2026-12-04T12:00:00+07:00 | budget $10.00 | mode redact\n" +
		"[KFUSE] SECRET DETECTED IN OUTBOUND REQUEST\n" +
		"  - ANTHROPIC_API_KEY x1\n" +
		"[KFUSE] BUDGET EXHAUSTED - HARD STOP\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	var out bytes.Buffer
	renderWatchFrame(WatchOptions{
		Out:            &out,
		StatePath:      "/unused",
		LogPath:        logPath,
		DailyBudgetUSD: 5,
		Endpoints: []WatchEndpoint{
			{Name: "anthropic", URL: "http://127.0.0.1:8787/anthropic"},
			{Name: "custom/local", URL: "http://127.0.0.1:8787/custom/local"},
		},
		AlertLines: 10,
		Now:        func() time.Time { return now },
		LoadState: func(string, time.Time) (state.Snapshot, error) {
			return state.Snapshot{
				Date:          "2026-12-04",
				DailySpendUSD: 1.25,
				ActiveSessions: []state.Session{
					{ID: "s", SpendUSD: 0.10, LimitUSD: 1.00},
				},
			}, nil
		},
	}, now)

	text := out.String()
	for _, want := range []string{
		watchClear,
		"LIVE MONITOR",
		"DAILY BUDGET",
		"25.0%",
		"$1.250000 / $5.00",
		"SESSIONS",
		"10.0%",
		"anthropic",
		"http://127.0.0.1:8787/anthropic",
		"custom/local",
		"SECRET DETECTED",
		"ANTHROPIC_API_KEY",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("frame missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "sk-ant-") {
		t.Fatalf("frame leaked a credential:\n%s", text)
	}
}

func TestRenderWatchFrameWithoutDailyCap(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	var out bytes.Buffer
	renderWatchFrame(WatchOptions{
		Out:            &out,
		StatePath:      "/unused",
		LogPath:        filepath.Join(t.TempDir(), "missing.log"),
		DailyBudgetUSD: 0,
		Now:            func() time.Time { return now },
		LoadState: func(string, time.Time) (state.Snapshot, error) {
			return state.Snapshot{DailySpendUSD: 0.75}, nil
		},
	}, now)
	text := out.String()
	if !strings.Contains(text, "no daily cap") || !strings.Contains(text, "$0.750000") {
		t.Fatalf("frame missing uncapped spend:\n%s", text)
	}
	if !strings.Contains(text, "no session log yet") {
		t.Fatalf("frame missing missing-log notice:\n%s", text)
	}
}

func TestWatchRestoresCursorOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- Watch(ctx, WatchOptions{
			Out:       &out,
			StatePath: "/unused",
			LogPath:   filepath.Join(t.TempDir(), "missing.log"),
			Refresh:   5 * time.Millisecond,
			LoadState: func(string, time.Time) (state.Snapshot, error) {
				return state.Snapshot{}, nil
			},
		})
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Watch did not stop after cancellation")
	}

	text := out.String()
	if !strings.HasPrefix(text, watchHideCursor) {
		t.Fatalf("frame did not hide the cursor: %q", text[:minInt(len(text), 20)])
	}
	if !strings.HasSuffix(text, watchShowCursor) {
		t.Fatalf("frame did not restore the cursor: %q", text[maxInt(0, len(text)-20):])
	}
}

func TestTailLinesKeepsOnlyTheTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "latest.log")
	if err := os.WriteFile(path, []byte("one\ntwo\nthree\nfour\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lines, err := tailLines(path, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 2 || lines[0] != "three" || lines[1] != "four" {
		t.Fatalf("tail = %v", lines)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
