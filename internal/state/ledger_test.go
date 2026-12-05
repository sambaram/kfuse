package state

import (
	"math"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLedgerBatchesSpendUntilFlush(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.Local)
	clock := fixedClock(now)
	store, err := New(Options{Path: path, LimitUSD: 10, SessionID: "ledger", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewLedger(store, LedgerOptions{Now: clock, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ledger.Close() })

	if _, err := ledger.AddSpend(0.25); err != nil {
		t.Fatal(err)
	}
	if _, err := ledger.AddSpend(0.50); err != nil {
		t.Fatal(err)
	}
	if got, err := ledger.DailySpent(); err != nil || math.Abs(got-0.75) > 1e-12 {
		t.Fatalf("in-memory daily spend = %v, %v", got, err)
	}
	snapshot, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DailySpendUSD != 0 {
		t.Fatalf("unflushed spend reached disk: %+v", snapshot)
	}

	ledger.RecordSecrets([]SecretFinding{{Type: "ANTHROPIC_API_KEY", Count: 2}}, false)
	ledger.RecordBudgetTrip()
	ledger.RecordLoopTrip("bash", 0.40)
	ledger.ObserveCharge("openai", "gpt-4o", 0.75)
	if err := ledger.Flush(); err != nil {
		t.Fatal(err)
	}

	snapshot, err = LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snapshot.DailySpendUSD-0.75) > 1e-12 {
		t.Fatalf("daily spend = %v", snapshot.DailySpendUSD)
	}
	if math.Abs(snapshot.EstimatedSavedUSD-0.40) > 1e-12 {
		t.Fatalf("saved = %v", snapshot.EstimatedSavedUSD)
	}
	if snapshot.DailyLoopTrips != 1 || snapshot.BudgetTrips != 1 {
		t.Fatalf("counters = %+v", snapshot)
	}
	if snapshot.SecretRedacted["ANTHROPIC_API_KEY"] != 2 {
		t.Fatalf("secret counts = %+v", snapshot.SecretRedacted)
	}
	if math.Abs(snapshot.DailyModelCosts["gpt-4o"]-0.75) > 1e-12 {
		t.Fatalf("model costs = %+v", snapshot.DailyModelCosts)
	}
	if snapshot.DailyToolLoops["bash"] != 1 {
		t.Fatalf("tool loops = %+v", snapshot.DailyToolLoops)
	}
	if len(snapshot.ActiveSessions) != 1 {
		t.Fatalf("sessions = %+v", snapshot.ActiveSessions)
	}
	session := snapshot.ActiveSessions[0]
	if math.Abs(session.SpendUSD-0.75) > 1e-12 || math.Abs(session.EstimatedSavedUSD-0.40) > 1e-12 ||
		session.LoopTrips != 1 {
		t.Fatalf("session = %+v", session)
	}
}

func TestLedgerRefreshesExternalTopUps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.Local)
	clock := fixedClock(now)
	store, err := New(Options{Path: path, LimitUSD: 5, SessionID: "serve", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewLedger(store, LedgerOptions{Now: clock, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()

	operator, err := New(Options{Path: path, SessionID: "operator", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := operator.TopUp(2); err != nil {
		t.Fatal(err)
	}
	if err := ledger.RefreshTopUps(); err != nil {
		t.Fatal(err)
	}
	sessionTop, dailyTop, err := ledger.TopUps()
	if err != nil || sessionTop != 2 || dailyTop != 2 {
		t.Fatalf("top-ups = %v / %v / %v", sessionTop, dailyTop, err)
	}
}

func TestLedgerConcurrentAddsFlushExactly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.Local)
	clock := fixedClock(now)
	store, err := New(Options{Path: path, LimitUSD: 100, SessionID: "concurrent", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	ledger, err := NewLedger(store, LedgerOptions{Now: clock, Interval: time.Hour})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	const each = 100
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		for j := 0; j < each; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := ledger.AddSpend(0.01); err != nil {
					t.Errorf("AddSpend: %v", err)
				}
			}()
		}
	}
	wg.Wait()
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	want := float64(workers*each) * 0.01
	if math.Abs(snapshot.DailySpendUSD-want) > 1e-9 {
		t.Fatalf("daily spend = %.12f, want %.12f", snapshot.DailySpendUSD, want)
	}
}
