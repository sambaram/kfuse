package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"testing"
	"time"
)

func fixedClock(value time.Time) func() time.Time {
	return func() time.Time { return value }
}

func TestStoreLifecycleAndSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	store, err := New(Options{Path: path, LimitUSD: 2, SessionID: "session-1", Now: fixedClock(now)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}

	if got, err := store.AddSpend(0.25); err != nil || got != 0.25 {
		t.Fatalf("AddSpend = %v, %v", got, err)
	}
	if got, err := store.AddSpend(0.50); err != nil || got != 0.75 {
		t.Fatalf("AddSpend = %v, %v", got, err)
	}
	if err := store.RecordSecrets([]SecretFinding{{Type: "ANTHROPIC_API_KEY", Count: 2}}, false); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordSecrets([]SecretFinding{{Type: "AWS_ACCESS_KEY_ID", Count: 1}}, true); err != nil {
		t.Fatal(err)
	}
	if err := store.RecordBudgetTrip(); err != nil {
		t.Fatal(err)
	}

	snapshot, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Date != "2026-12-04" {
		t.Fatalf("date = %q", snapshot.Date)
	}
	if math.Abs(snapshot.DailySpendUSD-0.75) > 1e-12 {
		t.Fatalf("daily spend = %v", snapshot.DailySpendUSD)
	}
	if snapshot.SecretRedacted["ANTHROPIC_API_KEY"] != 2 || snapshot.SecretBlocked["AWS_ACCESS_KEY_ID"] != 1 {
		t.Fatalf("secret counts = %v / %v", snapshot.SecretRedacted, snapshot.SecretBlocked)
	}
	if snapshot.BudgetTrips != 1 {
		t.Fatalf("budget trips = %d", snapshot.BudgetTrips)
	}
	if len(snapshot.ActiveSessions) != 1 {
		t.Fatalf("active sessions = %+v", snapshot.ActiveSessions)
	}
	session := snapshot.ActiveSessions[0]
	if session.ID != "session-1" || session.LimitUSD != 2 || math.Abs(session.SpendUSD-0.75) > 1e-12 {
		t.Fatalf("session = %+v", session)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("state mode = %o, want 600", perm)
		}
		dirInfo, err := os.Stat(filepath.Dir(path))
		if err != nil {
			t.Fatal(err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("state dir mode = %o, want 700", perm)
		}
	}

	if err := store.EndSession(); err != nil {
		t.Fatal(err)
	}
	snapshot, err = LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.ActiveSessions) != 0 {
		t.Fatalf("active sessions after end = %+v", snapshot.ActiveSessions)
	}
	if math.Abs(snapshot.LastSessionSpendUSD-0.75) > 1e-12 || snapshot.LastSessionEndedAt == "" {
		t.Fatalf("last session = %v / %q", snapshot.LastSessionSpendUSD, snapshot.LastSessionEndedAt)
	}

	second, err := New(Options{Path: path, LimitUSD: 1, SessionID: "session-2", Now: fixedClock(now)})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.AddSpend(0.25); err != nil {
		t.Fatal(err)
	}
	snapshot, err = LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snapshot.DailySpendUSD-1.0) > 1e-12 {
		t.Fatalf("daily spend after second session = %v", snapshot.DailySpendUSD)
	}
	if len(snapshot.ActiveSessions) != 1 || snapshot.ActiveSessions[0].ID != "session-2" {
		t.Fatalf("active sessions = %+v", snapshot.ActiveSessions)
	}
}

func TestDailyRolloverKeepsHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	dayOne := time.Date(2026, 12, 4, 23, 58, 0, 0, time.Local)
	dayTwo := dayOne.AddDate(0, 0, 1)

	first, err := New(Options{Path: path, LimitUSD: 5, SessionID: "day-one", Now: fixedClock(dayOne)})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.AddSpend(1.25); err != nil {
		t.Fatal(err)
	}
	if got, err := first.DailySpent(); err != nil || math.Abs(got-1.25) > 1e-12 {
		t.Fatalf("day one spent = %v, %v", got, err)
	}

	snapshot, err := LoadAt(path, dayTwo)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DailySpendUSD != 0 || snapshot.Date != "2026-12-05" {
		t.Fatalf("day two snapshot = %+v", snapshot)
	}

	second, err := New(Options{Path: path, LimitUSD: 5, SessionID: "day-two", Now: fixedClock(dayTwo)})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := second.AddSpend(0.5); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted fileState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("state file is not valid JSON: %v", err)
	}
	if persisted.Days["2026-12-04"] == nil || persisted.Days["2026-12-05"] == nil {
		t.Fatalf("days after rollover = %+v", persisted.Days)
	}
	if math.Abs(persisted.Days["2026-12-04"].SpendUSD-1.25) > 1e-12 {
		t.Fatalf("day one spend = %v", persisted.Days["2026-12-04"].SpendUSD)
	}
	if math.Abs(persisted.Days["2026-12-05"].SpendUSD-0.5) > 1e-12 {
		t.Fatalf("day two spend = %v", persisted.Days["2026-12-05"].SpendUSD)
	}
}

func TestConcurrentStoresDoNotLoseUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	const (
		stores     = 4
		perStore   = 25
		totalSpend = float64(stores*perStore) * 0.01
	)

	var wg sync.WaitGroup
	for i := 0; i < stores; i++ {
		store, err := New(Options{
			Path:      path,
			LimitUSD:  10,
			SessionID: fmt.Sprintf("session-%d", i),
			Now:       fixedClock(now),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.BeginSession(); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < perStore; j++ {
			wg.Add(1)
			go func(store *Store) {
				defer wg.Done()
				if _, err := store.AddSpend(0.01); err != nil {
					t.Errorf("AddSpend: %v", err)
				}
			}(store)
		}
	}
	wg.Wait()

	snapshot, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snapshot.DailySpendUSD-totalSpend) > 1e-9 {
		t.Fatalf("daily spend = %.12f, want %.12f", snapshot.DailySpendUSD, totalSpend)
	}
	if len(snapshot.ActiveSessions) != stores {
		t.Fatalf("active sessions = %d, want %d", len(snapshot.ActiveSessions), stores)
	}
	if _, err := os.Stat(path + ".lock"); err != nil {
		t.Fatalf("advisory lock file missing: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted fileState
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatalf("state file corrupted: %v\n%s", err, data)
	}
}

func TestMissingFileAndInvalidCharges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := New(Options{Path: path, LimitUSD: 1, SessionID: "s", Now: fixedClock(time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.DailySpent(); err != nil || got != 0 {
		t.Fatalf("missing file DailySpent = %v, %v", got, err)
	}
	if _, err := store.AddSpend(-1); err == nil {
		t.Fatal("negative charge was accepted")
	}
	if _, err := store.AddSpend(math.NaN()); err == nil {
		t.Fatal("NaN charge was accepted")
	}
	snapshot, err := LoadAt(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DailySpendUSD != 0 || len(snapshot.ActiveSessions) != 0 {
		t.Fatalf("missing-file snapshot = %+v", snapshot)
	}
}

func TestCorruptStateFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"version":1,"days":`), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := New(Options{Path: path, LimitUSD: 1, SessionID: "s", Now: fixedClock(time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DailySpent(); err == nil {
		t.Fatal("corrupt state was read successfully")
	}
	if err := store.BeginSession(); err == nil {
		t.Fatal("corrupt state was overwritten")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"version":1,"days":` {
		t.Fatalf("corrupt state was modified: %s", data)
	}
}

func TestResetRemovesFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := New(Options{Path: path, LimitUSD: 1, SessionID: "s", Now: fixedClock(time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if err := Reset(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("state file still exists: %v", err)
	}
}

func TestConcurrentProcessesDoNotLoseUpdates(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns helper processes")
	}
	path := filepath.Join(t.TempDir(), "state.json")
	const (
		children   = 4
		iterations = 10
	)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	cmds := make([]*exec.Cmd, 0, children)
	outputs := make([]*bytes.Buffer, 0, children)
	for i := 0; i < children; i++ {
		cmd := exec.Command(exe, "-test.run=^TestStateLockHelperProcess$")
		var output bytes.Buffer
		cmd.Stdout = &output
		cmd.Stderr = &output
		cmd.Env = append(os.Environ(),
			"KFUSE_STATE_LOCK_HELPER=1",
			"KFUSE_STATE_LOCK_PATH="+path,
			"KFUSE_STATE_LOCK_ITER="+strconv.Itoa(iterations),
		)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds = append(cmds, cmd)
		outputs = append(outputs, &output)
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("helper %d: %v\n%s", i, err, outputs[i].String())
		}
	}

	reader, err := New(Options{Path: path, SessionID: "reader"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.DailySpent()
	if err != nil {
		t.Fatal(err)
	}
	want := float64(children*iterations) * 0.01
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("daily spend = %.12f, want %.12f", got, want)
	}
}

func TestTopUpIncrementsDayAndActiveSessions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	clock := fixedClock(now)

	first, err := New(Options{Path: path, LimitUSD: 2, SessionID: "session-a", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := first.AddSpend(0.25); err != nil {
		t.Fatal(err)
	}
	second, err := New(Options{Path: path, LimitUSD: 3, SessionID: "session-b", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.BeginSession(); err != nil {
		t.Fatal(err)
	}

	operator, err := New(Options{Path: path, SessionID: "operator", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	result, err := operator.TopUp(2)
	if err != nil {
		t.Fatal(err)
	}
	if result.AmountUSD != 2 || result.DailyTopUpUSD != 2 || result.SessionsUpdated != 2 {
		t.Fatalf("top-up result = %+v", result)
	}

	snapshot, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(snapshot.DailyTopUpUSD-2) > 1e-12 || math.Abs(snapshot.DailySpendUSD-0.25) > 1e-12 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	if len(snapshot.ActiveSessions) != 2 {
		t.Fatalf("active sessions = %+v", snapshot.ActiveSessions)
	}
	for _, session := range snapshot.ActiveSessions {
		if math.Abs(session.TopUpUSD-2) > 1e-12 {
			t.Fatalf("session top-up = %+v", session)
		}
		switch session.ID {
		case "session-a":
			if math.Abs(session.SpendUSD-0.25) > 1e-12 || session.LimitUSD != 2 {
				t.Fatalf("session-a = %+v", session)
			}
		case "session-b":
			if session.SpendUSD != 0 || session.LimitUSD != 3 {
				t.Fatalf("session-b = %+v", session)
			}
		default:
			t.Fatalf("unexpected session %+v", session)
		}
	}
	sessionTop, dailyTop, err := first.TopUps()
	if err != nil || sessionTop != 2 || dailyTop != 2 {
		t.Fatalf("TopUps = %v / %v / %v", sessionTop, dailyTop, err)
	}

	result, err = operator.TopUp(0.5)
	if err != nil || math.Abs(result.DailyTopUpUSD-2.5) > 1e-12 || result.SessionsUpdated != 2 {
		t.Fatalf("second top-up = %+v / %v", result, err)
	}
	sessionTop, dailyTop, err = second.TopUps()
	if err != nil || math.Abs(sessionTop-2.5) > 1e-12 || math.Abs(dailyTop-2.5) > 1e-12 {
		t.Fatalf("second TopUps = %v / %v / %v", sessionTop, dailyTop, err)
	}

	// A session started after the command sees today's daily top-up but not
	// the earlier session allowance.
	later, err := New(Options{Path: path, LimitUSD: 1, SessionID: "session-c", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if err := later.BeginSession(); err != nil {
		t.Fatal(err)
	}
	sessionTop, dailyTop, err = later.TopUps()
	if err != nil || sessionTop != 0 || math.Abs(dailyTop-2.5) > 1e-12 {
		t.Fatalf("later TopUps = %v / %v / %v", sessionTop, dailyTop, err)
	}
}

func TestTopUpRejectsInvalidAmounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := New(Options{Path: path, SessionID: "s", Now: fixedClock(time.Now())})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	for _, amount := range []float64{0, -1, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if _, err := store.TopUp(amount); err == nil {
			t.Fatalf("top-up %v was accepted", amount)
		}
	}
	snapshot, err := LoadAt(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DailyTopUpUSD != 0 {
		t.Fatalf("invalid top-up changed state: %+v", snapshot)
	}
}

func TestTopUpWithoutSessionsRecordsDailyAllowance(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := New(Options{Path: path, SessionID: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.TopUp(1.5)
	if err != nil {
		t.Fatal(err)
	}
	if result.SessionsUpdated != 0 || result.DailyTopUpUSD != 1.5 {
		t.Fatalf("top-up result = %+v", result)
	}
	snapshot, err := LoadAt(path, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DailyTopUpUSD != 1.5 || len(snapshot.ActiveSessions) != 0 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
}

func TestTopUpsMissingFileReportsZero(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	store, err := New(Options{Path: path, SessionID: "missing"})
	if err != nil {
		t.Fatal(err)
	}
	sessionTop, dailyTop, err := store.TopUps()
	if err != nil || sessionTop != 0 || dailyTop != 0 {
		t.Fatalf("TopUps = %v / %v / %v", sessionTop, dailyTop, err)
	}
}

func TestConcurrentTopUpsDoNotLoseUpdates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	clock := fixedClock(now)
	seed, err := New(Options{Path: path, LimitUSD: 5, SessionID: "seed", Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	if err := seed.BeginSession(); err != nil {
		t.Fatal(err)
	}

	const (
		workers = 4
		each    = 25
	)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		operator, err := New(Options{Path: path, SessionID: fmt.Sprintf("operator-%d", i), Now: clock})
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < each; j++ {
			wg.Add(1)
			go func(store *Store) {
				defer wg.Done()
				if _, err := store.TopUp(0.01); err != nil {
					t.Errorf("TopUp: %v", err)
				}
			}(operator)
		}
	}
	wg.Wait()

	snapshot, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	want := float64(workers*each) * 0.01
	if math.Abs(snapshot.DailyTopUpUSD-want) > 1e-9 {
		t.Fatalf("daily top-up = %.12f, want %.12f", snapshot.DailyTopUpUSD, want)
	}
	if len(snapshot.ActiveSessions) != 1 || math.Abs(snapshot.ActiveSessions[0].TopUpUSD-want) > 1e-9 {
		t.Fatalf("active sessions = %+v", snapshot.ActiveSessions)
	}
}

func TestPruneDeadSessionsRemovesGhostsUnderLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	dead, err := New(Options{Path: path, LimitUSD: 2, SessionID: "ghost", PID: 999999999, Now: fixedClock(now)})
	if err != nil {
		t.Fatal(err)
	}
	if err := dead.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := dead.AddSpend(0.5); err != nil {
		t.Fatal(err)
	}
	live, err := New(Options{Path: path, LimitUSD: 3, SessionID: "live", PID: os.Getpid(), Now: fixedClock(now)})
	if err != nil {
		t.Fatal(err)
	}
	if err := live.BeginSession(); err != nil {
		t.Fatal(err)
	}
	if _, err := live.AddSpend(0.25); err != nil {
		t.Fatal(err)
	}

	removed, err := PruneDeadSessions(path, now, func(pid int) bool { return pid == os.Getpid() })
	if err != nil {
		t.Fatalf("PruneDeadSessions: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	snapshot, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.ActiveSessions) != 1 || snapshot.ActiveSessions[0].ID != "live" {
		t.Fatalf("active sessions after prune = %+v", snapshot.ActiveSessions)
	}
	if math.Abs(snapshot.DailySpendUSD-0.75) > 1e-12 {
		t.Fatalf("daily spend changed after prune: %v", snapshot.DailySpendUSD)
	}
}

func TestLoadLiveAtFiltersDeadSessionsWithoutMutatingState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	store, err := New(Options{Path: path, LimitUSD: 2, SessionID: "ghost", PID: 999999999, Now: fixedClock(now)})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	snapshot, err := LoadLiveAt(path, now, func(int) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.ActiveSessions) != 0 {
		t.Fatalf("LoadLiveAt counted dead session: %+v", snapshot.ActiveSessions)
	}
	raw, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw.ActiveSessions) != 1 || raw.ActiveSessions[0].ID != "ghost" {
		t.Fatalf("LoadLiveAt mutated state: %+v", raw.ActiveSessions)
	}
}

func TestPruneDeadSessionsRemovesLegacyPIDLessRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.Local)
	legacy := fmt.Sprintf(`{"version":1,"days":{},"sessions":{"old":{"id":"old","started_at":%q,"updated_at":%q,"limit_usd":1}}}`,
		now.Format(time.RFC3339), now.Format(time.RFC3339))
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := PruneDeadSessions(path, now, func(int) bool { return true })
	if err != nil {
		t.Fatalf("PruneDeadSessions: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	snapshot, err := LoadAt(path, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.ActiveSessions) != 0 {
		t.Fatalf("legacy session survived prune: %+v", snapshot.ActiveSessions)
	}
}

// TestStateLockHelperProcess is the child side of the cross-process stress
// test. It is a no-op unless the parent sets KFUSE_STATE_LOCK_HELPER=1.
func TestStateLockHelperProcess(t *testing.T) {
	if os.Getenv("KFUSE_STATE_LOCK_HELPER") != "1" {
		return
	}
	path := os.Getenv("KFUSE_STATE_LOCK_PATH")
	if path == "" {
		t.Fatal("helper state path is missing")
	}
	iterations, err := strconv.Atoi(os.Getenv("KFUSE_STATE_LOCK_ITER"))
	if err != nil || iterations <= 0 {
		t.Fatalf("invalid helper iterations: %v", err)
	}
	store, err := New(Options{
		Path:      path,
		LimitUSD:  10,
		SessionID: "helper-" + strconv.Itoa(os.Getpid()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BeginSession(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < iterations; i++ {
		if _, err := store.AddSpend(0.01); err != nil {
			t.Fatalf("AddSpend: %v", err)
		}
	}
}
