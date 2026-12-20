// Package state persists kfuse's per-day spend and sanitized finding counters
// in ~/.kfuse/state.json. Writes are guarded by an OS advisory lock on
// state.json.lock and published with an atomic temp-file rename so concurrent
// kfuse processes cannot corrupt the file or lose updates. Request bodies and
// secret values never enter this package.
package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/sambaram/kfuse/internal/proc"
)

const (
	// Version is the on-disk schema version.
	Version = 1

	dateLayout = "2006-01-02"
	// maxDays bounds retained history so the state file cannot grow forever.
	maxDays = 31
	// maxSessionAge removes abandoned session entries left by a crash.
	maxSessionAge = 24 * time.Hour
	// lockWait bounds contention between kfuse processes.
	lockWait = 2 * time.Second

	dirPerm  = 0o700
	filePerm = 0o600
)

// Day is the accounting for one local calendar date.
type Day struct {
	SpendUSD float64 `json:"spend_usd"`
	// SecretRedacted and SecretBlocked count sanitized findings by type.
	SecretRedacted  map[string]int `json:"secret_redacted,omitempty"`
	SecretBlocked   map[string]int `json:"secret_blocked,omitempty"`
	ShadowBlocked   map[string]int `json:"shadow_would_block,omitempty"`
	BudgetTrips     int            `json:"budget_trips,omitempty"`
	ShadowTrips     int            `json:"shadow_would_trip,omitempty"`
	LoopTrips       int            `json:"loop_trips,omitempty"`
	GuardrailBlocks int            `json:"guardrail_blocks,omitempty"`
	// EstimatedSavedUSD is a conservative estimate of spend avoided by loop
	// and pre-flight hard stops on this date.
	EstimatedSavedUSD float64 `json:"estimated_saved_usd,omitempty"`
	// ModelCosts and ToolLoops are sanitized metadata for the receipt. They
	// contain model/tool labels only, never prompts or secret values.
	ModelCosts map[string]float64 `json:"model_costs,omitempty"`
	ToolLoops  map[string]int     `json:"tool_loops,omitempty"`
	// TopUpUSD is extra daily allowance granted through `kfuse topup` for this
	// date. Running trackers add it to the configured daily cap.
	TopUpUSD float64 `json:"topup_usd,omitempty"`
	// LastSessionSpendUSD / LastSessionEndedAt describe the most recently
	// finished session on this date.
	LastSessionSpendUSD float64 `json:"last_session_spend_usd,omitempty"`
	LastSessionLimitUSD float64 `json:"last_session_limit_usd,omitempty"`
	LastSessionEndedAt  string  `json:"last_session_ended_at,omitempty"`
}

// Session is an in-flight kfuse process.
type Session struct {
	ID        string `json:"id"`
	StartedAt string `json:"started_at"`
	UpdatedAt string `json:"updated_at"`
	// PID is the OS process that owns this session. Zero means a legacy
	// record that cannot be verified and is pruned as stale.
	PID      int     `json:"pid,omitempty"`
	LimitUSD float64 `json:"limit_usd"`
	SpendUSD float64 `json:"spend_usd"`
	// TopUpUSD is extra session allowance granted while this session is
	// active. It is layered on top of the limit passed at startup.
	TopUpUSD float64 `json:"topup_usd,omitempty"`
	// Receipt metadata for the active session.
	EstimatedSavedUSD float64            `json:"estimated_saved_usd,omitempty"`
	LoopTrips         int                `json:"loop_trips,omitempty"`
	ModelCosts        map[string]float64 `json:"model_costs,omitempty"`
	ToolLoops         map[string]int     `json:"tool_loops,omitempty"`
}

type fileState struct {
	Version   int                 `json:"version"`
	Days      map[string]*Day     `json:"days"`
	Sessions  map[string]*Session `json:"sessions,omitempty"`
	UpdatedAt string              `json:"updated_at,omitempty"`
}

// SecretFinding is a sanitized finding count. Type is a credential family
// label; no candidate value is ever stored.
type SecretFinding struct {
	Type  string
	Count int
}

// Snapshot is a read-only view for `kfuse status` and `kfuse watch`.
type Snapshot struct {
	Date                string
	DailySpendUSD       float64
	DailyTopUpUSD       float64
	DailyLoopTrips      int
	GuardrailBlocks     int
	DailyModelCosts     map[string]float64
	DailyToolLoops      map[string]int
	SecretRedacted      map[string]int
	SecretBlocked       map[string]int
	ShadowBlocked       map[string]int
	BudgetTrips         int
	ShadowTrips         int
	EstimatedSavedUSD   float64
	ActiveSessions      []Session
	LastSessionSpendUSD float64
	LastSessionLimitUSD float64
	LastSessionEndedAt  string
	StatePath           string
}

// Delta is one in-memory accounting batch merged into state.json under the
// advisory lock. Money uses integer micro-USD to avoid hot-path float drift.
type Delta struct {
	Day             string
	SpendMicros     int64
	SavedMicros     int64
	BudgetTrips     int
	LoopTrips       int
	GuardrailBlocks int
	ShadowTrips     int
	SecretRedacted  map[string]int
	SecretBlocked   map[string]int
	ShadowBlocked   map[string]int
	ModelMicros     map[string]int64
	ToolLoops       map[string]int

	SessionID          string
	SessionSpendMicros int64
	SessionSavedMicros int64
	SessionLoopTrips   int
	SessionModelMicros map[string]int64
	SessionToolLoops   map[string]int
}

// MergeResult returns the post-merge persisted totals.
type MergeResult struct {
	DailySpendUSD   float64
	DailyTopUpUSD   float64
	SessionSpendUSD float64
	SessionTopUpUSD float64
}

// TopUpResult describes a hot budget top-up. AmountUSD is the requested
// increment; DailyTopUpUSD is today's cumulative top-up; SessionsUpdated is
// the number of active sessions that received the same session allowance.
type TopUpResult struct {
	AmountUSD       float64
	DailyTopUpUSD   float64
	SessionsUpdated int
}

// Options configures a Store. Zero values are safe for production.
type Options struct {
	// Path defaults to ~/.kfuse/state.json.
	Path string
	// LimitUSD is recorded on the active session for `kfuse status`.
	LimitUSD float64
	// SessionID defaults to a random identifier.
	SessionID string
	// PID overrides the owning process ID recorded on this store's session.
	// Zero uses the current process PID.
	PID int
	// Now overrides the clock in tests.
	Now func() time.Time
}

// Store performs locked read-modify-write cycles on one state file.
type Store struct {
	path   string
	id     string
	pid    int
	limit  float64
	now    func() time.Time
	pathMu *sync.Mutex
}

// pathLocks serializes stores in this process so concurrent goroutines do not
// spin on the cross-process lock file.
var pathLocks sync.Map // map[string]*sync.Mutex

func lockFor(path string) *sync.Mutex {
	value, _ := pathLocks.LoadOrStore(path, &sync.Mutex{})
	return value.(*sync.Mutex)
}

// DefaultDir returns ~/.kfuse.
func DefaultDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse"), nil
}

// DefaultPath returns ~/.kfuse/state.json.
func DefaultPath() (string, error) {
	dir, err := DefaultDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "state.json"), nil
}

// New creates a store. The state file is created lazily by BeginSession or the
// first recorded event.
func New(opts Options) (*Store, error) {
	path := opts.Path
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return nil, err
		}
	}
	if opts.LimitUSD < 0 || math.IsNaN(opts.LimitUSD) || math.IsInf(opts.LimitUSD, 0) {
		return nil, fmt.Errorf("session limit must be a non-negative finite USD amount")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	id := opts.SessionID
	if id == "" {
		var err error
		id, err = newSessionID()
		if err != nil {
			return nil, err
		}
	}
	pid := opts.PID
	if pid == 0 {
		pid = os.Getpid()
	}
	return &Store{
		path:   path,
		id:     id,
		pid:    pid,
		limit:  opts.LimitUSD,
		now:    now,
		pathMu: lockFor(path),
	}, nil
}

func newSessionID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate session id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// Path returns the state file location.
func (s *Store) Path() string { return s.path }

// SessionID returns this process's session identifier.
func (s *Store) SessionID() string { return s.id }

// BeginSession registers the active session and ensures today's day record
// exists. It is safe to call more than once.
func (s *Store) BeginSession() error {
	return s.update(func(st *fileState, now time.Time) error {
		dayFor(st, now)
		if _, ok := st.Sessions[s.id]; !ok {
			stamp := now.Format(time.RFC3339)
			st.Sessions[s.id] = &Session{
				ID:        s.id,
				StartedAt: stamp,
				UpdatedAt: stamp,
				PID:       s.pid,
				LimitUSD:  s.limit,
			}
		}
		return nil
	})
}

// AddSpend persists a charge and returns today's total. It satisfies
// budget.DailyMeter.
func (s *Store) AddSpend(costUSD float64) (float64, error) {
	if costUSD < 0 || math.IsNaN(costUSD) || math.IsInf(costUSD, 0) {
		return 0, fmt.Errorf("charge must be a non-negative finite USD amount")
	}
	if costUSD == 0 {
		return s.DailySpent()
	}
	var spent float64
	err := s.update(func(st *fileState, now time.Time) error {
		day := dayFor(st, now)
		day.SpendUSD += costUSD
		spent = day.SpendUSD
		stamp := now.Format(time.RFC3339)
		session, ok := st.Sessions[s.id]
		if !ok {
			session = &Session{ID: s.id, StartedAt: stamp, PID: s.pid, LimitUSD: s.limit}
			st.Sessions[s.id] = session
		}
		session.SpendUSD += costUSD
		session.UpdatedAt = stamp
		return nil
	})
	return spent, err
}

// DailySpent returns today's persisted spend. A different local date (or a
// missing file) reports zero without rewriting the file.
func (s *Store) DailySpent() (float64, error) {
	st, err := s.load()
	if err != nil {
		return 0, err
	}
	day := st.Days[s.now().Format(dateLayout)]
	if day == nil {
		return 0, nil
	}
	return day.SpendUSD, nil
}

// RecordSecrets adds sanitized finding counts by type.
func (s *Store) RecordSecrets(findings []SecretFinding, blocked bool) error {
	if len(findings) == 0 {
		return nil
	}
	return s.update(func(st *fileState, now time.Time) error {
		day := dayFor(st, now)
		target := &day.SecretRedacted
		if blocked {
			target = &day.SecretBlocked
		}
		if *target == nil {
			*target = make(map[string]int)
		}
		for _, finding := range findings {
			if finding.Type == "" || finding.Count <= 0 {
				continue
			}
			(*target)[finding.Type] += finding.Count
		}
		return nil
	})
}

// RecordShadowSecrets adds sanitized counts for requests that shadow mode
// allowed through even though active protection would have blocked them.
func (s *Store) RecordShadowSecrets(findings []SecretFinding) error {
	if len(findings) == 0 {
		return nil
	}
	return s.update(func(st *fileState, now time.Time) error {
		day := dayFor(st, now)
		if day.ShadowBlocked == nil {
			day.ShadowBlocked = make(map[string]int)
		}
		for _, finding := range findings {
			if finding.Type == "" || finding.Count <= 0 {
				continue
			}
			day.ShadowBlocked[finding.Type] += finding.Count
		}
		return nil
	})
}

// RecordShadowTrip increments the hypothetical trip count.
func (s *Store) RecordShadowTrip() error {
	return s.update(func(st *fileState, now time.Time) error {
		dayFor(st, now).ShadowTrips++
		return nil
	})
}

// RecordShadowSavings persists an estimated amount that active protection
// would have saved. It is called once when a shadow session ends.
func (s *Store) RecordShadowSavings(amountUSD float64) error {
	if amountUSD <= 0 || math.IsNaN(amountUSD) || math.IsInf(amountUSD, 0) {
		return nil
	}
	return s.update(func(st *fileState, now time.Time) error {
		dayFor(st, now).EstimatedSavedUSD += amountUSD
		return nil
	})
}

// RecordLoopTrip persists loop metadata and a conservative estimated saving.
// It is the direct-write fallback when the in-memory ledger is unavailable.
func (s *Store) RecordLoopTrip(tool string, savedUSD float64) error {
	if savedUSD < 0 || math.IsNaN(savedUSD) || math.IsInf(savedUSD, 0) {
		savedUSD = 0
	}
	return s.update(func(st *fileState, now time.Time) error {
		day := dayFor(st, now)
		day.LoopTrips++
		day.EstimatedSavedUSD += savedUSD
		if tool != "" {
			if day.ToolLoops == nil {
				day.ToolLoops = make(map[string]int)
			}
			day.ToolLoops[tool]++
		}
		if session := st.Sessions[s.id]; session != nil {
			session.LoopTrips++
			session.EstimatedSavedUSD += savedUSD
			if tool != "" {
				if session.ToolLoops == nil {
					session.ToolLoops = make(map[string]int)
				}
				session.ToolLoops[tool]++
			}
			session.UpdatedAt = now.Format(time.RFC3339)
		}
		return nil
	})
}

// RecordGuardrail increments the metadata-only count of denied tool calls.
func (s *Store) RecordGuardrail() error {
	return s.update(func(st *fileState, now time.Time) error {
		dayFor(st, now).GuardrailBlocks++
		return nil
	})
}

// RecordSaved persists a conservative avoided-spend estimate, such as a
// pre-flight request stopped before egress.
func (s *Store) RecordSaved(savedUSD float64) error {
	if savedUSD <= 0 || math.IsNaN(savedUSD) || math.IsInf(savedUSD, 0) {
		return nil
	}
	return s.update(func(st *fileState, now time.Time) error {
		day := dayFor(st, now)
		day.EstimatedSavedUSD += savedUSD
		if session := st.Sessions[s.id]; session != nil {
			session.EstimatedSavedUSD += savedUSD
			session.UpdatedAt = now.Format(time.RFC3339)
		}
		return nil
	})
}

// RecordBudgetTrip increments today's hard-stop count.
func (s *Store) RecordBudgetTrip() error {
	return s.update(func(st *fileState, now time.Time) error {
		dayFor(st, now).BudgetTrips++
		return nil
	})
}

// TopUp adds extra allowance to today's daily cap and to every active session.
// The read-modify-write cycle uses the same OS advisory lock and atomic rename
// as spend accounting, so concurrent top-ups and charges cannot lose updates.
func (s *Store) TopUp(amountUSD float64) (TopUpResult, error) {
	if amountUSD <= 0 || math.IsNaN(amountUSD) || math.IsInf(amountUSD, 0) {
		return TopUpResult{}, fmt.Errorf("top-up must be a positive finite USD amount")
	}
	result := TopUpResult{AmountUSD: amountUSD}
	err := s.update(func(st *fileState, now time.Time) error {
		day := dayFor(st, now)
		day.TopUpUSD += amountUSD
		result.DailyTopUpUSD = day.TopUpUSD
		stamp := now.Format(time.RFC3339)
		for _, session := range st.Sessions {
			session.TopUpUSD += amountUSD
			session.UpdatedAt = stamp
			result.SessionsUpdated++
		}
		return nil
	})
	return result, err
}

// TopUps returns extra allowance granted through `kfuse topup`: the amount for
// this store's session and the amount for the current local day. Missing
// records report zero. The tracker polls this so a running proxy picks up a
// top-up on its next request without a restart.
func (s *Store) TopUps() (sessionUSD, dailyUSD float64, err error) {
	_, sessionUSD, dailyUSD, err = s.ReadState(s.now())
	return sessionUSD, dailyUSD, err
}

// ReadState returns today's snapshot and this session's/day's top-ups under
// the advisory lock. The ledger uses it to initialize and refresh without
// racing a flush or an external `kfuse topup`.
func (s *Store) ReadState(now time.Time) (Snapshot, float64, float64, error) {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()

	var snapshot Snapshot
	var sessionTopUp, dailyTopUp float64
	err := s.withFileLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		snapshot = snapshotFrom(st, s.path, now)
		if day := st.Days[now.Format(dateLayout)]; day != nil {
			dailyTopUp = day.TopUpUSD
		}
		if session := st.Sessions[s.id]; session != nil {
			sessionTopUp = session.TopUpUSD
		}
		return nil
	})
	return snapshot, sessionTopUp, dailyTopUp, err
}

// MergeDelta adds one in-memory accounting batch to state.json under the same
// advisory lock and atomic rename as direct writes. A concurrent top-up or
// another process's spend is preserved because only deltas are added.
func (s *Store) MergeDelta(d Delta, now time.Time) (MergeResult, error) {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()

	var result MergeResult
	err := s.withFileLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		prune(st, now)
		key := d.Day
		if key == "" {
			key = now.Format(dateLayout)
		}
		day := dayByKey(st, key)
		day.SpendUSD += MicrosToUSD(d.SpendMicros)
		day.EstimatedSavedUSD += MicrosToUSD(d.SavedMicros)
		day.BudgetTrips += d.BudgetTrips
		day.LoopTrips += d.LoopTrips
		day.GuardrailBlocks += d.GuardrailBlocks
		day.ShadowTrips += d.ShadowTrips
		mergeCounts(&day.SecretRedacted, d.SecretRedacted)
		mergeCounts(&day.SecretBlocked, d.SecretBlocked)
		mergeCounts(&day.ShadowBlocked, d.ShadowBlocked)
		mergeMicros(&day.ModelCosts, d.ModelMicros)
		mergeInts(&day.ToolLoops, d.ToolLoops)
		result.DailySpendUSD = day.SpendUSD
		result.DailyTopUpUSD = day.TopUpUSD

		if d.SessionID != "" {
			stamp := now.Format(time.RFC3339)
			session, ok := st.Sessions[d.SessionID]
			if !ok {
				session = &Session{ID: d.SessionID, StartedAt: stamp, PID: s.pid, LimitUSD: s.limit}
				st.Sessions[d.SessionID] = session
			}
			session.SpendUSD += MicrosToUSD(d.SessionSpendMicros)
			session.EstimatedSavedUSD += MicrosToUSD(d.SessionSavedMicros)
			session.LoopTrips += d.SessionLoopTrips
			mergeMicros(&session.ModelCosts, d.SessionModelMicros)
			mergeInts(&session.ToolLoops, d.SessionToolLoops)
			session.UpdatedAt = stamp
			result.SessionSpendUSD = session.SpendUSD
			result.SessionTopUpUSD = session.TopUpUSD
		}
		return saveFile(s.path, st, now)
	})
	return result, err
}

// USDToMicros converts USD to integer micro-dollars with rounding.
func USDToMicros(value float64) int64 {
	return int64(math.Round(value * 1_000_000))
}

// MicrosToUSD converts integer micro-dollars back to USD.
func MicrosToUSD(micros int64) float64 {
	return float64(micros) / 1_000_000
}

func dayByKey(st *fileState, key string) *Day {
	day := st.Days[key]
	if day == nil {
		day = &Day{}
		st.Days[key] = day
	}
	return day
}

func mergeCounts(target *map[string]int, source map[string]int) {
	if len(source) == 0 {
		return
	}
	if *target == nil {
		*target = make(map[string]int)
	}
	for key, value := range source {
		if key != "" && value > 0 {
			(*target)[key] += value
		}
	}
}

func mergeInts(target *map[string]int, source map[string]int) {
	mergeCounts(target, source)
}

func mergeMicros(target *map[string]float64, source map[string]int64) {
	if len(source) == 0 {
		return
	}
	if *target == nil {
		*target = make(map[string]float64)
	}
	for key, micros := range source {
		if key != "" && micros > 0 {
			(*target)[key] += MicrosToUSD(micros)
		}
	}
}

// EndSession removes the active session and records its final spend.
func (s *Store) EndSession() error {
	return s.update(func(st *fileState, now time.Time) error {
		session, ok := st.Sessions[s.id]
		if !ok {
			return nil
		}
		day := dayFor(st, now)
		day.LastSessionSpendUSD = session.SpendUSD
		day.LastSessionLimitUSD = session.LimitUSD + session.TopUpUSD
		day.LastSessionEndedAt = now.Format(time.RFC3339)
		delete(st.Sessions, s.id)
		return nil
	})
}

// PruneDeadSessions removes active sessions owned by processes that no longer
// exist on this OS. Legacy records without a PID are treated as stale. The
// read-modify-write cycle uses the same advisory lock and atomic rename as
// spend accounting.
func (s *Store) PruneDeadSessions(alive func(int) bool) (int, error) {
	if alive == nil {
		alive = proc.Alive
	}
	s.pathMu.Lock()
	defer s.pathMu.Unlock()

	now := s.now()
	removed := 0
	err := s.withFileLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		before := len(st.Sessions)
		prune(st, now)
		pruneDeadSessions(st, alive)
		removed = before - len(st.Sessions)
		if removed == 0 {
			return nil
		}
		return saveFile(s.path, st, now)
	})
	return removed, err
}

// PruneDeadSessions prunes stale active sessions from path under the state
// advisory lock. An empty path uses ~/.kfuse/state.json.
func PruneDeadSessions(path string, now time.Time, alive func(int) bool) (int, error) {
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return 0, err
		}
	}
	if now.IsZero() {
		now = time.Now()
	}
	store := &Store{path: path, now: func() time.Time { return now }, pathMu: lockFor(path)}
	return store.PruneDeadSessions(alive)
}

func pruneDeadSessions(st *fileState, alive func(int) bool) {
	for id, session := range st.Sessions {
		if session == nil || session.PID <= 0 || !alive(session.PID) {
			delete(st.Sessions, id)
		}
	}
}

// LoadLiveAt reads a snapshot like LoadAt but omits active sessions whose
// owning process no longer exists, without modifying the state file.
func LoadLiveAt(path string, now time.Time, alive func(int) bool) (Snapshot, error) {
	st, err := loadFile(path)
	if err != nil {
		return Snapshot{}, err
	}
	if alive == nil {
		alive = proc.Alive
	}
	pruneDeadSessions(st, alive)
	return snapshotFrom(st, path, now), nil
}

// Load reads a snapshot for the default path.
func Load() (Snapshot, error) {
	path, err := DefaultPath()
	if err != nil {
		return Snapshot{}, err
	}
	return LoadAt(path, time.Now())
}

// LoadAt reads a snapshot as of now. A missing state file is not an error.
func LoadAt(path string, now time.Time) (Snapshot, error) {
	st, err := loadFile(path)
	if err != nil {
		return Snapshot{}, err
	}
	return snapshotFrom(st, path, now), nil
}

func snapshotFrom(st *fileState, path string, now time.Time) Snapshot {
	today := now.Format(dateLayout)
	snapshot := Snapshot{
		Date:      today,
		StatePath: path,
	}
	if day := st.Days[today]; day != nil {
		snapshot.DailySpendUSD = day.SpendUSD
		snapshot.DailyTopUpUSD = day.TopUpUSD
		snapshot.DailyLoopTrips = day.LoopTrips
		snapshot.GuardrailBlocks = day.GuardrailBlocks
		snapshot.DailyModelCosts = cloneCosts(day.ModelCosts)
		snapshot.DailyToolLoops = cloneCounts(day.ToolLoops)
		snapshot.SecretRedacted = cloneCounts(day.SecretRedacted)
		snapshot.SecretBlocked = cloneCounts(day.SecretBlocked)
		snapshot.ShadowBlocked = cloneCounts(day.ShadowBlocked)
		snapshot.BudgetTrips = day.BudgetTrips
		snapshot.ShadowTrips = day.ShadowTrips
		snapshot.EstimatedSavedUSD = day.EstimatedSavedUSD
		snapshot.LastSessionSpendUSD = day.LastSessionSpendUSD
		snapshot.LastSessionLimitUSD = day.LastSessionLimitUSD
		snapshot.LastSessionEndedAt = day.LastSessionEndedAt
	}
	for _, session := range st.Sessions {
		clone := *session
		clone.ModelCosts = cloneCosts(session.ModelCosts)
		clone.ToolLoops = cloneCounts(session.ToolLoops)
		snapshot.ActiveSessions = append(snapshot.ActiveSessions, clone)
	}
	sort.Slice(snapshot.ActiveSessions, func(i, j int) bool {
		return snapshot.ActiveSessions[i].StartedAt < snapshot.ActiveSessions[j].StartedAt
	})
	return snapshot
}

func cloneCosts(source map[string]float64) map[string]float64 {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]float64, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}

func cloneCounts(source map[string]int) map[string]int {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]int, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}

func (s *Store) update(mutate func(*fileState, time.Time) error) error {
	s.pathMu.Lock()
	defer s.pathMu.Unlock()

	now := s.now()
	return s.withFileLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		prune(st, now)
		if err := mutate(st, now); err != nil {
			return err
		}
		return saveFile(s.path, st, now)
	})
}

func (s *Store) load() (*fileState, error) {
	return loadFile(s.path)
}

func loadFile(path string) (*fileState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return emptyState(), nil
		}
		return nil, fmt.Errorf("read state %s: %w", path, err)
	}
	var st fileState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}
	if st.Version != Version {
		return nil, fmt.Errorf("state %s: unsupported version %d", path, st.Version)
	}
	if st.Days == nil {
		st.Days = make(map[string]*Day)
	}
	if st.Sessions == nil {
		st.Sessions = make(map[string]*Session)
	}
	return &st, nil
}

func emptyState() *fileState {
	return &fileState{
		Version:  Version,
		Days:     make(map[string]*Day),
		Sessions: make(map[string]*Session),
	}
}

func dayFor(st *fileState, now time.Time) *Day {
	key := now.Format(dateLayout)
	day := st.Days[key]
	if day == nil {
		day = &Day{}
		st.Days[key] = day
	}
	return day
}

func prune(st *fileState, now time.Time) {
	cutoff := now.AddDate(0, 0, -maxDays).Format(dateLayout)
	for key := range st.Days {
		if key < cutoff {
			delete(st.Days, key)
		}
	}
	sessionCutoff := now.Add(-maxSessionAge)
	for id, session := range st.Sessions {
		updated, err := time.Parse(time.RFC3339, session.UpdatedAt)
		if err != nil || updated.Before(sessionCutoff) {
			delete(st.Sessions, id)
		}
	}
}

func saveFile(path string, st *fileState, now time.Time) error {
	st.UpdatedAt = now.UTC().Format(time.RFC3339)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	_ = os.Chmod(dir, dirPerm)
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary state file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(filePerm); err != nil {
		return fmt.Errorf("set state file permissions: %w", err)
	}
	encoder := json.NewEncoder(tmp)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(st); err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close state: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish state: %w", err)
	}
	return nil
}

func (s *Store) withFileLock(fn func() error) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	_ = os.Chmod(dir, dirPerm)
	lockPath := s.path + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, filePerm)
	if err != nil {
		return fmt.Errorf("open state lock %s: %w", lockPath, err)
	}
	defer f.Close()
	if err := lockFile(f, time.Now().Add(lockWait)); err != nil {
		return fmt.Errorf("acquire state lock %s: %w", lockPath, err)
	}
	defer func() { _ = unlockFile(f) }()
	return fn()
}

// Reset removes the state file and lock file. It is intended for tests and
// explicit user cleanup; the proxy never calls it.
func Reset(path string) error {
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return err
		}
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(path + ".lock"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
