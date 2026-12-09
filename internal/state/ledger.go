package state

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"
)

// DefaultFlushInterval is the background dirty-state flush cadence.
const DefaultFlushInterval = time.Second

// Ledger accumulates spend and sanitized receipt counters in memory and
// periodically merges them into the persistent state file. The hot path takes
// only an in-process mutex; disk I/O and the cross-process advisory lock run on
// the flush ticker or at explicit hard-stop/shutdown points.
type Ledger struct {
	store    *Store
	now      func() time.Time
	interval time.Duration
	warn     func(error)

	flushMu sync.Mutex

	mu      sync.RWMutex
	pending map[string]*ledgerDelta
	base    ledgerBase
	topUps  topUpCache
	lastErr error

	cancel  context.CancelFunc
	done    chan struct{}
	started bool
}

// LedgerOptions configures an in-memory ledger. Zero values use production
// defaults.
type LedgerOptions struct {
	Now      func() time.Time
	Interval time.Duration
	// Warn receives errors. Passing a sync.Once-backed writer keeps the live
	// log quiet during an outage.
	Warn func(error)
}

// LedgerSnapshot is a consistent in-memory view for the end-of-session
// receipt. It combines persisted totals with unflushed deltas.
type LedgerSnapshot struct {
	DailySpendUSD     float64
	EstimatedSavedUSD float64
	DailyLoopTrips    int
	GuardrailBlocks   int
	BudgetTrips       int
	ShadowTrips       int
	SecretRedacted    map[string]int
	SecretBlocked     map[string]int
	ShadowBlocked     map[string]int
	ModelCosts        map[string]float64
	ToolLoops         map[string]int

	SessionSpendUSD   float64
	SessionSavedUSD   float64
	SessionLoopTrips  int
	SessionModelCosts map[string]float64
	SessionToolLoops  map[string]int
}

type ledgerDelta struct {
	spendMicros        int64
	savedMicros        int64
	budgetTrips        int
	loopTrips          int
	guardrailBlocks    int
	shadowTrips        int
	secretRedacted     map[string]int
	secretBlocked      map[string]int
	shadowBlocked      map[string]int
	modelMicros        map[string]int64
	toolLoops          map[string]int
	sessionSpendMicros int64
	sessionSavedMicros int64
	sessionLoopTrips   int
	sessionModelMicros map[string]int64
	sessionToolLoops   map[string]int
}

type ledgerBase struct {
	day                string
	dailySpendMicros   int64
	dailySavedMicros   int64
	dailyBudgetTrips   int
	dailyLoopTrips     int
	guardrailBlocks    int
	shadowTrips        int
	secretRedacted     map[string]int
	secretBlocked      map[string]int
	shadowBlocked      map[string]int
	modelMicros        map[string]int64
	toolLoops          map[string]int
	sessionSpendMicros int64
	sessionSavedMicros int64
	sessionLoopTrips   int
	sessionModelMicros map[string]int64
	sessionToolLoops   map[string]int
}

type topUpCache struct {
	sessionUSD float64
	dailyUSD   float64
}

// NewLedger creates and initializes a ledger. The caller owns the Store and is
// responsible for BeginSession before constructing the ledger.
func NewLedger(store *Store, opts LedgerOptions) (*Ledger, error) {
	if store == nil {
		return nil, fmt.Errorf("ledger requires a state store")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultFlushInterval
	}
	ledger := &Ledger{
		store:    store,
		now:      now,
		interval: interval,
		warn:     opts.Warn,
		pending:  make(map[string]*ledgerDelta),
	}
	if err := ledger.Refresh(); err != nil {
		return nil, fmt.Errorf("initialize ledger: %w", err)
	}
	return ledger, nil
}

// Start launches the background flush/refresh ticker. It is idempotent.
func (l *Ledger) Start() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.started {
		l.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.done = make(chan struct{})
	l.started = true
	l.mu.Unlock()
	go l.loop(ctx, l.done)
}

// Close stops the ticker and flushes remaining deltas synchronously.
func (l *Ledger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	cancel, done := l.cancel, l.done
	l.cancel, l.done, l.started = nil, nil, false
	l.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	return l.Flush()
}

func (l *Ledger) loop(ctx context.Context, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(l.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.tick()
		}
	}
}

func (l *Ledger) tick() {
	if err := l.Flush(); err != nil {
		l.report(err)
	}
	if err := l.Refresh(); err != nil {
		l.report(err)
	}
}

func (l *Ledger) report(err error) {
	if err != nil && l.warn != nil {
		l.warn(err)
	}
}

// AddSpend records a charge in memory and returns today's total.
func (l *Ledger) AddSpend(costUSD float64) (float64, error) {
	if costUSD < 0 || math.IsNaN(costUSD) || math.IsInf(costUSD, 0) {
		return 0, fmt.Errorf("charge must be a non-negative finite USD amount")
	}
	if costUSD == 0 {
		return l.DailySpent()
	}
	micros := USDToMicros(costUSD)
	now := l.now()
	l.mu.Lock()
	delta := l.currentDeltaLocked(now)
	delta.spendMicros += micros
	delta.sessionSpendMicros += micros
	total, err := l.dailySpentLocked(now)
	l.mu.Unlock()
	return total, err
}

// DailySpent returns today's persisted plus unflushed spend without touching
// the disk. A prior flush failure is returned so a daily cap can fail closed.
func (l *Ledger) DailySpent() (float64, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.dailySpentLocked(l.now())
}

func (l *Ledger) dailySpentLocked(now time.Time) (float64, error) {
	today := now.Format(dateLayout)
	total := int64(0)
	if l.base.day == today {
		total += l.base.dailySpendMicros
	}
	if delta := l.pending[today]; delta != nil {
		total += delta.spendMicros
	}
	return MicrosToUSD(total), l.lastErr
}

// TopUps returns the cached top-up allowances. The ticker refreshes them, and
// the tracker can force a refresh when the breaker is tripped.
func (l *Ledger) TopUps() (sessionUSD, dailyUSD float64, err error) {
	if l == nil {
		return 0, 0, nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.topUps.sessionUSD, l.topUps.dailyUSD, nil
}

// RefreshTopUps reads external top-ups under the advisory lock. When the value
// changes it flushes pending local spend before returning.
func (l *Ledger) RefreshTopUps() error {
	if l == nil {
		return nil
	}
	_, sessionTop, dailyTop, err := l.store.ReadState(l.now())
	if err != nil {
		l.mu.Lock()
		l.lastErr = err
		l.mu.Unlock()
		l.report(err)
		return err
	}
	l.mu.Lock()
	changed := sessionTop != l.topUps.sessionUSD || dailyTop != l.topUps.dailyUSD
	l.topUps = topUpCache{sessionUSD: sessionTop, dailyUSD: dailyTop}
	l.mu.Unlock()
	if changed {
		return l.Flush()
	}
	return nil
}

// Refresh reloads persisted daily totals and top-ups so another kfuse process's
// spend and external top-ups are visible within one tick.
func (l *Ledger) Refresh() error {
	if l == nil {
		return nil
	}
	// Serialize with Flush so a refresh cannot replace the base between a
	// successful merge and its base.apply, which would double count the batch.
	l.flushMu.Lock()
	snapshot, sessionTop, dailyTop, err := l.store.ReadState(l.now())
	if err != nil {
		l.flushMu.Unlock()
		l.mu.Lock()
		l.lastErr = err
		l.mu.Unlock()
		l.report(err)
		return err
	}
	l.mu.Lock()
	changed := sessionTop != l.topUps.sessionUSD || dailyTop != l.topUps.dailyUSD
	l.base.setSnapshot(snapshot, l.store.SessionID())
	l.topUps = topUpCache{sessionUSD: sessionTop, dailyUSD: dailyTop}
	l.mu.Unlock()
	l.flushMu.Unlock()
	if changed {
		return l.Flush()
	}
	return nil
}

// Flush merges every pending day batch into state.json under the advisory
// lock. Failed batches are retained for the next tick.
func (l *Ledger) Flush() error {
	if l == nil {
		return nil
	}
	l.flushMu.Lock()
	defer l.flushMu.Unlock()

	l.mu.Lock()
	if len(l.pending) == 0 {
		l.mu.Unlock()
		return nil
	}
	batches := l.pending
	l.pending = make(map[string]*ledgerDelta)
	sessionID := l.store.SessionID()
	l.mu.Unlock()

	now := l.now()
	var failed map[string]*ledgerDelta
	var firstErr error
	for day, batch := range batches {
		if batch == nil || batch.empty() {
			continue
		}
		result, err := l.store.MergeDelta(batch.toDelta(day, sessionID), now)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			if failed == nil {
				failed = make(map[string]*ledgerDelta)
			}
			failed[day] = batch
			continue
		}
		l.mu.Lock()
		l.base.apply(day, batch, result)
		l.mu.Unlock()
	}
	if len(failed) > 0 {
		l.mu.Lock()
		for day, batch := range failed {
			if existing := l.pending[day]; existing != nil {
				existing.merge(batch)
			} else {
				l.pending[day] = batch
			}
		}
		l.lastErr = firstErr
		l.mu.Unlock()
		l.report(firstErr)
		return firstErr
	}
	l.mu.Lock()
	l.lastErr = nil
	l.mu.Unlock()
	return nil
}

// RecordSecrets adds sanitized finding counts to the pending day/session.
func (l *Ledger) RecordSecrets(findings []SecretFinding, blocked bool) {
	if l == nil || len(findings) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delta := l.currentDeltaLocked(l.now())
	target := &delta.secretRedacted
	if blocked {
		target = &delta.secretBlocked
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
}

// RecordShadowSecrets adds sanitized counts for requests shadow mode allowed
// through even though active protection would have blocked them.
func (l *Ledger) RecordShadowSecrets(findings []SecretFinding) {
	if l == nil || len(findings) == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delta := l.currentDeltaLocked(l.now())
	if delta.shadowBlocked == nil {
		delta.shadowBlocked = make(map[string]int)
	}
	for _, finding := range findings {
		if finding.Type == "" || finding.Count <= 0 {
			continue
		}
		delta.shadowBlocked[finding.Type] += finding.Count
	}
}

// RecordShadowTrip increments the hypothetical trip count.
func (l *Ledger) RecordShadowTrip() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.currentDeltaLocked(l.now()).shadowTrips++
	l.mu.Unlock()
}

// RecordBudgetTrip increments today's hard-stop counter in memory.
func (l *Ledger) RecordBudgetTrip() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.currentDeltaLocked(l.now()).budgetTrips++
	l.mu.Unlock()
}

// RecordLoopTrip increments loop counters and records the estimated saved
// spend. tool may be empty for generic semantic loops.
func (l *Ledger) RecordLoopTrip(tool string, savedUSD float64) {
	if l == nil {
		return
	}
	micros := USDToMicros(savedUSD)
	l.mu.Lock()
	defer l.mu.Unlock()
	delta := l.currentDeltaLocked(l.now())
	delta.loopTrips++
	delta.sessionLoopTrips++
	delta.savedMicros += micros
	delta.sessionSavedMicros += micros
	if tool != "" {
		if delta.toolLoops == nil {
			delta.toolLoops = make(map[string]int)
		}
		if delta.sessionToolLoops == nil {
			delta.sessionToolLoops = make(map[string]int)
		}
		delta.toolLoops[tool]++
		delta.sessionToolLoops[tool]++
	}
}

// RecordGuardrail counts one denied tool call. The rule id stays in the audit
// log; this counter is a number only.
func (l *Ledger) RecordGuardrail() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.currentDeltaLocked(l.now()).guardrailBlocks++
	l.mu.Unlock()
}

// RecordSaved adds a conservative avoided-spend estimate, for example a
// pre-flight request stopped before egress.
func (l *Ledger) RecordSaved(savedUSD float64) {
	if l == nil || savedUSD <= 0 {
		return
	}
	micros := USDToMicros(savedUSD)
	l.mu.Lock()
	defer l.mu.Unlock()
	delta := l.currentDeltaLocked(l.now())
	delta.savedMicros += micros
	delta.sessionSavedMicros += micros
}

// ObserveCharge attributes a completed charge to a sanitized model label.
func (l *Ledger) ObserveCharge(provider, model string, costUSD float64) {
	if l == nil || costUSD <= 0 {
		return
	}
	key := model
	if key == "" {
		key = provider
	}
	if key == "" {
		key = "unknown"
	}
	micros := USDToMicros(costUSD)
	l.mu.Lock()
	defer l.mu.Unlock()
	delta := l.currentDeltaLocked(l.now())
	if delta.modelMicros == nil {
		delta.modelMicros = make(map[string]int64)
	}
	if delta.sessionModelMicros == nil {
		delta.sessionModelMicros = make(map[string]int64)
	}
	delta.modelMicros[key] += micros
	delta.sessionModelMicros[key] += micros
}

// Snapshot returns a receipt-friendly in-memory view.
func (l *Ledger) Snapshot() LedgerSnapshot {
	if l == nil {
		return LedgerSnapshot{}
	}
	now := l.now()
	today := now.Format(dateLayout)
	l.mu.RLock()
	defer l.mu.RUnlock()

	out := LedgerSnapshot{
		DailySpendUSD:     MicrosToUSD(l.base.dailySpendMicros),
		EstimatedSavedUSD: MicrosToUSD(l.base.dailySavedMicros),
		DailyLoopTrips:    l.base.dailyLoopTrips,
		GuardrailBlocks:   l.base.guardrailBlocks,
		BudgetTrips:       l.base.dailyBudgetTrips,
		ShadowTrips:       l.base.shadowTrips,
		SecretRedacted:    cloneCounts(l.base.secretRedacted),
		SecretBlocked:     cloneCounts(l.base.secretBlocked),
		ShadowBlocked:     cloneCounts(l.base.shadowBlocked),
		ModelCosts:        microsToUSDMap(l.base.modelMicros),
		ToolLoops:         cloneCounts(l.base.toolLoops),
		SessionSpendUSD:   MicrosToUSD(l.base.sessionSpendMicros),
		SessionSavedUSD:   MicrosToUSD(l.base.sessionSavedMicros),
		SessionLoopTrips:  l.base.sessionLoopTrips,
		SessionModelCosts: microsToUSDMap(l.base.sessionModelMicros),
		SessionToolLoops:  cloneCounts(l.base.sessionToolLoops),
	}
	if l.base.day != today {
		out.DailySpendUSD = 0
		out.EstimatedSavedUSD = 0
		out.DailyLoopTrips = 0
		out.GuardrailBlocks = 0
		out.BudgetTrips = 0
		out.ShadowTrips = 0
		out.SecretRedacted = nil
		out.SecretBlocked = nil
		out.ShadowBlocked = nil
		out.ModelCosts = nil
		out.ToolLoops = nil
	}
	for day, delta := range l.pending {
		if delta == nil {
			continue
		}
		if day == today {
			out.DailySpendUSD += MicrosToUSD(delta.spendMicros)
			out.EstimatedSavedUSD += MicrosToUSD(delta.savedMicros)
			out.DailyLoopTrips += delta.loopTrips
			out.GuardrailBlocks += delta.guardrailBlocks
			out.BudgetTrips += delta.budgetTrips
			out.ShadowTrips += delta.shadowTrips
			mergeCounts(&out.SecretRedacted, delta.secretRedacted)
			mergeCounts(&out.SecretBlocked, delta.secretBlocked)
			mergeCounts(&out.ShadowBlocked, delta.shadowBlocked)
			mergeMicros(&out.ModelCosts, delta.modelMicros)
			mergeInts(&out.ToolLoops, delta.toolLoops)
		}
		out.SessionSpendUSD += MicrosToUSD(delta.sessionSpendMicros)
		out.SessionSavedUSD += MicrosToUSD(delta.sessionSavedMicros)
		out.SessionLoopTrips += delta.sessionLoopTrips
		mergeMicros(&out.SessionModelCosts, delta.sessionModelMicros)
		mergeInts(&out.SessionToolLoops, delta.sessionToolLoops)
	}
	return out
}

func (l *Ledger) currentDeltaLocked(now time.Time) *ledgerDelta {
	key := now.Format(dateLayout)
	delta := l.pending[key]
	if delta == nil {
		delta = &ledgerDelta{}
		l.pending[key] = delta
	}
	return delta
}

func (d *ledgerDelta) empty() bool {
	return d.spendMicros == 0 && d.savedMicros == 0 && d.budgetTrips == 0 &&
		d.loopTrips == 0 && d.guardrailBlocks == 0 && d.shadowTrips == 0 && len(d.secretRedacted) == 0 &&
		len(d.secretBlocked) == 0 && len(d.shadowBlocked) == 0 &&
		len(d.modelMicros) == 0 && len(d.toolLoops) == 0 &&
		d.sessionSpendMicros == 0 && d.sessionSavedMicros == 0 &&
		d.sessionLoopTrips == 0 && len(d.sessionModelMicros) == 0 &&
		len(d.sessionToolLoops) == 0
}

func (d *ledgerDelta) merge(other *ledgerDelta) {
	if other == nil {
		return
	}
	d.spendMicros += other.spendMicros
	d.savedMicros += other.savedMicros
	d.budgetTrips += other.budgetTrips
	d.loopTrips += other.loopTrips
	d.guardrailBlocks += other.guardrailBlocks
	d.shadowTrips += other.shadowTrips
	d.sessionSpendMicros += other.sessionSpendMicros
	d.sessionSavedMicros += other.sessionSavedMicros
	d.sessionLoopTrips += other.sessionLoopTrips
	mergeCounts(&d.secretRedacted, other.secretRedacted)
	mergeCounts(&d.secretBlocked, other.secretBlocked)
	mergeCounts(&d.shadowBlocked, other.shadowBlocked)
	mergeMicrosInts(&d.modelMicros, other.modelMicros)
	mergeInts(&d.toolLoops, other.toolLoops)
	mergeMicrosInts(&d.sessionModelMicros, other.sessionModelMicros)
	mergeInts(&d.sessionToolLoops, other.sessionToolLoops)
}

func (d *ledgerDelta) toDelta(day, sessionID string) Delta {
	return Delta{
		Day:                day,
		SpendMicros:        d.spendMicros,
		SavedMicros:        d.savedMicros,
		BudgetTrips:        d.budgetTrips,
		LoopTrips:          d.loopTrips,
		GuardrailBlocks:    d.guardrailBlocks,
		ShadowTrips:        d.shadowTrips,
		SecretRedacted:     cloneCounts(d.secretRedacted),
		SecretBlocked:      cloneCounts(d.secretBlocked),
		ShadowBlocked:      cloneCounts(d.shadowBlocked),
		ModelMicros:        cloneMicros(d.modelMicros),
		ToolLoops:          cloneCounts(d.toolLoops),
		SessionID:          sessionID,
		SessionSpendMicros: d.sessionSpendMicros,
		SessionSavedMicros: d.sessionSavedMicros,
		SessionLoopTrips:   d.sessionLoopTrips,
		SessionModelMicros: cloneMicros(d.sessionModelMicros),
		SessionToolLoops:   cloneCounts(d.sessionToolLoops),
	}
}

func (b *ledgerBase) setSnapshot(snapshot Snapshot, sessionID string) {
	b.day = snapshot.Date
	b.dailySpendMicros = USDToMicros(snapshot.DailySpendUSD)
	b.dailySavedMicros = USDToMicros(snapshot.EstimatedSavedUSD)
	b.dailyBudgetTrips = snapshot.BudgetTrips
	b.dailyLoopTrips = snapshot.DailyLoopTrips
	b.guardrailBlocks = snapshot.GuardrailBlocks
	b.shadowTrips = snapshot.ShadowTrips
	b.secretRedacted = cloneCounts(snapshot.SecretRedacted)
	b.secretBlocked = cloneCounts(snapshot.SecretBlocked)
	b.shadowBlocked = cloneCounts(snapshot.ShadowBlocked)
	b.modelMicros = usdMapToMicros(snapshot.DailyModelCosts)
	b.toolLoops = cloneCounts(snapshot.DailyToolLoops)
	b.sessionSpendMicros = 0
	b.sessionSavedMicros = 0
	b.sessionLoopTrips = 0
	b.sessionModelMicros = nil
	b.sessionToolLoops = nil
	for _, session := range snapshot.ActiveSessions {
		if session.ID != sessionID {
			continue
		}
		b.sessionSpendMicros = USDToMicros(session.SpendUSD)
		b.sessionSavedMicros = USDToMicros(session.EstimatedSavedUSD)
		b.sessionLoopTrips = session.LoopTrips
		b.sessionModelMicros = usdMapToMicros(session.ModelCosts)
		b.sessionToolLoops = cloneCounts(session.ToolLoops)
		break
	}
}

func (b *ledgerBase) apply(day string, delta *ledgerDelta, result MergeResult) {
	if b.day == day {
		b.dailySpendMicros += delta.spendMicros
		b.dailySavedMicros += delta.savedMicros
		b.dailyBudgetTrips += delta.budgetTrips
		b.dailyLoopTrips += delta.loopTrips
		b.guardrailBlocks += delta.guardrailBlocks
		b.shadowTrips += delta.shadowTrips
		mergeCounts(&b.secretRedacted, delta.secretRedacted)
		mergeCounts(&b.secretBlocked, delta.secretBlocked)
		mergeCounts(&b.shadowBlocked, delta.shadowBlocked)
		mergeMicrosInts(&b.modelMicros, delta.modelMicros)
		mergeInts(&b.toolLoops, delta.toolLoops)
	}
	b.sessionSpendMicros = USDToMicros(result.SessionSpendUSD)
	b.sessionSavedMicros += delta.sessionSavedMicros
	b.sessionLoopTrips += delta.sessionLoopTrips
	mergeMicrosInts(&b.sessionModelMicros, delta.sessionModelMicros)
	mergeInts(&b.sessionToolLoops, delta.sessionToolLoops)
}

func mergeMicrosInts(target *map[string]int64, source map[string]int64) {
	if len(source) == 0 {
		return
	}
	if *target == nil {
		*target = make(map[string]int64)
	}
	for key, value := range source {
		if key != "" && value > 0 {
			(*target)[key] += value
		}
	}
}

func cloneMicros(source map[string]int64) map[string]int64 {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]int64, len(source))
	for key, value := range source {
		out[key] = value
	}
	return out
}

func microsToUSDMap(source map[string]int64) map[string]float64 {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]float64, len(source))
	for key, value := range source {
		out[key] = MicrosToUSD(value)
	}
	return out
}

func usdMapToMicros(source map[string]float64) map[string]int64 {
	if len(source) == 0 {
		return nil
	}
	out := make(map[string]int64, len(source))
	for key, value := range source {
		out[key] = USDToMicros(value)
	}
	return out
}
