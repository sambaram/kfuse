// Package guard detects repeated failing tool calls and semantically repeated
// outbound agent requests. Identical model/tool/argument/error fingerprints,
// repeated tool-plus-error signatures with varied arguments, or identical
// generic user/tool-result payloads inside the window trip a hard stop before
// more upstream spend is incurred.
package guard

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultThreshold is the number of identical payloads that trips the
	// breaker for generic traffic and non-smart fingerprint modes.
	DefaultThreshold = 3
	// DefaultWindow is the sliding window over which repeats are counted.
	DefaultWindow = 60 * time.Second
	// FileEditTripCount is the number of edits to the same file inside
	// FileEditWindow that trips the breaker in smart mode.
	FileEditTripCount = 8
	// FileEditWindow is the per-path sliding window for repeated edits. It is
	// independent of the short window used for identical payloads. A
	// successful shell command does not clear it.
	FileEditWindow = 15 * time.Minute
	// maxObservations bounds memory even when a broken agent sends requests
	// continuously inside the configured window.
	maxObservations = 4096
	// maxFailureStates bounds consecutive-failure and transient-retry state.
	maxFailureStates = 1024
	// maxErrorTextBytes bounds in-memory error normalization work.
	maxErrorTextBytes = 64 << 10
	// Transient backoff starts at 250ms, doubles per consecutive transient
	// response, and is capped at 2s before jitter.
	backoffBase = 250 * time.Millisecond
	backoffMax  = 2 * time.Second
)

// Mode controls how loop fingerprints normalize tool calls.
type Mode string

const (
	// ModeSmart is the default fingerprinting mode. Shell commands are
	// collapsed to executable + primary subcommand and deterministic errors
	// are compared through an in-memory normalized error hash.
	ModeSmart Mode = "smart"
	// ModeContentFree keeps command-only fingerprinting and never hashes
	// error text. Flag variants collapse, but different errors on the same
	// command share a signature.
	ModeContentFree Mode = "content-free"
	// ModeExact preserves byte-for-byte argument matching.
	ModeExact Mode = "exact"
)

// TransientStatus reports whether an upstream HTTP status is retryable and
// must not count toward the loop breaker (request timeout, rate limit, 5xx).
func TransientStatus(code int) bool {
	return code == 408 || code == 429 || code >= 500
}

var (
	isoTimestampPattern = regexp.MustCompile(
		`\b\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b`,
	)
	uuidPattern = regexp.MustCompile(
		`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`,
	)
	attemptCounterPattern = regexp.MustCompile(
		`(?i)\b((?:attempt|retry)(?:_?(?:count|number|num))?|tries|turn|iteration|loop)([ \t]*[:=#-]?[ \t]*)\d+\b`,
	)
	exitStatusPattern = regexp.MustCompile(`(?i)^exit[ \t]+(?:code|status)(?::|[ \t])[ \t]*[1-9]\d*\b`)

	urlPattern         = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)
	windowsPathPattern = regexp.MustCompile(
		`(?i)\b[A-Z]:\\[^\s"'<>|:]+(?:\\[^\s"'<>|:]+)*`,
	)
	unixPathPattern = regexp.MustCompile(
		`(^|[\s("'=])(/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+)`,
	)
	relativePathPattern = regexp.MustCompile(
		`(^|[\s("'=])((?:\.{0,2}/)?(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+\.[A-Za-z0-9]+)`,
	)
	fileNamePattern = regexp.MustCompile(
		`(?i)\b[A-Za-z0-9._-]+\.(?:go|py|pyi|js|jsx|ts|tsx|mjs|cjs|java|kt|kts|c|h|cc|cpp|cxx|hpp|rs|rb|php|cs|swift|scala|sh|bash|zsh|fish|ps1|sql|ya?ml|json|toml|ini|cfg|conf|md|txt|log|lock|gradle|xml|html|css|scss|less)\b`,
	)
	lineColumnPattern = regexp.MustCompile(`\b\d+:\d+\b`)
	lineSuffixPattern = regexp.MustCompile(`:\d{1,7}\b`)
	lineNumberPattern = regexp.MustCompile(`(?i)\b(?:at\s+)?line\s+#?\d+\b`)
	columnPattern     = regexp.MustCompile(`(?i)\bcolumn\s+#?\d+\b`)
	memoryAddress     = regexp.MustCompile(`\b0x[0-9a-fA-F]+\b`)
	durationPattern   = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|us|µs|ms|s)\b`)
	transientPattern  = regexp.MustCompile(
		`(?i)\b(?:too many requests|rate[ -]?limit(?:ed| exceeded)?|internal server error|bad gateway|service unavailable|gateway timeout|timed out|deadline exceeded|connection reset|connection refused|temporarily unavailable|temporary failure|overloaded)\b`,
	)
	timeoutPattern = regexp.MustCompile(
		`(?i)\b(?:(?:network|connection|request|read|write|operation|context|deadline|socket|i/o)\s+timeout|timeout\s+(?:after|exceeded|waiting))\b`,
	)
	transientStatusPattern = regexp.MustCompile(
		`(?i)\b(?:http(?:\s+status)?|status(?:\s+code)?)\b[^\n]{0,12}\b(?:429|5\d{2})\b`,
	)
	errorCodePattern = regexp.MustCompile(
		`(?i)\b(?:status|error)\s+code\b[^\n]{0,8}\b(?:429|5\d{2})\b`,
	)
)

// Config configures a Detector. Threshold or Window <= 0 disables detection.
type Config struct {
	Threshold int
	Window    time.Duration
	// Mode is ModeSmart (default), ModeContentFree, or ModeExact.
	Mode Mode
	// Now is a test seam. nil means time.Now.
	Now func() time.Time
}

// Signal describes a repeated request. It deliberately carries no request
// content: only the model label, the repeat count, and whether this observation
// crossed the threshold for the first time in the window.
type Signal struct {
	Model string
	// Tool is the sanitized tool name for a repeated failing tool call. It is
	// empty for generic semantic loops.
	Tool  string
	Count int
	First bool
}

// Token identifies one observation so the proxy can report the upstream
// outcome without retaining request or error text.
type Token struct {
	id            uint64
	key           [32]byte
	hasKey        bool
	counted       bool
	toolTransient bool
	// errorSig identifies a smart-mode (tool name + error signature) streak
	// that ignores argument variation. Rollback and transient completion
	// clear it so a rejected or retryable call does not count.
	errorSig    [32]byte
	hasErrorSig bool
}

// Decision is the result of inspecting one outbound request. Token must be
// passed to Complete when the upstream response arrives. Backoff is a
// jittered retry delay after a transient failure; it is zero otherwise.
type Decision struct {
	Signal  Signal
	Tripped bool
	Backoff time.Duration
	Token   Token
}

// Detector counts fingerprint occurrences inside a sliding window.
type Detector struct {
	threshold int
	window    time.Duration
	mode      Mode
	now       func() time.Time

	mu             sync.Mutex
	events         []observation
	head           int
	size           int
	counts         map[[32]byte]int
	fileTimes      map[[32]byte][]time.Time
	failures       map[[32]byte]failureState
	errorSigs      map[[32]byte]failureState
	transient      map[[32]byte]transientState
	completed      map[uint64]struct{}
	completedOrder []uint64
	completedHead  int
	nextID         uint64
}

type observation struct {
	id           uint64
	hash         [32]byte
	secondary    [32]byte
	hasSecondary bool
	counted      bool
	at           time.Time
}

type failureState struct {
	errorHash [32]byte
	count     int
	at        time.Time
}

type transientState struct {
	count int
	at    time.Time
}

// New builds a detector. A nil-safe disabled detector is still returned so the
// proxy can call Observe unconditionally.
func New(cfg Config) *Detector {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	threshold := cfg.Threshold
	if threshold > maxObservations {
		threshold = maxObservations
	}
	capacity := threshold*2 + 1
	if capacity < 64 {
		capacity = 64
	}
	if capacity > maxObservations {
		capacity = maxObservations
	}
	mode := cfg.Mode
	switch mode {
	case ModeSmart, ModeContentFree, ModeExact:
	default:
		mode = ModeSmart
	}
	return &Detector{
		threshold:      threshold,
		window:         cfg.Window,
		mode:           mode,
		now:            cfg.Now,
		events:         make([]observation, capacity),
		counts:         make(map[[32]byte]int),
		fileTimes:      make(map[[32]byte][]time.Time),
		failures:       make(map[[32]byte]failureState),
		errorSigs:      make(map[[32]byte]failureState),
		transient:      make(map[[32]byte]transientState),
		completed:      make(map[uint64]struct{}),
		completedOrder: make([]uint64, 0, maxObservations),
	}
}

// Enabled reports whether loop detection is active.
func (d *Detector) Enabled() bool {
	return d != nil && d.threshold > 0 && d.window > 0
}

// Observe fingerprints the outbound JSON body and records it. It is the
// compatibility wrapper for callers that do not need response completion.
func (d *Detector) Observe(body []byte) (Signal, bool) {
	decision := d.ObserveRequest(body)
	return decision.Signal, decision.Tripped
}

// ObserveRequest fingerprints one outbound request and stages the loop
// decision. The returned Token must be completed when the upstream response
// arrives so transient 429/5xx failures can be discarded.
func (d *Detector) ObserveRequest(body []byte) Decision {
	if !d.Enabled() {
		return Decision{}
	}
	fp, ok := fingerprintForLoop(body, d.mode)
	if !ok {
		return Decision{}
	}
	fp.content = normalizeVolatileContent(fp.content)
	sum := sha256.Sum256([]byte(fp.model + "\x00" + fp.content))
	var secondary [32]byte
	if fp.hasSecondary {
		secondary = sha256.Sum256([]byte(fp.secondary))
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	for d.size > 0 && now.Sub(d.events[d.head].at) > d.window {
		d.expireOldest()
	}
	if d.size == len(d.events) {
		d.expireOldest()
	}

	d.nextID++
	token := Token{id: d.nextID, key: fp.key, hasKey: fp.hasKey}

	// A request arriving after a transient failure is a retry, not evidence of
	// a deterministic loop. Apply backoff; failures are not counted, while a
	// successful retry proceeds and clears the transient streak.
	backoff := time.Duration(0)
	if fp.hasKey {
		if d.transientCountLocked(fp.key, now) > 0 {
			backoff = d.backoffLocked(fp.key, now)
			if !fp.succeeded {
				if fp.transient {
					token.toolTransient = true
					d.bumpTransientLocked(fp.key, now)
				}
				return Decision{
					Signal:  Signal{Model: fp.model, Tool: fp.tool},
					Backoff: backoff,
					Token:   token,
				}
			}
			delete(d.transient, fp.key)
		}
	}

	// Tool-level transient failures (429, 5xx, timeout text) never enter the
	// loop counters. The next identical request receives backoff.
	if fp.transient {
		token.toolTransient = true
		if fp.hasKey {
			d.bumpTransientLocked(fp.key, now)
		}
		return Decision{Signal: Signal{Model: fp.model, Tool: fp.tool}, Token: token}
	}

	if fp.succeeded && fp.hasKey {
		delete(d.failures, fp.key)
		delete(d.transient, fp.key)
	}
	if fp.succeeded && fp.hasErrorSigKey {
		delete(d.errorSigs, fp.errorSigKey)
	}

	d.counts[sum]++
	index := (d.head + d.size) % len(d.events)
	d.events[index] = observation{
		id:           token.id,
		hash:         sum,
		secondary:    secondary,
		hasSecondary: fp.hasSecondary,
		counted:      true,
		at:           now,
	}
	d.size++
	token.counted = true
	count := d.counts[sum]

	fileCount := 0
	if fp.hasSecondary {
		fileCount = d.noteFileEditLocked(secondary, now)
	}
	// Smart deterministic tool failures use the consecutive-error rule below
	// rather than the fixed threshold. Generic traffic, content-free, and
	// exact modes keep the windowed threshold.
	primaryTripped := fp.trippable && count >= d.threshold &&
		!(d.mode == ModeSmart && fp.hasKey)
	fileTripped := fileCount >= FileEditTripCount

	consecutive := 0
	consecutiveTripped := false
	if d.mode == ModeSmart && fp.trippable && fp.hasKey {
		state, ok := d.failures[fp.key]
		if !ok || state.errorHash != fp.errorHash || now.Sub(state.at) > d.window {
			state = failureState{errorHash: fp.errorHash, count: 1}
		} else {
			state.count++
		}
		state.at = now
		if len(d.failures) >= maxFailureStates {
			d.failures = make(map[[32]byte]failureState)
		}
		d.failures[fp.key] = state
		consecutive = state.count
		consecutiveTripped = consecutive >= 2
	}

	// Varied arguments that fail with the same normalized error share a
	// tool-name signature. File edits stay on the per-path counter so distinct
	// files are still progress. Same-argument retries already trip at two via
	// the consecutive counter above; this one uses the configured threshold.
	errorSigCount := 0
	errorSigTripped := false
	if d.mode == ModeSmart && fp.trippable && fp.hasErrorSigKey {
		state, ok := d.errorSigs[fp.errorSigKey]
		if !ok || state.errorHash != fp.errorHash || now.Sub(state.at) > d.window {
			state = failureState{errorHash: fp.errorHash, count: 1}
		} else {
			state.count++
		}
		state.at = now
		if len(d.errorSigs) >= maxFailureStates {
			d.errorSigs = make(map[[32]byte]failureState)
		}
		d.errorSigs[fp.errorSigKey] = state
		errorSigCount = state.count
		errorSigTripped = errorSigCount >= d.threshold
		token.hasErrorSig = true
		token.errorSig = fp.errorSigKey
	}

	tripped := primaryTripped || fileTripped || consecutiveTripped || errorSigTripped
	first := (primaryTripped && count == d.threshold) ||
		(fileTripped && fileCount == FileEditTripCount) ||
		(consecutiveTripped && consecutive == 2) ||
		(errorSigTripped && errorSigCount == d.threshold && consecutive < 2)
	reported := count
	if fileCount > reported {
		reported = fileCount
	}
	if consecutive > reported {
		reported = consecutive
	}
	if errorSigCount > reported {
		reported = errorSigCount
	}
	return Decision{
		Signal:  Signal{Model: fp.model, Tool: fp.tool, Count: reported, First: first},
		Tripped: tripped,
		Backoff: backoff,
		Token:   token,
	}
}

// Complete reports the upstream outcome for a previously observed request.
// Transient responses remove the observation from the counters, reset the
// deterministic failure streak, and raise the retry backoff. Raw error text is
// never passed or retained here.
func (d *Detector) Complete(token Token, transient bool) {
	if d == nil || token.id == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, done := d.completed[token.id]; done {
		return
	}
	d.rememberCompletedLocked(token.id)

	if transient && token.counted {
		d.removeObservationLocked(token.id)
	}
	if !token.hasKey {
		return
	}
	if transient {
		delete(d.failures, token.key)
		if token.hasErrorSig {
			delete(d.errorSigs, token.errorSig)
		}
		d.bumpTransientLocked(token.key, d.now())
		return
	}
	// A tool-level transient already raised the streak when the request was
	// observed; keep it for one retry so the next request receives backoff.
	if !token.toolTransient {
		delete(d.transient, token.key)
	}
}

// Rollback removes a previously observed request from the loop counters. The
// proxy calls it when a request is rejected locally (secret block, unsupported
// body, or pre-flight budget stop) so that a later retry after the user fixes
// the issue is not treated as a repeated loop.
func (d *Detector) Rollback(token Token) {
	if d == nil || token.id == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, done := d.completed[token.id]; done {
		return
	}
	d.rememberCompletedLocked(token.id)
	if token.counted {
		d.removeObservationLocked(token.id)
	}
	if token.hasKey {
		// A locally rejected request must not contribute to a consecutive
		// deterministic-failure streak.
		delete(d.failures, token.key)
	}
	if token.hasErrorSig {
		delete(d.errorSigs, token.errorSig)
	}
}

// removeObservationLocked decrements the counters for one observation and
// marks it uncounted so ring expiry cannot decrement it twice.
func (d *Detector) removeObservationLocked(id uint64) {
	for i := 0; i < d.size; i++ {
		obs := &d.events[(d.head+i)%len(d.events)]
		if obs.id != id || !obs.counted {
			continue
		}
		d.counts[obs.hash]--
		if d.counts[obs.hash] <= 0 {
			delete(d.counts, obs.hash)
		}
		if obs.hasSecondary {
			d.dropFileEditLocked(obs.secondary, obs.at)
		}
		obs.counted = false
		obs.hasSecondary = false
		return
	}
}

func (d *Detector) transientCountLocked(key [32]byte, now time.Time) int {
	state, ok := d.transient[key]
	if !ok {
		return 0
	}
	if now.Sub(state.at) > d.window {
		delete(d.transient, key)
		return 0
	}
	return state.count
}

func (d *Detector) bumpTransientLocked(key [32]byte, now time.Time) {
	state := d.transient[key]
	if state.count > 0 && now.Sub(state.at) > d.window {
		state.count = 0
	}
	state.count++
	state.at = now
	if len(d.transient) >= maxFailureStates {
		d.transient = make(map[[32]byte]transientState)
	}
	d.transient[key] = state
}

// backoffLocked returns a deterministic jittered exponential delay derived
// from the retry key and streak. It never sleeps or stores plaintext.
func (d *Detector) backoffLocked(key [32]byte, now time.Time) time.Duration {
	count := d.transientCountLocked(key, now)
	if count < 1 {
		return 0
	}
	shift := count - 1
	if shift > 3 {
		shift = 3
	}
	delay := backoffBase << uint(shift)
	if delay > backoffMax {
		delay = backoffMax
	}
	material := make([]byte, 0, len(key)+2)
	material = append(material, key[:]...)
	material = append(material, byte(count), byte(count>>8))
	sum := sha256.Sum256(material)
	span := uint64(delay / 2)
	jitter := time.Duration(binary.BigEndian.Uint64(sum[:8]) % (span + 1))
	return delay + jitter
}

func (d *Detector) rememberCompletedLocked(id uint64) {
	capacity := cap(d.completedOrder)
	if capacity == 0 {
		d.completed[id] = struct{}{}
		return
	}
	if len(d.completedOrder) < capacity {
		d.completedOrder = append(d.completedOrder, id)
	} else {
		old := d.completedOrder[d.completedHead]
		delete(d.completed, old)
		d.completedOrder[d.completedHead] = id
		d.completedHead = (d.completedHead + 1) % capacity
	}
	d.completed[id] = struct{}{}
}

func (d *Detector) expireOldest() {
	if d.size == 0 {
		return
	}
	old := d.events[d.head]
	d.events[d.head] = observation{}
	d.head = (d.head + 1) % len(d.events)
	d.size--
	if old.counted {
		d.counts[old.hash]--
		if d.counts[old.hash] <= 0 {
			delete(d.counts, old.hash)
		}
	}
}

// noteFileEditLocked records one edit and returns how many edits to that
// path remain inside FileEditWindow. The short payload window does not
// expire these timestamps, and a later successful command does not either.
func (d *Detector) noteFileEditLocked(key [32]byte, now time.Time) int {
	prev := d.fileTimes[key]
	fresh := make([]time.Time, 0, len(prev)+1)
	for _, at := range prev {
		if now.Sub(at) <= FileEditWindow {
			fresh = append(fresh, at)
		}
	}
	fresh = append(fresh, now)
	if len(fresh) > 64 {
		fresh = fresh[len(fresh)-64:]
	}
	d.fileTimes[key] = fresh
	return len(fresh)
}

// dropFileEditLocked removes one rolled-back edit so a locally rejected
// call does not count toward the file window.
func (d *Detector) dropFileEditLocked(key [32]byte, at time.Time) {
	times := d.fileTimes[key]
	for i := len(times) - 1; i >= 0; i-- {
		if !times[i].Equal(at) {
			continue
		}
		d.fileTimes[key] = append(times[:i], times[i+1:]...)
		if len(d.fileTimes[key]) == 0 {
			delete(d.fileTimes, key)
		}
		return
	}
}

// normalizeVolatileContent removes retry-specific noise while preserving the
// conversational content that distinguishes genuinely different requests.
func normalizeVolatileContent(content string) string {
	content = isoTimestampPattern.ReplaceAllString(content, "<timestamp>")
	content = uuidPattern.ReplaceAllString(content, "<uuid>")
	content = attemptCounterPattern.ReplaceAllString(content, "$1$2<count>")
	return content
}

// fingerprint preserves the original package-level helper contract for
// callers that only need a model/content summary.
func fingerprint(body []byte) (model, content string, ok bool) {
	var payload struct {
		Model    string          `json:"model"`
		Messages []message       `json:"messages"`
		Input    json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", "", false
	}
	content = lastMessageContent(payload.Messages)
	if content == "" && len(payload.Input) > 0 {
		content = inputContent(payload.Input)
	}
	if content == "" {
		return "", "", false
	}
	return payload.Model, content, true
}

// loopFingerprint is the content-free key material for one outbound request.
// Only hashes and sanitized labels leave this function; error text is hashed
// and discarded.
type loopFingerprint struct {
	model     string
	content   string
	tool      string
	trippable bool
	// hasSecondary marks repeated-file-edit tracking in smart mode.
	secondary    string
	hasSecondary bool
	// succeeded resets the consecutive deterministic-failure streak for the
	// same tool/command fingerprint.
	succeeded bool
	// transient marks a retryable tool error that must not be counted.
	transient bool
	// key identifies the command/tool fingerprint for consecutive-failure
	// tracking and transient backoff.
	key    [32]byte
	hasKey bool
	// errorHash is the normalized error hash used only in smart mode.
	errorHash [32]byte
	// errorSigKey groups varied arguments that fail with the same tool and
	// normalized error. File-edit tools leave it unset.
	errorSigKey    [32]byte
	hasErrorSigKey bool
}

// fingerprintForLoop extracts a content-free loop key. A completed tool call is
// identified by model, tool name, normalized arguments, and its error outcome.
// Successful tool calls are retained in the ring for accurate signatures but
// cannot trip it; requests without a paired tool call retain the semantic
// last-user/tool-result fallback for generic API traffic.
func fingerprintForLoop(body []byte, mode Mode) (loopFingerprint, bool) {
	var payload struct {
		Model    string          `json:"model"`
		Messages []message       `json:"messages"`
		Contents []message       `json:"contents"`
		Input    json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return loopFingerprint{}, false
	}

	messages := payload.Messages
	if len(payload.Contents) > 0 {
		messages = append(append([]message(nil), messages...), payload.Contents...)
	}
	if outcome, found := latestToolOutcome(messages, payload.Input); found && outcome.paired {
		fp := loopFingerprint{
			model: payload.Model,
			content: "tool\x00" + outcome.name + "\x00" +
				normalizeToolArguments(outcome.arguments) + "\x00" +
				strconv.FormatBool(outcome.err),
			tool:      outcome.name,
			trippable: outcome.err,
		}
		if mode != ModeExact {
			applyFingerprint(&fp, outcome, mode)
		} else if outcome.err {
			fp.transient = looksTransientError(outcome.output)
		}
		return fp, true
	}

	content := lastMessageContent(payload.Messages)
	if content == "" && len(payload.Input) > 0 {
		content = inputContent(payload.Input)
	}
	if content == "" {
		return loopFingerprint{}, false
	}
	return loopFingerprint{model: payload.Model, content: "content\x00" + content, trippable: true}, true
}

// applyFingerprint collapses shell flag variants and, in smart mode, combines
// the command fingerprint with a normalized error hash. Content-free mode
// keeps command-only signatures; exact mode never reaches this function.
func applyFingerprint(fp *loopFingerprint, outcome toolOutcome, mode Mode) {
	exact := normalizeToolArguments(outcome.arguments)
	if outcome.err {
		fp.transient = looksTransientError(outcome.output)
	}
	base := ""
	if isCommandTool(outcome.name, outcome.arguments) {
		if command := extractCommand(outcome.arguments); command != "" {
			base = baseCommand(command)
		}
	}
	if base != "" {
		fp.key = sha256.Sum256([]byte("cmd\x00" + outcome.name + "\x00" + base))
		fp.hasKey = true
		fp.succeeded = !outcome.err
		if mode == ModeContentFree {
			fp.content = "tool\x00" + outcome.name + "\x00content-free\x00" +
				base + "\x00" + strconv.FormatBool(outcome.err)
			return
		}
		if outcome.err {
			fp.errorHash = hashNormalizedError(outcome.output)
			fp.content = "tool\x00" + outcome.name + "\x00smart\x00" + base +
				"\x00err\x00" + hex.EncodeToString(fp.errorHash[:])
		} else {
			fp.content = "tool\x00" + outcome.name + "\x00smart\x00" + base + "\x00ok"
		}
		return
	}

	// Non-command tools, and command tools whose command could not be parsed.
	path := ""
	if mode == ModeSmart && isFileEditTool(outcome.name) {
		path = extractFilePath(outcome.arguments)
	}
	switch {
	case path != "":
		fp.key = sha256.Sum256([]byte("file\x00" + outcome.name + "\x00" + path))
		fp.hasKey = true
		fp.secondary = outcome.name + "\x00" + path
		fp.hasSecondary = true
	case mode == ModeSmart:
		fp.key = sha256.Sum256([]byte("args\x00" + outcome.name + "\x00" + exact))
		fp.hasKey = true
	}
	// Search and read tools keep an exact argument hash above, and also a
	// tool-plus-error signature so the same failure with a different path
	// still counts. File edits stay per-path: distinct files are progress.
	if mode == ModeSmart && !isFileEditTool(outcome.name) {
		fp.errorSigKey = toolErrorSigKey(outcome.name)
		fp.hasErrorSigKey = true
	}
	if mode != ModeSmart {
		return
	}
	fp.succeeded = !outcome.err
	if outcome.err {
		fp.errorHash = hashNormalizedError(outcome.output)
		fp.content = "tool\x00" + outcome.name + "\x00smart-args\x00" + exact +
			"\x00err\x00" + hex.EncodeToString(fp.errorHash[:])
	} else {
		fp.content = "tool\x00" + outcome.name + "\x00smart-args\x00" + exact + "\x00ok"
	}
}

// normalizeErrorText removes volatile diagnostic noise before hashing. It
// never leaves this package and its output is never persisted.
func normalizeErrorText(text string) string {
	if len(text) > maxErrorTextBytes {
		text = text[:maxErrorTextBytes]
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	text = urlPattern.ReplaceAllString(text, "<url>")
	text = windowsPathPattern.ReplaceAllString(text, "<path>")
	text = unixPathPattern.ReplaceAllString(text, "$1<path>")
	text = relativePathPattern.ReplaceAllString(text, "$1<path>")
	text = fileNamePattern.ReplaceAllString(text, "<path>")
	text = isoTimestampPattern.ReplaceAllString(text, "<timestamp>")
	text = lineColumnPattern.ReplaceAllString(text, "<line>:<col>")
	text = lineSuffixPattern.ReplaceAllString(text, ":<line>")
	text = lineNumberPattern.ReplaceAllString(text, "line <line>")
	text = columnPattern.ReplaceAllString(text, "column <column>")
	text = memoryAddress.ReplaceAllString(text, "<addr>")
	text = durationPattern.ReplaceAllString(text, "<duration>")
	text = uuidPattern.ReplaceAllString(text, "<uuid>")
	return strings.Join(strings.Fields(text), " ")
}

func hashNormalizedError(text string) [32]byte {
	return sha256.Sum256([]byte(normalizeErrorText(text)))
}

// looksTransientError recognizes retryable failures in tool output. The text
// is inspected in memory only and never retained.
func looksTransientError(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	return transientPattern.MatchString(text) ||
		transientStatusPattern.MatchString(text) ||
		errorCodePattern.MatchString(text) ||
		timeoutPattern.MatchString(text)
}

var commandToolNames = map[string]struct{}{
	"bash": {}, "sh": {}, "shell": {}, "zsh": {}, "exec": {}, "execute": {},
	"execute_command": {}, "run_command": {}, "terminal": {}, "local_shell": {},
	"run_terminal_cmd": {}, "shell_command": {},
}

// isCommandTool recognizes shell/command tools by name or by a command/cmd
// argument key.
func isCommandTool(name, arguments string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	if _, ok := commandToolNames[normalized]; ok {
		return true
	}
	for _, marker := range []string{"command", "shell", "terminal", "bash"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	trimmed := strings.TrimSpace(arguments)
	if !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal([]byte(trimmed), &object) != nil {
		return false
	}
	_, hasCommand := object["command"]
	_, hasCmd := object["cmd"]
	return hasCommand || hasCmd
}

// extractCommand returns the shell command carried by command/cmd arguments.
func extractCommand(arguments string) string {
	trimmed := strings.TrimSpace(arguments)
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var object map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &object) == nil {
			for _, key := range []string{"command", "cmd"} {
				raw, ok := object[key]
				if !ok {
					continue
				}
				var command string
				if json.Unmarshal(raw, &command) == nil && strings.TrimSpace(command) != "" {
					return command
				}
			}
		}
		return ""
	}
	if strings.HasPrefix(trimmed, "\"") {
		var command string
		if json.Unmarshal([]byte(trimmed), &command) == nil {
			return command
		}
		return ""
	}
	return trimmed
}

// extractFilePath returns the target path carried by common edit-tool argument
// shapes.
func extractFilePath(arguments string) string {
	trimmed := strings.TrimSpace(arguments)
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var object map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &object) != nil {
			return ""
		}
		for _, key := range []string{
			"file_path", "path", "file", "filename", "target_file", "target",
		} {
			raw, ok := object[key]
			if !ok {
				continue
			}
			var path string
			if json.Unmarshal(raw, &path) == nil {
				if path = strings.TrimSpace(path); path != "" {
					return path
				}
			}
		}
		return ""
	}
	if strings.HasPrefix(trimmed, "\"") {
		var path string
		if json.Unmarshal([]byte(trimmed), &path) == nil {
			return strings.TrimSpace(path)
		}
		return ""
	}
	return trimmed
}

// toolErrorSigKey identifies a tool for the varied-argument error streak.
// The normalized error hash is stored beside it, not inside the key, so a
// changed error resets the count.
func toolErrorSigKey(name string) [32]byte {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	return sha256.Sum256([]byte("errsig\x00" + normalized))
}

// isFileEditTool recognizes file mutation tools. The primary hash stays exact;
// the secondary signature is used only for repeated-edit tracking.
func isFileEditTool(name string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	for _, marker := range []string{
		"edit_file", "write_file", "str_replace", "apply_patch",
		"replace_in_file", "create_file", "edit", "write", "replace", "patch",
	} {
		if normalized == marker || strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

var subcommandExecutables = map[string]struct{}{
	"go": {}, "git": {}, "cargo": {}, "npm": {}, "pnpm": {}, "yarn": {},
	"bun": {}, "docker": {}, "kubectl": {}, "helm": {}, "pip": {},
	"pip3": {}, "uv": {}, "poetry": {}, "dotnet": {}, "mvn": {}, "gradle": {},
	"make": {}, "terraform": {}, "aws": {}, "gcloud": {}, "az": {},
}

// baseCommand reduces a shell command to its executable and primary
// subcommand, stripping flags and their values. Executables without
// subcommands keep only the executable name so `pytest`, `pytest -v`, and
// `pytest tests/` share one retry signature.
func baseCommand(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	i := 0
	for i < len(fields) && isEnvAssignment(fields[i]) {
		i++
	}
	for i < len(fields) {
		switch executableBase(fields[i]) {
		case "sudo", "env", "time", "nohup", "command", "exec":
			i++
			for i < len(fields) && isEnvAssignment(fields[i]) {
				i++
			}
			continue
		}
		break
	}
	if i >= len(fields) {
		return ""
	}
	exe := executableBase(fields[i])
	if exe == "" {
		return ""
	}
	i++
	if _, hasSubcommands := subcommandExecutables[exe]; !hasSubcommands {
		return exe
	}

	sub := ""
	for i < len(fields) {
		token := strings.Trim(fields[i], `"'`)
		i++
		if token == "" || token == "--" {
			continue
		}
		if strings.HasPrefix(token, "-") {
			if !strings.Contains(token, "=") && i < len(fields) &&
				!strings.HasPrefix(fields[i], "-") {
				i++
			}
			continue
		}
		sub = token
		break
	}
	if sub == "" {
		return exe
	}
	switch exe {
	case "npm", "pnpm", "yarn", "bun":
		if sub == "run" || sub == "exec" {
			for i < len(fields) {
				token := strings.Trim(fields[i], `"'`)
				i++
				if token == "" || token == "--" || strings.HasPrefix(token, "-") {
					continue
				}
				return exe + " " + sub + " " + token
			}
		}
	}
	return exe + " " + sub
}

func executableBase(token string) string {
	token = strings.Trim(token, `"'`)
	token = strings.ReplaceAll(token, `\`, "/")
	if index := strings.LastIndex(token, "/"); index >= 0 {
		token = token[index+1:]
	}
	token = strings.ToLower(token)
	return strings.TrimSuffix(token, ".exe")
}

func isEnvAssignment(token string) bool {
	key, _, ok := strings.Cut(token, "=")
	if !ok || key == "" {
		return false
	}
	for i, r := range key {
		switch {
		case r == '_':
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

type message struct {
	Role         string               `json:"role"`
	Type         string               `json:"type"`
	Content      json.RawMessage      `json:"content"`
	Output       json.RawMessage      `json:"output"`
	Parts        json.RawMessage      `json:"parts"`
	Name         string               `json:"name"`
	ToolCallID   string               `json:"tool_call_id"`
	IsError      bool                 `json:"is_error"`
	ToolCalls    []toolCallDefinition `json:"tool_calls"`
	FunctionCall *toolFunction        `json:"function_call"`
}

type toolCallDefinition struct {
	ID        string          `json:"id"`
	Function  toolFunction    `json:"function"`
	Type      string          `json:"type"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	Args      json.RawMessage `json:"args"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolFunction struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolOutcome struct {
	paired    bool
	name      string
	arguments string
	// output is transient in-memory tool text used only for error hashing and
	// transient classification. It is never logged or persisted.
	output string
	err    bool
}

type toolObject struct {
	Type              string              `json:"type"`
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	ToolUseID         string              `json:"tool_use_id"`
	ToolCallID        string              `json:"tool_call_id"`
	CallID            string              `json:"call_id"`
	Arguments         json.RawMessage     `json:"arguments"`
	Args              json.RawMessage     `json:"args"`
	Input             json.RawMessage     `json:"input"`
	Content           json.RawMessage     `json:"content"`
	Output            json.RawMessage     `json:"output"`
	Response          json.RawMessage     `json:"response"`
	IsError           bool                `json:"is_error"`
	Function          *toolFunction       `json:"function"`
	FunctionCall      *toolCallDefinition `json:"function_call"`
	FunctionCallCamel *toolCallDefinition `json:"functionCall"`
	FunctionResp      *toolResponse       `json:"functionResponse"`
}

type toolResponse struct {
	Name     string          `json:"name"`
	Response json.RawMessage `json:"response"`
}

type toolCallRef struct {
	name      string
	arguments string
}

func latestToolOutcome(messages []message, input json.RawMessage) (toolOutcome, bool) {
	callsByID := make(map[string]toolCallRef)
	callsByName := make(map[string]toolCallRef)
	var latest toolOutcome
	found := false

	register := func(call toolCallRef, id string) {
		if call.name == "" {
			return
		}
		if id != "" {
			callsByID[id] = call
		}
		callsByName[call.name] = call
	}
	record := func(id, name string, output json.RawMessage, explicitError bool) {
		call, paired := callsByID[id]
		if !paired && name != "" {
			call, paired = callsByName[name]
		}
		if name == "" {
			name = call.name
		}
		latest = toolOutcome{
			paired:    paired,
			name:      name,
			arguments: call.arguments,
			output:    toolOutputText(output),
			err:       explicitError || toolOutputIsError(output),
		}
		found = true
	}

	for _, msg := range messages {
		for _, call := range msg.ToolCalls {
			register(toolCallFromDefinition(call), call.ID)
		}
		if msg.FunctionCall != nil {
			register(toolCallRef{name: msg.FunctionCall.Name, arguments: rawArgumentText(msg.FunctionCall.Arguments)}, "")
		}
		if isToolResultMessage(msg) {
			record(msg.ToolCallID, msg.Name, msg.Content, msg.IsError)
		}
		walkToolContent(msg.Content, register, record)
		walkToolContent(msg.Parts, register, record)
	}
	if len(input) > 0 {
		walkToolInput(input, register, record)
	}
	return latest, found
}

func isToolResultMessage(msg message) bool {
	return msg.Role == "tool" ||
		msg.Role == "function" ||
		msg.Type == "function_call_output"
}

func toolCallFromDefinition(call toolCallDefinition) toolCallRef {
	name := call.Name
	if name == "" {
		name = call.Function.Name
	}
	arguments := call.Arguments
	if len(arguments) == 0 {
		arguments = call.Function.Arguments
	}
	if len(arguments) == 0 {
		arguments = call.Input
	}
	if len(arguments) == 0 {
		arguments = call.Args
	}
	return toolCallRef{name: name, arguments: rawArgumentText(arguments)}
}

func walkToolContent(raw json.RawMessage, register func(toolCallRef, string), record func(string, string, json.RawMessage, bool)) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed[0] != '[' {
		return
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return
	}
	for _, item := range items {
		walkToolObject(item, register, record)
	}
}

func walkToolInput(raw json.RawMessage, register func(toolCallRef, string), record func(string, string, json.RawMessage, bool)) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed[0] == '"' {
		return
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return
		}
		for _, item := range items {
			walkToolObject(item, register, record)
		}
		return
	}
	if trimmed[0] == '{' {
		walkToolObject(raw, register, record)
	}
}

func walkToolObject(raw json.RawMessage, register func(toolCallRef, string), record func(string, string, json.RawMessage, bool)) {
	var item toolObject
	if json.Unmarshal(raw, &item) != nil {
		return
	}

	switch {
	case item.FunctionCall != nil:
		register(toolCallFromDefinition(*item.FunctionCall), firstNonEmpty(item.ID, item.FunctionCall.ID, item.CallID))
	case item.FunctionCallCamel != nil:
		register(toolCallFromDefinition(*item.FunctionCallCamel), firstNonEmpty(item.ID, item.FunctionCallCamel.ID, item.CallID))
	case item.Function != nil:
		register(toolCallFromDefinition(toolCallDefinition{Function: *item.Function}), firstNonEmpty(item.ID, item.CallID))
	case item.Type == "tool_use" || item.Type == "function_call":
		register(toolCallRef{name: item.Name, arguments: rawArgumentText(firstRaw(item.Arguments, item.Input, item.Args))},
			firstNonEmpty(item.ID, item.CallID, item.ToolCallID))
	}

	output := firstRaw(item.Output, item.Content, item.Response)
	if item.FunctionResp != nil {
		output = item.FunctionResp.Response
		record(firstNonEmpty(item.CallID, item.ToolCallID), item.FunctionResp.Name, output, item.IsError)
		return
	}
	if item.Type == "tool_result" || item.Type == "function_call_output" {
		record(firstNonEmpty(item.ToolUseID, item.CallID, item.ToolCallID), item.Name, output, item.IsError)
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func firstRaw(values ...json.RawMessage) json.RawMessage {
	for _, value := range values {
		if len(value) > 0 && strings.TrimSpace(string(value)) != "null" {
			return value
		}
	}
	return nil
}

func rawArgumentText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if trimmed[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			return text
		}
	}
	return trimmed
}

func normalizeToolArguments(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err == nil {
		var trailing any
		if decoder.Decode(&trailing) == nil {
			return strings.Join(strings.Fields(raw), " ")
		}
		encoded, err := json.Marshal(value)
		if err == nil {
			return string(encoded)
		}
	}
	return strings.Join(strings.Fields(raw), " ")
}

// toolOutputText returns the most meaningful in-memory text for error hashing.
// Structured tool errors commonly carry the message under error/message/stderr
// rather than a text content part.
func toolOutputText(raw json.RawMessage) string {
	text := toolOutputTextRaw(raw)
	if len(text) > maxErrorTextBytes {
		return text[:maxErrorTextBytes]
	}
	return text
}

func toolOutputTextRaw(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if trimmed[0] == '{' {
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) == nil {
			for _, key := range []string{
				"error", "message", "stderr", "stdout", "output", "content",
				"details", "detail",
			} {
				value, ok := object[key]
				if !ok {
					continue
				}
				var text string
				if json.Unmarshal(value, &text) == nil && strings.TrimSpace(text) != "" {
					return text
				}
			}
		}
		return trimmed
	}
	if text := extractContent(raw); text != "" {
		return text
	}
	return trimmed
}

func toolOutputIsError(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}
	if trimmed[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return textLooksLikeToolError(trimmed)
		}
		inner := strings.TrimSpace(text)
		if (strings.HasPrefix(inner, "{") || strings.HasPrefix(inner, "[")) && toolOutputIsError(json.RawMessage(inner)) {
			return true
		}
		return textLooksLikeToolError(text)
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) == nil {
			for _, item := range items {
				if toolOutputIsError(item) {
					return true
				}
			}
		}
		return textLooksLikeToolError(extractContent(raw))
	}
	if trimmed[0] == '{' {
		var object map[string]any
		if json.Unmarshal(raw, &object) == nil {
			if explicitToolErrorObject(object) {
				return true
			}
		}
		text := extractContent(raw)
		if text != "" {
			return textLooksLikeToolError(text)
		}
		return textLooksLikeToolError(trimmed)
	}
	return textLooksLikeToolError(trimmed)
}

func explicitToolErrorObject(object map[string]any) bool {
	if value, ok := object["is_error"].(bool); ok && value {
		return true
	}
	if value, ok := object["error"]; ok && value != nil {
		switch typed := value.(type) {
		case string:
			return strings.TrimSpace(typed) != ""
		case bool:
			return typed
		default:
			return true
		}
	}
	if value, ok := object["success"].(bool); ok && !value {
		return true
	}
	if value, ok := object["ok"].(bool); ok && !value {
		return true
	}
	if status, ok := object["status"].(string); ok {
		switch strings.ToLower(strings.TrimSpace(status)) {
		case "error", "failed", "failure":
			return true
		}
	}
	return false
}

func textLooksLikeToolError(text string) bool {
	text = strings.ToLower(strings.TrimSpace(text))
	if text == "" {
		return false
	}
	if exitStatusPattern.MatchString(text) {
		return true
	}
	for _, prefix := range []string{
		"error:", "error -", "error (", "error code ", "error message ",
		"error occurred", "error while ", "error executing", "error running",
		"failed:", "failed ", "failure:", "failure ",
		"exception:", "exception ", "panic:", "panic ", "fatal:", "fatal ",
		"permission denied", "access denied", "command failed", "tool error",
		"traceback (most recent call last)",
		"cannot ", "could not ", "unable to ", "not found:",
	} {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

func lastMessageContent(messages []message) string {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if !isConversational(m.Role, m.Type) {
			continue
		}
		if text := extractContent(m.Content); text != "" {
			return text
		}
		if text := extractContent(m.Output); text != "" {
			return text
		}
	}
	return ""
}

func isConversational(role, typ string) bool {
	switch role {
	case "user", "tool", "function":
		return true
	}
	switch typ {
	case "tool_result", "function_call_output":
		return true
	}
	return false
}

func inputContent(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if trimmed[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			return text
		}
		return ""
	}
	if trimmed[0] == '[' {
		var items []message
		if json.Unmarshal(raw, &items) != nil {
			return ""
		}
		return lastMessageContent(items)
	}
	var item message
	if json.Unmarshal(raw, &item) == nil && isConversational(item.Role, item.Type) {
		if text := extractContent(item.Content); text != "" {
			return text
		}
		return extractContent(item.Output)
	}
	return ""
}

// extractContent returns the text carried by a string, a content-part array,
// or a nested tool-result object. Parts are joined with NUL so concatenation
// cannot create a collision between different part boundaries.
func extractContent(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	switch trimmed[0] {
	case '"':
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return ""
		}
		return text
	case '[':
		var parts []json.RawMessage
		if json.Unmarshal(raw, &parts) != nil {
			return ""
		}
		texts := make([]string, 0, len(parts))
		for _, part := range parts {
			if text := extractContent(part); text != "" {
				texts = append(texts, text)
			}
		}
		return strings.Join(texts, "\x00")
	case '{':
		var part struct {
			Text    string          `json:"text"`
			Content json.RawMessage `json:"content"`
			Output  json.RawMessage `json:"output"`
		}
		if json.Unmarshal(raw, &part) != nil {
			return ""
		}
		texts := make([]string, 0, 3)
		if part.Text != "" {
			texts = append(texts, part.Text)
		}
		if text := extractContent(part.Content); text != "" {
			texts = append(texts, text)
		}
		if text := extractContent(part.Output); text != "" {
			texts = append(texts, text)
		}
		return strings.Join(texts, "\x00")
	default:
		return ""
	}
}
