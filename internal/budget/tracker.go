package budget

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
)

const (
	tokensPerMillion = 1_000_000.0
	// maxSSELineBytes bounds memory retained for a single partial SSE line.
	// Usage events are tiny; large content/tool deltas are simply skipped.
	maxSSELineBytes = 1 << 20
)

// ErrBudgetExceeded is returned by the proxy body reader when the circuit
// breaker trips. Returning an error makes httputil.ReverseProxy abort the
// response instead of finishing it normally.
var ErrBudgetExceeded = errors.New("kfuse: session budget limit exceeded")

// Usage is a normalized, billable token delta.
//
// For Anthropic, Input excludes cache-write and cache-read tokens. For OpenAI,
// Input excludes cached prompt tokens; OpenAI usage reports cached tokens as a
// subset of prompt_tokens, so the parser subtracts them.
type Usage struct {
	Input      int64
	CacheWrite int64
	CacheRead  int64
	Output     int64
}

func (u Usage) isZero() bool {
	return u.Input == 0 && u.CacheWrite == 0 && u.CacheRead == 0 && u.Output == 0
}

// Snapshot is a consistent read of the tracker state.
type Snapshot struct {
	LimitUSD      float64
	SpentUSD      float64
	Tripped       bool
	ChargedEvents int64
}

// Tracker is a concurrency-safe cumulative USD counter and circuit breaker.
type Tracker struct {
	mu            sync.Mutex
	limitUSD      float64
	spentUSD      float64
	tripped       bool
	chargedEvents int64
}

// NewTracker creates a tracker with a positive USD session limit.
func NewTracker(limitUSD float64) (*Tracker, error) {
	if limitUSD <= 0 || math.IsNaN(limitUSD) || math.IsInf(limitUSD, 0) {
		return nil, fmt.Errorf("budget must be a positive finite USD amount")
	}
	return &Tracker{limitUSD: limitUSD}, nil
}

// AllowRequest rejects new API calls once the breaker has tripped.
func (t *Tracker) AllowRequest() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.tripped
}

// Tripped reports whether the session budget has been exhausted.
func (t *Tracker) Tripped() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.tripped
}

// Charge adds a token delta at the model's price and trips the breaker when
// the cumulative spend reaches or exceeds the configured limit. It returns the
// post-charge breaker state.
func (t *Tracker) Charge(provider Provider, model string, usage Usage) bool {
	if usage.isZero() {
		return t.Tripped()
	}

	price, _ := PriceFor(provider, model)
	cost := (float64(usage.Input)*price.Input +
		float64(usage.Output)*price.Output +
		float64(usage.CacheWrite)*price.CacheWrite +
		float64(usage.CacheRead)*price.CacheRead) / tokensPerMillion

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tripped {
		// A concurrent stream may already have observed usage and reached this
		// point before another charge tripped the breaker. Never move the local
		// accounting past the hard limit after the stop decision is made.
		return true
	}
	t.spentUSD += cost
	t.chargedEvents++
	if t.spentUSD+1e-12 >= t.limitUSD {
		t.tripped = true
	}
	return t.tripped
}

// Snapshot returns the current breaker/counter state.
func (t *Tracker) Snapshot() Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Snapshot{
		LimitUSD:      t.limitUSD,
		SpentUSD:      t.spentUSD,
		Tripped:       t.tripped,
		ChargedEvents: t.chargedEvents,
	}
}

// StreamParser incrementally parses Claude and OpenAI SSE chunks. It keeps only
// one partial line in memory, so it never buffers a whole response stream.
// Each parser belongs to one response and is not safe for concurrent use.
type StreamParser struct {
	provider Provider
	tracker  *Tracker
	model    string
	seen     Usage
	lineBuf  []byte
	discard  bool
	tripped  bool
}

// NewStreamParser returns a parser for one upstream response stream.
func NewStreamParser(provider Provider, tracker *Tracker) *StreamParser {
	return &StreamParser{provider: provider, tracker: tracker}
}

// Model returns the most recently observed model identifier.
func (p *StreamParser) Model() string {
	return p.model
}

// Feed consumes a chunk of the SSE byte stream and returns true once the
// budget breaker has tripped. It does not block or buffer the full stream.
func (p *StreamParser) Feed(chunk []byte) bool {
	if p == nil || p.tripped {
		return true
	}
	if p.tracker.Tripped() {
		p.tripped = true
		return true
	}

	p.lineBuf = append(p.lineBuf, chunk...)
	for {
		i := bytes.IndexByte(p.lineBuf, '\n')
		if i < 0 {
			if len(p.lineBuf) > maxSSELineBytes {
				p.lineBuf = p.lineBuf[:0]
				p.discard = true
			}
			break
		}

		line := p.lineBuf[:i]
		p.lineBuf = p.lineBuf[i+1:]
		if p.discard {
			p.discard = false
			continue
		}
		if p.processLine(line) || p.tracker.Tripped() {
			p.tripped = true
			return true
		}
	}
	if p.tracker.Tripped() {
		p.tripped = true
	}
	return p.tripped
}

func (p *StreamParser) processLine(line []byte) bool {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] == ':' {
		return false
	}
	if !bytes.HasPrefix(line, []byte("data:")) {
		return false
	}
	data := bytes.TrimSpace(line[len("data:"):])
	if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
		return false
	}
	// Content and tool-input deltas dominate a stream but cannot contain
	// usage. Skip JSON decoding for them so chunk forwarding stays cheap. The
	// first OpenAI chunk is parsed to learn the model before the final usage
	// chunk arrives.
	needsModel := p.model == ""
	if !bytes.Contains(data, []byte(`"usage"`)) &&
		!bytes.Contains(data, []byte(`"message_start"`)) &&
		!bytes.Contains(data, []byte(`"response.completed"`)) &&
		!(needsModel && bytes.Contains(data, []byte(`"model"`))) {
		return false
	}

	var event sseEvent
	if err := json.Unmarshal(data, &event); err != nil {
		// SSE comments, keepalives, and provider-specific event types are
		// deliberately ignored rather than treated as a stream failure.
		return false
	}

	var usage *usageFields
	switch p.provider {
	case ProviderAnthropic:
		if event.Message != nil {
			if event.Message.Model != "" {
				p.model = event.Message.Model
			}
			usage = event.Message.Usage
		}
		if event.Usage != nil {
			usage = event.Usage
		}
	case ProviderOpenAI:
		if event.Model != "" {
			p.model = event.Model
		}
		if event.Response != nil {
			if event.Response.Model != "" {
				p.model = event.Response.Model
			}
			usage = event.Response.Usage
		}
		if event.Usage != nil {
			usage = event.Usage
		}
	default:
		return false
	}

	if usage == nil {
		return false
	}
	normalized, ok := normalizeUsage(p.provider, usage)
	if !ok {
		return false
	}

	delta := nonNegativeDelta(normalized, p.seen)
	p.seen = maxUsage(p.seen, normalized)
	if delta.isZero() {
		return p.tracker.Tripped()
	}
	model := p.model
	if model == "" {
		model = "unknown"
	}
	return p.tracker.Charge(p.provider, model, delta)
}

type sseEvent struct {
	Type     string       `json:"type"`
	Model    string       `json:"model"`
	Usage    *usageFields `json:"usage"`
	Message  *sseMessage  `json:"message"`
	Response *sseResponse `json:"response"`
}

type sseMessage struct {
	Model string       `json:"model"`
	Usage *usageFields `json:"usage"`
}

type sseResponse struct {
	Model string       `json:"model"`
	Usage *usageFields `json:"usage"`
}

// usageFields accepts both Anthropic token names and OpenAI Chat/Responses
// token names. Missing fields decode to zero.
type usageFields struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`

	PromptTokens        int64 `json:"prompt_tokens"`
	CompletionTokens    int64 `json:"completion_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	InputTokensDetails *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

func normalizeUsage(provider Provider, u *usageFields) (Usage, bool) {
	if u == nil {
		return Usage{}, false
	}

	if provider == ProviderAnthropic {
		usage := Usage{
			Input:      u.InputTokens,
			CacheWrite: u.CacheCreationInputTokens,
			CacheRead:  u.CacheReadInputTokens,
			Output:     u.OutputTokens,
		}
		return usage, !usage.isZero()
	}

	cached := int64(0)
	if u.PromptTokensDetails != nil {
		cached = u.PromptTokensDetails.CachedTokens
	}
	if u.InputTokensDetails != nil && u.InputTokensDetails.CachedTokens > cached {
		cached = u.InputTokensDetails.CachedTokens
	}

	prompt := u.PromptTokens
	if prompt == 0 && u.InputTokens != 0 {
		prompt = u.InputTokens
	}
	output := u.CompletionTokens
	if output == 0 && u.OutputTokens != 0 {
		output = u.OutputTokens
	}
	if cached > prompt {
		cached = prompt
	}
	usage := Usage{
		Input:     prompt - cached,
		CacheRead: cached,
		Output:    output,
	}
	return usage, !usage.isZero()
}

func nonNegativeDelta(current, previous Usage) Usage {
	return Usage{
		Input:      maxInt64(current.Input-previous.Input, 0),
		CacheWrite: maxInt64(current.CacheWrite-previous.CacheWrite, 0),
		CacheRead:  maxInt64(current.CacheRead-previous.CacheRead, 0),
		Output:     maxInt64(current.Output-previous.Output, 0),
	}
}

func maxUsage(a, b Usage) Usage {
	return Usage{
		Input:      maxInt64(a.Input, b.Input),
		CacheWrite: maxInt64(a.CacheWrite, b.CacheWrite),
		CacheRead:  maxInt64(a.CacheRead, b.CacheRead),
		Output:     maxInt64(a.Output, b.Output),
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
