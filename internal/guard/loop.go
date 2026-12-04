// Package guard detects semantically repeated outbound agent requests. A
// coding agent stuck in an error/retry loop resends the same model and last
// user/tool-result payload; identical payloads inside the window trip a hard
// stop before more upstream spend is incurred.
package guard

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultThreshold is the number of identical payloads that trips the
	// breaker.
	DefaultThreshold = 3
	// DefaultWindow is the sliding window over which repeats are counted.
	DefaultWindow = 60 * time.Second
	// maxObservations bounds memory even when a broken agent sends requests
	// continuously inside the configured window.
	maxObservations = 4096
)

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
)

// Config configures a Detector. Threshold or Window <= 0 disables detection.
type Config struct {
	Threshold int
	Window    time.Duration
	// Now is a test seam. nil means time.Now.
	Now func() time.Time
}

// Signal describes a repeated request. It deliberately carries no request
// content: only the model label, the repeat count, and whether this observation
// crossed the threshold for the first time in the window.
type Signal struct {
	Model string
	Count int
	First bool
}

// Detector counts fingerprint occurrences inside a sliding window.
type Detector struct {
	threshold int
	window    time.Duration
	now       func() time.Time

	mu     sync.Mutex
	events []observation
	head   int
	size   int
	counts map[[32]byte]int
}

type observation struct {
	hash [32]byte
	at   time.Time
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
	return &Detector{
		threshold: threshold,
		window:    cfg.Window,
		now:       cfg.Now,
		events:    make([]observation, capacity),
		counts:    make(map[[32]byte]int),
	}
}

// Enabled reports whether loop detection is active.
func (d *Detector) Enabled() bool {
	return d != nil && d.threshold > 0 && d.window > 0
}

// Observe fingerprints the outbound JSON body and records it. It returns the
// signal and true when the same fingerprint has been seen at least Threshold
// times inside the window.
func (d *Detector) Observe(body []byte) (Signal, bool) {
	if !d.Enabled() {
		return Signal{}, false
	}
	model, content, ok := fingerprint(body)
	if !ok {
		return Signal{}, false
	}
	content = normalizeVolatileContent(content)
	sum := sha256.Sum256([]byte(model + "\x00" + content))

	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	for d.size > 0 && now.Sub(d.events[d.head].at) > d.window {
		d.expireOldest()
	}
	if d.size == len(d.events) {
		d.expireOldest()
	}

	d.counts[sum]++
	index := (d.head + d.size) % len(d.events)
	d.events[index] = observation{hash: sum, at: now}
	d.size++
	count := d.counts[sum]
	return Signal{Model: model, Count: count, First: count == d.threshold}, count >= d.threshold
}

func (d *Detector) expireOldest() {
	if d.size == 0 {
		return
	}
	old := d.events[d.head]
	d.events[d.head] = observation{}
	d.head = (d.head + 1) % len(d.events)
	d.size--
	d.counts[old.hash]--
	if d.counts[old.hash] <= 0 {
		delete(d.counts, old.hash)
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

// fingerprint extracts the model and the last user or tool-result content from
// a Chat Completions, Responses, or Anthropic Messages request body. Requests
// with no identifiable conversational content are not fingerprinted.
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

type message struct {
	Role    string          `json:"role"`
	Type    string          `json:"type"`
	Content json.RawMessage `json:"content"`
	Output  json.RawMessage `json:"output"`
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
