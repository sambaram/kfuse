// Package audit appends sanitized JSONL events to ~/.kfuse/audit.jsonl and
// reads them back for `kfuse audit`. An Event deliberately has no field that
// can hold a request body, prompt, or matched credential value.
package audit

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Event types emitted by kfuse. The set is closed so a typo cannot silently
// create an unqueryable audit record.
const (
	EventSessionSummary = "session_summary"
	EventBudgetTrip     = "budget_trip"
	EventLoopTrip       = "loop_trip"
	EventSecretRedacted = "secret_redacted"
	EventSecretBlocked  = "secret_blocked"
	EventModelDowngrade = "model_downgraded"
	EventShadowBlock    = "shadow_would_block"
	EventShadowTrip     = "shadow_would_trip"
	// EventBudgetTopUp records an explicit allowance increase applied through
	// `kfuse topup`. EstimatedCostUSD carries the top-up amount; no body,
	// prompt, or credential value is ever recorded.
	EventBudgetTopUp = "budget_topup"
	// EventGuardrailBlocked records a tool call replaced on the SSE stream.
	// ActionTaken is the rule id. Commands, paths, and prompts are never stored.
	EventGuardrailBlocked = "guardrail_blocked"
)

const (
	dirPerm  = 0o700
	filePerm = 0o600
)

// Event is one sanitized audit record.
type Event struct {
	Timestamp        string  `json:"timestamp"`
	EventType        string  `json:"event_type"`
	Provider         string  `json:"provider"`
	Model            string  `json:"model"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
	SecretType       string  `json:"secret_type"`
	ActionTaken      string  `json:"action_taken"`
	FallbackModel    string  `json:"fallback_model,omitempty"`
	RemainingUSD     float64 `json:"remaining_budget_usd,omitempty"`
}

// DefaultPath returns ~/.kfuse/audit.jsonl.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", "audit.jsonl"), nil
}

// Logger appends events with one write per JSONL line.
type Logger struct {
	mu   sync.Mutex
	path string
	f    *os.File
}

// Open opens or creates the append-only audit log.
func Open(path string) (*Logger, error) {
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return nil, err
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("create audit directory: %w", err)
	}
	_ = os.Chmod(dir, dirPerm)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, filePerm)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	_ = f.Chmod(filePerm)
	return &Logger{path: path, f: f}, nil
}

// Path returns the audit log location.
func (l *Logger) Path() string { return l.path }

// Log appends one sanitized event. Timestamp is filled in when empty.
func (l *Logger) Log(event Event) error {
	switch event.EventType {
	case EventSessionSummary, EventBudgetTrip, EventLoopTrip, EventSecretRedacted, EventSecretBlocked,
		EventBudgetTopUp, EventModelDowngrade, EventShadowBlock, EventShadowTrip, EventGuardrailBlocked:
	default:
		return fmt.Errorf("unknown audit event type %q", event.EventType)
	}
	if event.Timestamp == "" {
		event.Timestamp = time.Now().Format(time.RFC3339)
	}
	line, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return fmt.Errorf("audit log is closed")
	}
	if _, err := l.f.Write(line); err != nil {
		return fmt.Errorf("write audit event: %w", err)
	}
	return nil
}

// Close flushes and closes the log. It is idempotent.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}

// Read parses every complete JSONL record. A final line without a trailing
// newline is treated as an in-progress append and ignored, so exporting while
// another kfuse process writes cannot fail spuriously.
func Read(path string) ([]Event, error) {
	if path == "" {
		var err error
		path, err = DefaultPath()
		if err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read audit log %s: %w", path, err)
	}

	lines := bytes.Split(data, []byte("\n"))
	events := make([]Event, 0, len(lines))
	for index, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event Event
		if err := json.Unmarshal(line, &event); err != nil {
			if index == len(lines)-1 && !bytes.HasSuffix(data, []byte("\n")) {
				continue
			}
			return nil, fmt.Errorf("audit log %s line %d: %w", path, index+1, err)
		}
		events = append(events, event)
	}
	return events, nil
}

// FilterSince keeps events at or after the cutoff. Timestamps are parsed as
// RFC3339; a malformed record fails the export instead of being dropped.
func FilterSince(events []Event, cutoff *time.Time) ([]Event, error) {
	if cutoff == nil {
		return events, nil
	}
	filtered := make([]Event, 0, len(events))
	for _, event := range events {
		stamp, err := time.Parse(time.RFC3339, event.Timestamp)
		if err != nil {
			return nil, fmt.Errorf("invalid audit timestamp %q", event.Timestamp)
		}
		if stamp.Before(*cutoff) {
			continue
		}
		filtered = append(filtered, event)
	}
	return filtered, nil
}

// Summary aggregates exported events. Spend is the sum of session summaries;
// redaction, block, and trip events are counted, not priced, to avoid double
// counting cumulative session totals.
type Summary struct {
	Events          int
	Sessions        int
	SpendUSD        float64
	Redacted        map[string]int
	Blocked         map[string]int
	BudgetTrips     int
	LoopTrips       int
	Downgrades      int
	GuardrailBlocks int
	ShadowBlocks    map[string]int
	ShadowTrips     int
	BudgetTopUps    int
	TopUpUSD        float64
	FirstTimestamp  string
	LastTimestamp   string
}

// Summarize aggregates a filtered event list.
func Summarize(events []Event) Summary {
	summary := Summary{
		Redacted:     make(map[string]int),
		Blocked:      make(map[string]int),
		ShadowBlocks: make(map[string]int),
	}
	for _, event := range events {
		summary.Events++
		switch event.EventType {
		case EventSessionSummary:
			summary.Sessions++
			summary.SpendUSD += event.EstimatedCostUSD
		case EventBudgetTrip:
			summary.BudgetTrips++
		case EventLoopTrip:
			summary.LoopTrips++
		case EventBudgetTopUp:
			summary.BudgetTopUps++
			summary.TopUpUSD += event.EstimatedCostUSD
		case EventModelDowngrade:
			summary.Downgrades++
		case EventGuardrailBlocked:
			summary.GuardrailBlocks++
		case EventShadowBlock:
			if event.SecretType != "" {
				summary.ShadowBlocks[event.SecretType]++
			}
		case EventShadowTrip:
			summary.ShadowTrips++
		case EventSecretRedacted:
			if event.SecretType != "" {
				summary.Redacted[event.SecretType]++
			}
		case EventSecretBlocked:
			if event.SecretType != "" {
				summary.Blocked[event.SecretType]++
			}
		}
		if summary.FirstTimestamp == "" || event.Timestamp < summary.FirstTimestamp {
			summary.FirstTimestamp = event.Timestamp
		}
		if summary.LastTimestamp == "" || event.Timestamp > summary.LastTimestamp {
			summary.LastTimestamp = event.Timestamp
		}
	}
	return summary
}

// WriteJSONL writes events as JSONL.
func WriteJSONL(w io.Writer, events []Event) error {
	encoder := json.NewEncoder(w)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			return fmt.Errorf("write JSON audit export: %w", err)
		}
	}
	return nil
}

// CSVHeader is the stable audit CSV column order.
var CSVHeader = []string{
	"timestamp",
	"event_type",
	"provider",
	"model",
	"estimated_cost_usd",
	"secret_type",
	"action_taken",
	"fallback_model",
	"remaining_budget_usd",
}

// WriteCSV writes events with a header row.
func WriteCSV(w io.Writer, events []Event) error {
	writer := csv.NewWriter(w)
	if err := writer.Write(CSVHeader); err != nil {
		return fmt.Errorf("write CSV header: %w", err)
	}
	for _, event := range events {
		record := []string{
			event.Timestamp,
			event.EventType,
			event.Provider,
			event.Model,
			strconv.FormatFloat(event.EstimatedCostUSD, 'f', 6, 64),
			event.SecretType,
			event.ActionTaken,
			event.FallbackModel,
			strconv.FormatFloat(event.RemainingUSD, 'f', 6, 64),
		}
		if err := writer.Write(record); err != nil {
			return fmt.Errorf("write CSV audit export: %w", err)
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return fmt.Errorf("flush CSV audit export: %w", err)
	}
	return nil
}

// SortedTypes returns credential type labels in stable order for summaries.
func SortedTypes(counts map[string]int) []string {
	types := make([]string, 0, len(counts))
	for typ := range counts {
		types = append(types, typ)
	}
	sort.Strings(types)
	return types
}
