package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	EventSessionSummary = "session_summary"
	EventBudgetTrip     = "budget_trip"
	EventLoopTrip       = "loop_trip"
	EventSecretRedacted = "secret_redacted"
	EventSecretBlocked  = "secret_blocked"
	EventBudgetTopUp    = "budget_topup"

	MaxEventPayloadBytes = 64 * 1024

	eventDirPerm  = 0o700
	eventFilePerm = 0o600
	eventFilename = "org-audit.jsonl"
)

// SubmittedEvent is the sanitized wire format accepted from kfuse clients.
// Developer identity is assigned by the server from the bearer token.
type SubmittedEvent struct {
	Timestamp        string  `json:"timestamp"`
	EventType        string  `json:"event_type"`
	Provider         string  `json:"provider"`
	Model            string  `json:"model"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
	SecretType       string  `json:"secret_type"`
	ActionTaken      string  `json:"action_taken"`
}

// Event is the immutable form stored in org-audit.jsonl.
type Event struct {
	Timestamp        string  `json:"timestamp"`
	EventType        string  `json:"event_type"`
	Provider         string  `json:"provider"`
	Model            string  `json:"model"`
	EstimatedCostUSD float64 `json:"estimated_cost_usd"`
	SecretType       string  `json:"secret_type"`
	ActionTaken      string  `json:"action_taken"`
	Developer        string  `json:"developer"`
}

// EventStore serializes appends to one JSONL audit file.
type EventStore struct {
	mu   sync.Mutex
	path string
	f    *os.File
}

// OpenEventStore creates the data directory and append-only audit file.
func OpenEventStore(dataDir string) (*EventStore, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("data directory must not be empty")
	}
	if err := os.MkdirAll(dataDir, eventDirPerm); err != nil {
		return nil, fmt.Errorf("create server data directory: %w", err)
	}
	_ = os.Chmod(dataDir, eventDirPerm)
	path := filepath.Join(dataDir, eventFilename)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, eventFilePerm)
	if err != nil {
		return nil, fmt.Errorf("open org audit log: %w", err)
	}
	_ = f.Chmod(eventFilePerm)
	return &EventStore{path: path, f: f}, nil
}

// Path returns the backed audit file.
func (s *EventStore) Path() string { return s.path }

// Append writes one complete JSONL record while holding the store mutex.
func (s *EventStore) Append(event Event) error {
	if err := validateStoredEvent(event); err != nil {
		return err
	}
	line, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode org audit event: %w", err)
	}
	line = append(line, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return fmt.Errorf("org audit log is closed")
	}
	for len(line) > 0 {
		written, err := s.f.Write(line)
		if err != nil {
			return fmt.Errorf("append org audit event: %w", err)
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		line = line[written:]
	}
	return nil
}

// ReadAll returns all complete records. Reporting and ingestion use the same
// lock when they share a store, so they see whole JSONL lines.
func (s *EventStore) ReadAll() ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return nil, fmt.Errorf("event store has no path")
	}
	return ReadEvents(s.path)
}

// Close closes the append file. It is safe to call more than once.
func (s *EventStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}

// ReadEvents reads a JSONL event file. A final partial line is ignored so a
// report can run while another process is appending an event.
func ReadEvents(path string) ([]Event, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read org audit log %s: %w", path, err)
	}
	lines := bytes.Split(data, []byte("\n"))
	events := make([]Event, 0)
	for index, raw := range lines {
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			continue
		}
		if index == len(lines)-1 && !bytes.HasSuffix(data, []byte("\n")) {
			// A trailing partial append is not committed yet.
			continue
		}
		var event Event
		if err := json.Unmarshal(line, &event); err != nil {
			return nil, fmt.Errorf("org audit log %s line %d: %w", path, index+1, err)
		}
		if err := validateStoredEvent(event); err != nil {
			return nil, fmt.Errorf("org audit log %s line %d: %w", path, index+1, err)
		}
		events = append(events, event)
	}
	return events, nil
}

// ReadEventDir reads <data-dir>/org-audit.jsonl for the reporting command.
func ReadEventDir(dataDir string) ([]Event, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("data directory must not be empty")
	}
	return ReadEvents(filepath.Join(dataDir, eventFilename))
}

// NewEvent converts and validates a submitted event for one developer.
func NewEvent(submitted SubmittedEvent, developer string, now time.Time) (Event, error) {
	event := Event{
		Timestamp:        submitted.Timestamp,
		EventType:        submitted.EventType,
		Provider:         submitted.Provider,
		Model:            submitted.Model,
		EstimatedCostUSD: submitted.EstimatedCostUSD,
		SecretType:       submitted.SecretType,
		ActionTaken:      submitted.ActionTaken,
		Developer:        developer,
	}
	if event.Timestamp == "" {
		event.Timestamp = now.Format(time.RFC3339)
	}
	if err := validateStoredEvent(event); err != nil {
		return Event{}, err
	}
	return event, nil
}

func validateStoredEvent(event Event) error {
	switch event.EventType {
	case EventSessionSummary, EventBudgetTrip, EventLoopTrip, EventSecretRedacted,
		EventSecretBlocked, EventBudgetTopUp:
	default:
		return fmt.Errorf("event_type is not supported")
	}
	if event.Developer == "" {
		return fmt.Errorf("developer must not be empty")
	}
	if event.Timestamp == "" {
		return fmt.Errorf("timestamp must not be empty")
	}
	if _, err := time.Parse(time.RFC3339, event.Timestamp); err != nil {
		return fmt.Errorf("timestamp must be RFC3339")
	}
	if math.IsNaN(event.EstimatedCostUSD) || math.IsInf(event.EstimatedCostUSD, 0) || event.EstimatedCostUSD < 0 {
		return fmt.Errorf("estimated_cost_usd must be a non-negative finite number")
	}
	return nil
}
