package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sambaram/kfuse/pkg/redactor"
)

// IncidentNote is one sanitized decision in the per-session incident ring.
type IncidentNote struct {
	Time         time.Time `json:"time"`
	Model        string    `json:"model,omitempty"`
	Tool         string    `json:"tool,omitempty"`
	Summary      string    `json:"summary,omitempty"`
	EstimatedUSD float64   `json:"estimated_usd,omitempty"`
	Outcome      string    `json:"outcome"`
}

type incidentRing struct {
	mu      sync.Mutex
	entries []IncidentNote
	cap     int
}

func newIncidentRing(capacity int) *incidentRing {
	if capacity <= 0 {
		return nil
	}
	return &incidentRing{cap: capacity, entries: make([]IncidentNote, 0, capacity)}
}

func (r *incidentRing) push(red *redactor.Redactor, note IncidentNote) {
	if r == nil || r.cap <= 0 {
		return
	}
	if red == nil {
		return
	}
	note.Model = red.RedactString(note.Model)
	note.Tool = red.RedactString(note.Tool)
	note.Summary = red.RedactString(note.Summary)
	note.Outcome = red.RedactString(note.Outcome)
	if note.Summary == "" && note.Model == "" && note.Tool == "" && note.Outcome == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) < r.cap {
		r.entries = append(r.entries, note)
		return
	}
	copy(r.entries, r.entries[1:])
	r.entries[r.cap-1] = note
}

func (r *incidentRing) snapshot() []IncidentNote {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]IncidentNote, len(r.entries))
	copy(out, r.entries)
	return out
}

// incidentFlushRule reports whether a hard fuse should write the incident ring.
func incidentFlushRule(ruleID string) bool {
	switch ruleID {
	case "budget", "session_budget", "daily_budget", "burn_rate", "retry_loop", "destructive_shell", "protected_path":
		return true
	default:
		return false
	}
}

func defaultIncidentsDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".kfuse", "incidents"), nil
}

type incidentPayload struct {
	RuleID  string         `json:"rule_id"`
	WroteAt time.Time      `json:"wrote_at"`
	Notes   []IncidentNote `json:"notes"`
}

// flushIncidents copies the ring and writes JSON in a background goroutine.
func (s *session) flushIncidents(ruleID string) string {
	if s == nil || s.incidents == nil || !incidentFlushRule(ruleID) {
		return ""
	}
	dir := s.incidentDir
	if dir == "" {
		var err error
		dir, err = defaultIncidentsDir()
		if err != nil {
			return ""
		}
	}
	notes := s.incidents.snapshot()
	if len(notes) == 0 {
		return ""
	}
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	name := fmt.Sprintf("incident-%s-%s.json", ts, sanitizeRuleFilename(ruleID))
	path := filepath.Join(dir, name)
	s.incidentPath.Store(path)
	if s.ui != nil {
		fmt.Fprintf(s.ui, "[KFUSE] incident log: %s\n", path)
	}
	go s.writeIncidentFile(path, ruleID, dir, notes)
	return path
}

func (s *session) lastIncidentPath() string {
	if s == nil {
		return ""
	}
	v := s.incidentPath.Load()
	if v == nil {
		return ""
	}
	p, _ := v.(string)
	return p
}

func (s *session) writeIncidentFile(path, ruleID, dir string, notes []IncidentNote) {
	payload := incidentPayload{
		RuleID:  ruleID,
		WroteAt: time.Now().UTC(),
		Notes:   notes,
	}
	body, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return
	}
	if s.live != nil {
		fmt.Fprintf(s.live, "[KFUSE] incident log saved: %s\n", path)
	}
}

func sanitizeRuleFilename(rule string) string {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range rule {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}
