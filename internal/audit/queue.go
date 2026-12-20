package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sambaram/kfuse/internal/state"
)

const (
	// QueueFileName is the hash-chained durable audit queue.
	QueueFileName = "audit-queue.jsonl"
	// CursorFileName stores the last shipped sequence.
	CursorFileName = "audit.cursor"
	genesisHash    = "GENESIS"

	EventSECRETRedacted        = "SECRET_REDACTED"
	EventTOOLBlocked           = "TOOL_BLOCKED"
	EventBYPASSAttempt         = "BYPASS_ATTEMPT"
	EventPOLICYViolation       = "POLICY_VIOLATION"
	EventSESSIONStart          = "SESSION_START"
	EventSECURITYBlock         = "SECURITY_BLOCK"
	EventPOLICYTamperOrExpired = "POLICY_TAMPER_OR_EXPIRED"
	EventREQUEST               = "REQUEST"
)

// Record is one hash-chained audit queue line. Metadata is sanitized labels
// only. Raw source, prompts, and secret values are never stored.
type Record struct {
	Seq       int64             `json:"seq"`
	Timestamp string            `json:"timestamp"`
	EventType string            `json:"event_type"`
	Agent     string            `json:"agent,omitempty"`
	Provider  string            `json:"provider,omitempty"`
	Model     string            `json:"model,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	PrevHash  string            `json:"prev_hash"`
	Hash      string            `json:"hash"`
}

type canonicalRecord struct {
	Seq       int64             `json:"seq"`
	Timestamp string            `json:"timestamp"`
	EventType string            `json:"event_type"`
	Agent     string            `json:"agent,omitempty"`
	Provider  string            `json:"provider,omitempty"`
	Model     string            `json:"model,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	PrevHash  string            `json:"prev_hash"`
}

// Queue appends hash-chained records to audit-queue.jsonl.
type Queue struct {
	mu       sync.Mutex
	path     string
	lockPath string
	seq      int64
	prev     string
}

// DefaultQueuePath returns ~/.kfuse/audit-queue.jsonl.
func DefaultQueuePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", QueueFileName), nil
}

// DefaultCursorPath returns ~/.kfuse/audit.cursor.
func DefaultCursorPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", CursorFileName), nil
}

// OpenQueue opens or creates the append-only hash-chained queue.
func OpenQueue(path string) (*Queue, error) {
	if path == "" {
		var err error
		path, err = DefaultQueuePath()
		if err != nil {
			return nil, err
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("create audit directory: %w", err)
	}
	q := &Queue{path: path, lockPath: path + ".lock", prev: genesisHash}
	if err := q.recover(); err != nil {
		return nil, err
	}
	return q, nil
}

// Path returns the queue file location.
func (q *Queue) Path() string { return q.path }

// Append writes one sanitized record with the next sequence and hash.
func (q *Queue) Append(record Record) error {
	if q == nil {
		return errors.New("audit queue is nil")
	}
	record.EventType = strings.TrimSpace(record.EventType)
	if record.EventType == "" {
		return errors.New("audit event_type is required")
	}
	record.Metadata = sanitizeMetadata(record.Metadata)
	if record.Timestamp == "" {
		record.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	lock, err := os.OpenFile(q.lockPath, os.O_CREATE|os.O_RDWR, filePerm)
	if err != nil {
		return fmt.Errorf("open audit lock: %w", err)
	}
	defer lock.Close()
	if err := state.LockFile(lock, time.Now().Add(2*time.Second)); err != nil {
		return err
	}
	defer func() { _ = state.UnlockFile(lock) }()

	if err := q.recoverLocked(); err != nil {
		return err
	}
	record.Seq = q.seq + 1
	record.PrevHash = q.prev
	hash, err := hashRecord(record)
	if err != nil {
		return err
	}
	record.Hash = hash
	line, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode audit record: %w", err)
	}
	line = append(line, '\n')

	f, err := os.OpenFile(q.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, filePerm)
	if err != nil {
		return fmt.Errorf("open audit queue: %w", err)
	}
	defer f.Close()
	_ = f.Chmod(filePerm)
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("write audit queue: %w", err)
	}
	q.seq = record.Seq
	q.prev = record.Hash
	return nil
}

// ReadQueue returns every complete hash-chained record.
func ReadQueue(path string) ([]Record, error) {
	if path == "" {
		var err error
		path, err = DefaultQueuePath()
		if err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return parseQueue(path, data)
}

// VerifyAuditChain detects missing or modified lines.
func VerifyAuditChain(path string) error {
	records, err := ReadQueue(path)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return nil
	}
	prev := genesisHash
	expect := records[0].Seq
	if expect == 1 {
		prev = genesisHash
	} else {
		prev = records[0].PrevHash
	}
	for i, record := range records {
		if record.Seq != expect {
			return fmt.Errorf("audit chain %s: seq %d at line %d, want %d", path, record.Seq, i+1, expect)
		}
		if i == 0 && record.Seq == 1 && record.PrevHash != genesisHash {
			return fmt.Errorf("audit chain %s: prev_hash mismatch at seq %d", path, record.Seq)
		}
		if i > 0 && record.PrevHash != prev {
			return fmt.Errorf("audit chain %s: prev_hash mismatch at seq %d", path, record.Seq)
		}
		hash, err := hashRecord(record)
		if err != nil {
			return err
		}
		if record.Hash != hash {
			return fmt.Errorf("audit chain %s: hash mismatch at seq %d", path, record.Seq)
		}
		prev = record.Hash
		expect++
	}
	return nil
}

func (q *Queue) recover() error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.recoverLocked()
}

func (q *Queue) recoverLocked() error {
	records, err := ReadQueue(q.path)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		seq, hash, err := readCursorCheckpoint(filepath.Join(filepath.Dir(q.path), CursorFileName))
		if err != nil {
			return err
		}
		if seq > 0 && hash != "" {
			q.seq = seq
			q.prev = hash
			return nil
		}
		q.seq = 0
		q.prev = genesisHash
		return nil
	}
	last := records[len(records)-1]
	q.seq = last.Seq
	q.prev = last.Hash
	return nil
}

func parseQueue(path string, data []byte) ([]Record, error) {
	lines := bytes.Split(data, []byte("\n"))
	records := make([]Record, 0, len(lines))
	for index, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var record Record
		if err := json.Unmarshal(line, &record); err != nil {
			if index == len(lines)-1 && !bytes.HasSuffix(data, []byte("\n")) {
				continue
			}
			return nil, fmt.Errorf("audit queue %s line %d: %w", path, index+1, err)
		}
		records = append(records, record)
	}
	return records, nil
}

func hashRecord(record Record) (string, error) {
	payload, err := json.Marshal(canonicalRecord{
		Seq:       record.Seq,
		Timestamp: record.Timestamp,
		EventType: record.EventType,
		Agent:     record.Agent,
		Provider:  record.Provider,
		Model:     record.Model,
		Metadata:  record.Metadata,
		PrevHash:  record.PrevHash,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(payload, record.PrevHash...))
	return hex.EncodeToString(sum[:]), nil
}

func sanitizeMetadata(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for key, value := range in {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		if looksSensitive(key) || looksSensitive(value) {
			out[key] = "redacted"
			continue
		}
		if len(value) > 128 {
			value = value[:128]
		}
		out[key] = value
	}
	return out
}

func looksSensitive(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range []string{"sk-ant-", "sk-proj-", "aiza", "-----begin", "api_key", "secret"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// ReadCursor returns the last shipped sequence. A missing cursor is 0.
func ReadCursor(path string) (int64, error) {
	if path == "" {
		var err error
		path, err = DefaultCursorPath()
		if err != nil {
			return 0, err
		}
	}
	seq, _, err := readCursorCheckpoint(path)
	return seq, err
}

func readCursorCheckpoint(path string) (int64, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, "", nil
		}
		return 0, "", err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, "", nil
	}
	seq, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("parse audit cursor: %w", err)
	}
	hash := ""
	if len(fields) > 1 {
		hash = fields[1]
	}
	return seq, hash, nil
}

// WriteCursor stores the last shipped sequence with an atomic rename.
func WriteCursor(path string, seq int64) error {
	hash := ""
	if path == "" {
		var err error
		path, err = DefaultCursorPath()
		if err != nil {
			return err
		}
	}
	if records, readErr := ReadQueue(filepath.Join(filepath.Dir(path), QueueFileName)); readErr == nil {
		for _, record := range records {
			if record.Seq == seq {
				hash = record.Hash
				break
			}
		}
	}
	return WriteCursorHash(path, seq, hash)
}

// WriteCursorHash stores the last shipped sequence and its hash.
func WriteCursorHash(path string, seq int64, hash string) error {
	if path == "" {
		var err error
		path, err = DefaultCursorPath()
		if err != nil {
			return err
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".audit-cursor-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := fmt.Fprintf(tmp, "%d %s\n", seq, hash); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Unshipped returns records with seq greater than cursor.
func Unshipped(path string, cursor int64) ([]Record, error) {
	records, err := ReadQueue(path)
	if err != nil {
		return nil, err
	}
	out := make([]Record, 0)
	for _, record := range records {
		if record.Seq > cursor {
			out = append(out, record)
		}
	}
	return out, nil
}

// RotateAcknowledged rewrites the queue without records at or below cursor.
// Remaining records keep their original seq and hashes.
func RotateAcknowledged(path string, cursor int64) error {
	records, err := ReadQueue(path)
	if err != nil {
		return err
	}
	kept := make([]Record, 0, len(records))
	for _, record := range records {
		if record.Seq > cursor {
			kept = append(kept, record)
		}
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".audit-queue-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	w := bufio.NewWriter(tmp)
	for _, record := range kept {
		line, err := json.Marshal(record)
		if err != nil {
			_ = tmp.Close()
			return err
		}
		if _, err := w.Write(append(line, '\n')); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := w.Flush(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
