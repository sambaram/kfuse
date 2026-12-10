// Package stats stores cumulative local counters in ~/.kfuse/stats.json.
// The file holds USD totals and counts only. It never stores prompts,
// commands, paths, or secret values.
package stats

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
)

const (
	dirPerm  = 0o700
	filePerm = 0o600
)

// Stats is the on-disk cumulative record.
type Stats struct {
	TotalSpentUSD     float64 `json:"total_spent_usd"`
	EstimatedSavedUSD float64 `json:"estimated_saved_usd"`
	LoopsCut          int     `json:"loops_cut"`
	BlockedThreats    int     `json:"blocked_threats"`
	BlockedRuns       int     `json:"blocked_runs"`
	SecretsRedacted   int     `json:"secrets_redacted"`
}

// Delta is one sanitized increment. Non-finite or negative values are ignored.
type Delta struct {
	SpentUSD        float64
	SavedUSD        float64
	LoopsCut        int
	BlockedThreats  int
	BlockedRuns     int
	SecretsRedacted int
}

var mu sync.Mutex

// DefaultPath returns ~/.kfuse/stats.json.
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", "stats.json"), nil
}

// PathNear places stats.json beside a state file. An empty state path uses
// the default home location.
func PathNear(statePath string) (string, error) {
	if stringsTrim(statePath) == "" {
		return DefaultPath()
	}
	return filepath.Join(filepath.Dir(statePath), "stats.json"), nil
}

// Load reads path. A missing file is an empty record, not an error.
func Load(path string) (Stats, error) {
	mu.Lock()
	defer mu.Unlock()
	return load(path)
}

// Apply adds delta to the record at path and writes it back atomically.
func Apply(path string, delta Delta) (Stats, error) {
	if path == "" {
		return Stats{}, fmt.Errorf("stats path is empty")
	}
	mu.Lock()
	defer mu.Unlock()
	current, err := load(path)
	if err != nil {
		return Stats{}, err
	}
	current = Add(current, delta)
	if err := save(path, current); err != nil {
		return Stats{}, err
	}
	return current, nil
}

// Add returns the sum of current and delta. Invalid increments are skipped.
func Add(current Stats, delta Delta) Stats {
	current.TotalSpentUSD = addMoney(current.TotalSpentUSD, delta.SpentUSD)
	current.EstimatedSavedUSD = addMoney(current.EstimatedSavedUSD, delta.SavedUSD)
	current.LoopsCut = addCount(current.LoopsCut, delta.LoopsCut)
	current.BlockedThreats = addCount(current.BlockedThreats, delta.BlockedThreats)
	current.BlockedRuns = addCount(current.BlockedRuns, delta.BlockedRuns)
	current.SecretsRedacted = addCount(current.SecretsRedacted, delta.SecretsRedacted)
	return current
}

// FormatSaved renders the share-card savings line.
func FormatSaved(savedUSD float64, loops int) string {
	if math.IsNaN(savedUSD) || math.IsInf(savedUSD, 0) || savedUSD < 0 {
		savedUSD = 0
	}
	if loops < 0 {
		loops = 0
	}
	noun := "retry loops"
	if loops == 1 {
		noun = "retry loop"
	}
	return fmt.Sprintf("~$%.2f saved from %d %s cut", savedUSD, loops, noun)
}

func addMoney(current, delta float64) float64 {
	if delta <= 0 || math.IsNaN(delta) || math.IsInf(delta, 0) {
		return current
	}
	return current + delta
}

func addCount(current, delta int) int {
	if delta <= 0 {
		return current
	}
	return current + delta
}

func load(path string) (Stats, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Stats{}, nil
		}
		return Stats{}, fmt.Errorf("read stats: %w", err)
	}
	if len(bytesTrimSpace(data)) == 0 {
		return Stats{}, nil
	}
	var stats Stats
	if err := json.Unmarshal(data, &stats); err != nil {
		return Stats{}, fmt.Errorf("parse stats: %w", err)
	}
	return stats, nil
}

func save(path string, stats Stats) error {
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return fmt.Errorf("create stats directory: %w", err)
	}
	body, err := json.MarshalIndent(stats, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), "stats-*.json")
	if err != nil {
		return fmt.Errorf("create stats temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(filePerm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish stats: %w", err)
	}
	cleanup = false
	return nil
}

func stringsTrim(value string) string {
	for len(value) > 0 && (value[0] == ' ' || value[0] == '\t' || value[0] == '\n') {
		value = value[1:]
	}
	for len(value) > 0 && (value[len(value)-1] == ' ' || value[len(value)-1] == '\t' || value[len(value)-1] == '\n') {
		value = value[:len(value)-1]
	}
	return value
}

func bytesTrimSpace(data []byte) []byte {
	start, end := 0, len(data)
	for start < end && (data[start] == ' ' || data[start] == '\n' || data[start] == '\t' || data[start] == '\r') {
		start++
	}
	for end > start && (data[end-1] == ' ' || data[end-1] == '\n' || data[end-1] == '\t' || data[end-1] == '\r') {
		end--
	}
	return data[start:end]
}
