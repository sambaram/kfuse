package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// DefaultLogPath returns ~/.kfuse/latest.log, the file that receives live
// sanitized alerts while the child agent owns the terminal.
func DefaultLogPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory for session log: %w", err)
	}
	return filepath.Join(home, ".kfuse", "latest.log"), nil
}

// alertLog serializes concurrent writes to the session log. It contains only
// sanitized kfuse alerts; request bodies and secret values are never written.
type alertLog struct {
	mu sync.Mutex
	f  *os.File
}

// openAlertLog creates or truncates the session log for a new session. It
// returns the log (nil on error), the resolved path when known, and the error.
func openAlertLog(path string) (*alertLog, string, error) {
	if path == "" {
		var err error
		path, err = DefaultLogPath()
		if err != nil {
			return nil, "", err
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, path, fmt.Errorf("create session log directory: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, path, fmt.Errorf("open session log: %w", err)
	}
	_ = f.Chmod(0o600)
	return &alertLog{f: f}, path, nil
}

func (l *alertLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Write(p)
}

func (l *alertLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
