package proc

import (
	"path/filepath"
	"strings"
)

// IsKfuseProcessName reports whether a process image name or path belongs to
// the kfuse binary.
func IsKfuseProcessName(name string) bool {
	trimmed := strings.Trim(strings.TrimSpace(name), `"`)
	if trimmed == "" {
		return false
	}
	normalized := strings.ReplaceAll(trimmed, `\`, "/")
	base := filepath.Base(normalized)
	return strings.Contains(strings.ToLower(base), "kfuse")
}
