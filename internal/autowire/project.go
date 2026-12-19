package autowire

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var (
	projectIgnorePatterns = []string{".env", ".env.*", "*.pem", "*.key"}
	projectDenyRules      = []string{"Read(.env)", "Read(.env.*)", "Read(*.pem)", "Read(*.key)"}
)

type pendingProjectWrite struct {
	rel     string
	path    string
	data    []byte
	perm    os.FileMode
	dirPerm os.FileMode
}

// GuardProject idempotently adds secret-file ignore patterns to
// .cursorignore and .clineignore, and matching Read(...) deny rules to
// .claude/settings.json in projectDir. Existing content is preserved and
// existing entries are not duplicated. It returns the slash-separated relative
// paths of files that changed; an already-guarded project returns an empty
// slice.
func GuardProject(projectDir string) ([]string, error) {
	if strings.TrimSpace(projectDir) == "" {
		return nil, fmt.Errorf("autowire: project directory is required")
	}
	projectDir = filepath.Clean(projectDir)
	if info, err := os.Stat(projectDir); err == nil {
		if !info.IsDir() {
			return nil, fmt.Errorf("autowire: %s is not a directory", projectDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("autowire: inspect %s: %w", projectDir, err)
	}

	var pending []pendingProjectWrite
	for _, name := range []string{".cursorignore", ".clineignore"} {
		path := filepath.Join(projectDir, name)
		data, info, exists, err := readFileForPatch(path)
		if err != nil {
			return nil, fmt.Errorf("autowire: %s: %w", name, err)
		}
		updated, added := appendIgnorePatterns(data, projectIgnorePatterns)
		if len(added) == 0 {
			continue
		}
		perm := os.FileMode(0o644)
		if exists {
			perm = info.Mode().Perm()
		}
		pending = append(pending, pendingProjectWrite{
			rel:     name,
			path:    path,
			data:    updated,
			perm:    perm,
			dirPerm: 0o755,
		})
	}

	const settingsRel = ".claude/settings.json"
	settingsPath := filepath.Join(projectDir, ".claude", "settings.json")
	data, info, exists, err := readFileForPatch(settingsPath)
	if err != nil {
		return nil, fmt.Errorf("autowire: %s: %w", settingsRel, err)
	}
	updated, added, err := mergeClaudeDenyRules(data, projectDenyRules)
	if err != nil {
		return nil, fmt.Errorf("autowire: %s: %w", settingsRel, err)
	}
	if len(added) > 0 {
		perm := os.FileMode(0o644)
		if exists {
			perm = info.Mode().Perm()
		}
		pending = append(pending, pendingProjectWrite{
			rel:     settingsRel,
			path:    settingsPath,
			data:    updated,
			perm:    perm,
			dirPerm: 0o755,
		})
	}

	changed := make([]string, 0, len(pending))
	for _, write := range pending {
		if err := writeFileAtomic(write.path, write.data, write.perm, write.dirPerm); err != nil {
			return changed, fmt.Errorf("autowire: %s: %w", write.rel, err)
		}
		changed = append(changed, write.rel)
	}
	return changed, nil
}

func appendIgnorePatterns(data []byte, patterns []string) ([]byte, []string) {
	existing := make(map[string]struct{})
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	for _, line := range strings.Split(normalized, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		existing[trimmed] = struct{}{}
	}
	var missing []string
	for _, pattern := range patterns {
		if _, ok := existing[pattern]; ok {
			continue
		}
		missing = append(missing, pattern)
		existing[pattern] = struct{}{}
	}
	if len(missing) == 0 {
		return data, nil
	}
	ending := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		ending = "\r\n"
	}
	var buf bytes.Buffer
	buf.Write(data)
	if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
		buf.WriteString(ending)
	}
	for _, pattern := range missing {
		buf.WriteString(pattern)
		buf.WriteString(ending)
	}
	return buf.Bytes(), missing
}
