package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Layer 1 guard rules keep agents from spending tokens reading files that are
// likely to contain live credentials. They are workspace-local and idempotent.
var (
	claudeDenyRules = []string{"Read(.env*)", "Read(*.pem)", "Read(*id_rsa*)"}
	ignorePatterns  = []string{".env*", "*.pem", "*id_rsa*"}
)

// guardOutcome describes what happened to one workspace guard file.
type guardOutcome struct {
	Path    string
	Added   []string
	Created bool
	Skipped bool
	Reason  string
}

// applyWorkspaceGuards merges secret-file deny/ignore rules into the workspace.
// force creates .cursorignore and .clineignore even when no Cursor or Cline
// context is present. Malformed or incompatible existing files are left
// untouched and reported as warnings.
func applyWorkspaceGuards(workspace string, force bool) ([]guardOutcome, []string) {
	var outcomes []guardOutcome
	var warnings []string

	settingsPath := filepath.Join(workspace, ".claude", "settings.json")
	outcome, err := mergeClaudeDenyFile(settingsPath, claudeDenyRules)
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("%s: %v", displayPath(workspace, settingsPath), err))
	} else {
		outcomes = append(outcomes, outcome)
	}

	cursorPath := filepath.Join(workspace, ".cursorignore")
	outcome, err = mergeIgnoreFile(cursorPath, ignorePatterns, force || cursorContextExists(workspace))
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("%s: %v", displayPath(workspace, cursorPath), err))
	} else {
		outcomes = append(outcomes, outcome)
	}

	clinePath := filepath.Join(workspace, ".clineignore")
	outcome, err = mergeIgnoreFile(clinePath, ignorePatterns, force || clineContextExists(workspace))
	if err != nil {
		warnings = append(warnings, fmt.Sprintf("%s: %v", displayPath(workspace, clinePath), err))
	} else {
		outcomes = append(outcomes, outcome)
	}
	return outcomes, warnings
}

// printGuardOutcomes prints a compact summary without exposing file content.
func printGuardOutcomes(w io.Writer, workspace string, outcomes []guardOutcome) {
	var changed, skipped []string
	for _, outcome := range outcomes {
		name := displayPath(workspace, outcome.Path)
		switch {
		case outcome.Skipped:
			skipped = append(skipped, name)
		case len(outcome.Added) > 0:
			changed = append(changed, fmt.Sprintf("%s (+%d)", name, len(outcome.Added)))
		}
	}
	if len(changed) == 0 {
		fmt.Fprintln(w, "Guard rules: no changes")
	} else {
		fmt.Fprintf(w, "Guard rules: %s\n", strings.Join(changed, ", "))
	}
	if len(skipped) > 0 {
		fmt.Fprintf(w, "Guard rules: skipped %s (no workspace context; pass --guard-files to force)\n",
			strings.Join(skipped, ", "))
	}
}

func displayPath(workspace, path string) string {
	rel, err := filepath.Rel(workspace, path)
	if err != nil || rel == "" || rel == "." {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

func cursorContextExists(workspace string) bool {
	return anyPathExists(workspace, ".cursor", ".cursorrules", ".cursorignore")
}

func clineContextExists(workspace string) bool {
	return anyPathExists(workspace, ".cline", ".clinerules", ".clineignore")
}

func anyPathExists(workspace string, names ...string) bool {
	for _, name := range names {
		if _, err := os.Lstat(filepath.Join(workspace, name)); err == nil {
			return true
		}
	}
	return false
}

// mergeClaudeDenyFile preserves every existing JSON key and merges the supplied
// deny rules into permissions.deny. It refuses to replace symlinks or rewrite
// a file whose structure cannot be merged safely.
func mergeClaudeDenyFile(path string, rules []string) (guardOutcome, error) {
	outcome := guardOutcome{Path: path}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return outcome, fmt.Errorf("refusing to replace a symlink")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return outcome, err
		}
		outcome.Created = true
	}
	merged, added, err := mergeClaudeDeny(data, rules)
	if err != nil {
		return outcome, err
	}
	outcome.Added = added
	if len(added) == 0 {
		return outcome, nil
	}
	perm := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	if err := writeGuardFile(path, merged, perm); err != nil {
		return outcome, err
	}
	return outcome, nil
}

// mergeClaudeDeny returns settings bytes with missing deny rules appended. It
// uses RawMessage maps so unknown top-level and permissions keys survive
// byte-for-byte. Existing deny order is preserved.
func mergeClaudeDeny(data []byte, rules []string) ([]byte, []string, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	root := make(map[string]json.RawMessage)
	if len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, &root); err != nil {
			return nil, nil, fmt.Errorf("existing settings are not a JSON object: %w", err)
		}
	}
	if root == nil {
		root = make(map[string]json.RawMessage)
	}

	permissions := make(map[string]json.RawMessage)
	if raw, ok := root["permissions"]; ok {
		if err := json.Unmarshal(raw, &permissions); err != nil {
			return nil, nil, fmt.Errorf("permissions must be a JSON object")
		}
		if permissions == nil {
			permissions = make(map[string]json.RawMessage)
		}
	}

	var deny []json.RawMessage
	if raw, ok := permissions["deny"]; ok {
		if err := json.Unmarshal(raw, &deny); err != nil {
			return nil, nil, fmt.Errorf("permissions.deny must be a JSON array of strings")
		}
	}
	existing := make(map[string]struct{}, len(deny))
	for _, entry := range deny {
		var value string
		if err := json.Unmarshal(entry, &value); err != nil {
			return nil, nil, fmt.Errorf("permissions.deny entries must be strings")
		}
		existing[value] = struct{}{}
	}

	var added []string
	for _, rule := range rules {
		if _, ok := existing[rule]; ok {
			continue
		}
		encoded, err := json.Marshal(rule)
		if err != nil {
			return nil, nil, err
		}
		deny = append(deny, encoded)
		existing[rule] = struct{}{}
		added = append(added, rule)
	}
	if len(added) == 0 {
		return data, nil, nil
	}

	denyRaw, err := json.Marshal(deny)
	if err != nil {
		return nil, nil, err
	}
	permissions["deny"] = denyRaw
	permissionsRaw, err := json.Marshal(permissions)
	if err != nil {
		return nil, nil, err
	}
	root["permissions"] = permissionsRaw
	merged, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	merged = append(merged, '\n')
	return merged, added, nil
}

// mergeIgnoreFile appends missing patterns to a line-oriented ignore file.
// enabled=false skips creation unless the file already exists, which keeps the
// workspace clean when no Cursor/Cline context is present.
func mergeIgnoreFile(path string, patterns []string, enabled bool) (guardOutcome, error) {
	outcome := guardOutcome{Path: path}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return outcome, fmt.Errorf("refusing to replace a symlink")
	}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		// An existing ignore file is itself enough context to keep it current.
	case errors.Is(err, os.ErrNotExist):
		if !enabled {
			outcome.Skipped = true
			outcome.Reason = "no matching workspace context"
			return outcome, nil
		}
		outcome.Created = true
	default:
		return outcome, err
	}

	existing := make(map[string]struct{})
	for _, line := range strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		existing[trimmed] = struct{}{}
	}
	var added []string
	for _, pattern := range patterns {
		if _, ok := existing[pattern]; ok {
			continue
		}
		added = append(added, pattern)
		existing[pattern] = struct{}{}
	}
	outcome.Added = added
	if len(added) == 0 {
		return outcome, nil
	}

	lineEnding := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		lineEnding = "\r\n"
	}
	var builder bytes.Buffer
	builder.Write(data)
	if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
		builder.WriteString(lineEnding)
	}
	for _, pattern := range added {
		builder.WriteString(pattern)
		builder.WriteString(lineEnding)
	}
	perm := os.FileMode(0o644)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	if err := writeGuardFile(path, builder.Bytes(), perm); err != nil {
		return outcome, err
	}
	return outcome, nil
}

// writeGuardFile publishes a small file atomically, preserving its mode when it
// already exists.
func writeGuardFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".kfuse-guard-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()
	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("set permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("publish: %w", err)
	}
	return nil
}
