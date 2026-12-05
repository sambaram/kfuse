package scanner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// TypeEnvVar marks an exact value loaded from a workspace .env file.
	TypeEnvVar = "ENV_VAR"

	minEnvCanaryValueChars = 8
	maxEnvCanaryFileBytes  = 1 << 20
)

var trivialEnvCanaryValues = map[string]struct{}{
	"0.0.0.0":   {},
	"127.0.0.1": {},
	"::1":       {},
	"false":     {},
	"localhost": {},
	"nil":       {},
	"none":      {},
	"null":      {},
	"off":       {},
	"on":        {},
	"true":      {},
	"yes":       {},
}

// LoadEnvCanaryFromDir replaces the scanner's in-memory canary set with
// non-trivial values from .env and .env.* files in dir. Values are never
// returned, logged, or written anywhere.
func (s *Scanner) LoadEnvCanaryFromDir(dir string) (int, error) {
	values, err := loadEnvCanaryValues(dir)
	if err != nil {
		return 0, err
	}

	unique := make(map[string]struct{}, len(values))
	for _, value := range values {
		if isEnvCanaryValue(value) {
			unique[value] = struct{}{}
		}
	}
	canary := make([]string, 0, len(unique))
	for value := range unique {
		canary = append(canary, value)
	}
	// Longest-first matching avoids redacting a shorter value nested inside a
	// longer workspace credential.
	sort.Slice(canary, func(i, j int) bool {
		if len(canary[i]) != len(canary[j]) {
			return len(canary[i]) > len(canary[j])
		}
		return canary[i] < canary[j]
	})

	pairs := make([]string, 0, len(canary)*2)
	for _, value := range canary {
		pairs = append(pairs, value, redactionPrefix+TypeEnvVar+"]")
	}
	var replacer *strings.Replacer
	if len(pairs) > 0 {
		replacer = strings.NewReplacer(pairs...)
	}

	s.policyMu.Lock()
	s.envValues = canary
	s.envReplacer = replacer
	s.policyMu.Unlock()
	return len(canary), nil
}

func loadEnvCanaryValues(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("scan .env canaries: %w", err)
	}

	var values []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || (name != ".env" && !strings.HasPrefix(name, ".env.")) {
			continue
		}
		path := filepath.Join(dir, name)
		fileValues, err := loadEnvCanaryFile(path)
		if err != nil {
			return nil, err
		}
		values = append(values, fileValues...)
	}
	return values, nil
}

func loadEnvCanaryFile(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read .env canary file %s: %w", path, err)
	}
	defer file.Close()

	body, err := io.ReadAll(io.LimitReader(file, maxEnvCanaryFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read .env canary file %s: %w", path, err)
	}
	if len(body) > maxEnvCanaryFileBytes {
		return nil, fmt.Errorf("read .env canary file %s: file exceeds %d bytes", path, maxEnvCanaryFileBytes)
	}
	return parseEnvCanaryValues(body), nil
}

func parseEnvCanaryValues(body []byte) []string {
	var values []string
	for _, rawLine := range bytes.Split(body, []byte{'\n'}) {
		line := strings.TrimSpace(string(rawLine))
		line = strings.TrimPrefix(line, "\ufeff")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
			line = strings.TrimSpace(line[len("export"):])
		}
		key, rawValue, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) == "" {
			continue
		}
		value, ok := parseEnvCanaryValue(rawValue)
		if ok && isEnvCanaryValue(value) {
			values = append(values, value)
		}
	}
	return values
}

func parseEnvCanaryValue(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}

	switch raw[0] {
	case '\'':
		end := strings.IndexByte(raw[1:], '\'')
		if end < 0 {
			return "", false
		}
		return raw[1 : end+1], true
	case '"':
		end := closingDoubleQuote(raw)
		if end < 0 {
			return "", false
		}
		quoted := raw[:end+1]
		if value, err := strconv.Unquote(quoted); err == nil {
			return value, true
		}
		return raw[1:end], true
	default:
		// Unquoted comments begin at '#' preceded by whitespace. A literal
		// password or token containing '#' remains intact.
		for i := 1; i < len(raw); i++ {
			if raw[i] == '#' && (raw[i-1] == ' ' || raw[i-1] == '\t') {
				raw = raw[:i]
				break
			}
		}
		return strings.TrimSpace(raw), true
	}
}

func closingDoubleQuote(raw string) int {
	escaped := false
	for i := 1; i < len(raw); i++ {
		switch {
		case escaped:
			escaped = false
		case raw[i] == '\\':
			escaped = true
		case raw[i] == '"':
			return i
		}
	}
	return -1
}

func isEnvCanaryValue(value string) bool {
	if utf8.RuneCountInString(value) < minEnvCanaryValueChars ||
		strings.ContainsRune(value, '\x00') ||
		strings.Contains(value, redactionPrefix) ||
		strings.HasPrefix(value, "$") ||
		strings.Contains(value, "${") {
		return false
	}
	_, trivial := trivialEnvCanaryValues[strings.ToLower(strings.TrimSpace(value))]
	return !trivial
}

func redactEnvCanary(policy scanPolicy, value string, counts map[string]int) (string, int) {
	if len(policy.envValues) == 0 || policy.envReplacer == nil {
		return value, 0
	}

	count := 0
	working := value
	marker := redactionPrefix + TypeEnvVar + "]"
	for _, candidate := range policy.envValues {
		n := strings.Count(working, candidate)
		if n == 0 {
			continue
		}
		count += n
		working = strings.ReplaceAll(working, candidate, marker)
	}
	if count == 0 {
		return value, 0
	}
	counts[TypeEnvVar] += count
	return policy.envReplacer.Replace(value), count
}

func redactEnvCanaryBytes(policy scanPolicy, value []byte, counts map[string]int) ([]byte, int) {
	if len(policy.envValues) == 0 {
		return value, 0
	}

	count := 0
	redacted := value
	marker := []byte(redactionPrefix + TypeEnvVar + "]")
	for _, candidate := range policy.envValues {
		raw := []byte(candidate)
		n := bytes.Count(redacted, raw)
		if n == 0 {
			continue
		}
		count += n
		redacted = bytes.ReplaceAll(redacted, raw, marker)
	}
	if count > 0 {
		counts[TypeEnvVar] += count
	}
	return redacted, count
}
