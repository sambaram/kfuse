package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const maxCustomRuleFileBytes = 1 << 20

type customRuleDefinition struct {
	id          string
	pattern     string
	severity    string
	description string
	line        int
}

// DefaultRulesDir returns ~/.kfuse/rules.
func DefaultRulesDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return filepath.Join(home, ".kfuse", "rules"), nil
}

// LoadCustomRulesFromDir compiles YAML rule files from dir and merges them
// with the built-in detectors. Invalid files or individual rules are skipped
// with a sanitized warning; a missing directory is not an error.
func (s *Scanner) LoadCustomRulesFromDir(dir string) (int, error) {
	if dir == "" {
		var err error
		dir, err = DefaultRulesDir()
		if err != nil {
			return 0, err
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		s.warnf("custom secret rules disabled: %v", err)
		return 0, nil
	}

	var compiled []Rule
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name()))
		if ext != ".yaml" && ext != ".yml" {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		file, err := os.Open(path)
		if err != nil {
			s.warnf("custom secret rule file skipped: %s: %v", path, err)
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(file, maxCustomRuleFileBytes+1))
		closeErr := file.Close()
		if readErr != nil || closeErr != nil {
			s.warnf("custom secret rule file skipped: %s", path)
			continue
		}
		if len(body) > maxCustomRuleFileBytes {
			s.warnf("custom secret rule file skipped: %s (too large)", path)
			continue
		}

		definitions, issues := parseCustomRules(body)
		for _, issue := range issues {
			s.warnf("custom secret rule skipped: %s:%d: %s", path, issue.line, issue.message)
		}
		for _, definition := range definitions {
			rule, err := compileCustomRule(definition)
			if err != nil {
				s.warnf("custom secret rule skipped: %s:%d: %v", path, definition.line, err)
				continue
			}
			compiled = append(compiled, rule)
		}
	}

	local := append([]Rule(nil), compiled...)
	base := mergeRules(append([]Rule(nil), Rules...), local)
	s.policyMu.Lock()
	s.baseRules = base
	s.rules = mergeRules(base, nil)
	s.policyMu.Unlock()
	return len(local), nil
}

func (s *Scanner) warnf(format string, args ...any) {
	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	fmt.Fprintf(s.warn, "[KFUSE] warning: "+format+"\n", args...)
}

type customRuleIssue struct {
	line    int
	message string
}

func parseCustomRules(body []byte) ([]customRuleDefinition, []customRuleIssue) {
	var (
		definitions []customRuleDefinition
		issues      []customRuleIssue
		current     *customRuleDefinition
	)
	flush := func() {
		if current == nil {
			return
		}
		if current.id == "" || current.pattern == "" || current.severity == "" {
			issues = append(issues, customRuleIssue{
				line:    current.line,
				message: "rule must define id, pattern, and severity",
			})
		} else {
			definitions = append(definitions, *current)
		}
		current = nil
	}

	for index, rawLine := range bytes.Split(body, []byte{'\n'}) {
		lineNo := index + 1
		line := strings.TrimSpace(strings.TrimSuffix(string(rawLine), "\r"))
		if line == "" || strings.HasPrefix(line, "#") || line == "---" || line == "rules:" {
			continue
		}
		if strings.HasPrefix(line, "- ") {
			flush()
			current = &customRuleDefinition{line: lineNo}
			line = strings.TrimSpace(strings.TrimPrefix(line, "- "))
		} else if current == nil {
			current = &customRuleDefinition{line: lineNo}
		}

		key, rawValue, ok := strings.Cut(line, ":")
		if !ok {
			issues = append(issues, customRuleIssue{line: lineNo, message: "expected key: value"})
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		rawValue = stripCustomRuleComment(strings.TrimSpace(rawValue))
		value, err := unquoteCustomRule(rawValue)
		if err != nil {
			issues = append(issues, customRuleIssue{line: lineNo, message: "invalid quoted value"})
			continue
		}
		switch key {
		case "id":
			current.id = strings.TrimSpace(value)
		case "pattern":
			current.pattern = value
		case "severity":
			current.severity = strings.ToLower(strings.TrimSpace(value))
		case "description":
			current.description = value
		}
	}
	flush()
	return definitions, issues
}

func compileCustomRule(definition customRuleDefinition) (Rule, error) {
	if !ruleTypePattern.MatchString(definition.id) {
		return Rule{}, fmt.Errorf("id must be 1-64 letters, digits, '.', '-' or '_'")
	}
	if strings.TrimSpace(definition.pattern) == "" {
		return Rule{}, fmt.Errorf("pattern must not be empty")
	}
	severity := Mode(strings.ToLower(strings.TrimSpace(definition.severity)))
	if severity != ModeRedact && severity != ModeBlock {
		return Rule{}, fmt.Errorf("severity must be redact or block")
	}
	pattern, err := regexp.Compile(definition.pattern)
	if err != nil {
		return Rule{}, fmt.Errorf("pattern is not a valid Go regular expression")
	}
	if pattern.MatchString("") {
		return Rule{}, fmt.Errorf("pattern must not match an empty string")
	}
	return Rule{
		Type:        definition.id,
		Pattern:     pattern,
		Severity:    severity,
		Description: definition.description,
	}, nil
}

func stripCustomRuleComment(value string) string {
	var quote rune
	escaped := false
	for index, r := range value {
		switch {
		case escaped:
			escaped = false
		case r == '\\' && quote == '"':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '#' && (index == 0 || value[index-1] == ' ' || value[index-1] == '\t'):
			return strings.TrimSpace(value[:index])
		}
	}
	return value
}

func unquoteCustomRule(value string) (string, error) {
	if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
		return strings.ReplaceAll(value[1:len(value)-1], "''", "'"), nil
	}
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		return strconv.Unquote(value)
	}
	return value, nil
}
