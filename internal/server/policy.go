// Package server implements the standalone kfuse enterprise control plane.
// It intentionally depends only on the Go standard library.
package server

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	DefaultEnforceMode = "redact"
	defaultWatchPoll   = 250 * time.Millisecond
	maxPolicyLineBytes = 1024 * 1024
)

// Policy is the organization-wide policy loaded from org-policy.yaml.
type Policy struct {
	DailyBudget    float64
	Mode           string
	CustomPatterns []string
	Allowlist      []string
	Tokens         map[string]string
	// LeaseGrantUSD and LeaseTTL configure local-first quota leases. When the
	// grant is zero, the daily budget is used as the default grant.
	LeaseGrantUSD float64
	LeaseTTL      time.Duration
}

// PolicyView is the team-visible portion of a policy. Token assignments are
// deliberately absent.
type PolicyView struct {
	DailyBudget     float64  `json:"daily_budget"`
	Mode            string   `json:"mode"`
	CustomPatterns  []string `json:"custom_patterns"`
	Allowlist       []string `json:"allowlist"`
	LeaseGrantUSD   float64  `json:"lease_grant_usd,omitempty"`
	LeaseTTLSeconds int      `json:"lease_ttl_seconds,omitempty"`
}

// DefaultPolicy returns safe defaults used when optional keys are omitted.
func DefaultPolicy() Policy {
	return Policy{
		Mode:           DefaultEnforceMode,
		CustomPatterns: []string{},
		Allowlist:      []string{},
		Tokens:         make(map[string]string),
		LeaseTTL:       time.Hour,
	}
}

// View returns the token-free policy sent to authenticated clients.
func (p Policy) View() PolicyView {
	ttl := int(p.LeaseTTL.Seconds())
	if ttl == 0 {
		ttl = int(time.Hour.Seconds())
	}
	return PolicyView{
		DailyBudget:     p.DailyBudget,
		Mode:            p.Mode,
		CustomPatterns:  append([]string(nil), p.CustomPatterns...),
		Allowlist:       append([]string(nil), p.Allowlist...),
		LeaseGrantUSD:   p.LeaseGrantUSD,
		LeaseTTLSeconds: ttl,
	}
}

// LoadPolicy reads a flat/indented org policy without a YAML dependency.
func LoadPolicy(path string) (Policy, error) {
	policy := DefaultPolicy()
	f, err := os.Open(path)
	if err != nil {
		return policy, fmt.Errorf("open policy %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), maxPolicyLineBytes)
	block := ""
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		rawLine := scanner.Text()
		line := strings.TrimSpace(rawLine)
		indent := len(rawLine) - len(strings.TrimLeft(rawLine, " \t"))
		if line == "" || strings.HasPrefix(line, "#") || line == "---" {
			continue
		}

		if indent > 0 && block != "" {
			if err := parsePolicyBlockItem(&policy, block, line); err != nil {
				return defaultOnPolicyError(), fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			continue
		}
		block = ""

		key, raw, ok := strings.Cut(line, ":")
		if !ok {
			return defaultOnPolicyError(), fmt.Errorf("%s:%d: expected key: value", path, lineNo)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		rawText := stripPolicyComment(strings.TrimSpace(raw))
		value, err := unquotePolicyValue(rawText)
		if err != nil {
			return defaultOnPolicyError(), fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}

		switch key {
		case "default_daily_budget":
			budget, err := strconv.ParseFloat(value, 64)
			if err != nil || math.IsNaN(budget) || math.IsInf(budget, 0) || budget < 0 {
				return defaultOnPolicyError(), fmt.Errorf("%s:%d: default_daily_budget must be a non-negative number", path, lineNo)
			}
			policy.DailyBudget = budget
		case "enforce_mode":
			mode := strings.ToLower(value)
			if mode != "redact" && mode != "block" {
				return defaultOnPolicyError(), fmt.Errorf("%s:%d: enforce_mode must be redact or block", path, lineNo)
			}
			policy.Mode = mode
		case "lease_grant_usd":
			grant, err := strconv.ParseFloat(value, 64)
			if err != nil || math.IsNaN(grant) || math.IsInf(grant, 0) || grant < 0 {
				return defaultOnPolicyError(), fmt.Errorf("%s:%d: lease_grant_usd must be a non-negative number", path, lineNo)
			}
			policy.LeaseGrantUSD = grant
		case "lease_ttl_sec":
			seconds, err := strconv.Atoi(value)
			if err != nil || seconds < 1 || seconds > 7*24*60*60 {
				return defaultOnPolicyError(), fmt.Errorf("%s:%d: lease_ttl_sec must be between 1 and 604800", path, lineNo)
			}
			policy.LeaseTTL = time.Duration(seconds) * time.Second
		case "custom_patterns", "allowlist", "tokens":
			if value != "" {
				return defaultOnPolicyError(), fmt.Errorf("%s:%d: %s must be an indented block", path, lineNo, key)
			}
			block = key
		default:
			// Unknown keys are preserved for forward-compatible policy files.
			if value == "" {
				block = "ignore"
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return defaultOnPolicyError(), fmt.Errorf("read policy %s: %w", path, err)
	}
	return policy, nil
}

func defaultOnPolicyError() Policy {
	return Policy{}
}

func parsePolicyBlockItem(policy *Policy, block, line string) error {
	switch block {
	case "ignore":
		return nil
	case "custom_patterns":
		if !strings.HasPrefix(line, "-") {
			return fmt.Errorf("custom_patterns entries must start with '-'")
		}
		pattern, err := parsePolicyListItem(line)
		if err != nil {
			return err
		}
		pattern = strings.TrimPrefix(pattern, "re:")
		if err := validatePolicyRegex(pattern, "custom pattern"); err != nil {
			return err
		}
		policy.CustomPatterns = append(policy.CustomPatterns, pattern)
		return nil
	case "allowlist":
		if !strings.HasPrefix(line, "-") {
			return fmt.Errorf("allowlist entries must start with '-'")
		}
		entry, err := parsePolicyListItem(line)
		if err != nil {
			return err
		}
		if err := validatePolicyAllowlist(entry); err != nil {
			return err
		}
		policy.Allowlist = append(policy.Allowlist, entry)
		return nil
	case "tokens":
		token, label, ok := strings.Cut(line, ":")
		if !ok {
			return fmt.Errorf("token entries must use <team_token>: <developer-label>")
		}
		token = strings.TrimSpace(token)
		token, err := unquotePolicyValue(token)
		if err != nil {
			return err
		}
		if token == "" {
			return fmt.Errorf("team token must not be empty")
		}
		if strings.IndexFunc(token, unicode.IsSpace) >= 0 {
			return fmt.Errorf("team token must not contain whitespace")
		}
		label, err = unquotePolicyValue(stripPolicyComment(strings.TrimSpace(label)))
		if err != nil {
			return err
		}
		if label == "" {
			return fmt.Errorf("developer label must not be empty")
		}
		if policy.Tokens == nil {
			policy.Tokens = make(map[string]string)
		}
		if _, duplicate := policy.Tokens[token]; duplicate {
			return fmt.Errorf("duplicate team token")
		}
		policy.Tokens[token] = label
		return nil
	default:
		return nil
	}
}

func parsePolicyListItem(line string) (string, error) {
	item := strings.TrimSpace(strings.TrimPrefix(line, "-"))
	item, err := unquotePolicyValue(stripPolicyComment(item))
	if err != nil {
		return "", err
	}
	if item == "" {
		return "", fmt.Errorf("list entry must not be empty")
	}
	return item, nil
}

func validatePolicyRegex(pattern, label string) error {
	if pattern == "" {
		return fmt.Errorf("%s must not be empty", label)
	}
	if _, err := regexp.Compile(pattern); err != nil {
		// Do not echo the pattern: policy errors are written to logs.
		return fmt.Errorf("%s is not a valid regular expression", label)
	}
	return nil
}

func validatePolicyAllowlist(entry string) error {
	if entry == "" {
		return fmt.Errorf("allowlist entry must not be empty")
	}
	if strings.HasPrefix(entry, "re:") {
		return validatePolicyRegex(strings.TrimPrefix(entry, "re:"), "allowlist regex")
	}
	return nil
}

func stripPolicyComment(s string) string {
	inDouble, inSingle := false, false
	for i, r := range s {
		switch r {
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '#':
			if !inDouble && !inSingle && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}

func unquotePolicyValue(s string) (string, error) {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		value, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("invalid quoted value: %w", err)
		}
		return value, nil
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	return s, nil
}

type policySignature struct {
	modTime time.Time
	size    int64
}

func signatureFor(path string) (policySignature, error) {
	info, err := os.Stat(path)
	if err != nil {
		return policySignature{}, fmt.Errorf("stat policy %s: %w", path, err)
	}
	return policySignature{modTime: info.ModTime(), size: info.Size()}, nil
}

// PolicyManager owns the active policy and swaps it atomically after a
// successful reload. Invalid updates leave the previous policy active.
type PolicyManager struct {
	path string

	mu        sync.RWMutex
	policy    Policy
	signature policySignature
}

// NewPolicyManager loads the initial policy. A missing or invalid initial file
// is fatal because the server must not run without an authoritative policy.
func NewPolicyManager(path string) (*PolicyManager, error) {
	signature, err := signatureFor(path)
	if err != nil {
		return nil, err
	}
	policy, err := LoadPolicy(path)
	if err != nil {
		return nil, err
	}
	return &PolicyManager{path: path, policy: policy, signature: signature}, nil
}

// Snapshot returns a deep copy that callers may retain safely.
func (m *PolicyManager) Snapshot() Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return clonePolicy(m.policy)
}

// DeveloperForToken resolves a team token without exposing the token map.
func (m *PolicyManager) DeveloperForToken(token string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	label, ok := m.policy.Tokens[token]
	return label, ok
}

// Reload forces a policy reload and updates the active policy only on success.
func (m *PolicyManager) Reload() error {
	signature, statErr := signatureFor(m.path)
	if statErr != nil {
		return statErr
	}
	policy, loadErr := LoadPolicy(m.path)

	m.mu.Lock()
	defer m.mu.Unlock()
	m.signature = signature
	if loadErr == nil {
		m.policy = policy
	}
	return loadErr
}

func (m *PolicyManager) reloadIfChanged() error {
	signature, err := signatureFor(m.path)
	if err != nil {
		return err
	}
	m.mu.RLock()
	current := m.signature
	m.mu.RUnlock()
	if signature.modTime.Equal(current.modTime) && signature.size == current.size {
		return nil
	}
	return m.Reload()
}

// Watch reloads on file mtime/size changes and SIGHUP. Reload errors are
// reported without replacing the last known-good policy.
func (m *PolicyManager) Watch(ctx context.Context, onError func(error)) {
	ticker := time.NewTicker(defaultWatchPoll)
	defer ticker.Stop()

	reload := make(chan os.Signal, 1)
	sighup := reloadSignals()
	if len(sighup) > 0 {
		signal.Notify(reload, sighup...)
		defer signal.Stop(reload)
	}

	report := func(err error) {
		if err != nil && onError != nil {
			onError(err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			report(m.reloadIfChanged())
		case <-reload:
			report(m.Reload())
		}
	}
}

func clonePolicy(policy Policy) Policy {
	clone := policy
	clone.CustomPatterns = append([]string(nil), policy.CustomPatterns...)
	clone.Allowlist = append([]string(nil), policy.Allowlist...)
	clone.Tokens = make(map[string]string, len(policy.Tokens))
	for token, developer := range policy.Tokens {
		clone.Tokens[token] = developer
	}
	return clone
}
