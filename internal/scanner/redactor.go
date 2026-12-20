// Package scanner inspects outbound AI API JSON bodies for credentials. In
// redact mode credentials are replaced locally; in block mode the proxy refuses
// to forward the request. Alerts never include the secret value.
package scanner

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/sambaram/kfuse/pkg/redactor"
)

// Mode controls what the proxy does after a secret is found.
type Mode string

const (
	ModeRedact Mode = "redact"
	ModeBlock  Mode = "block"
	ModeShadow Mode = "shadow"
)

// ParseMode validates a CLI/config mode. "enforce" and "audit" are accepted as
// operator-friendly aliases for block and shadow.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(ModeRedact):
		return ModeRedact, nil
	case string(ModeBlock), "enforce":
		return ModeBlock, nil
	case string(ModeShadow), "audit", "dry-run":
		return ModeShadow, nil
	default:
		return "", fmt.Errorf("mode must be redact, block, shadow, enforce, or audit")
	}
}

// Finding is a sanitized summary of a detected credential. It intentionally
// contains no secret value.
type Finding struct {
	Type  string
	Count int
}

// Result is the outcome of scanning one request body. Mode records the policy
// snapshot that produced this result, so a concurrent remote-policy update
// cannot make the caller forward an unredacted body after a block decision.
type Result struct {
	Body       []byte
	Findings   []Finding
	Modified   bool
	ForceBlock bool
	Mode       Mode
}

var findingOrder = []string{
	TypeAnthropic,
	TypeOpenAI,
	TypeAWS,
	TypeGitHub,
	TypeGitLab,
	TypeStripe,
	TypeReplicate,
	TypeGoogle,
	TypeSlack,
	TypeNPM,
	TypeBearer,
	TypeQuery,
	TypeEnvValue,
	TypeEnvVar,
}

const (
	maxBase64DecodeDepth   = 2
	maxBase64CandidateSize = 64 << 10
)

// RuleSpec is an org-supplied credential regex. Type becomes the sanitized
// finding label and must be a short, log-safe identifier.
type RuleSpec struct {
	Type    string
	Pattern string
	// Severity may be left empty to follow the scanner's current mode.
	Severity Mode
}

// PolicyOverride is the in-memory policy applied by a control plane. An empty
// Mode clears any previous override and restores the local mode. Allowlist and
// Rules replace the previous org-level sets; local config entries are always
// retained underneath.
//
// Locked forces Mode even when the scanner was created in shadow mode. The
// remote Policy Lock sets it so a local `--mode shadow` cannot weaken a stricter
// organization policy; the extension path leaves it false so a deliberate
// shadow dry-run still wins.
type PolicyOverride struct {
	Mode      Mode
	Allowlist []string
	Rules     []RuleSpec
	Locked    bool
}

// Scanner scans and optionally redacts outbound JSON payloads.
type Scanner struct {
	warn io.Writer

	// baseMode/baseAllow/baseRules are immutable after construction. Current
	// policy values are replaced atomically under policyMu.
	baseMode  Mode
	baseAllow []string
	baseRules []Rule

	policyMu    sync.RWMutex
	mode        Mode
	allow       []allowEntry
	rules       []Rule
	envValues   []string
	envReplacer *strings.Replacer

	emitMu sync.Mutex
}

// Options configures a Scanner.
type Options struct {
	Mode      Mode
	Warn      io.Writer
	Allowlist []string
}

type scanPolicy struct {
	mode        Mode
	allow       []allowEntry
	rules       []Rule
	envValues   []string
	envReplacer *strings.Replacer
}

var ruleTypePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// New creates a scanner. Warnings are written to warn; nil discards them. The
// built-in documentation-example allowlist is always active.
func New(mode Mode, warn io.Writer) (*Scanner, error) {
	return NewWithOptions(Options{Mode: mode, Warn: warn})
}

// NewWithOptions creates a scanner with additional allowlist entries. An entry
// is a case-sensitive substring of the candidate credential unless it starts
// with "re:", in which case it is a regular expression. Invalid or empty
// entries fail closed.
func NewWithOptions(opts Options) (*Scanner, error) {
	if opts.Mode != ModeRedact && opts.Mode != ModeBlock && opts.Mode != ModeShadow {
		return nil, fmt.Errorf("unknown scanner mode %q", opts.Mode)
	}
	if opts.Warn == nil {
		opts.Warn = io.Discard
	}
	entries := append(DefaultAllowlist(), opts.Allowlist...)
	allow, err := compileAllowlist(entries)
	if err != nil {
		return nil, err
	}
	rules := append([]Rule(nil), Rules...)
	scanner := &Scanner{
		warn:      opts.Warn,
		baseMode:  opts.Mode,
		baseAllow: entries,
		baseRules: rules,
		mode:      opts.Mode,
		allow:     allow,
		rules:     append([]Rule(nil), rules...),
	}
	// The proxy is scoped to the invoking workspace. Load exact .env values at
	// startup so they can be caught even when their entropy is low.
	if _, err := scanner.LoadEnvCanaryFromDir("."); err != nil {
		return nil, err
	}
	return scanner, nil
}

// StreamRedactor returns a streaming redactor seeded with harvested .env
// canaries. The proxy uses it on SSE responses so a secret split across
// chunks is still caught.
func (s *Scanner) StreamRedactor() *redactor.Redactor {
	if s == nil {
		return redactor.New(redactor.Options{})
	}
	s.policyMu.RLock()
	secrets := append([]string(nil), s.envValues...)
	s.policyMu.RUnlock()
	return redactor.New(redactor.Options{Secrets: secrets})
}

// SetPolicyOverride atomically applies an org-level policy. Invalid input
// returns an error and leaves the previous policy untouched so a bad control
// plane response cannot disable enforcement.
func (s *Scanner) SetPolicyOverride(override PolicyOverride) error {
	mode := s.baseMode
	if override.Mode != "" {
		if override.Mode != ModeRedact && override.Mode != ModeBlock && override.Mode != ModeShadow {
			return fmt.Errorf("unknown scanner mode %q", override.Mode)
		}
		if s.baseMode != ModeShadow || override.Locked {
			mode = override.Mode
		}
	}

	entries := append([]string(nil), s.baseAllow...)
	entries = append(entries, override.Allowlist...)
	allow, err := compileAllowlist(entries)
	if err != nil {
		return err
	}

	extra := make([]Rule, 0, len(override.Rules))
	for _, spec := range override.Rules {
		typ := strings.TrimSpace(spec.Type)
		if !ruleTypePattern.MatchString(typ) {
			return fmt.Errorf("org secret pattern type must be 1-64 letters, digits, '.', '-' or '_'")
		}
		pattern := strings.TrimSpace(spec.Pattern)
		if pattern == "" {
			return fmt.Errorf("org secret pattern %q is empty", typ)
		}
		if spec.Severity != "" && spec.Severity != ModeRedact && spec.Severity != ModeBlock {
			return fmt.Errorf("org secret pattern %q severity must be redact or block", typ)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return fmt.Errorf("org secret pattern %q is not a valid regular expression", typ)
		}
		extra = append(extra, Rule{Type: typ, Pattern: re, Severity: spec.Severity})
	}
	rules := mergeRules(s.baseRules, extra)

	s.policyMu.Lock()
	s.mode = mode
	s.allow = allow
	s.rules = rules
	s.policyMu.Unlock()
	return nil
}

func (s *Scanner) snapshot() scanPolicy {
	s.policyMu.RLock()
	defer s.policyMu.RUnlock()
	return scanPolicy{
		mode:        s.mode,
		allow:       s.allow,
		rules:       s.rules,
		envValues:   s.envValues,
		envReplacer: s.envReplacer,
	}
}

// Mode returns the scanner's current effective behavior.
func (s *Scanner) Mode() Mode {
	return s.snapshot().mode
}

// mergeRules inserts org rules before the generic Bearer rule so a specific
// org pattern claims its credential first, matching the built-in rule order.
func mergeRules(base, extra []Rule) []Rule {
	rules := make([]Rule, 0, len(base)+len(extra))
	if len(extra) == 0 {
		return append(rules, base...)
	}
	inserted := false
	for _, rule := range base {
		if !inserted && rule.Type == TypeBearer {
			rules = append(rules, extra...)
			inserted = true
		}
		rules = append(rules, rule)
	}
	if !inserted {
		rules = append(rules, extra...)
	}
	return rules
}

// ScanJSON walks every string value in a JSON document and applies the secret
// rules. It always avoids putting a matched value in the returned findings or
// warning banner. In block mode the returned Body is the original payload; the
// caller must use Findings to reject the request.
func (s *Scanner) ScanJSON(body []byte) (Result, error) {
	policy := s.snapshot()
	if len(bytes.TrimSpace(body)) == 0 {
		return Result{Body: body, Mode: policy.mode}, nil
	}
	if len(body) > maxDecodedPayloadBytes {
		// Very large payloads stay on a byte-oriented fast path. Full JSON
		// decoding and recursive unescaping would create avoidable copies and
		// exceed the hot-path memory budget.
		return s.scanRawBytes(policy, body), nil
	}

	var document any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&document); err != nil {
		// A bare-string or otherwise invalid JSON body can still contain a
		// credential. Scan it as text so a malformed request cannot bypass the
		// fuse; the upstream will reject the malformed payload itself.
		return s.scanRawText(policy, body), nil
	}
	// Reject trailing non-whitespace so a valid JSON prefix cannot be used to
	// smuggle a credential past the decoded-string walker.
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return s.scanRawText(policy, body), nil
	}

	counts := make(map[string]int)
	redactedDocument := s.walk(policy, document, counts)
	forceBlock := consumeForceBlock(counts)
	findings := orderedFindings(counts)
	if len(findings) == 0 {
		return Result{Body: body, Mode: policy.mode}, nil
	}

	result := Result{Body: body, Findings: findings, ForceBlock: forceBlock, Mode: policy.mode}
	if policy.mode == ModeRedact {
		var buf bytes.Buffer
		encoder := json.NewEncoder(&buf)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(redactedDocument); err != nil {
			return Result{}, fmt.Errorf("encode redacted JSON: %w", err)
		}
		result.Body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		result.Modified = true
	}
	s.emit(policy.mode, findings)
	return result, nil
}

// ScanText applies the same credential rules to a non-JSON text value. The
// proxy uses it for URL query strings; JSON bodies should use ScanJSON so
// escaped string values are decoded first.
func (s *Scanner) ScanText(text string) Result {
	return s.scanRawText(s.snapshot(), []byte(text))
}

func (s *Scanner) walk(policy scanPolicy, value any, counts map[string]int) any {
	switch v := value.(type) {
	case string:
		redacted, _ := s.redactValueWithCounts(policy, v, counts)
		return redacted
	case []any:
		for i := range v {
			v[i] = s.walk(policy, v[i], counts)
		}
		return v
	case map[string]any:
		for key, child := range v {
			cleanKey, _ := s.redactValueWithCounts(policy, key, counts)
			cleanChild := s.walk(policy, child, counts)
			if cleanKey != key {
				delete(v, key)
			}
			v[cleanKey] = cleanChild
		}
		return v
	default:
		return value
	}
}

func (s *Scanner) scanRawText(policy scanPolicy, body []byte) Result {
	redacted, counts := s.redactValue(policy, string(body))
	forceBlock := consumeForceBlock(counts)
	findings := orderedFindings(counts)
	result := Result{Body: body, Findings: findings, ForceBlock: forceBlock, Mode: policy.mode}
	if policy.mode == ModeRedact && len(findings) > 0 {
		result.Body = []byte(redacted)
		result.Modified = true
	}
	s.emit(policy.mode, findings)
	return result
}

func (s *Scanner) redactValue(policy scanPolicy, value string) (string, map[string]int) {
	counts := make(map[string]int)
	redacted, _ := s.redactValueWithCounts(policy, value, counts)
	return redacted, counts
}

func (s *Scanner) redactValueWithCounts(policy scanPolicy, value string, counts map[string]int) (string, int) {
	return s.redactValueWithCountsDepth(policy, value, counts, 0)
}

func (s *Scanner) redactValueWithCountsDepth(policy scanPolicy, value string, counts map[string]int, escapeDepth int) (string, int) {
	value, encodedCount := s.redactBase64WithCounts(policy, value, counts, 0)
	value, plainCount := s.redactPlainValueWithCounts(policy, value, counts)
	escapedInput := value
	if policy.mode != ModeRedact && plainCount > 0 {
		// Block mode intentionally leaves the source untouched. Mask
		// already-counted plain matches for the recursive pass so the same
		// occurrence is not counted again after unescaping.
		scratch := make(map[string]int)
		escapedInput, _ = s.redactPlainValueWithCounts(policy, value, scratch)
	}
	value, escapedCount := s.redactEscapedWithCounts(policy, escapedInput, counts, escapeDepth)
	return value, encodedCount + plainCount + escapedCount
}

func (s *Scanner) redactEscapedWithCounts(policy scanPolicy, value string, counts map[string]int, depth int) (string, int) {
	if depth >= 3 || len(value) > maxDecodedPayloadBytes || strings.IndexByte(value, '\\') < 0 {
		return value, 0
	}
	decoded, changed := decodeEscapedText(value)
	if !changed || decoded == value {
		return value, 0
	}
	nested, count := s.redactValueWithCountsDepth(policy, decoded, counts, depth+1)
	if count == 0 || policy.mode != ModeRedact {
		return value, count
	}
	return encodeEscapedText(nested), count
}

func (s *Scanner) redactPlainValueWithCounts(policy scanPolicy, value string, counts map[string]int) (string, int) {
	total := 0
	var count int
	value, count = redactEnvCanary(policy, value, counts)
	total += count
	for _, rule := range policy.rules {
		value, count = s.applyRule(policy, value, rule, counts)
		total += count
	}
	value, count = s.applyRule(policy, value, QueryAssignmentRule, counts)
	total += count
	value, count = s.applyRule(policy, value, EnvAssignmentRule, counts)
	total += count
	return value, total
}

func (s *Scanner) redactBase64WithCounts(policy scanPolicy, value string, counts map[string]int, depth int) (string, int) {
	if depth >= maxBase64DecodeDepth {
		return value, 0
	}
	matches := base64CandidatePattern.FindAllStringIndex(value, -1)
	if len(matches) == 0 {
		return value, 0
	}

	var out strings.Builder
	last := 0
	total := 0
	for _, match := range matches {
		start, end := match[0], match[1]
		if end-start > maxBase64CandidateSize {
			continue
		}
		candidate := value[start:end]
		decoded, ok := decodeBase64Candidate(candidate)
		if !ok || len(decoded) == 0 {
			continue
		}

		decodedText := string(decoded)
		nestedCounts := make(map[string]int)
		if nested, count := s.redactBase64WithCounts(policy, decodedText, nestedCounts, depth+1); count > 0 {
			decodedText = nested
		}
		_, plainCount := s.redactPlainValueWithCounts(policy, decodedText, nestedCounts)
		forceBlock := consumeForceBlock(nestedCounts)
		findings := orderedFindings(nestedCounts)
		if plainCount == 0 && len(findings) == 0 {
			continue
		}
		if len(findings) == 0 {
			continue
		}

		out.WriteString(value[last:start])
		out.WriteString(redactionPrefix)
		last = end
		counts[findings[0].Type]++
		if forceBlock {
			counts[forceBlockFindingKey]++
		}
		total++
	}
	if total == 0 {
		return value, 0
	}
	out.WriteString(value[last:])
	return out.String(), total
}

func decodeBase64Candidate(candidate string) ([]byte, bool) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, encoding := range encodings {
		decoded, err := encoding.DecodeString(candidate)
		if err == nil {
			return decoded, true
		}
	}
	return nil, false
}

func (s *Scanner) applyRule(policy scanPolicy, value string, rule Rule, counts map[string]int) (string, int) {
	matches := rule.Pattern.FindAllStringSubmatchIndex(value, -1)
	if len(matches) == 0 {
		return value, 0
	}

	var out strings.Builder
	last := 0
	count := 0
	for _, match := range matches {
		start, end := match[0], match[1]
		if rule.SecretGroup > 0 {
			group := rule.SecretGroup * 2
			if group+1 >= len(match) || match[group] < 0 {
				continue
			}
			start, end = match[group], match[group+1]
		}
		secret := value[start:end]
		if strings.Contains(secret, redactionPrefix) {
			continue
		}
		if isAllowlisted(policy.allow, secret) {
			continue
		}
		if rule.MinEntropy > 0 {
			if rule.Type == TypeEnvValue {
				assignment := ""
				if match[0] >= 0 && match[1] <= len(value) {
					assignment = value[match[0]:match[1]]
				}
				if !isHighEntropyValue(secret) ||
					isEntropyFalsePositive(secret, envKeyFromAssignment(assignment)) {
					continue
				}
			}
			if rule.Type != TypeEnvValue && ShannonEntropy(secret) < rule.MinEntropy {
				continue
			}
		}
		if rule.Severity == ModeBlock && policy.mode != ModeShadow {
			counts[forceBlockFindingKey]++
		}

		out.WriteString(value[last:start])
		out.WriteString(redactionPrefix)
		last = end
		count++
	}
	if count == 0 {
		return value, 0
	}
	out.WriteString(value[last:])
	counts[rule.Type] += count
	return out.String(), count
}

func (s *Scanner) scanRawBytes(policy scanPolicy, body []byte) Result {
	redacted := body
	counts := make(map[string]int)
	redacted, _ = redactEnvCanaryBytes(policy, redacted, counts)
	for _, rule := range policy.rules {
		redacted, _ = s.applyRuleBytes(policy, redacted, rule, counts)
	}
	redacted, _ = s.applyRuleBytes(policy, redacted, QueryAssignmentRule, counts)
	redacted, _ = s.applyRuleBytes(policy, redacted, EnvAssignmentRule, counts)
	forceBlock := consumeForceBlock(counts)
	findings := orderedFindings(counts)
	result := Result{Body: body, Findings: findings, ForceBlock: forceBlock, Mode: policy.mode}
	if len(findings) > 0 && policy.mode == ModeRedact {
		result.Body = redacted
		result.Modified = !bytes.Equal(body, redacted)
	}
	s.emit(policy.mode, findings)
	return result
}

func (s *Scanner) applyRuleBytes(policy scanPolicy, value []byte, rule Rule, counts map[string]int) ([]byte, int) {
	matches := rule.Pattern.FindAllSubmatchIndex(value, -1)
	if len(matches) == 0 {
		return value, 0
	}
	var out bytes.Buffer
	out.Grow(len(value))
	last := 0
	count := 0
	for _, match := range matches {
		start, end := match[0], match[1]
		if rule.SecretGroup > 0 {
			group := rule.SecretGroup * 2
			if group+1 >= len(match) || match[group] < 0 {
				continue
			}
			start, end = match[group], match[group+1]
		}
		secret := string(value[start:end])
		if strings.Contains(secret, redactionPrefix) || isAllowlisted(policy.allow, secret) {
			continue
		}
		if rule.MinEntropy > 0 {
			if rule.Type == TypeEnvValue {
				assignment := string(value[match[0]:match[1]])
				if !isHighEntropyValue(secret) ||
					isEntropyFalsePositive(secret, envKeyFromAssignment(assignment)) {
					continue
				}
			}
			if rule.Type != TypeEnvValue && ShannonEntropy(secret) < rule.MinEntropy {
				continue
			}
		}
		if rule.Severity == ModeBlock && policy.mode != ModeShadow {
			counts[forceBlockFindingKey]++
		}
		out.Write(value[last:start])
		out.WriteString(redactionPrefix)
		last = end
		count++
	}
	if count == 0 {
		return value, 0
	}
	out.Write(value[last:])
	counts[rule.Type] += count
	return out.Bytes(), count
}

func envKeyFromAssignment(assignment string) string {
	key, _, _ := strings.Cut(assignment, "=")
	key = strings.TrimSpace(key)
	key = strings.TrimPrefix(key, "export ")
	key = strings.TrimSpace(key)
	return key
}

func decodeEscapedText(value string) (string, bool) {
	var out strings.Builder
	out.Grow(len(value))
	changed := false
	for i := 0; i < len(value); {
		if value[i] != '\\' || i+1 >= len(value) {
			out.WriteByte(value[i])
			i++
			continue
		}
		switch value[i+1] {
		case '"', '\\', '/':
			out.WriteByte(value[i+1])
			i += 2
			changed = true
		case 'b':
			out.WriteByte('\b')
			i += 2
			changed = true
		case 'f':
			out.WriteByte('\f')
			i += 2
			changed = true
		case 'n':
			out.WriteByte('\n')
			i += 2
			changed = true
		case 'r':
			out.WriteByte('\r')
			i += 2
			changed = true
		case 't':
			out.WriteByte('\t')
			i += 2
			changed = true
		case 'u':
			r, consumed, ok := decodeUnicodeEscape(value[i:])
			if !ok {
				out.WriteString(value[i : i+2])
				i += 2
				continue
			}
			out.WriteRune(r)
			i += consumed
			changed = true
		default:
			out.WriteByte(value[i])
			i++
		}
	}
	if !changed {
		return value, false
	}
	return out.String(), true
}

func decodeUnicodeEscape(value string) (rune, int, bool) {
	if len(value) < 6 {
		return 0, 0, false
	}
	first, err := strconv.ParseUint(value[2:6], 16, 16)
	if err != nil {
		return 0, 0, false
	}
	r := rune(first)
	consumed := 6
	if utf16.IsSurrogate(r) && len(value) >= 12 && value[6:8] == `\u` {
		second, err := strconv.ParseUint(value[8:12], 16, 16)
		if err == nil {
			if decoded := utf16.DecodeRune(r, rune(second)); decoded != '\uFFFD' {
				r = decoded
				consumed = 12
			}
		}
	}
	return r, consumed, true
}

func encodeEscapedText(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) < 2 {
		return value
	}
	return string(encoded[1 : len(encoded)-1])
}

// orderedFindings keeps the built-in labels in their stable order, then adds
// org-defined types alphabetically so new patterns still appear in alerts.
func orderedFindings(counts map[string]int) []Finding {
	findings := make([]Finding, 0, len(counts))
	seen := make(map[string]struct{}, len(counts))
	for _, typ := range findingOrder {
		if count := counts[typ]; count > 0 {
			findings = append(findings, Finding{Type: typ, Count: count})
			seen[typ] = struct{}{}
		}
	}
	rest := make([]string, 0, len(counts))
	for typ, count := range counts {
		if count <= 0 {
			continue
		}
		if _, ok := seen[typ]; !ok {
			rest = append(rest, typ)
		}
	}
	sort.Strings(rest)
	for _, typ := range rest {
		findings = append(findings, Finding{Type: typ, Count: counts[typ]})
	}
	return findings
}

func (s *Scanner) emit(mode Mode, findings []Finding) {
	if len(findings) == 0 {
		return
	}

	var b strings.Builder
	b.WriteString("\n")
	b.WriteString("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n")
	b.WriteString("[KFUSE] SECRET DETECTED IN OUTBOUND REQUEST\n")
	for _, finding := range findings {
		fmt.Fprintf(&b, "  - %s x%d\n", finding.Type, finding.Count)
	}
	if mode == ModeShadow {
		b.WriteString("  action: SHADOW - request stayed unchanged; protection would have blocked\n")
	} else if mode == ModeBlock {
		b.WriteString("  action: BLOCKED - request was not sent upstream\n")
	} else {
		b.WriteString("  action: REDACTED - request allowed; secret stayed local\n")
	}
	b.WriteString("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n")

	s.emitMu.Lock()
	defer s.emitMu.Unlock()
	_, _ = io.WriteString(s.warn, b.String())
}
