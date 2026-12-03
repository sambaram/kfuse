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
	"strings"
	"sync"
)

// Mode controls what the proxy does after a secret is found.
type Mode string

const (
	ModeRedact Mode = "redact"
	ModeBlock  Mode = "block"
)

// ParseMode validates a CLI/config mode.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(ModeRedact):
		return ModeRedact, nil
	case string(ModeBlock):
		return ModeBlock, nil
	default:
		return "", fmt.Errorf("mode must be redact or block")
	}
}

// Finding is a sanitized summary of a detected credential. It intentionally
// contains no secret value.
type Finding struct {
	Type  string
	Count int
}

// Result is the outcome of scanning one request body.
type Result struct {
	Body     []byte
	Findings []Finding
	Modified bool
}

var findingOrder = []string{
	TypeAnthropic,
	TypeOpenAI,
	TypeAWS,
	TypeGitHub,
	TypeStripe,
	TypeBearer,
	TypeQuery,
	TypeEnvValue,
}

const maxBase64DecodeDepth = 2

// Scanner scans and optionally redacts outbound JSON payloads.
type Scanner struct {
	mode  Mode
	warn  io.Writer
	allow []allowEntry
	mu    sync.Mutex
}

// Options configures a Scanner.
type Options struct {
	Mode      Mode
	Warn      io.Writer
	Allowlist []string
}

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
	if opts.Mode != ModeRedact && opts.Mode != ModeBlock {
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
	return &Scanner{mode: opts.Mode, warn: opts.Warn, allow: allow}, nil
}

// Mode returns the scanner's behavior.
func (s *Scanner) Mode() Mode {
	return s.mode
}

// ScanJSON walks every string value in a JSON document and applies the secret
// rules. It always avoids putting a matched value in the returned findings or
// warning banner. In block mode the returned Body is the original payload; the
// caller must use Findings to reject the request.
func (s *Scanner) ScanJSON(body []byte) (Result, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return Result{Body: body}, nil
	}

	var document any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&document); err != nil {
		// A bare-string or otherwise invalid JSON body can still contain a
		// credential. Scan it as text so a malformed request cannot bypass the
		// fuse; the upstream will reject the malformed payload itself.
		return s.scanRawText(body), nil
	}
	// Reject trailing non-whitespace so a valid JSON prefix cannot be used to
	// smuggle a credential past the decoded-string walker.
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return s.scanRawText(body), nil
	}

	counts := make(map[string]int)
	redactedDocument := s.walk(document, counts)
	findings := orderedFindings(counts)
	if len(findings) == 0 {
		return Result{Body: body}, nil
	}

	result := Result{Body: body, Findings: findings}
	if s.mode == ModeRedact {
		var buf bytes.Buffer
		encoder := json.NewEncoder(&buf)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(redactedDocument); err != nil {
			return Result{}, fmt.Errorf("encode redacted JSON: %w", err)
		}
		result.Body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
		result.Modified = true
	}
	s.emit(findings)
	return result, nil
}

// ScanText applies the same credential rules to a non-JSON text value. The
// proxy uses it for URL query strings; JSON bodies should use ScanJSON so
// escaped string values are decoded first.
func (s *Scanner) ScanText(text string) Result {
	return s.scanRawText([]byte(text))
}

func (s *Scanner) walk(value any, counts map[string]int) any {
	switch v := value.(type) {
	case string:
		redacted, _ := s.redactValueWithCounts(v, counts)
		return redacted
	case []any:
		for i := range v {
			v[i] = s.walk(v[i], counts)
		}
		return v
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, child := range v {
			cleanKey, _ := s.redactValueWithCounts(key, counts)
			out[cleanKey] = s.walk(child, counts)
		}
		return out
	default:
		return value
	}
}

func (s *Scanner) scanRawText(body []byte) Result {
	redacted, counts := s.redactValue(string(body))
	findings := orderedFindings(counts)
	result := Result{Body: body, Findings: findings}
	if s.mode == ModeRedact && len(findings) > 0 {
		result.Body = []byte(redacted)
		result.Modified = true
	}
	s.emit(findings)
	return result
}

func (s *Scanner) redactValue(value string) (string, map[string]int) {
	counts := make(map[string]int)
	redacted, _ := s.redactValueWithCounts(value, counts)
	return redacted, counts
}

func (s *Scanner) redactValueWithCounts(value string, counts map[string]int) (string, int) {
	value, encodedCount := s.redactBase64WithCounts(value, counts, 0)
	value, plainCount := s.redactPlainValueWithCounts(value, counts)
	return value, encodedCount + plainCount
}

func (s *Scanner) redactPlainValueWithCounts(value string, counts map[string]int) (string, int) {
	total := 0
	for _, rule := range Rules {
		var count int
		value, count = s.applyRule(value, rule, counts)
		total += count
	}
	var count int
	value, count = s.applyRule(value, QueryAssignmentRule, counts)
	total += count
	value, count = s.applyRule(value, EnvAssignmentRule, counts)
	total += count
	return value, total
}

func (s *Scanner) redactBase64WithCounts(value string, counts map[string]int, depth int) (string, int) {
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
		candidate := value[start:end]
		decoded, ok := decodeBase64Candidate(candidate)
		if !ok || len(decoded) == 0 {
			continue
		}

		decodedText := string(decoded)
		nestedCounts := make(map[string]int)
		if nested, count := s.redactBase64WithCounts(decodedText, nestedCounts, depth+1); count > 0 {
			decodedText = nested
		}
		_, plainCount := s.redactPlainValueWithCounts(decodedText, nestedCounts)
		findings := orderedFindings(nestedCounts)
		if plainCount == 0 && len(findings) == 0 {
			continue
		}
		if len(findings) == 0 {
			continue
		}

		out.WriteString(value[last:start])
		out.WriteString(redactionPrefix)
		out.WriteString(findings[0].Type)
		out.WriteByte(']')
		last = end
		counts[findings[0].Type]++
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

func (s *Scanner) applyRule(value string, rule Rule, counts map[string]int) (string, int) {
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
		if s.isAllowlisted(secret) {
			continue
		}
		if rule.MinEntropy > 0 {
			if rule.Type == TypeEnvValue && !isHighEntropyValue(secret) {
				continue
			}
			if rule.Type != TypeEnvValue && ShannonEntropy(secret) < rule.MinEntropy {
				continue
			}
		}

		out.WriteString(value[last:start])
		out.WriteString(redactionPrefix)
		out.WriteString(rule.Type)
		out.WriteByte(']')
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

func orderedFindings(counts map[string]int) []Finding {
	findings := make([]Finding, 0, len(counts))
	for _, typ := range findingOrder {
		if count := counts[typ]; count > 0 {
			findings = append(findings, Finding{Type: typ, Count: count})
		}
	}
	return findings
}

func (s *Scanner) emit(findings []Finding) {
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
	if s.mode == ModeBlock {
		b.WriteString("  action: BLOCKED - request was not sent upstream\n")
	} else {
		b.WriteString("  action: REDACTED - request allowed; secret stayed local\n")
	}
	b.WriteString("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n")

	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = io.WriteString(s.warn, b.String())
}
