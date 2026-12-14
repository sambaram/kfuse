package redactor

import (
	"regexp"
	"strings"
)

// DefaultMinEntropy is the Shannon-entropy floor applied to prefix-matched
// candidates. Low-entropy strings that merely start with a known prefix (for
// example documentation placeholders) stay untouched.
const DefaultMinEntropy = 3.5

// TokenPrefix and TokenSuffix frame deterministic placeholders. They contain
// only characters that are safe in JSON strings, SSE data lines, and shell
// arguments, so a replacement can never break the surrounding format.
const (
	TokenPrefix = "[REDACTED_"
	TokenSuffix = "]"
)

// prefixFamily describes one high-confidence credential shape: a literal
// prefix followed by a charset with a minimum (or exact) length. Hand-rolled
// validation is used instead of a regexp because a single alternation over the
// whole stream costs more than the rest of the pipeline combined.
type prefixFamily struct {
	prefix   string
	minLen   int
	exactLen int
	allowed  func(byte) bool
}

func isAlphaNum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isAlphaNumDashUnderscore(b byte) bool {
	return isAlphaNum(b) || b == '-' || b == '_'
}

func isUpperAlphaNum(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z'
}

var prefixFamilies = []prefixFamily{
	{prefix: "sk-ant-", minLen: 10, allowed: isAlphaNumDashUnderscore},
	{prefix: "sk-proj-", minLen: 16, allowed: isAlphaNumDashUnderscore},
	{prefix: "sk-", minLen: 20, allowed: isAlphaNum},
	{prefix: "ghp_", minLen: 20, allowed: isAlphaNum},
	{prefix: "gho_", minLen: 20, allowed: isAlphaNum},
	{prefix: "ghu_", minLen: 20, allowed: isAlphaNum},
	{prefix: "ghs_", minLen: 20, allowed: isAlphaNum},
	{prefix: "github_pat_", minLen: 20, allowed: isAlphaNumDashUnderscore},
	{prefix: "AKIA", minLen: 16, exactLen: 16, allowed: isUpperAlphaNum},
	{prefix: "ASIA", minLen: 16, exactLen: 16, allowed: isUpperAlphaNum},
	{prefix: "xoxb-", minLen: 10, allowed: isAlphaNumDashUnderscore},
	{prefix: "xoxp-", minLen: 10, allowed: isAlphaNumDashUnderscore},
	{prefix: "glpat-", minLen: 20, allowed: isAlphaNumDashUnderscore},
	{prefix: "AIza", minLen: 20, allowed: isAlphaNumDashUnderscore},
	{prefix: "npm_", minLen: 36, exactLen: 36, allowed: isAlphaNum},
	{prefix: "r8_", minLen: 20, allowed: isAlphaNum},
}

var prefixByString = func() map[string]prefixFamily {
	out := make(map[string]prefixFamily, len(prefixFamilies))
	for _, family := range prefixFamilies {
		out[family.prefix] = family
	}
	return out
}()

// prefixLiterals returns the literal prefixes compiled into the shared
// automaton.
func prefixLiterals() []string {
	out := make([]string, 0, len(prefixFamilies))
	for _, family := range prefixFamilies {
		out = append(out, family.prefix)
	}
	return out
}

// spanEnd validates the credential body after a literal prefix and returns the
// end offset. It rejects a prefix embedded inside an identifier and bodies that
// are too short.
func (f prefixFamily) spanEnd(input []byte, start, valueStart int) (int, bool) {
	if start > 0 && isAlphaNum(input[start-1]) {
		return 0, false
	}
	end := valueStart
	for end < len(input) && f.allowed(input[end]) {
		end++
	}
	if end-valueStart < f.minLen {
		return 0, false
	}
	if f.exactLen > 0 {
		end = valueStart + f.exactLen
	}
	return end, true
}

// Options configures a Redactor.
type Options struct {
	// Secrets are exact values (harvested from .env files and the environment).
	Secrets []string
	// Patterns are additional regular expressions from custom_secrets.
	Patterns []string
	// MinEntropy overrides DefaultMinEntropy when positive.
	MinEntropy float64
	// Tokens shares a token store across streams; nil creates one.
	Tokens *TokenStore
}

// Redactor matches and replaces secrets. It is immutable apart from the token
// store and safe for concurrent use.
type Redactor struct {
	// matcher holds harvested secrets and credential prefixes in one
	// automaton, so a stream is scanned exactly once.
	matcher    *Matcher
	patterns   []*regexp.Regexp
	minEntropy float64
	tokens     *TokenStore
	// longest is the longest pattern, used to size stream overlap.
	longest int
}

// New compiles the redaction rules. An empty rule set is valid and produces a
// no-op redactor.
func New(opts Options) *Redactor {
	minEntropy := opts.MinEntropy
	if minEntropy <= 0 {
		minEntropy = DefaultMinEntropy
	}
	tokens := opts.Tokens
	if tokens == nil {
		tokens = NewTokenStore()
	}
	var compiled []*regexp.Regexp
	for _, raw := range opts.Patterns {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		re, err := regexp.Compile(raw)
		if err != nil {
			// Invalid custom rules fail closed by being ignored: the built-in
			// prefix rules still run.
			continue
		}
		compiled = append(compiled, re)
	}
	matcher := BuildMatcher(append(append([]string(nil), opts.Secrets...), prefixLiterals()...))
	return &Redactor{
		matcher:    matcher,
		patterns:   compiled,
		minEntropy: minEntropy,
		tokens:     tokens,
		longest:    matcher.Longest(),
	}
}

// Tokens exposes the session token store.
func (r *Redactor) Tokens() *TokenStore {
	if r == nil {
		return nil
	}
	return r.tokens
}

// Overlap returns the number of trailing bytes a streaming caller must retain
// between chunks so a secret split across a boundary is still matched.
func (r *Redactor) Overlap() int {
	const floor = 128
	if r == nil {
		return floor
	}
	if r.longest+len(TokenPrefix)+20 > floor {
		return r.longest + len(TokenPrefix) + 20
	}
	return floor
}

type span struct {
	start int
	end   int
}
