package scanner

import (
	"math"
	"regexp"
	"strings"
)

// Secret type labels are used in findings and the stderr alert. The redacted
// value itself is replaced with RedactionMarker so no type-specific hint about
// the credential survives in the outbound payload.
const (
	TypeAnthropic = "ANTHROPIC_API_KEY"
	TypeOpenAI    = "OPENAI_API_KEY"
	TypeAWS       = "AWS_ACCESS_KEY_ID"
	TypeGitHub    = "GITHUB_TOKEN"
	TypeGitLab    = "GITLAB_TOKEN"
	TypeStripe    = "STRIPE_SECRET_KEY"
	TypeReplicate = "REPLICATE_API_TOKEN"
	TypeGoogle    = "GOOGLE_API_KEY"
	TypeSlack     = "SLACK_TOKEN"
	TypeNPM       = "NPM_TOKEN"
	TypeBearer    = "BEARER_TOKEN"
	TypeQuery     = "URL_QUERY_SECRET"
	TypeEnvValue  = "HIGH_ENTROPY_ENV"
)

// RedactionMarker replaces every detected credential. It is intentionally
// value- and type-free so a tool result cannot be used to infer the secret.
const RedactionMarker = "[REDACTED_BY_KFUSE]"

const redactionPrefix = RedactionMarker

const maxDecodedPayloadBytes = 2 << 20

// Rule is a regex rule for a known credential family. SecretGroup selects the
// capture group containing the credential (0 means the whole match). When
// MinEntropy is greater than zero, only candidates at or above that Shannon
// entropy are considered secrets.
type Rule struct {
	Type        string
	Pattern     *regexp.Regexp
	SecretGroup int
	MinEntropy  float64
	// Severity may force a block even when the scanner's base mode is redact.
	// An empty severity follows the scanner mode.
	Severity Mode
	// Description is optional local metadata and is never written to alerts.
	Description string
}

const forceBlockFindingKey = "\x00KFUSE_FORCE_BLOCK"

func consumeForceBlock(counts map[string]int) bool {
	blocked := counts[forceBlockFindingKey] > 0
	delete(counts, forceBlockFindingKey)
	return blocked
}

// Rules run in order. Earlier, more specific rules claim a credential before a
// later generic rule can double-count it.
var Rules = []Rule{
	{
		Type:    TypeAnthropic,
		Pattern: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{10,}`),
	},
	{
		Type:    TypeOpenAI,
		Pattern: regexp.MustCompile(`\bsk-(?:proj-[A-Za-z0-9_-]{16,}|[A-Za-z0-9]{20,})\b`),
	},
	{
		Type:    TypeAWS,
		Pattern: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		Type:    TypeGitHub,
		Pattern: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`),
	},
	{
		Type:    TypeGitLab,
		Pattern: regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}\b`),
	},
	{
		Type:    TypeStripe,
		Pattern: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b`),
	},
	{
		Type:    TypeReplicate,
		Pattern: regexp.MustCompile(`\br8_[A-Za-z0-9]{20,}\b|\bre_[A-Za-z0-9]{20,}\b`),
	},
	{
		Type:    TypeGoogle,
		Pattern: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}\b`),
	},
	{
		Type:    TypeSlack,
		Pattern: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
	},
	{
		Type:    TypeNPM,
		Pattern: regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
	},
	{
		Type:        TypeBearer,
		Pattern:     regexp.MustCompile(`(?i)\bBearer[ \t]+([A-Za-z0-9\-._~+/]{20,}=*)`),
		SecretGroup: 1,
	},
}

// EnvAssignmentRule catches .env-style KEY=VALUE lines whose values look like
// randomly generated credentials. Variable names are case-insensitive because
// dotenv files commonly use both uppercase and lowercase keys. The regex is
// multiline because JSON strings are decoded before scanning, restoring
// embedded newlines.
var EnvAssignmentRule = Rule{
	Type:        TypeEnvValue,
	Pattern:     regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]{2,}[ \t]*=[ \t]*([^\s#\r\n]{12,})(?:[ \t]+#.*)?\r?$`),
	SecretGroup: 1,
	MinEntropy:  3.5,
}

// QueryAssignmentRule catches credentials passed as common sensitive URL query
// parameters. Only the value is replaced so the URL remains usable.
var QueryAssignmentRule = Rule{
	Type:        TypeQuery,
	Pattern:     regexp.MustCompile(`(?i)[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|secret|token)=([^&#\s"'<>]{16,})`),
	SecretGroup: 1,
	MinEntropy:  3.5,
}

// Base64 candidates are decoded only to look for a nested credential. Benign
// encoded text is left byte-for-byte unchanged.
var base64CandidatePattern = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)

var (
	gitSHAValuePattern      = regexp.MustCompile(`(?i)^[0-9a-f]{40}$`)
	uuidValuePattern        = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	secretLikeEnvKeyPattern = regexp.MustCompile(
		`(?i)(?:^|[_-])(?:secret|token|key|pass(?:word|wd)?|credential|auth|private|access|api)(?:$|[_-])`,
	)
)

// ShannonEntropy returns character-level Shannon entropy in bits per byte.
func ShannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	entropy := 0.0
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isHighEntropyValue(secret string) bool {
	value := strings.Trim(secret, `"'`)
	if len(value) < 12 {
		return false
	}
	if strings.Contains(value, redactionPrefix) || strings.Contains(value, "://") {
		return false
	}
	if strings.HasPrefix(value, "${") {
		return false
	}
	return ShannonEntropy(value) >= EnvAssignmentRule.MinEntropy
}

func isEntropyFalsePositive(secret, envKey string) bool {
	if secretLikeEnvKeyPattern.MatchString(envKey) {
		return false
	}
	value := strings.Trim(secret, `"'`)
	return gitSHAValuePattern.MatchString(value) || uuidValuePattern.MatchString(value)
}
