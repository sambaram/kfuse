package sandbox

import (
	"fmt"
	"runtime"
	"strings"
)

// PrepareEnv applies environment scrubbing and returns the cleaned environment
// and the names that were removed. The removed list never contains values.
func PrepareEnv(env, allowlist []string) (cleaned []string, removed []string) {
	allowed := make(map[string]struct{}, len(allowlist))
	for _, name := range allowlist {
		allowed[normalizeEnvName(name)] = struct{}{}
	}
	cleaned = make([]string, 0, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			cleaned = append(cleaned, entry)
			continue
		}
		if IsSensitiveEnvKey(key) {
			if _, keep := allowed[normalizeEnvName(key)]; !keep {
				removed = append(removed, key)
				continue
			}
		}
		cleaned = append(cleaned, entry)
	}
	return cleaned, removed
}

func normalizeEnvName(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(strings.TrimSpace(name))
	}
	return strings.TrimSpace(name)
}

// safeEnvKeys are credential-adjacent names that are configuration rather than
// secrets. They survive scrubbing by default so normal cloud tooling works.
var safeEnvKeys = map[string]struct{}{
	"AWS_REGION": {}, "AWS_DEFAULT_REGION": {}, "AWS_PROFILE": {},
	"AWS_CONFIG_FILE": {}, "AWS_SHARED_CREDENTIALS_FILE": {},
	"GOOGLE_CLOUD_PROJECT":  {},
	"AZURE_SUBSCRIPTION_ID": {}, "AZURE_TENANT_ID": {}, "AZURE_LOCATION": {},
	"OPENAI_BASE_URL": {}, "ANTHROPIC_BASE_URL": {},
	"ANTHROPIC_MODEL": {}, "OPENAI_ORG_ID": {},
}

// IsSensitiveEnvKey reports whether key conventionally carries a credential.
// Matching is case-insensitive and intentionally conservative: over-scrubbing
// is safe because a missing variable fails closed.
func IsSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	if _, safe := safeEnvKeys[upper]; safe {
		return false
	}
	if strings.HasPrefix(upper, "KFUSE_") {
		return false
	}
	if upper == "DATABASE_URL" || upper == "PGPASSWORD" || upper == "MYSQL_PWD" {
		return true
	}
	for _, suffix := range []string{
		"_KEY", "_APIKEY", "_API_KEY", "_SECRET", "_TOKEN", "_PASSWORD",
		"_PASSWD", "_PWD", "_CREDENTIALS", "_CREDS", "_PRIVATE_KEY",
	} {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	for _, prefix := range []string{"AWS_", "GCP_", "AZURE_", "GOOGLE_API_KEY"} {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// Tripwire renders the crisp three-line alert shown when kfuse blocks an
// action. target and reason must never contain secret values.
func Tripwire(target, reason, override string) string {
	return notice("TRIPPED", "Blocked", target, reason, override)
}

// AuditNotice is the dry-run variant: the same shape, but it says the action
// would be blocked instead of claiming it was.
func AuditNotice(target, reason, override string) string {
	return notice("AUDIT", "Would block", target, reason, override)
}

func notice(label, verb, target, reason, override string) string {
	if target == "" {
		target = "(unknown target)"
	}
	if override == "" {
		override = "Add the rule to .kfuse.yaml or run with --dry-run"
	}
	return fmt.Sprintf(
		"[KFUSE %s] %s outbound request / file access: %s\nReason: %s\nOverride: %s\n",
		label, verb, target, reason, override)
}
