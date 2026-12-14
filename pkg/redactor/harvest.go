package redactor

import (
	"sort"
	"strings"
)

// MinSecretLength is the shortest harvested value treated as a secret. Shorter
// values produce too many false positives in ordinary prose.
const MinSecretLength = 8

var trivialValues = map[string]struct{}{
	"0.0.0.0": {}, "127.0.0.1": {}, "::1": {}, "false": {}, "localhost": {},
	"nil": {}, "none": {}, "null": {}, "off": {}, "on": {}, "true": {},
	"yes": {}, "development": {}, "production": {}, "staging": {}, "test": {},
	"debug": {}, "info": {}, "warning": {}, "error": {},
}

// sensitiveSuffixes and sensitivePrefixes mirror the environment-scrubbing
// policy: a value bound to one of these keys is treated as a credential even
// when its entropy is low.
var sensitiveSuffixes = []string{
	"_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_PASSWD", "_PWD",
	"_CREDENTIALS", "_CREDS", "_APIKEY", "_API_KEY", "_PRIVATE_KEY",
}

var sensitivePrefixes = []string{
	"AWS_", "GCP_", "GOOGLE_", "AZURE_", "ANTHROPIC_", "OPENAI_", "GITHUB_",
	"GITLAB_", "STRIPE_", "SLACK_", "NPM_", "DOCKER_", "DATABASE_URL",
	"PGPASSWORD", "MYSQL_PWD", "REDIS_URL", "MONGO_",
}

// IsSensitiveEnvKey reports whether an environment variable name conventionally
// carries a credential. The comparison is case-insensitive.
func IsSensitiveEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	if upper == "DATABASE_URL" || upper == "PGPASSWORD" || upper == "MYSQL_PWD" {
		return true
	}
	for _, suffix := range sensitiveSuffixes {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	for _, prefix := range sensitivePrefixes {
		if strings.HasPrefix(upper, prefix) {
			return true
		}
	}
	return false
}

// HarvestEnv extracts candidate secret values from an environment slice
// ("KEY=VALUE"). Values bound to credential-like keys are always kept when they
// are long enough; other values must also look random.
func HarvestEnv(environ []string) []string {
	var values []string
	for _, entry := range environ {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if !isHarvestableValue(value) {
			continue
		}
		if IsSensitiveEnvKey(key) {
			values = append(values, value)
			continue
		}
		if len(value) >= 16 && ShannonEntropy([]byte(value)) >= 3.5 {
			values = append(values, value)
		}
	}
	return dedupeSorted(values)
}

// Harvest combines workspace .env values and environment values. The result is
// deduplicated and sorted longest-first so overlapping secrets collapse onto
// the most specific value.
func Harvest(dir string, environ []string) []string {
	values := HarvestEnv(environ)
	if dir != "" {
		if fileValues, err := HarvestDir(dir); err == nil {
			values = append(values, fileValues...)
		}
	}
	return dedupeSorted(values)
}

func isHarvestableValue(value string) bool {
	if len(value) < MinSecretLength || len(value) > 4096 {
		return false
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	if _, trivial := trivialValues[strings.ToLower(value)]; trivial {
		return false
	}
	// Pure numbers, URLs, and relative paths are configuration, not secrets.
	if isAllDigits(value) {
		return false
	}
	lower := strings.ToLower(value)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return false
	}
	if strings.HasPrefix(value, "./") || strings.HasPrefix(value, "/") || strings.HasPrefix(value, `.\`) {
		return false
	}
	return true
}

func isAllDigits(value string) bool {
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func dedupeSorted(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	unique := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		unique = append(unique, value)
	}
	sort.Slice(unique, func(i, j int) bool {
		if len(unique[i]) != len(unique[j]) {
			return len(unique[i]) > len(unique[j])
		}
		return unique[i] < unique[j]
	})
	return unique
}
