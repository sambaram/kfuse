package scanner

import (
	"fmt"
	"regexp"
	"strings"
)

// allowRegexPrefix marks an allowlist entry as a regular expression. Entries
// without the prefix are matched as case-sensitive substrings of the candidate
// credential.
const allowRegexPrefix = "re:"

// defaultAllowlist holds credential-shaped values published in vendor
// documentation and used in common fixtures. They are not live credentials, so
// reporting them is a false positive. Keep this list limited to values a real
// secret could never legitimately equal.
var defaultAllowlist = []string{
	"AKIAIOSFODNN7EXAMPLE",                     // AWS docs: access key example
	"AKIAI44QH8DHBEXAMPLE",                     // AWS docs: access key example
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", // AWS docs: secret access key example
}

// DefaultAllowlist returns a copy of the built-in documentation examples.
func DefaultAllowlist() []string {
	return append([]string(nil), defaultAllowlist...)
}

type allowEntry struct {
	literal string
	re      *regexp.Regexp
}

func compileAllowlist(entries []string) ([]allowEntry, error) {
	compiled := make([]allowEntry, 0, len(entries))
	for _, entry := range entries {
		if entry == "" {
			return nil, fmt.Errorf("allowlist entry must not be empty")
		}
		if strings.HasPrefix(entry, allowRegexPrefix) {
			pattern := strings.TrimPrefix(entry, allowRegexPrefix)
			if pattern == "" {
				return nil, fmt.Errorf("allowlist regex must not be empty")
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				// Do not echo the pattern: this error reaches stderr, and a
				// user could have put secret material in the entry itself.
				return nil, fmt.Errorf("allowlist entry is not a valid regular expression")
			}
			compiled = append(compiled, allowEntry{re: re})
			continue
		}
		compiled = append(compiled, allowEntry{literal: entry})
	}
	return compiled, nil
}

// isAllowlisted reports whether a candidate credential matches any allowlist
// entry. Quoted forms are checked too because the env-assignment rule can
// capture surrounding quotes that the entropy rule later trims.
func isAllowlisted(allow []allowEntry, secret string) bool {
	if matchAllowlist(allow, secret) {
		return true
	}
	trimmed := strings.Trim(secret, `"'`)
	return trimmed != secret && matchAllowlist(allow, trimmed)
}

func matchAllowlist(allow []allowEntry, candidate string) bool {
	for _, entry := range allow {
		if entry.re != nil {
			if entry.re.MatchString(candidate) {
				return true
			}
			continue
		}
		if strings.Contains(candidate, entry.literal) {
			return true
		}
	}
	return false
}
