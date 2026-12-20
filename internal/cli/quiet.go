package cli

import "strings"

// SuppressStartupBanners reports whether a child invocation is a query,
// help/version, or non-interactive print mode whose stdout/stderr must stay
// machine-readable. Normal interactive runs keep their informational banners.
func SuppressStartupBanners(command []string) bool {
	if len(command) <= 1 {
		return false
	}
	for _, arg := range command[1:] {
		switch arg {
		case "--version", "-version", "-V", "-v", "--help", "-h", "-p", "--print":
			return true
		}
		if strings.HasPrefix(arg, "--print=") {
			return true
		}
	}
	return false
}
