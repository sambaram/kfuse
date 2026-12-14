// Package netguard embeds a loopback HTTP/HTTPS forward proxy that enforces a
// strict egress allowlist for the wrapped agent. Any unapproved destination is
// rejected before a connection is attempted, and the violation is reported so
// the caller can emit a tripwire alert and an audit event.
package netguard

import (
	"net"
	"strings"
)

// DefaultAllowedDomains is the safe development registry allowlist used when
// none is configured.
func DefaultAllowedDomains() []string {
	return []string{
		"localhost", "127.0.0.1", "::1",
		"github.com", "api.github.com", "codeload.github.com", "raw.githubusercontent.com",
		"proxy.golang.org", "sum.golang.org", "registry.npmjs.org",
		"pypi.org", "files.pythonhosted.org",
		"api.anthropic.com", "api.openai.com",
	}
}

// HostAllowed contains the allowlist decision used by the proxy and tests.
// Loopback is always permitted so the agent can reach the kfuse proxy and local
// tooling; NoNet blocks every other destination.
func HostAllowed(allow []string, noNet bool, host string) bool {
	host = normalizeHost(host)
	if host == "" {
		return false
	}
	if IsLoopbackHost(host) {
		return true
	}
	if noNet {
		return false
	}
	for _, entry := range allow {
		if matchHost(entry, host) {
			return true
		}
	}
	return false
}

// IsLoopbackHost reports whether host names the local machine or a loopback
// address.
func IsLoopbackHost(host string) bool {
	host = normalizeHost(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func matchHost(entry, host string) bool {
	entry = normalizeHost(entry)
	if entry == "" {
		return false
	}
	switch {
	case entry == host:
		return true
	case strings.HasPrefix(entry, "*."):
		// "*.example.com" matches any single-or-multi-label subdomain but not
		// the bare domain, mirroring browser wildcard certificate semantics.
		suffix := entry[1:]
		return strings.HasSuffix(host, suffix) && host != suffix[1:]
	case strings.HasPrefix(entry, "."):
		return strings.HasSuffix(host, entry) && host != entry[1:]
	default:
		return false
	}
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}
