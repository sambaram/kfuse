package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
)

const (
	// maxUpstreamHostBytes bounds the host segment of a dynamic route.
	maxUpstreamHostBytes = 255
	// maxUpstreamHostnameBytes bounds a resolved DNS name.
	maxUpstreamHostnameBytes = 253
)

var (
	// ErrUpstreamInvalid reports a malformed /upstream/{host} segment.
	ErrUpstreamInvalid = errors.New("invalid dynamic upstream host")
	// ErrUpstreamBlocked reports a /upstream/{host} target that is not a
	// public unicast address, or a DNS name that only resolves inside a
	// private network.
	ErrUpstreamBlocked = errors.New("dynamic upstream host is blocked")
)

// privateHostSuffixes are DNS names that can only resolve inside a local
// network. They stay reachable through an explicit upstreams: alias, which is
// operator-controlled configuration, but never through the request path.
var privateHostSuffixes = []string{".localhost", ".local", ".internal", ".home.arpa"}

// matchDynamicUpstream resolves /upstream/{host}/{path...} to an
// OpenAI-compatible route. The returned provider is OpenAI because every
// dynamic target is defined as OpenAI-compatible: that keeps the SSE usage
// parser, the tool-call firewall, and stream_options handling identical to the
// built-in OpenAI route.
func matchDynamicUpstream(path string) (Route, string, error) {
	rest, ok := stripPrefix(path, UpstreamPrefix)
	if !ok {
		return Route{}, "", ErrRouteNotFound
	}
	rest = strings.TrimPrefix(rest, "/")
	host, tail, hasTail := strings.Cut(rest, "/")
	target, err := dynamicUpstreamURL(host)
	if err != nil {
		return Route{}, "", err
	}
	suffix := "/"
	if hasTail && tail != "" {
		suffix = "/" + tail
	}
	// Clients disagree about whether an OpenAI-compatible base URL includes
	// /v1, so an unversioned known endpoint is versioned exactly like /openai.
	suffix = normalizeOpenAIPath(suffix)
	return Route{
		Provider: budget.ProviderOpenAI,
		Pricing:  pricingProvider(budget.ProviderOpenAI, target),
		Prefix:   UpstreamPrefix + "/" + target.Host,
		Name:     "upstream/" + target.Host,
		Target:   target,
		Dynamic:  true,
	}, suffix, nil
}

// dynamicUpstreamURL validates a host segment and returns the origin to dial.
// Loopback names are reached over plain HTTP because local model servers do not
// terminate TLS; every other host is assumed to serve HTTPS.
func dynamicUpstreamURL(raw string) (*url.URL, error) {
	host, err := normalizeUpstreamHost(raw)
	if err != nil {
		return nil, err
	}
	scheme := "https"
	if isLoopbackUpstreamHost(host) {
		scheme = "http"
	}
	return &url.URL{Scheme: scheme, Host: host}, nil
}

// isLoopbackUpstreamHost reports whether host is the explicit loopback escape
// hatch: localhost or 127.0.0.1, optionally with a port.
func isLoopbackUpstreamHost(host string) bool {
	name := host
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		name = host[:i]
	}
	return name == "localhost" || name == "127.0.0.1"
}

// normalizeUpstreamHost validates the host:port segment of a dynamic route and
// returns its lowercase form. Ports are required to be numeric and in range.
func normalizeUpstreamHost(raw string) (string, error) {
	host := strings.ToLower(raw)
	if host == "" {
		return "", fmt.Errorf("%w: missing host", ErrUpstreamInvalid)
	}
	if len(host) > maxUpstreamHostBytes {
		return "", fmt.Errorf("%w: host is too long", ErrUpstreamInvalid)
	}
	// A host segment may not smuggle in user info, a path, a query, a
	// fragment, or a bracketed IPv6 literal.
	if strings.ContainsAny(host, "/\\?#@[]") || strings.ContainsAny(host, " \t\r\n") {
		return "", fmt.Errorf("%w: host contains unsupported characters", ErrUpstreamInvalid)
	}

	name := host
	if strings.Contains(host, ":") {
		hostPart, port, err := net.SplitHostPort(host)
		if err != nil {
			return "", fmt.Errorf("%w: host must be <name> or <name>:<port>", ErrUpstreamInvalid)
		}
		if port == "" || !isPortNumber(port) {
			return "", fmt.Errorf("%w: port must be a number between 1 and 65535", ErrUpstreamInvalid)
		}
		name = hostPart
	}
	if name == "" {
		return "", fmt.Errorf("%w: missing host", ErrUpstreamInvalid)
	}
	if err := checkUpstreamHostName(name); err != nil {
		return "", err
	}
	return host, nil
}

func isPortNumber(port string) bool {
	value := 0
	for i := 0; i < len(port); i++ {
		c := port[i]
		if c < '0' || c > '9' {
			return false
		}
		value = value*10 + int(c-'0')
		if value > 65535 {
			return false
		}
	}
	return value >= 1
}

// checkUpstreamHostName rejects literal addresses outside the public unicast
// space and DNS names that a private network can claim.
func checkUpstreamHostName(name string) error {
	if name == "localhost" {
		return nil
	}
	if ip := net.ParseIP(name); ip != nil {
		return checkUpstreamIP(ip)
	}
	if !validUpstreamHostname(name) {
		return fmt.Errorf("%w: host is not a valid DNS name", ErrUpstreamInvalid)
	}
	for _, suffix := range privateHostSuffixes {
		if strings.HasSuffix(name, suffix) {
			return fmt.Errorf("%w: internal-only host names are not reachable; add an upstreams: alias instead", ErrUpstreamBlocked)
		}
	}
	return nil
}

// validUpstreamHostname accepts RFC 1123 DNS labels in lowercase.
func validUpstreamHostname(name string) bool {
	if len(name) > maxUpstreamHostnameBytes {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

// checkUpstreamIP allows public unicast addresses plus the explicit loopback
// address (127.0.0.1 and ::1). Loopback, private, link-local, multicast, and
// reserved ranges are refused so a proxied request cannot reach a local
// service or a cloud metadata endpoint.
func checkUpstreamIP(ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("%w: unparseable IP address", ErrUpstreamInvalid)
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("%w: unspecified addresses are not permitted", ErrUpstreamBlocked)
	}
	if ip.IsLoopback() {
		if ip.Equal(net.IPv4(127, 0, 0, 1)) || ip.To4() == nil {
			return nil
		}
		return fmt.Errorf("%w: loopback addresses other than 127.0.0.1 are not permitted", ErrUpstreamBlocked)
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return fmt.Errorf("%w: private, link-local, or multicast addresses are not permitted", ErrUpstreamBlocked)
	}
	if v4 := ip.To4(); v4 != nil && blockedIPv4Range(v4) {
		return fmt.Errorf("%w: reserved address ranges are not permitted", ErrUpstreamBlocked)
	}
	return nil
}

// blockedIPv4Range covers the ranges that are never a public model host:
// carrier-grade NAT (100.64/10), IETF assignments (192.0.0/24), documentation
// and benchmark space (192.0.2/24, 198.18/15, 198.51.100/24, 203.0.113/24),
// and the reserved 240/4 block.
func blockedIPv4Range(v4 net.IP) bool {
	switch {
	case v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127:
		return true
	case v4[0] == 192 && v4[1] == 0 && (v4[2] == 0 || v4[2] == 2):
		return true
	case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19):
		return true
	case v4[0] == 198 && v4[1] == 51 && v4[2] == 100:
		return true
	case v4[0] == 203 && v4[1] == 0 && v4[2] == 113:
		return true
	case v4[0] >= 240:
		return true
	default:
		return false
	}
}

// newUpstreamTransport clones base for dynamic routes. Proxy environment
// variables are deliberately ignored so a configured forward proxy cannot be
// used to reach an address the path check refused, and every resolved dial
// target is re-validated so a DNS name cannot resolve into a private range
// after the path check passed.
func newUpstreamTransport(base http.RoundTripper) *http.Transport {
	transport, ok := base.(*http.Transport)
	if ok {
		transport = transport.Clone()
	} else {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	transport.Proxy = nil
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				// Not a host:port pair; the dialer reports the real error.
				return nil
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return nil
			}
			return checkUpstreamIP(ip)
		},
	}
	transport.DialContext = dialer.DialContext
	return transport
}
