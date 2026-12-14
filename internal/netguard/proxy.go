package netguard

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/sambaram/kfuse/internal/sandbox"
)

// Violation describes one blocked destination. Host is safe to log: it is the
// requested host name, never credentials or a full URL.
type Violation struct {
	Host   string
	Reason string
	Method string
}

// Policy configures the forward proxy.
type Policy struct {
	// Allow lists exact hosts or wildcard suffixes ("*.github.com", ".corp").
	Allow []string
	// NoNet blocks every non-loopback destination.
	NoNet bool
	// Audit reports violations without blocking the request (dry-run).
	Audit bool
	// OnViolation receives blocked destinations. It must not block.
	OnViolation func(Violation)
	// DialTimeout defaults to 10s.
	DialTimeout time.Duration
}

// Proxy is a running forward proxy.
type Proxy struct {
	listener  net.Listener
	server    *http.Server
	policy    Policy
	allow     []string
	transport *http.Transport
	dialer    *net.Dialer
	blocked   atomic.Int64
}

// Start binds a loopback listener and serves the proxy.
func Start(policy Policy) (*Proxy, error) {
	allow := policy.Allow
	if len(allow) == 0 {
		allow = DefaultAllowedDomains()
	}
	timeout := policy.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("netguard listen: %w", err)
	}
	p := &Proxy{listener: listener, policy: policy, allow: allow}
	p.dialer = &net.Dialer{Timeout: timeout}
	p.transport = &http.Transport{
		Proxy:                 nil, // never recurse through the environment proxy
		DialContext:           p.dialer.DialContext,
		ResponseHeaderTimeout: timeout,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
	}
	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	go func() { _ = p.server.Serve(listener) }()
	return p, nil
}

// Addr is the proxy's loopback address.
func (p *Proxy) Addr() string {
	if p == nil || p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// URL is the proxy URL for HTTP_PROXY/HTTPS_PROXY.
func (p *Proxy) URL() string {
	if p == nil {
		return ""
	}
	return "http://" + p.Addr()
}

// Env returns the child environment variables that route HTTP(S) through the
// proxy. ALL_PROXY is set for clients that only honour the generic form.
func (p *Proxy) Env() []string {
	url := p.URL()
	if url == "" {
		return nil
	}
	return []string{
		"HTTP_PROXY=" + url, "HTTPS_PROXY=" + url, "ALL_PROXY=" + url,
		"http_proxy=" + url, "https_proxy=" + url, "all_proxy=" + url,
	}
}

// Blocked reports how many requests were rejected.
func (p *Proxy) Blocked() int64 {
	if p == nil {
		return 0
	}
	return p.blocked.Load()
}

// Allows reports whether host may be reached.
func (p *Proxy) Allows(host string) bool {
	if p == nil {
		return false
	}
	return HostAllowed(p.allow, p.policy.NoNet, host)
}

// Close shuts the proxy down.
func (p *Proxy) Close() error {
	if p == nil || p.server == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := p.server.Shutdown(ctx)
	_ = p.listener.Close()
	p.transport.CloseIdleConnections()
	return err
}

// ServeHTTP implements the forward-proxy protocol: absolute-URI HTTP requests
// and CONNECT tunnels.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "kfuse proxy: absolute URL required", http.StatusBadRequest)
		return
	}
	host := normalizeHost(r.URL.Hostname())
	if !p.Allows(host) {
		violation := Violation{Host: host, Reason: p.reason(host), Method: r.Method}
		if p.policy.Audit {
			p.report(violation)
		} else {
			p.deny(w, violation)
			return
		}
	}
	p.forward(w, r)
}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request) {
	outgoing := r.Clone(r.Context())
	outgoing.RequestURI = ""
	outgoing.Header = cleanHeaders(r.Header)
	outgoing.Header.Del("Proxy-Connection")
	resp, err := p.transport.RoundTrip(outgoing)
	if err != nil {
		http.Error(w, "kfuse proxy: upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for key, values := range resp.Header {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *Proxy) deny(w http.ResponseWriter, violation Violation) {
	p.blocked.Add(1)
	if p.policy.OnViolation != nil {
		p.policy.OnViolation(violation)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Kfuse-Blocked", "1")
	w.WriteHeader(http.StatusForbidden)
	override := "Add it to 'allowed_domains' in .kfuse.yaml or run with --dry-run"
	_, _ = io.WriteString(w, sandbox.Tripwire(violation.Host, violation.Reason, override))
}

// report records a violation without rejecting it (audit mode).
func (p *Proxy) report(violation Violation) {
	p.blocked.Add(1)
	if p.policy.OnViolation != nil {
		p.policy.OnViolation(violation)
	}
}

func (p *Proxy) reason(host string) string {
	if p.policy.NoNet {
		return "network disabled (--no-net)"
	}
	return fmt.Sprintf("%s is not in allowed_domains", host)
}
