package netguard

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHostAllowed(t *testing.T) {
	allow := []string{"github.com", "*.example.com", ".corp.internal", "registry.npmjs.org"}
	cases := map[string]bool{
		"github.com":           true,
		"github.com.evil.co":   false,
		"api.example.com":      true,
		"example.com":          false,
		"deep.api.example.com": true,
		"svc.corp.internal":    true,
		"corp.internal":        false,
		"registry.npmjs.org":   true,
		"localhost":            true,
		"127.0.0.1":            true,
		"[::1]":                true,
		"evil.example.net":     false,
	}
	for host, want := range cases {
		if got := HostAllowed(allow, false, host); got != want {
			t.Fatalf("HostAllowed(%q) = %t, want %t", host, got, want)
		}
	}
	if HostAllowed(allow, true, "github.com") {
		t.Fatal("--no-net must block allowlisted hosts")
	}
	if !HostAllowed(allow, true, "127.0.0.1") {
		t.Fatal("--no-net must keep loopback reachable")
	}
}

func TestProxyBlocksUnknownDomainWithoutDialing(t *testing.T) {
	var mu sync.Mutex
	var violations []Violation
	proxy, err := Start(Policy{
		Allow:       []string{"allowed.example"},
		OnViolation: func(v Violation) { mu.Lock(); violations = append(violations, v); mu.Unlock() },
		DialTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	client := &http.Client{
		Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
			return url.Parse(proxy.URL())
		}},
		Timeout: 5 * time.Second,
	}
	resp, err := client.Get("http://evil.invalid/steal")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(string(body), "[KFUSE TRIPPED] Blocked outbound request / file access: evil.invalid") {
		t.Fatalf("missing tripwire body: %q", body)
	}
	if proxy.Blocked() != 1 {
		t.Fatalf("blocked = %d, want 1", proxy.Blocked())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(violations) != 1 || violations[0].Host != "evil.invalid" {
		t.Fatalf("violations = %+v", violations)
	}
}

func TestProxyForwardsAllowedLoopback(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok:"+r.URL.Path)
	}))
	defer upstream.Close()

	proxy, err := Start(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	proxyURL, _ := url.Parse(proxy.URL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := client.Get(upstream.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok:/health" {
		t.Fatalf("body = %q", body)
	}
}

func TestProxyConnectDeniedAndAllowed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("pong"))
			_ = conn.Close()
		}
	}()

	proxy, err := Start(Policy{})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()

	// Denied CONNECT.
	denied, err := net.Dial("tcp", proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(denied, "CONNECT evil.invalid:443 HTTP/1.1\r\nHost: evil.invalid:443\r\n\r\n")
	reader := bufio.NewReader(denied)
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "403") {
		t.Fatalf("denied CONNECT status = %q", status)
	}
	_ = denied.Close()

	// Allowed loopback CONNECT.
	allowed, err := net.Dial("tcp", proxy.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer allowed.Close()
	fmt.Fprintf(allowed, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", listener.Addr().String(), listener.Addr().String())
	reader = bufio.NewReader(allowed)
	status, err = reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("allowed CONNECT status = %q", status)
	}
	// Consume the blank line, then read the tunneled payload.
	_, _ = reader.ReadString('\n')
	payload, err := reader.ReadString('\n')
	if err != nil && payload == "" {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload, "pong") {
		t.Fatalf("tunnel payload = %q", payload)
	}
}

func TestNoNetBlocksAllowlistedHost(t *testing.T) {
	proxy, err := Start(Policy{Allow: []string{"github.com"}, NoNet: true})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if proxy.Allows("github.com") {
		t.Fatal("no-net allowed github.com")
	}
	if !proxy.Allows("localhost") {
		t.Fatal("no-net blocked localhost")
	}
}
