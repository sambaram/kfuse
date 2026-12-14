package netguard

import (
	"bufio"
	"io"
	"net"
	"net/http"
)

func (p *Proxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	if host == "" {
		http.Error(w, "kfuse proxy: CONNECT requires a host", http.StatusBadRequest)
		return
	}
	if !p.Allows(host) {
		violation := Violation{Host: host, Reason: p.reason(host), Method: http.MethodConnect}
		if p.policy.Audit {
			p.report(violation)
		} else {
			p.deny(w, violation)
			return
		}
	}
	target := r.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(host, "443")
	}
	upstream, err := p.dialer.DialContext(r.Context(), "tcp", target)
	if err != nil {
		http.Error(w, "kfuse proxy: upstream dial failed", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "kfuse proxy: hijacking unsupported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		http.Error(w, "kfuse proxy: hijack failed", http.StatusInternalServerError)
		return
	}
	_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	runTunnel(client, buffered, upstream)
}

func cleanHeaders(src http.Header) http.Header {
	hopByHop := map[string]struct{}{
		"Connection": {}, "Proxy-Connection": {}, "Keep-Alive": {},
		"Proxy-Authenticate": {}, "Proxy-Authorization": {}, "Te": {},
		"Trailer": {}, "Transfer-Encoding": {}, "Upgrade": {},
	}
	out := make(http.Header, len(src))
	for key, values := range src {
		if _, skip := hopByHop[http.CanonicalHeaderKey(key)]; skip {
			continue
		}
		out[key] = append([]string(nil), values...)
	}
	return out
}

func runTunnel(client net.Conn, buffered *bufio.ReadWriter, upstream net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, buffered)
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = client.Close()
	_ = upstream.Close()
}

func closeWrite(conn net.Conn) {
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
}
