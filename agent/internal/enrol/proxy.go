package enrol

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// proxyDialer dials the origin either directly or through the
// explicitly configured CONNECT proxy. Environment proxy
// variables are never consulted: the transport's Proxy function
// is nil and this dialer is the only dial path. When a proxy is
// configured, direct dialling never happens — a proxy failure is
// a transport failure, never a bypass.
//
// For an http proxy the dialer sends CONNECT and returns the
// tunnel; the http.Transport then runs the pinned origin TLS
// handshake end-to-end through it, so the proxy sees no
// plaintext, no token and holds no trust. For an https proxy the
// dialer first establishes TLS to the proxy itself (validated
// for the proxy hostname only, against the system roots — the
// proxy is administrator-configured local infrastructure), then
// CONNECTs, then the origin TLS handshake runs through that
// tunnel unchanged.
type proxyDialer struct {
	proxy  *url.URL // nil when unconfigured
	direct net.Dialer
}

func newProxyDialer(proxy *url.URL) *proxyDialer {
	return &proxyDialer{proxy: proxy}
}

func (d *proxyDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if d.proxy == nil {
		return d.direct.DialContext(ctx, "tcp", addr)
	}
	proxyAddr := hostPortWithDefault(d.proxy, "80", "443")
	conn, err := d.direct.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if d.proxy.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{
			MinVersion:    tls.VersionTLS12,
			ServerName:    d.proxy.Hostname(),
			NextProtos:    []string{"http/1.1"},
			Renegotiation: tls.RenegotiateNever,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	tunnel, err := connectTunnel(ctx, conn, addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tunnel, nil
}

// hostPortWithDefault returns the proxy host:port, adding the
// scheme default port when absent.
func hostPortWithDefault(u *url.URL, httpPort, httpsPort string) string {
	if u.Port() != "" {
		return u.Host
	}
	port := httpPort
	if u.Scheme == "https" {
		port = httpsPort
	}
	return net.JoinHostPort(u.Hostname(), port)
}

const maxConnectHeaderBytes = 16 << 10 // 16 KiB CONNECT response cap

// connectTunnel sends an HTTP CONNECT for target (host:port) and
// returns the tunnel connection on a 200 response. The response
// head is capped; any bytes already buffered past the headers are
// preserved via bufferedConn.
func connectTunnel(ctx context.Context, conn net.Conn, target string) (net.Conn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, err
	}
	br := bufio.NewReader(&io.LimitedReader{R: conn, N: maxConnectHeaderBytes})
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("enrol: proxy CONNECT status %s", strings.TrimSpace(resp.Status))
	}
	return &bufferedConn{Conn: conn, reader: br}, nil
}

// bufferedConn drains any buffered bytes (read past the CONNECT
// response headers) before reading the raw connection.
type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.reader != nil && c.reader.Buffered() > 0 {
		return c.reader.Read(p)
	}
	return c.Conn.Read(p)
}
