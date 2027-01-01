package enrol

import (
	"bufio"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// connectProxy is a minimal test CONNECT proxy: it reads one
// CONNECT head, dials the origin, answers 200, then pipes bytes
// both ways while capturing the client-to-origin stream so tests
// can prove the proxy saw no plaintext and no token.
type connectProxy struct {
	ln         net.Listener
	originAddr string

	mu       sync.Mutex
	connects int
	captured []byte
}

func startConnectProxy(t *testing.T, originURL string) *connectProxy {
	t.Helper()
	u, err := url.Parse(originURL)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &connectProxy{ln: ln, originAddr: u.Host}
	t.Cleanup(func() { _ = ln.Close() })
	go p.serve()
	return p
}

func (p *connectProxy) addr() string { return p.ln.Addr().String() }

func (p *connectProxy) serve() {
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			return
		}
		go p.handle(conn)
	}
}

func (p *connectProxy) handle(client net.Conn) {
	defer func() { _ = client.Close() }()
	br := bufio.NewReader(client)
	// Read the CONNECT head line by line.
	first := true
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		p.mu.Lock()
		p.captured = append(p.captured, line...)
		p.mu.Unlock()
		if first {
			first = false
			if !strings.HasPrefix(line, "CONNECT ") {
				return
			}
			p.mu.Lock()
			p.connects++
			p.mu.Unlock()
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	// Any buffered bytes belong to the tunneled stream; the
	// client waits for our 200 before sending its ClientHello,
	// so in practice the buffer is empty here. Drain what is
	// buffered into the capture before piping the raw conn.
	if n := br.Buffered(); n > 0 {
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err == nil {
			p.mu.Lock()
			p.captured = append(p.captured, buf...)
			p.mu.Unlock()
		}
	}
	origin, err := net.Dial("tcp", p.originAddr)
	if err != nil {
		return
	}
	defer func() { _ = origin.Close() }()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(origin, &captureReader{r: client, p: p})
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, origin)
		done <- struct{}{}
	}()
	<-done
}

type captureReader struct {
	r io.Reader
	p *connectProxy
}

func (c *captureReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 {
		c.p.mu.Lock()
		if len(c.p.captured) < 1<<20 {
			c.p.captured = append(c.p.captured, b[:n]...)
		}
		c.p.mu.Unlock()
	}
	return n, err
}

func (p *connectProxy) snapshot() (int, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.connects, string(p.captured)
}

func TestEnrolThroughConnectProxy(t *testing.T) {
	fx := newFixture(t)
	proxy := startConnectProxy(t, fx.url())
	// Environment proxies point at a dead address: they must be
	// ignored in favour of the configured proxy_url.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")

	res, stateDir := runAgainstFixture(t, fx, func(o *Options) {
		o.Config.ProxyURL = "http://" + proxy.addr()
	})
	if res.ExitCode != 0 {
		t.Fatalf("res = %+v, want enrolled through proxy", res)
	}
	connects, captured := proxy.snapshot()
	if connects != 1 {
		t.Errorf("proxy CONNECTs = %d, want exactly 1", connects)
	}
	if got := fx.requestCount(); got != 1 {
		t.Errorf("origin requests = %d, want 1", got)
	}
	for _, leaked := range []string{testToken, "Bearer", "POST /v1/enrol", "csr_pem"} {
		if strings.Contains(captured, leaked) {
			t.Errorf("proxy captured plaintext %q (tunnel must be end-to-end TLS)", leaked)
		}
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_success", status: "success", reason: "", exit: 0})
}

func TestEnvProxyIgnoredWhenUnset(t *testing.T) {
	fx := newFixture(t)
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "127.0.0.1")
	res, _ := runAgainstFixture(t, fx, nil)
	if res.ExitCode != 0 {
		t.Fatalf("res = %+v, want enrolled direct (env proxy ignored)", res)
	}
	if got := fx.requestCount(); got != 1 {
		t.Errorf("origin requests = %d, want 1", got)
	}
}

func TestProxyDownIsTransportFailureNoDirectDial(t *testing.T) {
	fx := newFixture(t)
	// Reserve then release a port so dialling it is refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := ln.Addr().String()
	_ = ln.Close()

	res, stateDir := runAgainstFixture(t, fx, func(o *Options) {
		o.Config.ProxyURL = "http://" + deadAddr
	})
	if res.ExitCode != 1 || res.Code != rejection.CodeEnrolmentRejected {
		t.Fatalf("res = %+v, want exit 1 transport failure", res)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("origin requests = %d, want 0 (proxy failure must never fall back to direct)", got)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "failed", reason: rejection.CodeEnrolmentRejected, exit: 1})
	assertNoEnrolment(t, stateDir)
}

func TestWrongCAThroughProxyStillUntrusted(t *testing.T) {
	pinned := makeTestCA(t, "pinned CA")
	other := makeTestCA(t, "wrong CA")
	fx := newFixtureWithCerts(t, pinned, goodServerCert(t, other))
	proxy := startConnectProxy(t, fx.url())
	res, stateDir := runAgainstFixture(t, fx, func(o *Options) {
		o.Config.ProxyURL = "http://" + proxy.addr()
	})
	if res.ExitCode != 3 || res.Code != rejection.CodeServerUntrusted {
		t.Fatalf("res = %+v, want exit 3 server_untrusted through tunnel", res)
	}
	connects, _ := proxy.snapshot()
	if connects != 1 {
		t.Errorf("proxy CONNECTs = %d, want 1 (tunnel established, TLS rejected)", connects)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("origin HTTP requests = %d, want 0 (Authorization never sent)", got)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeServerUntrusted, exit: 3})
	assertNoEnrolment(t, stateDir)
}
