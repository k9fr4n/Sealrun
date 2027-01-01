package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// TestPinnedTLSAndHTTPProfile asserts the exact pinned profile
// field by field on the constructed client (in-package access to
// the built configs; behaviour is proven by the wire tests).
func TestPinnedTLSAndHTTPProfile(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig("https://agent.example.net:8443", ca, stateDir)
	cfg.ProxyURL = "http://127.0.0.1:3128"
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	tc := client.tlsConfig
	if tc.InsecureSkipVerify {
		t.Error("InsecureSkipVerify = true, want false unconditionally")
	}
	if tc.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %x, want TLS 1.2", tc.MinVersion)
	}
	if tc.MaxVersion != tls.VersionTLS13 {
		t.Errorf("MaxVersion = %x, want TLS 1.3", tc.MaxVersion)
	}
	wantSuites := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}
	if len(tc.CipherSuites) != len(wantSuites) {
		t.Fatalf("CipherSuites = %v, want the six pinned ECDHE+AEAD suites", tc.CipherSuites)
	}
	for i, want := range wantSuites {
		if tc.CipherSuites[i] != want {
			t.Errorf("CipherSuites[%d] = %x, want %x", i, tc.CipherSuites[i], want)
		}
	}
	wantCurves := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	if len(tc.CurvePreferences) != len(wantCurves) {
		t.Fatalf("CurvePreferences = %v, want X25519/P256/P384", tc.CurvePreferences)
	}
	for i, want := range wantCurves {
		if tc.CurvePreferences[i] != want {
			t.Errorf("CurvePreferences[%d] = %v, want %v", i, tc.CurvePreferences[i], want)
		}
	}
	if tc.Renegotiation != tls.RenegotiateNever {
		t.Errorf("Renegotiation = %v, want RenegotiateNever", tc.Renegotiation)
	}
	if tc.RootCAs == nil {
		t.Error("RootCAs is nil (would mean system roots), want fresh pinned-only pool")
	}
	if tc.ServerName != "agent.example.net" {
		t.Errorf("ServerName = %q, want server.url hostname agent.example.net", tc.ServerName)
	}
	if len(tc.Certificates) != 1 {
		t.Errorf("Certificates = %d certs, want exactly one client certificate", len(tc.Certificates))
	}
	if len(tc.NextProtos) != 1 || tc.NextProtos[0] != "http/1.1" {
		t.Errorf("NextProtos = %v, want [http/1.1] only", tc.NextProtos)
	}
	if tc.ClientSessionCache != nil {
		t.Error("ClientSessionCache non-nil, want nil (no resumption)")
	}
	if !tc.SessionTicketsDisabled {
		t.Error("SessionTicketsDisabled = false, want true")
	}
	if tc.VerifyConnection == nil {
		t.Error("VerifyConnection hook is nil, want exact-SAN/EKU hook")
	}

	tr := client.transport
	if tr == nil {
		t.Fatal("transport is nil")
	}
	if tr.Proxy != nil {
		t.Error("Proxy func non-nil, want nil (never ProxyFromEnvironment; dialer below)")
	}
	if tr.TLSHandshakeTimeout != 10*time.Second {
		t.Errorf("TLSHandshakeTimeout = %v, want 10s", tr.TLSHandshakeTimeout)
	}
	if tr.ResponseHeaderTimeout != 15*time.Second {
		t.Errorf("ResponseHeaderTimeout = %v, want 15s", tr.ResponseHeaderTimeout)
	}
	if tr.ExpectContinueTimeout != 1*time.Second {
		t.Errorf("ExpectContinueTimeout = %v, want 1s", tr.ExpectContinueTimeout)
	}
	if tr.IdleConnTimeout != 90*time.Second {
		t.Errorf("IdleConnTimeout = %v, want 90s", tr.IdleConnTimeout)
	}
	if tr.MaxIdleConns != 2 || tr.MaxIdleConnsPerHost != 2 {
		t.Errorf("MaxIdleConns/PerHost = %d/%d, want 2/2", tr.MaxIdleConns, tr.MaxIdleConnsPerHost)
	}
	if tr.MaxConnsPerHost != 2 {
		t.Errorf("MaxConnsPerHost = %d, want 2", tr.MaxConnsPerHost)
	}
	if tr.ForceAttemptHTTP2 {
		t.Error("ForceAttemptHTTP2 = true, want false")
	}
	if tr.TLSNextProto == nil {
		t.Error("TLSNextProto is nil, want empty non-nil map (HTTP/2 never negotiated)")
	} else if len(tr.TLSNextProto) != 0 {
		t.Errorf("TLSNextProto has %d entries, want empty", len(tr.TLSNextProto))
	}
	if !tr.DisableCompression {
		t.Error("DisableCompression = false, want true")
	}
	if tr.DisableKeepAlives {
		t.Error("DisableKeepAlives = true, want false")
	}
	if tr == http.DefaultTransport {
		t.Error("transport is http.DefaultTransport, want explicitly constructed")
	}
	if client.timeout != 30*time.Second {
		t.Errorf("request timeout = %v, want configured 30s", client.timeout)
	}
}

func TestNewClientRefusals(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))

	// Proxy userinfo: config_invalid (defence in depth; the
	// config loader rejects it too).
	cfg := testConfig("https://127.0.0.1:8443", ca, stateDir)
	cfg.ProxyURL = "http://user:pass@127.0.0.1:3128"
	if _, err := NewClient(cfg, mat); err == nil {
		t.Error("proxy_url with userinfo accepted, want config_invalid")
	} else if rejection.CodeOf(err) != rejection.CodeConfigInvalid {
		t.Errorf("proxy userinfo error code = %q, want config_invalid (%v)", rejection.CodeOf(err), err)
	}
	// Non-https server URL.
	cfg = testConfig("http://127.0.0.1:8443", ca, stateDir)
	if _, err := NewClient(cfg, mat); err == nil {
		t.Error("http server URL accepted, want config_invalid")
	}
	// Incomplete material.
	if _, err := NewClient(testConfig("https://127.0.0.1:8443", ca, stateDir), Material{}); err == nil {
		t.Error("empty material accepted, want identity_invalid")
	} else if rejection.CodeOf(err) != rejection.CodeIdentityInvalid {
		t.Errorf("empty material code = %q, want identity_invalid", rejection.CodeOf(err))
	}
}

// TestUntrustedServerTable proves every pinned server-validation
// failure separately: classified untrusted, exactly one
// server_untrusted audit entry for the attempt (loop-level), and
// no heartbeat HTTP request ever reaches the handler.
func TestUntrustedServerTable(t *testing.T) {
	now := time.Now()
	mk := func(dns []string, ips []net.IP, cn string, nb, na time.Time, eku []x509.ExtKeyUsage) func(t *testing.T, pinned, other testCA) tls.Certificate {
		return func(t *testing.T, pinned, other testCA) tls.Certificate {
			return makeServerCert(t, pinned, serverCertOpts{dnsNames: dns, ips: ips, cn: cn, notBefore: nb, notAfter: na, eku: eku})
		}
	}
	serverAuth := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	tests := []struct {
		name string
		cert func(t *testing.T, pinned, other testCA) tls.Certificate
		// urlFor builds the configured URL from the fixture; when
		// override is true the client dials the fixture anyway
		// (hostname chosen for SAN testing, not DNS).
		urlFor   func(fx *hbFixture) string
		override bool
	}{
		{
			name: "certificate from unknown CA",
			cert: func(t *testing.T, pinned, other testCA) tls.Certificate {
				return goodServerCert(t, other)
			},
			urlFor: func(fx *hbFixture) string { return fx.url() },
		},
		{
			name: "certificate from a different CA not in the pinned bundle",
			cert: func(t *testing.T, pinned, other testCA) tls.Certificate {
				// A public-style root: presented chain is fully
				// self-consistent, it simply is not the pinned CA.
				return makeServerCert(t, other, serverCertOpts{
					dnsNames: []string{"localhost"},
					ips:      []net.IP{net.ParseIP("127.0.0.1")},
					eku:      serverAuth,
				})
			},
			urlFor: func(fx *hbFixture) string { return fx.url() },
		},
		{
			name:   "wrong SAN",
			cert:   mk([]string{"other.example.net"}, nil, "", now.Add(-time.Hour), now.Add(time.Hour), serverAuth),
			urlFor: func(fx *hbFixture) string { return "https://agent.example.net:" + fx.port() }, override: true,
		},
		{
			name:   "wildcard SAN not accepted",
			cert:   mk([]string{"*.example.net"}, nil, "", now.Add(-time.Hour), now.Add(time.Hour), serverAuth),
			urlFor: func(fx *hbFixture) string { return "https://agent.example.net:" + fx.port() }, override: true,
		},
		{
			name:   "CN-only certificate",
			cert:   mk(nil, nil, "agent.example.net", now.Add(-time.Hour), now.Add(time.Hour), serverAuth),
			urlFor: func(fx *hbFixture) string { return "https://agent.example.net:" + fx.port() }, override: true,
		},
		{
			name:   "IP SAN mismatch for IP literal hostname",
			cert:   mk(nil, []net.IP{net.ParseIP("127.0.0.2")}, "", now.Add(-time.Hour), now.Add(time.Hour), serverAuth),
			urlFor: func(fx *hbFixture) string { return fx.url() },
		},
		{
			name:   "expired leaf",
			cert:   mk([]string{"localhost"}, nil, "", now.Add(-48*time.Hour), now.Add(-time.Hour), serverAuth),
			urlFor: func(fx *hbFixture) string { return fx.url() },
		},
		{
			name:   "not-yet-valid leaf",
			cert:   mk([]string{"localhost"}, nil, "", now.Add(time.Hour), now.Add(48*time.Hour), serverAuth),
			urlFor: func(fx *hbFixture) string { return fx.url() },
		},
		{
			name:   "EKU excludes serverAuth",
			cert:   mk([]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, "", now.Add(-time.Hour), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}),
			urlFor: func(fx *hbFixture) string { return fx.url() },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pinned := makeTestCA(t, "pinned CA")
			other := makeTestCA(t, "other CA")
			fx := newHBFixture(t, pinned, tc.cert(t, pinned, other))
			stateDir := t.TempDir()
			_, mat := directMaterial(t, stateDir, pinned, now.Add(-time.Hour), now.Add(24*time.Hour))
			cfg := testConfig(tc.urlFor(fx), pinned, stateDir)
			client, err := NewClient(cfg, mat)
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseIdleConnections()
			if tc.override {
				dialTo(client, fixtureAddr(fx))
			}
			events, code := runLoopOnce(t, client, stateDir)
			if code != ExitOK {
				t.Fatalf("loop exit = %d, want 0 (shutdown after the refused attempt)", code)
			}
			if len(events) != 1 {
				t.Fatalf("audit events = %d (%+v), want exactly 1 server_untrusted", len(events), events)
			}
			assertTransportAuditShape(t, events[0], rejection.CodeServerUntrusted)
			assertAuditFieldCount(t, filepath.Join(stateDir, "audit.log"))
			if got := fx.requestCount(); got != 0 {
				t.Errorf("server HTTP requests = %d, want 0 (no heartbeat data sent)", got)
			}
		})
	}
}

// TestTLSVersionsAndSuites: TLS 1.2 with a pinned ECDHE+AEAD suite
// and TLS 1.3 succeed; TLS 1.1-only and CBC-only servers are
// transport failures.
func TestTLSVersionsAndSuites(t *testing.T) {
	setup := func(t *testing.T, mutate func(*tls.Config), rsaLeaf bool) (*hbFixture, *Client) {
		t.Helper()
		ca := makeTestCA(t, "pinned CA")
		opts := serverCertOpts{
			dnsNames: []string{"localhost"},
			ips:      []net.IP{net.ParseIP("127.0.0.1")},
			eku:      []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			rsaKey:   rsaLeaf,
		}
		fx := newHBFixtureOpts(t, ca, makeServerCert(t, ca, opts), mutate)
		client, _ := heartbeatClient(t, fx, ca)
		return fx, client
	}
	heartbeat := func(t *testing.T, c *Client) error {
		t.Helper()
		_, err := c.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
		return err
	}

	t.Run("TLS 1.2 pinned ECDHE+AEAD suite succeeds", func(t *testing.T) {
		_, client := setup(t, func(tc *tls.Config) {
			tc.MinVersion = tls.VersionTLS12
			tc.MaxVersion = tls.VersionTLS12
			tc.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
		}, true)
		if err := heartbeat(t, client); err != nil {
			t.Fatalf("TLS 1.2 ECDHE_RSA_WITH_AES_128_GCM_SHA256 handshake: %v", err)
		}
	})
	t.Run("TLS 1.3 succeeds", func(t *testing.T) {
		_, client := setup(t, func(tc *tls.Config) {
			tc.MinVersion = tls.VersionTLS13
			tc.MaxVersion = tls.VersionTLS13
		}, false)
		if err := heartbeat(t, client); err != nil {
			t.Fatalf("TLS 1.3 handshake: %v", err)
		}
	})
	t.Run("TLS 1.1-only server is a transport failure", func(t *testing.T) {
		_, client := setup(t, func(tc *tls.Config) {
			tc.MinVersion = tls.VersionTLS10
			tc.MaxVersion = tls.VersionTLS11
		}, false)
		err := heartbeat(t, client)
		if err == nil {
			t.Fatal("TLS 1.1 heartbeat succeeded, want transport failure")
		}
		if kind, _ := KindOf(err); kind != KindTransport {
			t.Fatalf("kind = %v, want transport (%v)", kind, err)
		}
	})
	t.Run("TLS 1.2 CBC-only server is refused as transport failure", func(t *testing.T) {
		_, client := setup(t, func(tc *tls.Config) {
			tc.MinVersion = tls.VersionTLS12
			tc.MaxVersion = tls.VersionTLS12
			tc.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
		}, true)
		err := heartbeat(t, client)
		if err == nil {
			t.Fatal("CBC-only heartbeat succeeded, want transport failure")
		}
		if kind, _ := KindOf(err); kind != KindTransport {
			t.Fatalf("kind = %v, want transport (%v)", kind, err)
		}
	})
	t.Run("leaf with no EKU extension from the pinned CA is accepted", func(t *testing.T) {
		ca := makeTestCA(t, "pinned CA")
		cert := makeServerCert(t, ca, serverCertOpts{
			dnsNames: []string{"localhost"},
			ips:      []net.IP{net.ParseIP("127.0.0.1")},
			// eku nil: no EKU extension at all.
		})
		fx := newHBFixture(t, ca, cert)
		client, _ := heartbeatClient(t, fx, ca)
		if err := heartbeat(t, client); err != nil {
			t.Fatalf("no-EKU leaf rejected: %v", err)
		}
	})
}

// TestTransportFailureClassification covers the wire-level
// transport failures at the Heartbeat call level (loop-level
// zero-audit assertions are in serve_test.go).
func TestTransportFailureClassification(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")

	t.Run("connection refused", func(t *testing.T) {
		stateDir := t.TempDir()
		_, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		cfg := testConfig("https://127.0.0.1:"+portOf(deadPort(t)), ca, stateDir)
		client, err := NewClient(cfg, mat)
		if err != nil {
			t.Fatal(err)
		}
		defer client.CloseIdleConnections()
		_, err = client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
		if err == nil {
			t.Fatal("refused connection succeeded")
		}
		if kind, _ := KindOf(err); kind != KindTransport {
			t.Fatalf("kind = %v, want transport (%v)", kind, err)
		}
	})

	t.Run("DNS failure", func(t *testing.T) {
		fx := newHBFixture(t, ca, goodServerCert(t, ca))
		client, _ := heartbeatClient(t, fx, ca)
		defer client.CloseIdleConnections()
		client.transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "agent.invalid", IsNotFound: true}
		}
		_, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
		if err == nil {
			t.Fatal("DNS failure succeeded")
		}
		if kind, _ := KindOf(err); kind != KindTransport {
			t.Fatalf("kind = %v, want transport (%v)", kind, err)
		}
	})

	t.Run("stalled response headers time out as transport", func(t *testing.T) {
		fx := newHBFixture(t, ca, goodServerCert(t, ca))
		fx.setRawHandler(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		})
		client, _ := heartbeatClient(t, fx, ca)
		defer client.CloseIdleConnections()
		client.timeout = 200 * time.Millisecond
		start := time.Now()
		_, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("stalled heartbeat succeeded")
		}
		if kind, _ := KindOf(err); kind != KindTransport {
			t.Fatalf("kind = %v, want transport (%v)", kind, err)
		}
		if elapsed > 5*time.Second {
			t.Errorf("stalled heartbeat took %v, want bounded by the short client timeout", elapsed)
		}
	})

	t.Run("truncated body is transport", func(t *testing.T) {
		fx := newHBFixture(t, ca, goodServerCert(t, ca))
		fx.setRawHandler(func(w http.ResponseWriter, r *http.Request) {
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			conn, bufrw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = bufrw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"protocol_version\":\"1\"")
			_ = bufrw.Flush()
		})
		client, _ := heartbeatClient(t, fx, ca)
		defer client.CloseIdleConnections()
		_, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
		if err == nil {
			t.Fatal("truncated heartbeat succeeded")
		}
		if kind, _ := KindOf(err); kind != KindTransport {
			t.Fatalf("kind = %v, want transport (%v)", kind, err)
		}
	})
}

func portOf(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		panic(err)
	}
	return port
}

// TestStatusClassificationViaHeartbeat maps HTTP statuses exactly
// as pinned, including the 429 Retry-After variants.
func TestStatusClassificationViaHeartbeat(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		retryAfter string
		wantKind   Kind
		wantRetry  time.Duration
	}{
		{"500 transport", 500, "", KindTransport, 0},
		{"502 transport", 502, "", KindTransport, 0},
		{"401 transport", 401, "", KindTransport, 0},
		{"403 transport", 403, "", KindTransport, 0},
		{"429 retry-after 1 clamps to 30", 429, "1", KindTransport, 30 * time.Second},
		{"429 retry-after 99999 clamps to 300", 429, "99999", KindTransport, 300 * time.Second},
		{"429 retry-after garbage falls back", 429, "garbage", KindTransport, 0},
		{"429 retry-after date form ignored", 429, "Wed, 21 Oct 2099 07:28:00 GMT", KindTransport, 0},
		{"429 no retry-after", 429, "", KindTransport, 0},
		{"302 redirect transport", 302, "", KindTransport, 0},
		{"404 protocol", 404, "", KindProtocol, 0},
		{"400 protocol", 400, "", KindProtocol, 0},
		{"418 protocol", 418, "", KindProtocol, 0},
		{"201 protocol", 201, "", KindProtocol, 0},
		{"204 protocol", 204, "", KindProtocol, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ca := makeTestCA(t, "pinned CA")
			fx := newHBFixture(t, ca, goodServerCert(t, ca))
			fx.setStatus(tc.status)
			if tc.retryAfter != "" {
				fx.setHeader("Retry-After", tc.retryAfter)
			}
			client, _ := heartbeatClient(t, fx, ca)
			defer client.CloseIdleConnections()
			_, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
			if err == nil {
				t.Fatalf("status %d accepted, want %v", tc.status, tc.wantKind)
			}
			typed, ok := AsError(err)
			if !ok {
				t.Fatalf("error is not typed: %v", err)
			}
			if typed.Kind != tc.wantKind {
				t.Fatalf("status %d kind = %v, want %v", tc.status, typed.Kind, tc.wantKind)
			}
			if typed.StatusCode != tc.status {
				t.Errorf("StatusCode = %d, want %d", typed.StatusCode, tc.status)
			}
			if typed.RetryAfter != tc.wantRetry {
				t.Errorf("RetryAfter = %v, want %v", typed.RetryAfter, tc.wantRetry)
			}
		})
	}
}

// TestRedirectNotFollowed: a 302 to another origin is a transport
// failure and the other origin is never contacted.
func TestRedirectNotFollowed(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	otherHits := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits++
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()

	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	fx.setRawHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", other.URL+"/v1/heartbeat")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusFound)
	})
	client, _ := heartbeatClient(t, fx, ca)
	defer client.CloseIdleConnections()
	_, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
	if err == nil {
		t.Fatal("redirect heartbeat succeeded")
	}
	if kind, _ := KindOf(err); kind != KindTransport {
		t.Fatalf("kind = %v, want transport (%v)", kind, err)
	}
	if otherHits != 0 {
		t.Errorf("redirect target contacted %d times, want 0 (never followed)", otherHits)
	}
}

// TestOversizedResponseRefusedUnparsed: over-cap bodies are
// transport failures refused before parsing; a body exactly at the
// cap is accepted.
func TestOversizedResponseRefusedUnparsed(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	client, _ := heartbeatClient(t, fx, ca)
	defer client.CloseIdleConnections()

	// 16 KiB + 1 byte of junk: transport, never parsed (parsing
	// would be a protocol violation instead).
	fx.setBody([]byte(strings.Repeat("a", 16*1024+1)))
	_, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
	if err == nil {
		t.Fatal("oversized heartbeat succeeded")
	}
	if kind, _ := KindOf(err); kind != KindTransport {
		t.Fatalf("oversized kind = %v, want transport (%v)", kind, err)
	}

	// Exactly at the cap: a valid response padded with trailing
	// whitespace to precisely 16 KiB is accepted.
	valid := string(validHeartbeatResponse(time.Now()))
	padded := valid + strings.Repeat(" ", 16*1024-len(valid))
	if len(padded) != 16*1024 {
		t.Fatalf("padded body = %d bytes, want %d", len(padded), 16*1024)
	}
	fx.setBody([]byte(padded))
	if _, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute); err != nil {
		t.Fatalf("at-cap heartbeat rejected: %v", err)
	}
}

func TestProxyHappyPathAndEnvIgnored(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	proxy := startConnectProxy(t, fixtureAddr(fx))
	// Environment proxies point at a dead address: they must be
	// ignored in favour of the configured proxy_url, and direct
	// dialling with env set (no proxy_url) works below.
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy", "NO_PROXY", "no_proxy"} {
		t.Setenv(name, "http://127.0.0.1:1")
	}

	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig(fx.url(), ca, stateDir)
	cfg.ProxyURL = "http://" + proxy.addr()
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	if _, err := client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute); err != nil {
		t.Fatalf("heartbeat through CONNECT proxy: %v", err)
	}
	connects, targets := proxy.snapshot()
	if connects != 1 {
		t.Errorf("proxy CONNECTs = %d, want exactly 1", connects)
	}
	wantTarget := fx.port()
	_ = wantTarget
	if len(targets) == 1 && !strings.HasSuffix(targets[0], ":"+fx.port()) {
		t.Errorf("CONNECT target = %q, want origin host:port", targets[0])
	}
	if got := fx.requestCount(); got != 1 {
		t.Errorf("origin requests = %d, want 1", got)
	}

	// No proxy_url configured: env proxies are still ignored and
	// the direct connection succeeds.
	cfg2 := testConfig(fx.url(), ca, stateDir)
	client2, err := NewClient(cfg2, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client2.CloseIdleConnections()
	if _, err := client2.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute); err != nil {
		t.Fatalf("direct heartbeat with env proxies set: %v", err)
	}
	connects, _ = proxy.snapshot()
	if connects != 1 {
		t.Errorf("proxy CONNECTs after direct call = %d, want still 1 (env ignored)", connects)
	}
}

func TestWrongCAOriginThroughProxyIsUntrusted(t *testing.T) {
	pinned := makeTestCA(t, "pinned CA")
	other := makeTestCA(t, "wrong CA")
	fx := newHBFixture(t, pinned, goodServerCert(t, other))
	proxy := startConnectProxy(t, fixtureAddr(fx))

	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, pinned, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig(fx.url(), pinned, stateDir)
	cfg.ProxyURL = "http://" + proxy.addr()
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	events, code := runLoopOnce(t, client, stateDir)
	if code != ExitOK {
		t.Fatalf("loop exit = %d, want 0", code)
	}
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1 server_untrusted", len(events))
	}
	assertTransportAuditShape(t, events[0], rejection.CodeServerUntrusted)
	connects, _ := proxy.snapshot()
	if connects != 1 {
		t.Errorf("proxy CONNECTs = %d, want 1 (tunnel up, origin TLS rejected)", connects)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("origin HTTP requests = %d, want 0 (TLS through tunnel refused)", got)
	}
}

func TestProxyDownIsTransportAndNeverDirect(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig(fx.url(), ca, stateDir)
	cfg.ProxyURL = "http://" + deadPort(t)
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	_, err = client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
	if err == nil {
		t.Fatal("heartbeat through dead proxy succeeded")
	}
	if kind, _ := KindOf(err); kind != KindTransport {
		t.Fatalf("kind = %v, want transport (%v)", kind, err)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("origin requests = %d, want 0 (proxy failure must never bypass to direct)", got)
	}
}

func TestHTTPSProxyTLSFailureIsTransport(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))

	// An https proxy whose certificate is not in the system roots:
	// TLS to the proxy itself must fail (proxy hostname validated
	// against system roots only), as a transport failure, with no
	// origin contact.
	proxyCA := makeTestCA(t, "untrusted proxy CA")
	proxyCert := makeServerCert(t, proxyCA, serverCertOpts{
		dnsNames: []string{"localhost"},
		ips:      []net.IP{net.ParseIP("127.0.0.1")},
		eku:      []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{proxyCert},
		MinVersion:   tls.VersionTLS12,
	})
	proxy := &connectProxy{ln: tlsLn, originAddr: fixtureAddr(fx)}
	go func() {
		for {
			conn, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go proxy.handle(conn)
		}
	}()

	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig(fx.url(), ca, stateDir)
	cfg.ProxyURL = "https://" + ln.Addr().String()
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	_, err = client.Heartbeat(t.Context(), fakeProvider{}, time.Now(), time.Minute)
	if err == nil {
		t.Fatal("heartbeat through untrusted https proxy succeeded")
	}
	if kind, _ := KindOf(err); kind != KindTransport {
		t.Fatalf("kind = %v, want transport (proxy TLS failure) (%v)", kind, err)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("origin requests = %d, want 0", got)
	}
}

// TestLoadMaterial covers the on-disk enrolment loader directly:
// positive control plus each tamper class.
func TestLoadMaterial(t *testing.T) {
	pinned := makeTestCA(t, "pinned CA")
	other := makeTestCA(t, "other CA")
	serverURL := "https://127.0.0.1:8443"
	cfgFor := func(stateDir string) config.Config {
		return testConfig(serverURL, pinned, stateDir)
	}
	validWindows := func(t *testing.T) (string, identity.Identity, *x509.Certificate, string) {
		t.Helper()
		stateDir := t.TempDir()
		id, _, err := identity.Ensure(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		pemText, cert := mintClientCert(t, pinned, id, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
		writeEnrolmentFiles(t, stateDir, id, pemText, cert, pinned.pemBytes, serverURL, pinned.fingerprint)
		return stateDir, id, cert, pemText
	}

	t.Run("valid enrolment loads", func(t *testing.T) {
		stateDir, id, _, _ := validWindows(t)
		mat, err := LoadMaterial(stateDir, cfgFor(stateDir), id, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if mat.Leaf == nil || len(mat.Bundle) != 1 || bundleContainsFingerprint(mat.Bundle, pinned.fingerprint) != true {
			t.Errorf("loaded material incomplete: leaf=%v bundle=%d", mat.Leaf != nil, len(mat.Bundle))
		}
		if mat.Identity.MachineID != id.MachineID {
			t.Errorf("machine id mismatch")
		}
	})

	t.Run("missing enrolment directory is identity_missing", func(t *testing.T) {
		stateDir := t.TempDir()
		id, _, err := identity.Ensure(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		_, err = LoadMaterial(stateDir, cfgFor(stateDir), id, time.Now())
		if rejection.CodeOf(err) != rejection.CodeIdentityMissing {
			t.Fatalf("code = %q (%v), want identity_missing", rejection.CodeOf(err), err)
		}
	})

	t.Run("expired client certificate is identity_invalid", func(t *testing.T) {
		stateDir := t.TempDir()
		id, _, err := identity.Ensure(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		pemText, cert := mintClientCert(t, pinned, id, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
		writeEnrolmentFiles(t, stateDir, id, pemText, cert, pinned.pemBytes, serverURL, pinned.fingerprint)
		_, err = LoadMaterial(stateDir, cfgFor(stateDir), id, time.Now())
		if rejection.CodeOf(err) != rejection.CodeIdentityInvalid {
			t.Fatalf("code = %q (%v), want identity_invalid", rejection.CodeOf(err), err)
		}
	})

	t.Run("bundle without the configured CA is identity_invalid", func(t *testing.T) {
		stateDir := t.TempDir()
		id, _, err := identity.Ensure(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		pemText, cert := mintClientCert(t, pinned, id, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		writeEnrolmentFiles(t, stateDir, id, pemText, cert, other.pemBytes, serverURL, pinned.fingerprint)
		_, err = LoadMaterial(stateDir, cfgFor(stateDir), id, time.Now())
		if rejection.CodeOf(err) != rejection.CodeIdentityInvalid {
			t.Fatalf("code = %q (%v), want identity_invalid", rejection.CodeOf(err), err)
		}
	})

	t.Run("enrolment server mismatch with config is identity_invalid", func(t *testing.T) {
		stateDir, id, _, _ := validWindows(t)
		cfg := cfgFor(stateDir)
		cfg.Server.URL = "https://other.example.net"
		_, err := LoadMaterial(stateDir, cfg, id, time.Now())
		if rejection.CodeOf(err) != rejection.CodeIdentityInvalid {
			t.Fatalf("code = %q (%v), want identity_invalid", rejection.CodeOf(err), err)
		}
	})

	t.Run("certificate for another identity is identity_invalid", func(t *testing.T) {
		stateDir, id, _, _ := validWindows(t)
		otherState := t.TempDir()
		otherID, _, err := identity.Ensure(otherState)
		if err != nil {
			t.Fatal(err)
		}
		pemText, cert := mintClientCert(t, pinned, otherID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		// Rebind metadata to this machine but keep the foreign cert.
		writeEnrolmentFiles(t, stateDir, id, pemText, cert, pinned.pemBytes, serverURL, pinned.fingerprint)
		_, err = LoadMaterial(stateDir, cfgFor(stateDir), id, time.Now())
		if rejection.CodeOf(err) != rejection.CodeIdentityInvalid {
			t.Fatalf("code = %q (%v), want identity_invalid", rejection.CodeOf(err), err)
		}
	})

	t.Run("malformed enrolment.json is identity_invalid", func(t *testing.T) {
		stateDir, id, _, _ := validWindows(t)
		path := filepath.Join(stateDir, "enrolment", "enrolment.json")
		if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadMaterial(stateDir, cfgFor(stateDir), id, time.Now())
		if rejection.CodeOf(err) != rejection.CodeIdentityInvalid {
			t.Fatalf("code = %q (%v), want identity_invalid", rejection.CodeOf(err), err)
		}
	})
}
