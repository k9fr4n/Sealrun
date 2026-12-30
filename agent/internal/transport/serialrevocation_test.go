package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/audit"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

type gateAuditRecorder struct {
	mu     sync.Mutex
	events []audit.Event
}

func (r *gateAuditRecorder) Write(ev audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return nil
}

func (r *gateAuditRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

func TestSerialRevocationGateAuditsOncePerTransition(t *testing.T) {
	rec := &gateAuditRecorder{}
	revoked := map[string]bool{"ab12": true, "cd34": true}
	gate := NewSerialRevocationGate(func(serial string) bool { return revoked[serial] }, rec.Write)
	if !gate.Revoked("ab12") {
		t.Fatal("ab12 should be revoked")
	}
	if gate.Revoked("ab12") {
		// second call still reports revoked but must not re-audit
	}
	if rec.count() != 1 {
		t.Fatalf("audit entries = %d, want 1", rec.count())
	}
	rec.mu.Lock()
	ev := rec.events[0]
	rec.mu.Unlock()
	if ev.Event != audit.EventRejection || ev.ReasonCode != rejection.CodeCertificateRevoked || ev.ExitCode != ExitRefused {
		t.Fatalf("transition audit shape = %+v", ev)
	}
	// Different serial: new transition audited.
	if !gate.Revoked("cd34") || rec.count() != 2 {
		t.Fatalf("serial change audits = %d, want 2", rec.count())
	}
	// Success clears: same serial audited again afterwards.
	gate.Clear()
	if !gate.Revoked("cd34") || rec.count() != 3 {
		t.Fatalf("after clear audits = %d, want 3", rec.count())
	}
	// Non-revoked serial never audits.
	if gate.Revoked("ef56") {
		t.Fatal("ef56 should not be revoked")
	}
	if rec.count() != 3 {
		t.Fatalf("non-revoked audited, count = %d", rec.count())
	}
	if !IsCertificateRevokedDetail(CertificateRevokedDetail) || IsCertificateRevokedDetail("certificate-chain") {
		t.Fatalf("detail helper wrong")
	}
}

func TestPeerVerifierSerialRevocationAfterChain(t *testing.T) {
	ca := makeTestCA(t, "serial CA")
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	rec := &gateAuditRecorder{}
	gate := NewSerialRevocationGate(func(serial string) bool { return serial == "2a" }, rec.Write)
	v := &peerVerifier{
		serverName: "127.0.0.1",
		roots:      pool,
		nowFn:      func() time.Time { return time.Now() },
		gate:       gate,
	}
	mkLeaf := func(serial int64) *x509.Certificate {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "127.0.0.1"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		_ = priv
		return leaf
	}
	revokedLeaf := mkLeaf(42) // canonical serial "2a"
	okLeaf := mkLeaf(43)
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{revokedLeaf}}
	gen := v.begin()
	if err := v.verifyConnection(cs); err == nil {
		t.Fatal("revoked serial accepted")
	}
	failed, detail := v.snapshot(gen)
	if !failed || detail != CertificateRevokedDetail {
		t.Fatalf("snapshot = %v/%q, want certificate-revoked", failed, detail)
	}
	if rec.count() != 1 {
		t.Fatalf("gate audits = %d, want 1", rec.count())
	}
	// Second attempt: still refused, no second audit.
	gen = v.begin()
	if err := v.verifyConnection(cs); err == nil {
		t.Fatal("revoked serial accepted on retry")
	}
	if rec.count() != 1 {
		t.Fatalf("gate audits after retry = %d, want 1", rec.count())
	}
	// A good certificate succeeds and clears the transition.
	csOK := tls.ConnectionState{PeerCertificates: []*x509.Certificate{okLeaf}}
	gen = v.begin()
	if err := v.verifyConnection(csOK); err != nil {
		t.Fatalf("good leaf refused: %v", err)
	}
	// Revoked again after success: audited as a new transition.
	gen = v.begin()
	_ = v.verifyConnection(cs)
	if rec.count() != 2 {
		t.Fatalf("gate audits after success+revoke = %d, want 2", rec.count())
	}
}

func TestHeartbeatRevocationVersionsResponseParsing(t *testing.T) {
	good := []byte(`{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","revocation_versions":{"catalogue":3,"job_signing":1,"operator":2,"update":0,"ca":4}}`)
	resp, err := parseHeartbeatResponse(good)
	if err != nil {
		t.Fatal(err)
	}
	if resp.RevocationVersions == nil || resp.RevocationVersions.Catalogue != 3 || resp.RevocationVersions.CA != 4 {
		t.Fatalf("revocation versions = %+v", resp.RevocationVersions)
	}
	bad := []byte(`{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","revocation_versions":{"catalogue":3,"job_signing":1,"operator":2,"update":0}}`)
	if _, err := parseHeartbeatResponse(bad); err == nil {
		t.Fatal("malformed revocation_versions accepted")
	}
	neg := []byte(`{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z","revocation_versions":{"catalogue":-1,"job_signing":0,"operator":0,"update":0,"ca":0}}`)
	if _, err := parseHeartbeatResponse(neg); err == nil {
		t.Fatal("negative revocation version accepted")
	}
	// Absent stays nil (older server).
	absent, err := parseHeartbeatResponse([]byte(`{"protocol_version":"1","server_time":"2026-12-29T10:00:00Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	if absent.RevocationVersions != nil {
		t.Fatal("absent revocation_versions parsed as present")
	}
	_ = json.Marshal
}
