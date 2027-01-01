package trustsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/trustanchor"
)

var testNow = time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (f *fakeAudit) Write(ev audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, ev)
	return nil
}

func (f *fakeAudit) find(event string) []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []audit.Event
	for _, e := range f.events {
		if e.Event == event {
			out = append(out, e)
		}
	}
	return out
}

func (f *fakeAudit) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.events)
}

type keypair struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   string
}

func newKey(t *testing.T) keypair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{priv: priv, pub: pub, id: trustanchor.RawKeyID(pub)}
}

func pae(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

func signBundle(t *testing.T, role string, version uint64, entries []map[string]any, signerPriv ed25519.PrivateKey, signerKeyID string, issued time.Time) []byte {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"protocol_version": "1",
		"role":             role,
		"bundle_version":   version,
		"issued_at":        issued.UTC().Format(time.RFC3339),
		"expires_at":       issued.Add(180 * 24 * time.Hour).UTC().Format(time.RFC3339),
		"keys":             entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(signerPriv, pae(trustanchor.BundlePayloadType, payload))
	env, err := json.Marshal(map[string]any{
		"payloadType": trustanchor.BundlePayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"keyid": signerKeyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func entryFor(k keypair, status string, retireAfter *time.Time) map[string]any {
	m := map[string]any{
		"key_id":     k.id,
		"public_key": base64.StdEncoding.EncodeToString(k.pub),
		"not_before": testNow.Add(-time.Hour).UTC().Format(time.RFC3339),
		"not_after":  testNow.Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339),
		"status":     status,
	}
	if retireAfter != nil {
		m["retire_after"] = retireAfter.UTC().Format(time.RFC3339)
	}
	return m
}

func makeCA(t *testing.T, cn string) (*x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano() % 1e9),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             testNow.Add(-time.Hour),
		NotAfter:              testNow.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv
}

type fixture struct {
	server *httptest.Server
	holder *transport.Holder
	loop   *Loop
	audit  *fakeAudit
	state  string

	mu       sync.Mutex
	status   int
	bundles  map[string]json.RawMessage
	etag     string
	lastINM  string
	requests int
}

func newFixture(t *testing.T, bootstrap map[string]trustanchor.EffectiveSet) *fixture {
	t.Helper()
	stateDir := t.TempDir()
	caCert, caPriv := makeCA(t, "fixture-ca")
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	// Client leaf issued by fixture CA.
	uri, _ := url.Parse("urn:sealrun:machine:" + id.MachineID)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(9),
		Subject:      pkix.Name{CommonName: id.MachineID},
		URIs:         []*url.URL{uri},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(365 * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, id.PublicKey, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	// Server cert.
	srvPub, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    testNow.Add(-time.Hour),
		NotAfter:     testNow.Add(365 * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, srvPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvPrivDER, _ := x509.MarshalPKCS8PrivateKey(srvPriv)
	srvCert, err := tls.X509KeyPair(pemBlock("CERTIFICATE", srvDER), pemBlock("PRIVATE KEY", srvPrivDER))
	if err != nil {
		t.Fatal(err)
	}
	fx := &fixture{state: stateDir, audit: &fakeAudit{}, status: 200}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/trust-anchors", func(w http.ResponseWriter, r *http.Request) {
		fx.mu.Lock()
		fx.requests++
		fx.lastINM = r.Header.Get("If-None-Match")
		status, bundles, etag := fx.status, fx.bundles, fx.etag
		fx.mu.Unlock()
		if status != 200 {
			w.WriteHeader(status)
			return
		}
		if etag != "" && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		w.Header().Set("Content-Type", "application/json")
		payload := map[string]any{"protocol_version": "1", "bundles": bundles}
		_ = json.NewEncoder(w).Encode(payload)
	})
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	fx.server = srv

	cfg := config.Config{}
	cfg.Server.URL = srv.URL
	sum := sha256.Sum256(caCert.Raw)
	cfg.Server.CAFingerprint = hex.EncodeToString(sum[:])
	cfg.Polling.BackoffInitialSeconds = 5
	cfg.Polling.BackoffMaxSeconds = 300
	material := transport.Material{
		Identity: id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{leafDER},
			PrivateKey:  id.PrivateKey,
			Leaf:        leaf,
		},
		Leaf:   leaf,
		Bundle: []*x509.Certificate{caCert},
	}
	client, err := transport.NewClient(cfg, material)
	if err != nil {
		t.Fatal(err)
	}
	fx.holder = transport.NewHolder(transport.Snapshot{
		Client: client, Material: material,
		SigningKey: id.PrivateKey, SignerKeyID: id.Fingerprint,
	})
	fx.loop, err = NewLoop(Config{
		StateDir:    stateDir,
		AgentConfig: cfg,
		Holder:      fx.holder,
		Store:       trustanchor.Store{StateDir: stateDir},
		Bootstrap: func(role string) trustanchor.EffectiveSet {
			if set, ok := bootstrap[role]; ok {
				return set
			}
			return trustanchor.NewEffectiveSet(nil)
		},
		Audit:       fx.audit,
		Stderr:      io.Discard,
		Now:         func() time.Time { return testNow },
		BackoffRand: mrand.New(mrand.NewSource(1)),
		JitterRand:  strings.NewReader(strings.Repeat("\x00", 32)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return fx
}

func pemBlock(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func (f *fixture) setBundles(bundles map[string]json.RawMessage, etag string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.bundles = bundles
	f.etag = etag
	f.status = 200
}

func bootstrapSet(k keypair) trustanchor.EffectiveSet {
	return trustanchor.NewEffectiveSet([]trustanchor.Entry{{KeyID: k.id, PublicKey: k.pub}})
}

func TestFetchAcceptsBundles(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	o1, o2 := newKey(t), newKey(t)
	ra := testNow.Add(30 * 24 * time.Hour)
	catEnv := signBundle(t, trustanchor.RoleCatalogue, 1, []map[string]any{
		entryFor(k2, "active", nil), entryFor(k1, "retiring", &ra),
	}, k1.priv, k1.id, testNow)
	opEnv := signBundle(t, trustanchor.RoleOperator, 1, []map[string]any{
		entryFor(o2, "active", nil),
	}, o1.priv, o1.id, testNow)
	fx := newFixture(t, map[string]trustanchor.EffectiveSet{
		trustanchor.RoleCatalogue: bootstrapSet(k1),
		trustanchor.RoleOperator:  bootstrapSet(o1),
	})
	fx.setBundles(map[string]json.RawMessage{
		trustanchor.RoleCatalogue: json.RawMessage(catEnv),
		trustanchor.RoleOperator:  json.RawMessage(opEnv),
	}, "")
	out := fx.loop.attempt(context.Background())
	if !out.success {
		t.Fatalf("attempt failed, audits=%+v", fx.audit.events)
	}
	if got := fx.audit.find(audit.EventTrustRotationCatalogue); len(got) != 1 || got[0].Status != "success" || got[0].SignerKeyID != k1.id {
		t.Fatalf("catalogue audits = %+v", got)
	}
	if got := fx.audit.find(audit.EventTrustRotationOperator); len(got) != 1 || got[0].Status != "success" {
		t.Fatalf("operator audits = %+v", got)
	}
	versions := fx.loop.store.Versions()
	if versions[trustanchor.RoleCatalogue] != 1 || versions[trustanchor.RoleOperator] != 1 {
		t.Fatalf("versions = %v", versions)
	}
}

func TestFetch404NoAudit(t *testing.T) {
	fx := newFixture(t, map[string]trustanchor.EffectiveSet{})
	fx.mu.Lock()
	fx.status = http.StatusNotFound
	fx.mu.Unlock()
	out := fx.loop.attempt(context.Background())
	if out.success {
		t.Fatal("404 attempt succeeded")
	}
	if fx.audit.count() != 0 {
		t.Fatalf("404 produced audits: %+v", fx.audit.events)
	}
}

func TestFetchBadSignatureRejectedPreviousStays(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	ra := testNow.Add(30 * 24 * time.Hour)
	env := signBundle(t, trustanchor.RoleCatalogue, 1, []map[string]any{
		entryFor(k2, "active", nil), entryFor(k1, "retiring", &ra),
	}, k1.priv, k1.id, testNow)
	// Corrupt the signature.
	var decoded map[string]any
	if err := json.Unmarshal(env, &decoded); err != nil {
		t.Fatal(err)
	}
	decoded["signatures"].([]any)[0].(map[string]any)["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	bad, _ := json.Marshal(decoded)
	fx := newFixture(t, map[string]trustanchor.EffectiveSet{
		trustanchor.RoleCatalogue: bootstrapSet(k1),
	})
	fx.setBundles(map[string]json.RawMessage{trustanchor.RoleCatalogue: json.RawMessage(bad)}, "")
	out := fx.loop.attempt(context.Background())
	if out.success {
		t.Fatal("bad-signature attempt succeeded")
	}
	got := fx.audit.find(audit.EventTrustRotationCatalogue)
	if len(got) != 1 || got[0].Status != "rejected" || got[0].ReasonCode != "catalogue_signature_invalid" {
		t.Fatalf("audits = %+v", got)
	}
	if v := fx.loop.store.BundleVersion(trustanchor.RoleCatalogue); v != 0 {
		t.Fatalf("version advanced on rejection: %d", v)
	}
}

func TestFetchETag304NoAudit(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	env := signBundle(t, trustanchor.RoleCatalogue, 1, []map[string]any{entryFor(k2, "active", nil)}, k1.priv, k1.id, testNow)
	fx := newFixture(t, map[string]trustanchor.EffectiveSet{
		trustanchor.RoleCatalogue: bootstrapSet(k1),
	})
	fx.setBundles(map[string]json.RawMessage{trustanchor.RoleCatalogue: json.RawMessage(env)}, `"v1"`)
	out := fx.loop.attempt(context.Background())
	if !out.success || fx.audit.count() != 1 {
		t.Fatalf("first attempt out=%+v audits=%d", out, fx.audit.count())
	}
	out = fx.loop.attempt(context.Background())
	if !out.success {
		t.Fatal("304 attempt not success")
	}
	if fx.audit.count() != 1 {
		t.Fatalf("304 produced audits, total = %d", fx.audit.count())
	}
	fx.mu.Lock()
	inm := fx.lastINM
	fx.mu.Unlock()
	if inm != `"v1"` {
		t.Fatalf("If-None-Match = %q, want quoted v1", inm)
	}
}

func TestCAHandlerRebuildsHolder(t *testing.T) {
	ca1, ca1Priv := makeCA(t, "ca-one")
	ca2, _ := makeCA(t, "ca-two")
	boot := trustanchor.CABundleBootstrap([]*x509.Certificate{ca1})
	ra := testNow.Add(30 * 24 * time.Hour)
	caEntry := func(cert *x509.Certificate, status string, retire *time.Time) map[string]any {
		m := map[string]any{
			"key_id":          trustanchor.DERKeyID(cert),
			"certificate_pem": string(pemBlock("CERTIFICATE", cert.Raw)),
			"not_before":      testNow.Add(-time.Hour).UTC().Format(time.RFC3339),
			"not_after":       testNow.Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339),
			"status":          status,
		}
		if retire != nil {
			m["retire_after"] = retire.UTC().Format(time.RFC3339)
		}
		return m
	}
	env := signBundle(t, trustanchor.RoleCA, 1, []map[string]any{
		caEntry(ca2, "active", nil), caEntry(ca1, "retiring", &ra),
	}, ca1Priv, trustanchor.DERKeyID(ca1), testNow)
	fx := newFixture(t, map[string]trustanchor.EffectiveSet{trustanchor.RoleCA: boot})
	before := fx.holder.Get().Client
	fx.setBundles(map[string]json.RawMessage{trustanchor.RoleCA: json.RawMessage(env)}, "")
	out := fx.loop.attempt(context.Background())
	if !out.success {
		t.Fatalf("ca fetch failed, audits=%+v", fx.audit.events)
	}
	snap := fx.holder.Get()
	if snap.Client == before {
		t.Fatal("holder client not rebuilt on CA acceptance")
	}
	if len(snap.Material.Bundle) != 2 {
		t.Fatalf("pool size = %d, want 2 (active+retiring)", len(snap.Material.Bundle))
	}
	if got := fx.audit.find(audit.EventTrustRotationCA); len(got) != 1 || got[0].SignerKeyID != trustanchor.DERKeyID(ca1) {
		t.Fatalf("ca audits = %+v", got)
	}
}

func TestHintTrigger(t *testing.T) {
	fx := newFixture(t, map[string]trustanchor.EffectiveSet{})
	fx.loop.OnTrustBundleHints(transport.TrustBundleVersions{Catalogue: 5})
	select {
	case <-fx.loop.triggerCh:
	default:
		t.Fatal("higher hint did not trigger")
	}
	fx.loop.OnTrustBundleHints(transport.TrustBundleVersions{Catalogue: 0})
	select {
	case <-fx.loop.triggerCh:
		t.Fatal("non-higher hint triggered")
	default:
	}
}
