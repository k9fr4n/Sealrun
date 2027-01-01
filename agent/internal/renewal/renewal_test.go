package renewal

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
	"errors"
	"io"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/trustanchor"
)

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

type fakeProvider struct{}

func (fakeProvider) CatalogueVersion() uint64 { return 1 }
func (fakeProvider) JobCounters() (uint64, uint64, uint64) {
	return 0, 0, 0
}

// fixtureServer is the test-only renewal/heartbeat server.
type fixtureServer struct {
	caCert    *x509.Certificate
	caPriv    ed25519.PrivateKey
	caPEM     []byte
	otherCA   *x509.Certificate
	otherPriv ed25519.PrivateKey

	serverURL string
	machineID string
	oldPub    ed25519.PublicKey
	cfgFP     string

	mu            sync.Mutex
	mode          string
	renewCalls    int
	heartbeatPub  ed25519.PublicKey // pubkey of last heartbeat peer
	proofRejected bool
}

func makeCA(t *testing.T, cn string, ipSAN bool) (*x509.Certificate, ed25519.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano() % 1e9),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	if ipSAN {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, priv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func issueLeaf(t *testing.T, ca *x509.Certificate, caPriv ed25519.PrivateKey, pub ed25519.PublicKey, machineID string, notBefore, notAfter time.Time) []byte {
	if t != nil {
		t.Helper()
	}
	uri, _ := url.Parse("urn:sealrun:machine:" + machineID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano() % 1e9),
		Subject:      pkix.Name{CommonName: machineID},
		URIs:         []*url.URL{uri},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     0,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (s *fixtureServer) peerPub(r *http.Request) ed25519.PublicKey {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	pub, _ := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return pub
}

func (s *fixtureServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.heartbeatPub = s.peerPub(r)
		mode := s.mode
		s.mu.Unlock()
		if mode == "proof-fail" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"protocol_version":"1","server_time":"` + time.Now().UTC().Format(time.RFC3339) + `"}`))
	})
	mux.HandleFunc("/v1/renew", s.handleRenew)
	return mux
}

type renewReq struct {
	ProtocolVersion string `json:"protocol_version"`
	MachineID       string `json:"machine_id"`
	CSRPEM          string `json:"csr_pem"`
	Proof           struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	} `json:"proof"`
}

func (s *fixtureServer) handleRenew(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.renewCalls++
	mode := s.mode
	s.mu.Unlock()
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req renewReq
	if err := json.Unmarshal(body, &req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if mode == "404" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	block, _ := pem.Decode([]byte(req.CSRPEM))
	if block == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	newPub, _ := csr.PublicKey.(ed25519.PublicKey)
	csrSum := sha256.Sum256(block.Bytes)
	// Verify the proof fixture-side (the pinning server):
	// two signatures, bindings, window.
	payloadBytes, err := base64.StdEncoding.DecodeString(req.Proof.Payload)
	if err != nil {
		s.markProofRejected(w)
		return
	}
	var proof proofPayloadBody
	if err := json.Unmarshal(payloadBytes, &proof); err != nil {
		s.markProofRejected(w)
		return
	}
	paeBytes := pae(req.Proof.PayloadType, payloadBytes)
	verify := func(pub ed25519.PublicKey, keyID string) bool {
		if trustanchor.RawKeyID(pub) != keyID {
			return false
		}
		for _, sig := range req.Proof.Signatures {
			if sig.KeyID != keyID {
				continue
			}
			sigBytes, err := base64.StdEncoding.DecodeString(sig.Sig)
			return err == nil && ed25519.Verify(pub, paeBytes, sigBytes)
		}
		return false
	}
	if req.Proof.PayloadType != proofPayloadType || len(req.Proof.Signatures) != 2 ||
		proof.CSRSHA256 != hex.EncodeToString(csrSum[:]) ||
		proof.MachineID != req.MachineID || proof.ServerURL != s.serverURL ||
		proof.CAFP != s.cfgFP ||
		!verify(s.oldPub, proof.OldKeyID) || !verify(newPub, proof.NewKeyID) {
		s.markProofRejected(w)
		return
	}
	if mode == "revoked" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"protocol_version":"1","request_id":"a1b2c3d4-5e6f-4a7b-9c8d-7e6f5a4b3c2d","error":{"code":"certificate_revoked","message":"revoked","retryable":false}}`))
		return
	}
	now := time.Now()
	notBefore := now.Add(-time.Hour)
	notAfter := now.Add(200 * 24 * time.Hour)
	ca, caPriv := s.caCert, s.caPriv
	machineID := req.MachineID
	issuePub := newPub
	switch mode {
	case "wrong-machine":
		machineID = "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
		if machineID == req.MachineID {
			machineID = "4f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
		}
	case "wrong-key":
		_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
		issuePub = otherPriv.Public().(ed25519.PublicKey)
	case "untrusted-ca":
		ca, caPriv = s.otherCA, s.otherPriv
	case "expired-leaf":
		notBefore = now.Add(-48 * time.Hour)
		notAfter = now.Add(-24 * time.Hour)
	case "long-lifetime":
		notAfter = now.Add(500 * 24 * time.Hour)
	}
	leafPEM := issueLeaf(nil, ca, caPriv, issuePub, machineID, notBefore, notAfter)
	if leafPEM == nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	resp := map[string]any{
		"protocol_version": "1",
		"machine_id":       machineID,
		"certificate_pem":  string(leafPEM),
		"chain_pem":        "",
		"not_after":        notAfter.UTC().Format(time.RFC3339),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *fixtureServer) markProofRejected(w http.ResponseWriter) {
	s.mu.Lock()
	s.proofRejected = true
	s.mu.Unlock()
	w.WriteHeader(http.StatusBadRequest)
}

func (s *fixtureServer) setMode(mode string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mode = mode
}

func (s *fixtureServer) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.renewCalls
}

// setup builds a migrated enrolled state dir plus holder
// and manager against the fixture server. The active
// cert window is [now-50d, now+10d] so renewal is due.
func setup(t *testing.T) (stateDir string, mgr *Manager, fx *fixtureServer, holder *transport.Holder, aud *fakeAudit, base time.Time) {
	t.Helper()
	base = time.Now().Truncate(time.Second)
	stateDir = t.TempDir()
	caCert, caPriv, caPEM := makeCA(t, "test-ca", false)
	otherCA, otherPriv, _ := makeCA(t, "other-ca", false)
	fx = &fixtureServer{
		caCert: caCert, caPriv: caPriv, caPEM: caPEM,
		otherCA: otherCA, otherPriv: otherPriv,
		cfgFP: func() string { sum := sha256.Sum256(caCert.Raw); return hex.EncodeToString(sum[:]) }(),
	}
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	fx.machineID = id.MachineID
	fx.oldPub = id.PublicKey
	enrolDir := paths.EnrolmentDir(stateDir)
	if err := os.MkdirAll(enrolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	leafPEM := issueLeaf(t, caCert, caPriv, id.PublicKey, id.MachineID, base.Add(-50*24*time.Hour), base.Add(10*24*time.Hour))
	if err := os.WriteFile(filepath.Join(enrolDir, "client.crt"), leafPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(enrolDir, "ca-bundle.pem"), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	// Server cert for the fixture TLS listener.
	_, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	srvPub := srvPriv.Public().(ed25519.PublicKey)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    base.Add(-time.Hour),
		NotAfter:     base.Add(365 * 24 * time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, srvPub, caPriv)
	if err != nil {
		t.Fatal(err)
	}
	srvCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: mustPKCS8(t, srvPriv)}),
	)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	httpServer := httptest.NewUnstartedServer(fx.handler())
	httpServer.TLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	httpServer.StartTLS()
	t.Cleanup(httpServer.Close)
	fx.serverURL = httpServer.URL

	if err := os.WriteFile(filepath.Join(enrolDir, "enrolment.json"), enrolmentJSON7(id.MachineID, httpServer.URL, fx.cfgFP), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := identity.MigrateLegacy(stateDir); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{}
	cfg.Server.URL = httpServer.URL
	cfg.Server.CAFingerprint = fx.cfgFP
	cfg.Polling.BackoffInitialSeconds = 5
	cfg.Polling.BackoffMaxSeconds = 300
	loadedID, err := identity.Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	material, err := transport.LoadMaterial(stateDir, cfg, loadedID, base)
	if err != nil {
		t.Fatalf("LoadMaterial: %v", err)
	}
	client, err := transport.NewClient(cfg, material)
	if err != nil {
		t.Fatal(err)
	}
	holder = transport.NewHolder(transport.Snapshot{
		Client:      client,
		Material:    material,
		SigningKey:  loadedID.PrivateKey,
		SignerKeyID: loadedID.Fingerprint,
	})
	aud = &fakeAudit{}
	mgr, err = NewManager(Config{
		StateDir:    stateDir,
		AgentConfig: cfg,
		Holder:      holder,
		Store:       trustanchor.Store{StateDir: stateDir},
		Audit:       aud,
		Provider:    fakeProvider{},
		Stderr:      io.Discard,
		Now:         func() time.Time { return base },
		BackoffRand: mrand.New(mrand.NewSource(1)),
		JitterRand:  strings.NewReader(strings.Repeat("\x00", 64)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return stateDir, mgr, fx, holder, aud, base
}

func mustPKCS8(t *testing.T, priv ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func enrolmentJSON7(machineID, serverURL, caFP string) []byte {
	m := map[string]string{
		"protocol_version":       "1",
		"machine_id":             machineID,
		"server_url":             serverURL,
		"ca_fingerprint":         caFP,
		"job_signing_public_key": base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"job_signing_key_id":     strings.Repeat("c", 64),
		"enrolled_at":            time.Now().UTC().Format(time.RFC3339),
	}
	// job_signing_key_id must be the raw-key SHA-256 of the
	// (zero) key for LoadMaterial's revalidation.
	sum := sha256.Sum256(make([]byte, 32))
	m["job_signing_key_id"] = hex.EncodeToString(sum[:])
	data, _ := json.Marshal(m)
	return append(data, '\n')
}

func TestDueInstant(t *testing.T) {
	nb := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	na := nb.Add(90 * 24 * time.Hour)
	want := nb.Add(60 * 24 * time.Hour)
	if got := DueInstant(nb, na); !got.Equal(want) {
		t.Fatalf("DueInstant = %v, want %v", got, want)
	}
}

func TestRenewalHappyPathSwapAndRetirement(t *testing.T) {
	stateDir, mgr, fx, holder, aud, base := setup(t)
	oldSnap := holder.Get()
	mgr.CheckDue(context.Background())
	if fx.calls() != 1 {
		t.Fatalf("renew calls = %d, want 1", fx.calls())
	}
	gen, err := identity.LoadGeneration(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Legacy || gen.Number != 1 {
		t.Fatalf("generation = %+v, want gen-1", gen)
	}
	newSnap := holder.Get()
	if newSnap.SignerKeyID == oldSnap.SignerKeyID {
		t.Fatal("holder signer did not rotate")
	}
	if newSnap.SignerKeyID != gen.Fingerprint {
		t.Fatal("holder signer does not match committed generation")
	}
	fx.mu.Lock()
	proofPub := fx.heartbeatPub
	fx.mu.Unlock()
	if trustanchor.RawKeyID(proofPub) != newSnap.SignerKeyID {
		t.Fatal("proof heartbeat did not present candidate key")
	}
	renewals := aud.find(audit.EventCertificateRenewal)
	rotations := aud.find(audit.EventIdentityRotation)
	if len(renewals) != 1 || renewals[0].Status != "success" || renewals[0].SignerKeyID != newSnap.SignerKeyID {
		t.Fatalf("certificate_renewal audits = %+v", renewals)
	}
	if len(rotations) != 1 || rotations[0].Status != "success" {
		t.Fatalf("identity_rotation audits = %+v", rotations)
	}
	// Previous generation retained with retire_after =
	// min(old expiry (base+10d), swap+24h) = base+24h.
	if gen.PreviousGeneration == nil || *gen.PreviousGeneration != 0 {
		t.Fatalf("previous = %v, want 0", gen.PreviousGeneration)
	}
	wantRetire := base.Add(24 * time.Hour)
	if gen.RetireAfter == nil || !gen.RetireAfter.Equal(wantRetire) {
		t.Fatalf("retire_after = %v, want %v", gen.RetireAfter, wantRetire)
	}
	if _, err := os.Stat(filepath.Join(identity.Dir(stateDir), "gen-0", "identity.key")); err != nil {
		t.Fatal("gen-0 deleted before retire_after")
	}
	// Retirement sweep after the instant.
	mgr.sweepRetirement() // not yet due at base
	if _, err := os.Stat(filepath.Join(identity.Dir(stateDir), "gen-0", "identity.key")); err != nil {
		t.Fatal("gen-0 deleted early")
	}
	mgr.nowFn = func() time.Time { return wantRetire.Add(time.Second) }
	mgr.sweepRetirement()
	if _, err := os.Stat(filepath.Join(identity.Dir(stateDir), "gen-0")); !os.IsNotExist(err) {
		t.Fatal("gen-0 not deleted at retirement")
	}
	gen2, err := identity.LoadGeneration(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if gen2.PreviousGeneration != nil || gen2.RetireAfter != nil {
		t.Fatalf("current.json still references previous: %+v", gen2.Current)
	}
	if len(aud.find(audit.EventIdentityRotation)) != 2 {
		t.Fatalf("expected swap+retirement rotation audits, got %+v", aud.find(audit.EventIdentityRotation))
	}
}

func TestRenewalResponseRejectionsRollback(t *testing.T) {
	cases := []struct {
		mode string
		code string
	}{
		{"wrong-machine", rejection.CodeIdentityInvalid},
		{"wrong-key", rejection.CodeIdentityInvalid},
		{"untrusted-ca", rejection.CodeServerUntrusted},
		{"expired-leaf", rejection.CodeIdentityInvalid},
		{"long-lifetime", rejection.CodeIdentityInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			stateDir, mgr, fx, holder, aud, _ := setup(t)
			fx.setMode(tc.mode)
			oldSigner := holder.Get().SignerKeyID
			mgr.CheckDue(context.Background())
			events := aud.find(audit.EventCertificateRenewal)
			if len(events) != 1 || events[0].Status != "rejected" || events[0].ReasonCode != tc.code {
				t.Fatalf("modes audits = %+v, want one rejected %s", events, tc.code)
			}
			if got := aud.find(audit.EventIdentityRotation); len(got) != 0 {
				t.Fatalf("unexpected rotation audits: %+v", got)
			}
			if holder.Get().SignerKeyID != oldSigner {
				t.Fatal("holder changed on rejected renewal")
			}
			gen, err := identity.LoadGeneration(stateDir)
			if err != nil || gen.Number != 0 {
				t.Fatalf("generation = %+v err %v, want gen-0 untouched", gen, err)
			}
			if _, err := os.Stat(filepath.Join(identity.Dir(stateDir), "gen-1")); !os.IsNotExist(err) {
				t.Fatal("candidate generation left behind")
			}
		})
	}
}

func TestProofHeartbeatFailureRollsBack(t *testing.T) {
	stateDir, mgr, fx, holder, aud, _ := setup(t)
	fx.setMode("proof-fail")
	oldSigner := holder.Get().SignerKeyID
	mgr.CheckDue(context.Background())
	renews := aud.find(audit.EventCertificateRenewal)
	rots := aud.find(audit.EventIdentityRotation)
	if len(renews) != 1 || renews[0].Status != "rejected" {
		t.Fatalf("renewal audits = %+v", renews)
	}
	if len(rots) != 1 || rots[0].Status != "rejected" {
		t.Fatalf("rollback audits = %+v", rots)
	}
	if holder.Get().SignerKeyID != oldSigner {
		t.Fatal("holder changed after proof failure")
	}
	if _, err := os.Stat(filepath.Join(identity.Dir(stateDir), "gen-1")); !os.IsNotExist(err) {
		t.Fatal("candidate not deleted after proof failure")
	}
	gen, err := identity.LoadGeneration(stateDir)
	if err != nil || gen.Number != 0 {
		t.Fatalf("generation after rollback = %+v err %v", gen, err)
	}
}

func TestCrashWindows(t *testing.T) {
	t.Run("after candidate write", func(t *testing.T) {
		stateDir, mgr, _, holder, aud, _ := setup(t)
		oldSigner := holder.Get().SignerKeyID
		mgr.hookAfterCandidateWrite = func() error { return errors.New("simulated crash") }
		mgr.CheckDue(context.Background())
		if _, err := os.Stat(filepath.Join(identity.Dir(stateDir), "gen-1", "identity.key")); err != nil {
			t.Fatalf("candidate missing after crash: %v", err)
		}
		gen, err := identity.LoadGeneration(stateDir)
		if err != nil || gen.Number != 0 {
			t.Fatalf("active generation = %+v err %v, want gen-0", gen, err)
		}
		if holder.Get().SignerKeyID != oldSigner {
			t.Fatal("holder swapped before commit")
		}
		if len(aud.find(audit.EventCertificateRenewal)) != 0 {
			t.Fatal("crash wrote audit entries")
		}
		identity.RecoverCandidates(stateDir)
		if _, err := os.Stat(filepath.Join(identity.Dir(stateDir), "gen-1")); !os.IsNotExist(err) {
			t.Fatal("uncommitted candidate not recovered")
		}
	})
	t.Run("after commit", func(t *testing.T) {
		stateDir, mgr, _, holder, _, _ := setup(t)
		oldSigner := holder.Get().SignerKeyID
		mgr.hookAfterCommit = func() error { return errors.New("simulated crash") }
		mgr.CheckDue(context.Background())
		gen, err := identity.LoadGeneration(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if gen.Number != 1 {
			t.Fatalf("generation after commit crash = %d, want 1", gen.Number)
		}
		if holder.Get().SignerKeyID == gen.Fingerprint {
			t.Fatal("holder swapped despite crash before swap")
		}
		if holder.Get().SignerKeyID != oldSigner {
			t.Fatal("holder signer corrupted")
		}
	})
}

func TestRenew404BackoffNoAudit(t *testing.T) {
	_, mgr, fx, _, aud, _ := setup(t)
	fx.setMode("404")
	mgr.CheckDue(context.Background())
	if fx.calls() != 1 {
		t.Fatalf("calls = %d", fx.calls())
	}
	if len(aud.events) != 0 {
		t.Fatalf("404 produced audits: %+v", aud.events)
	}
	mgr.CheckDue(context.Background())
	if fx.calls() != 1 {
		t.Fatalf("immediate retry despite backoff, calls = %d", fx.calls())
	}
}

func TestRenewRevokedStops(t *testing.T) {
	_, mgr, fx, _, aud, _ := setup(t)
	fx.setMode("revoked")
	mgr.CheckDue(context.Background())
	events := aud.find(audit.EventCertificateRenewal)
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeCertificateRevoked {
		t.Fatalf("audits = %+v", events)
	}
	mgr.CheckDue(context.Background())
	if fx.calls() != 1 {
		t.Fatalf("revoked identity retried, calls = %d", fx.calls())
	}
}

func TestFixtureRejectsBadProof(t *testing.T) {
	_, mgr, fx, holder, _, base := setup(t)
	_ = mgr
	// Craft a request whose proof carries only the new-key
	// signature; the fixture server must reject it.
	id := holder.Get().Material.Identity
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	csrPEM, csrDER, err := buildCSR(id.MachineID, newPriv)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := buildProof(id, newPriv, newPub, csrDER, mgr.cfg, base)
	if err != nil {
		t.Fatal(err)
	}
	var env proofEnvelope
	if err := json.Unmarshal(proof, &env); err != nil {
		t.Fatal(err)
	}
	env.Signatures = env.Signatures[1:] // drop old-key signature
	trimmed, _ := json.Marshal(env)
	body, _ := json.Marshal(renewRequestBody{
		ProtocolVersion: "1",
		MachineID:       id.MachineID,
		CSRPEM:          string(csrPEM),
		Proof:           trimmed,
	})
	res, err := holder.Do(context.Background(), transport.Call{
		Method: "POST", Path: "/v1/renew", Body: body,
		RequestCap: maxRenewRequestBytes, ResponseCap: maxRenewResponseBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad proof status = %d, want 400", res.StatusCode)
	}
	fx.mu.Lock()
	rejected := fx.proofRejected
	fx.mu.Unlock()
	if !rejected {
		t.Fatal("fixture did not mark proof rejected")
	}
}
