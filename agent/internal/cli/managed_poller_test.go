package cli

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
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/jobs"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/runner"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// --- minimal mTLS fixture (test-only keys generated per run) ---

func managedRandomSerial(t *testing.T) *big.Int {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b[:])
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}

type managedCA struct {
	cert        *x509.Certificate
	key         ed25519.PrivateKey
	der         []byte
	fingerprint string
}

func makeManagedCA(t *testing.T) managedCA {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          managedRandomSerial(t),
		Subject:               pkix.Name{CommonName: "managed test CA"},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return managedCA{cert: cert, key: key, der: der, fingerprint: hex.EncodeToString(sum[:])}
}

func mintManagedServerCert(t *testing.T, ca managedCA) tls.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: managedRandomSerial(t),
		Subject:      pkix.Name{CommonName: "managed test server"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}
}

func mintManagedClientCert(t *testing.T, ca managedCA, id identity.Identity) (der []byte, cert *x509.Certificate) {
	t.Helper()
	uri, err := url.Parse("urn:sealrun:machine:" + id.MachineID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: managedRandomSerial(t),
		Subject:      pkix.Name{CommonName: id.MachineID},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, ca.cert, id.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, cert
}

type fakeSnapshotSource struct{ snap *cataloguesync.Snapshot }

func (f *fakeSnapshotSource) Current() *cataloguesync.Snapshot { return f.snap }

type managedJobsServer struct {
	mu   sync.Mutex
	body []byte
}

func (s *managedJobsServer) serve(body []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = append([]byte(nil), body...)
}

func (s *managedJobsServer) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	body := s.body
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// TestManagedPollerBatchAuditCounting proves the full wiring:
// real poller (f) -> adapter (cli) -> store (jobstate) -> runner
// job mode, with exactly one audit entry per delivery attempt
// across a mixed duplicate batch and a redelivered batch.
func TestManagedPollerBatchAuditCounting(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	ca := makeManagedCA(t)
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	_, catPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, jobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Trust + catalogue through the real verification path.
	trustDir := filepath.Join(configDir, paths.TrustDirName)
	if err := os.MkdirAll(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trustName := catalogue.KeyID(managedPub(catPriv)) + ".pub"
	if err := os.WriteFile(filepath.Join(trustDir, trustName),
		[]byte(base64.StdEncoding.EncodeToString(managedPub(catPriv))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commandsRaw := "[" + managedCommandRaw("system.info", `["linux","windows"]`, "read-only", 30) + "]"
	catPayload := managedCataloguePayload(1, commandsRaw)
	catEnvelope := signDSSE(t, catPriv, catalogue.PayloadType, catPayload)
	if err := os.WriteFile(filepath.Join(stateDir, paths.CatalogueFileName), catEnvelope, 0o600); err != nil {
		t.Fatal(err)
	}
	trustStore, err := catalogue.LoadTrustStore(trustDir)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalogue.VerifyAndAccept(catEnvelope, trustStore, stateDir)
	if err != nil {
		t.Fatalf("catalogue verify: %v", err)
	}
	holder := &fakeSnapshotSource{snap: &cataloguesync.Snapshot{
		Catalogue: cat, Version: cat.Version, PayloadSHA256: cat.PayloadSHA256, SignerKeyID: cat.SignerKeyID,
	}}
	// Policy (real file): system.info allowed.
	policyPath := filepath.Join(configDir, paths.PolicyFileName)
	if err := os.WriteFile(policyPath, []byte(managedPolicyYAML("read-only", []string{"system.info"}, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	// Real store + audit + counting registry.
	stderrBuf := &lockedBuffer{}
	store, err := jobstate.Open(jobstate.Config{StateDir: stateDir, MachineID: id.MachineID, Stderr: stderrBuf})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(stateDir, paths.AuditLogFileName)
	alog, err := audit.Open(auditPath, audit.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	fake := &countingCmd{id: "system.info", data: map[string]any{"os": "test"}}
	registry := commands.NewRegistry()
	if err := registry.Register(fake); err != nil {
		t.Fatal(err)
	}
	runnerInst := runner.New(runner.Config{
		CataloguePath: filepath.Join(stateDir, paths.CatalogueFileName),
		TrustDir:      trustDir,
		PolicyPath:    policyPath,
		StateDir:      stateDir,
		Registry:      registry,
		AgentVersion:  "0.1.0-test",
	})
	adapter := newManagedStore(store, runnerInst, alog, policyPath, stderrBuf)
	adapter.Start(context.Background())
	t.Cleanup(func() {
		adapter.Close()
		_ = alog.Close()
	})
	// mTLS server serving the job batch.
	jobsSrv := &managedJobsServer{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(jobsSrv.handler))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{mintManagedServerCert(t, ca)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}
	server.StartTLS()
	defer server.Close()
	// Client material + poller.
	der, leaf := mintManagedClientCert(t, ca, id)
	material := transport.Material{
		Identity: id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  id.PrivateKey,
			Leaf:        leaf,
		},
		Leaf:                leaf,
		Bundle:              []*x509.Certificate{ca.cert},
		JobSigningPublicKey: managedPub(jobPriv),
		JobSigningKeyID:     catalogue.KeyID(managedPub(jobPriv)),
	}
	cfg := config.Config{
		Version: 1,
		Server:  config.Server{URL: server.URL, CAFingerprint: ca.fingerprint},
		Polling: config.Polling{
			HeartbeatIntervalSeconds:     60,
			JobPollIntervalSeconds:       30,
			CatalogueSyncIntervalSeconds: 300,
			RequestTimeoutSeconds:        10,
			BackoffInitialSeconds:        5,
			BackoffMaxSeconds:            300,
		},
		Paths: config.Paths{StateDir: stateDir},
	}
	client, err := transport.NewClient(cfg, material)
	if err != nil {
		t.Fatal(err)
	}
	poller, err := jobs.NewPoller(jobs.Deps{
		Client:              client,
		Store:               adapter,
		Audit:               alog,
		MachineID:           id.MachineID,
		JobSigningPublicKey: managedPub(jobPriv),
		JobSigningKeyID:     catalogue.KeyID(managedPub(jobPriv)),
		Holder:              holder,
		Registry:            registry,
		PolicyPath:          policyPath,
		Config:              cfg,
		Stderr:              stderrBuf,
		GOOS:                runtime.GOOS,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Signed job envelopes: job1, duplicate of job1, job2.
	makeEnvelope := func(n int) []byte {
		now := time.Now().UTC().Truncate(time.Second)
		payload := map[string]any{
			"protocol_version":  "1",
			"job_id":            managedJobID(n),
			"machine_id":        id.MachineID,
			"command_id":        "system.info",
			"parameters":        map[string]any{},
			"issued_at":         now.Add(-time.Minute).Format(time.RFC3339),
			"expires_at":        now.Add(9 * time.Minute).Format(time.RFC3339),
			"nonce":             managedNonce(n),
			"catalogue_version": 1,
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		return signDSSE(t, jobPriv, jobs.PayloadType, raw)
	}
	env1 := makeEnvelope(1)
	env2 := makeEnvelope(2)
	batch := func(envs ...[]byte) []byte {
		var b strings.Builder
		b.WriteString(`{"protocol_version":"1","server_time":`)
		b.WriteString(fmt.Sprintf("%q", time.Now().UTC().Format(time.RFC3339)))
		b.WriteString(`,"jobs":[`)
		for i, e := range envs {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(e)
		}
		b.WriteString(`]}`)
		return []byte(b.String())
	}
	jobsSrv.serve(batch(env1, env1, env2))

	countFor := func(jobID, event, reason string) int {
		n := 0
		for _, ev := range auditForJob(readManagedAudit(t, auditPath), jobID) {
			if event != "" && ev.Event != event {
				continue
			}
			if reason != "" && ev.ReasonCode != reason {
				continue
			}
			n++
		}
		return n
	}
	waitCompleted := func(id string) {
		waitForCond(t, "record "+id+" completed+audited", func() bool {
			rec, ok := store.Get(id)
			return ok && rec.State == jobstate.StateCompleted && rec.AuditRecorded
		})
	}

	_ = poller.PollOnce(context.Background())
	waitCompleted(managedJobID(1))
	waitCompleted(managedJobID(2))
	waitForCond(t, "batch1 audit counts", func() bool {
		return countFor(managedJobID(1), audit.EventExecution, "") == 1 &&
			countFor(managedJobID(1), audit.EventRejection, "job_replay") == 1 &&
			countFor(managedJobID(2), audit.EventExecution, "") == 1
	})
	if fake.calls.Load() != 2 {
		t.Fatalf("executions = %d, want 2 (one per distinct job)", fake.calls.Load())
	}

	// Redelivered batch: both jobs are now terminal duplicates.
	// Poller audits job_replay for the store duplicate and for
	// the in-batch second occurrence of job1; nothing re-executes.
	_ = poller.PollOnce(context.Background())
	waitForCond(t, "batch2 audit counts", func() bool {
		return countFor(managedJobID(1), audit.EventRejection, "job_replay") == 3 &&
			countFor(managedJobID(2), audit.EventRejection, "job_replay") == 1
	})
	if fake.calls.Load() != 2 {
		t.Errorf("executions after redelivery = %d, want still 2", fake.calls.Load())
	}
	if n := countFor(managedJobID(1), audit.EventExecution, ""); n != 1 {
		t.Errorf("job1 execution entries = %d, want exactly 1", n)
	}
	if n := countFor(managedJobID(2), audit.EventExecution, ""); n != 1 {
		t.Errorf("job2 execution entries = %d, want exactly 1", n)
	}
}
