// Test-only mTLS fixture, TEST ONLY signing keys and fakes for
// the jobs package tests, mirroring the transport and catalogue
// sync fixture discipline: certificates are generated per run in
// memory, Ed25519 keys come from public deterministic seed labels
// (never committed private key material beyond those labels),
// and the server is an httptest TLS server requiring a client
// certificate chained to the test CA. Signing exists only in
// tests; production code verifies only. Catalogue snapshots are
// built through the real catalogue verification path
// (VerifyAndAccept against the local trust directory) from
// test-signed catalogues.
package jobs

import (
	"bytes"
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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/processterminate"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systeminfo"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatesinstall"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// ---------- keys (TEST ONLY) ----------

func testKeyFromLabel(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func jobSigningTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-job-key-v1")
}

func catalogueTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-catalogue-key-v1")
}

func unknownTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-unknown-key-v1")
}

func operatorTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-operator-key-v1")
}

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

func keyIDOf(priv ed25519.PrivateKey) string {
	return catalogue.KeyID(pubOf(priv))
}

// paeForTest builds the DSSE PAE independently of the
// implementation under test.
func paeForTest(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1 ")
	buf.WriteString(strconv.Itoa(len(payloadType)))
	buf.WriteString(" ")
	buf.WriteString(payloadType)
	buf.WriteString(" ")
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteString(" ")
	buf.Write(payload)
	return buf.Bytes()
}

func signEnvelopeRaw(priv ed25519.PrivateKey, payloadType string, payload []byte) []byte {
	sig := ed25519.Sign(priv, paeForTest(payloadType, payload))
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{
			{"keyid": keyIDOf(priv), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		panic(err)
	}
	return raw
}

func signCatalogueEnvelope(t *testing.T, priv ed25519.PrivateKey, payload []byte) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, paeForTest(catalogue.PayloadType, payload))
	env := map[string]any{
		"payloadType": catalogue.PayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{
			{"keyid": keyIDOf(priv), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// ---------- certificates ----------

func randomSerial(t *testing.T) *big.Int {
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

type testCA struct {
	cert        *x509.Certificate
	key         ed25519.PrivateKey
	der         []byte
	fingerprint string
}

func makeTestCA(t *testing.T) testCA {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(t),
		Subject:               pkix.Name{CommonName: "jobs test CA"},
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
	return testCA{cert: cert, key: key, der: der, fingerprint: hex.EncodeToString(sum[:])}
}

func (ca testCA) pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	return pool
}

func makeServerCert(t *testing.T, ca testCA) tls.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: "test server"},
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

func mintClientCert(t *testing.T, ca testCA, id identity.Identity) (der []byte, cert *x509.Certificate) {
	t.Helper()
	uri, err := url.Parse("urn:sealrun:machine:" + id.MachineID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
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

// ---------- fixture server ----------

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type fixture struct {
	server *httptest.Server
	ca     testCA

	mu            sync.Mutex
	status        int
	body          []byte
	contentType   string
	extraHeaders  map[string]string
	blockCh       chan struct{}
	failJobs      int // next N jobs requests get 500
	requests      int
	times         []time.Time
	headers       []http.Header
	paths         []string
	methods       []string
	queries       []string
	bodyLens      []int
	concurrent    int
	maxConcurrent int
	catBody       []byte
	catStatus     int
	catRequests   int
}

func newFixture(t *testing.T, ca testCA) *fixture {
	t.Helper()
	fx := &fixture{ca: ca, status: http.StatusOK, contentType: "application/json", catStatus: http.StatusOK}
	fx.server = httptest.NewUnstartedServer(http.HandlerFunc(fx.handle))
	fx.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	fx.server.TLS = &tls.Config{
		Certificates: []tls.Certificate{makeServerCert(t, ca)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.pool(),
		MinVersion:   tls.VersionTLS12,
	}
	fx.server.StartTLS()
	t.Cleanup(fx.server.Close)
	return fx
}

func (fx *fixture) url() string { return fx.server.URL }

func (fx *fixture) serveJobsBody(body []byte) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.status = http.StatusOK
	fx.body = append([]byte(nil), body...)
	fx.contentType = "application/json"
	fx.extraHeaders = nil
	fx.failJobs = 0
}

func (fx *fixture) serveJobsStatus(status int, body []byte) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.status = status
	fx.body = append([]byte(nil), body...)
	fx.contentType = "application/json"
}

func (fx *fixture) setJobsContentType(ct string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.contentType = ct
}

func (fx *fixture) setJobsHeader(name, value string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	if fx.extraHeaders == nil {
		fx.extraHeaders = map[string]string{}
	}
	fx.extraHeaders[name] = value
}

func (fx *fixture) setFailJobs(n int) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.failJobs = n
}

func (fx *fixture) setBlock(ch chan struct{}) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.blockCh = ch
}

func (fx *fixture) serveCatalogue(body []byte) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.catStatus = http.StatusOK
	fx.catBody = append([]byte(nil), body...)
}

func (fx *fixture) jobsCount() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.requests
}

func (fx *fixture) jobsTimes() []time.Time {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return append([]time.Time(nil), fx.times...)
}

func (fx *fixture) lastJobsHeader(name string) string {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	if len(fx.headers) == 0 {
		return ""
	}
	return fx.headers[len(fx.headers)-1].Get(name)
}

func (fx *fixture) maxConcurrentSeen() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.maxConcurrent
}

func (fx *fixture) handle(w http.ResponseWriter, r *http.Request) {
	reqBody, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	fx.mu.Lock()
	fx.concurrent++
	if fx.concurrent > fx.maxConcurrent {
		fx.maxConcurrent = fx.concurrent
	}
	fx.mu.Unlock()
	defer func() {
		fx.mu.Lock()
		fx.concurrent--
		fx.mu.Unlock()
	}()

	if r.URL.Path == "/v1/catalogue" {
		fx.mu.Lock()
		fx.catRequests++
		status := fx.catStatus
		body := fx.catBody
		fx.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(body)
		return
	}

	fx.mu.Lock()
	fx.requests++
	fx.times = append(fx.times, time.Now())
	fx.headers = append(fx.headers, r.Header.Clone())
	fx.paths = append(fx.paths, r.URL.Path)
	fx.methods = append(fx.methods, r.Method)
	fx.queries = append(fx.queries, r.URL.RawQuery)
	fx.bodyLens = append(fx.bodyLens, len(reqBody))
	status := fx.status
	body := fx.body
	ct := fx.contentType
	extra := fx.extraHeaders
	blockCh := fx.blockCh
	fail := fx.failJobs > 0
	if fail {
		fx.failJobs--
	}
	fx.mu.Unlock()

	if blockCh != nil {
		<-blockCh
	}
	if fail {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"protocol_version":"1"}`))
		return
	}
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// ---------- fakes ----------

type fakeStore struct {
	mu       sync.Mutex
	calls    []VerifiedJob
	admitted []VerifiedJob
	script   func(job VerifiedJob) (Admission, error)
}

func (s *fakeStore) Admit(_ context.Context, job VerifiedJob) (Admission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Copy parameters so later mutation cannot rewrite history.
	job.Parameters = append(json.RawMessage(nil), job.Parameters...)
	s.calls = append(s.calls, job)
	admission := Admitted
	var err error
	if s.script != nil {
		admission, err = s.script(job)
	}
	if err == nil && admission == Admitted {
		s.admitted = append(s.admitted, job)
	}
	return admission, err
}

func (s *fakeStore) admittedJobs() []VerifiedJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]VerifiedJob(nil), s.admitted...)
}

func (s *fakeStore) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

type fakeAudit struct {
	mu         sync.Mutex
	events     []audit.Event
	calls      int
	failNow    bool
	failAtCall int // 1-based write call that fails; 0 = never
}

func (a *fakeAudit) Write(ev audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.failNow || (a.failAtCall > 0 && a.calls == a.failAtCall) {
		return fmt.Errorf("test: audit unavailable")
	}
	ev.ParameterNames = append([]string{}, ev.ParameterNames...)
	a.events = append(a.events, ev)
	return nil
}

func (a *fakeAudit) snapshot() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]audit.Event(nil), a.events...)
}

type fakeSource struct {
	mu   sync.RWMutex
	snap *cataloguesync.Snapshot
}

func (s *fakeSource) Current() *cataloguesync.Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.snap
}

func (s *fakeSource) publish(snap *cataloguesync.Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap = snap
}

type fakeTrigger struct {
	mu        sync.Mutex
	calls     int
	onTrigger func()
}

func (t *fakeTrigger) RequestSync() {
	t.mu.Lock()
	t.calls++
	fn := t.onTrigger
	t.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (t *fakeTrigger) callCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.calls
}

type fakeCommand struct{ id string }

func (c fakeCommand) ID() string { return c.id }

func (c fakeCommand) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	return map[string]any{}, nil
}

// ---------- environment ----------

type env struct {
	configDir  string
	stateDir   string
	trustDir   string
	ca         testCA
	fx         *fixture
	client     *transport.Client
	cfg        config.Config
	id         identity.Identity
	catKey     ed25519.PrivateKey
	store      *fakeStore
	faudit     *fakeAudit
	stderr     *syncBuffer
	source     *fakeSource
	trigger    *fakeTrigger
	registry   *commands.Registry
	contracts  *catalogue.Contracts
	policyPath string
	goos       string

	nowMu sync.Mutex
	now   time.Time
	// Poller overrides for the protocol-vector test.
	pollerMachineID string
	pollerJobPub    ed25519.PublicKey
	pollerJobKeyID  string
	// auditOverride, when set, replaces faudit in buildPoller.
	auditOverride AuditWriter
	// storeOverride, when set, replaces store (nil-store test uses
	// direct NewPoller calls instead).
	storeOverride Store
	// Operator-authorisation wiring (phase-3 tests); nil means
	// the phase-2 shape (no anchors, no replay store, no next
	// stage).
	operatorAnchors      *operatorauth.AnchorStore
	operatorAnchorLoader func() *operatorauth.AnchorStore
	operatorReplay       *operatorauth.ReplayStore
	sensitiveNext        operatorauth.NextStage
	// Issue #44 grace providers; nil keeps merged behaviour.
	jobSigningProvider    func() []JobSigningKey
	catalogueAnchorWindow func(keyID string) (AnchorWindow, bool)
	// Issue #45 revocation hooks; nil keeps merged behaviour.
	revocationRevoked func(role, keyID string) bool
	sensitiveFresh    func() bool
	readOnlyFresh     func() bool
	// Phase-4B long-operation wiring; nil keeps merged behaviour.
	operations           *operations.Manager
	operateNext          operations.OperateNext
	operationRedelivered func(ctx context.Context, jobID string) error
	// Issue #71 identity hook; nil keeps the fail-closed nil
	// behaviour unless a test wires a checker.
	processIdentityCheck  func(params helperipc.TerminateParams) processterminate.Classification
	updatesAdmissionCheck func(ctx context.Context, in updatesinstall.AdmissionInput) updatesinstall.AdmissionResult
}

const testNowText = "2026-12-29T10:05:00Z"

func newEnv(t *testing.T) *env {
	t.Helper()
	configDir := t.TempDir()
	stateDir := t.TempDir()
	trustDir := filepath.Join(configDir, paths.TrustDirName)
	if err := os.MkdirAll(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca := makeTestCA(t)
	fx := newFixture(t, ca)
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	der, cert := mintClientCert(t, ca, id)
	jobKey := jobSigningTestKey()
	material := transport.Material{
		Identity: id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  id.PrivateKey,
			Leaf:        cert,
		},
		Leaf:                cert,
		Bundle:              []*x509.Certificate{ca.cert},
		JobSigningPublicKey: pubOf(jobKey),
		JobSigningKeyID:     keyIDOf(jobKey),
	}
	cfg := config.Config{
		Version: 1,
		Server:  config.Server{URL: fx.url(), CAFingerprint: ca.fingerprint},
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
	e := &env{
		configDir: configDir, stateDir: stateDir, trustDir: trustDir,
		ca: ca, fx: fx, client: client, cfg: cfg, id: id,
		catKey:  catalogueTestKey(),
		store:   &fakeStore{},
		faudit:  &fakeAudit{},
		stderr:  &syncBuffer{},
		source:  &fakeSource{},
		trigger: &fakeTrigger{},
		registry: func() *commands.Registry {
			r := commands.NewRegistry()
			if err := r.Register(systeminfo.New()); err != nil {
				t.Fatal(err)
			}
			for _, cid := range []string{"test.info", "test.echo", "test.sensitive", "test.windows"} {
				if err := r.Register(fakeCommand{id: cid}); err != nil {
					t.Fatal(err)
				}
			}
			return r
		}(),
		policyPath: filepath.Join(configDir, paths.PolicyFileName),
		goos:       "linux",
	}
	now, err := time.Parse(time.RFC3339, testNowText)
	if err != nil {
		t.Fatal(err)
	}
	e.now = now
	// Trust the test catalogue key through the real trust-dir path.
	writeTrustKey(t, trustDir, pubOf(e.catKey))
	e.writePolicy(t, "read-only", []string{"system.info", "test.info", "test.echo", "test.pending", "test.sensitive", "test.windows"}, "")
	return e
}

func writeTrustKey(t *testing.T, trustDir string, pub ed25519.PublicKey) {
	t.Helper()
	name := catalogue.KeyID(pub) + ".pub"
	content := base64.StdEncoding.EncodeToString(pub) + "\n"
	if err := os.WriteFile(filepath.Join(trustDir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *env) nowFn() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *env) setNow(t time.Time) {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	e.now = t
}

func (e *env) writePolicy(t *testing.T, mode string, allowed []string, limitsYAML string) {
	t.Helper()
	if limitsYAML == "" {
		limitsYAML = "  max_parallel_jobs: 1\n  default_timeout_seconds: 10\n  max_timeout_seconds: 20\n  max_output_bytes: 1048576\n"
	}
	var b strings.Builder
	b.WriteString("version: 1\nmode: " + mode + "\nallowed_commands:\n")
	for _, id := range allowed {
		b.WriteString("  - " + id + "\n")
	}
	b.WriteString("limits:\n" + limitsYAML)
	if err := os.WriteFile(e.policyPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *env) buildPoller(t *testing.T) *Poller {
	t.Helper()
	return e.buildPollerClient(t, e.client)
}

func (e *env) buildPollerClient(t *testing.T, client *transport.Client) *Poller {
	t.Helper()
	auditW := AuditWriter(e.faudit)
	if e.auditOverride != nil {
		auditW = e.auditOverride
	}
	store := Store(e.store)
	if e.storeOverride != nil {
		store = e.storeOverride
	}
	machineID := e.id.MachineID
	if e.pollerMachineID != "" {
		machineID = e.pollerMachineID
	}
	jobPub := pubOf(jobSigningTestKey())
	jobKeyID := keyIDOf(jobSigningTestKey())
	if e.pollerJobKeyID != "" {
		jobKeyID = e.pollerJobKeyID
		jobPub = e.pollerJobPub
	}
	p, err := NewPoller(Deps{
		Client:                client,
		Store:                 store,
		Audit:                 auditW,
		MachineID:             machineID,
		JobSigningPublicKey:   jobPub,
		JobSigningKeyID:       jobKeyID,
		JobSigningProvider:    e.jobSigningProvider,
		CatalogueAnchorWindow: e.catalogueAnchorWindow,
		Holder:                e.source,
		SyncTrigger:           e.trigger,
		Registry:              e.registry,
		Contracts:             e.contracts,
		PolicyPath:            e.policyPath,
		Config:                e.cfg,
		Stderr:                e.stderr,
		Now:                   e.nowFn,
		GOOS:                  e.goos,
		OperatorAnchors:       e.operatorAnchors,
		OperatorAnchorLoader:  e.operatorAnchorLoader,
		OperatorReplay:        e.operatorReplay,
		SensitiveNext:         e.sensitiveNext,
		OperateNext:           e.operateNext,
		RevocationRevoked:     e.revocationRevoked,
		SensitiveFresh:        e.sensitiveFresh,
		ReadOnlyFresh:         e.readOnlyFresh,
		Operations:            e.operations,
		OperationRedelivered:  e.operationRedelivered,
		ProcessIdentityCheck:  e.processIdentityCheck,
		UpdatesAdmissionCheck: e.updatesAdmissionCheck,
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// ---------- catalogue publication through the real path ----------

const (
	schemaEmpty   = `{"type":"object","properties":{},"required":[],"additional_properties":false}`
	schemaSysInfo = `{"type":"object","properties":{"mode":{"type":"string"},"count":{"type":"integer"}},"required":[],"additional_properties":false}`
	schemaEcho    = `{"type":"object","properties":{"text":{"type":"string"}},"required":["text"],"additional_properties":false}`
)

func commandRaw(id string, platforms string, risk string, maxTimeout int, schema string) string {
	return fmt.Sprintf(`{"id":%q,"platforms":%s,"risk":%q,"max_timeout_seconds":%d,"parameters":%s}`,
		id, platforms, risk, maxTimeout, schema)
}

func standardCommands() string {
	return "[" + strings.Join([]string{
		commandRaw("system.info", `["linux","windows"]`, "read-only", 30, schemaEmpty),
		commandRaw("test.info", `["linux","windows"]`, "read-only", 30, schemaSysInfo),
		commandRaw("test.echo", `["linux","windows"]`, "read-only", 30, schemaEcho),
		commandRaw("test.pending", `["linux","windows"]`, "read-only", 30, schemaEmpty),
		commandRaw("test.sensitive", `["linux","windows"]`, "sensitive", 30, schemaEmpty),
		commandRaw("test.windows", `["windows"]`, "read-only", 30, schemaEmpty),
	}, ",") + "]"
}

func (e *env) cataloguePayload(version int, commandsRaw string) []byte {
	return []byte(fmt.Sprintf(
		`{"format_version":1,"version":%d,"issued_at":%q,"commands":%s}`,
		version, "2026-01-01T00:00:00Z", commandsRaw))
}

// publishCatalogue verifies and accepts a test-signed catalogue
// through the real v0.1 path (trust dir + anti-rollback state)
// and publishes the resulting snapshot into the fake source.
func (e *env) publishCatalogue(t *testing.T, version int, commandsRaw string) *catalogue.Catalogue {
	t.Helper()
	return e.publishPayload(t, e.cataloguePayload(version, commandsRaw))
}

func (e *env) publishPayload(t *testing.T, payload []byte) *catalogue.Catalogue {
	t.Helper()
	envBytes := signCatalogueEnvelope(t, e.catKey, payload)
	trustStore, err := catalogue.LoadTrustStore(e.trustDir)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalogue.VerifyAndAccept(envBytes, trustStore, e.stateDir)
	if err != nil {
		t.Fatalf("publish catalogue: %v", err)
	}
	e.source.publish(&cataloguesync.Snapshot{
		Catalogue:     cat,
		Version:       cat.Version,
		PayloadSHA256: cat.PayloadSHA256,
		SignerKeyID:   cat.SignerKeyID,
		AcceptedAt:    e.nowFn(),
	})
	e.fx.serveCatalogue(envBytes)
	return cat
}

func (e *env) publishStandard(t *testing.T, version int) *catalogue.Catalogue {
	t.Helper()
	return e.publishCatalogue(t, version, standardCommands())
}

// ---------- job builders ----------

func jobID(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
}

func nonceFor(n int) string {
	return fmt.Sprintf("%064x", n+1)
}

func (e *env) basePayloadMap() map[string]any {
	now := e.nowFn()
	return map[string]any{
		"protocol_version":  "1",
		"job_id":            jobID(1),
		"machine_id":        e.id.MachineID,
		"command_id":        "test.info",
		"parameters":        map[string]any{},
		"nonce":             nonceFor(1),
		"issued_at":         now.Add(-60 * time.Second).UTC().Format(time.RFC3339),
		"expires_at":        now.Add(540 * time.Second).UTC().Format(time.RFC3339),
		"catalogue_version": 1,
	}
}

func (e *env) payloadBytes(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	m := e.basePayloadMap()
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (e *env) jobEnvelope(t *testing.T, mutate func(map[string]any), priv ed25519.PrivateKey) []byte {
	t.Helper()
	return signEnvelopeRaw(priv, PayloadType, e.payloadBytes(t, mutate))
}

func (e *env) validEnvelope(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.jobEnvelope(t, mutate, jobSigningTestKey())
}

// batchBody frames raw envelopes in a strict poll response.
func (e *env) batchBody(t *testing.T, envs ...[]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString(`{"protocol_version":"1","server_time":`)
	b.WriteString(strconv.Quote(e.nowFn().UTC().Format(time.RFC3339)))
	b.WriteString(`,"jobs":[`)
	for i, envBytes := range envs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(envBytes)
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

func (e *env) serveEnvelopes(t *testing.T, envs ...[]byte) {
	t.Helper()
	e.fx.serveJobsBody(e.batchBody(t, envs...))
}

// ---------- assertions ----------

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func assertRejectionShape(t *testing.T, ev audit.Event, wantCode string) {
	t.Helper()
	if ev.SchemaVersion != 2 || ev.Event != audit.EventRejection || ev.Status != "rejected" {
		t.Errorf("event shape = %+v, want schema2 rejection/rejected", ev)
	}
	if ev.ReasonCode != wantCode {
		t.Errorf("reason_code = %q, want %q", ev.ReasonCode, wantCode)
	}
	if ev.ExitCode != 3 {
		t.Errorf("exit_code = %d, want 3", ev.ExitCode)
	}
	if ev.ParameterNames == nil {
		t.Error("parameter_names is nil, want []-able")
	}
	if ev.DurationMs < 0 || ev.AgentVersion == "" || ev.TS == "" {
		t.Errorf("duration/agent/ts = %d/%q/%q, want measured/non-empty", ev.DurationMs, ev.AgentVersion, ev.TS)
	}
}

// assertUnauthenticated asserts the steps 1–3 audit shape.
func assertUnauthenticated(t *testing.T, ev audit.Event, wantCode string) {
	t.Helper()
	assertRejectionShape(t, ev, wantCode)
	if ev.JobID != "" || ev.CommandID != "" || ev.SignerKeyID != "" || ev.CatalogueVersion != 0 || ev.ParametersSHA256 != "" || len(ev.ParameterNames) != 0 {
		t.Errorf("unauthenticated fields = job %q cmd %q signer %q catv %d sha %q names %v, want all empty/0",
			ev.JobID, ev.CommandID, ev.SignerKeyID, ev.CatalogueVersion, ev.ParametersSHA256, ev.ParameterNames)
	}
}

// assertStep4 asserts the step-4 audit shape: signer pinned, but
// no identifiers (payload not yet trusted for identity fields).
func assertStep4(t *testing.T, ev audit.Event, wantCode string) {
	t.Helper()
	assertRejectionShape(t, ev, wantCode)
	if ev.JobID != "" || ev.CommandID != "" || ev.CatalogueVersion != 0 || ev.ParametersSHA256 != "" || len(ev.ParameterNames) != 0 {
		t.Errorf("step4 fields = job %q cmd %q catv %d sha %q names %v, want empty/0",
			ev.JobID, ev.CommandID, ev.CatalogueVersion, ev.ParametersSHA256, ev.ParameterNames)
	}
	if ev.SignerKeyID != keyIDOf(jobSigningTestKey()) {
		t.Errorf("signer_key_id = %q, want pinned %q", ev.SignerKeyID, keyIDOf(jobSigningTestKey()))
	}
}

// assertAuthenticated asserts the steps 5–12 audit shape.
func assertAuthenticated(t *testing.T, ev audit.Event, wantCode, wantJobID, wantCommand string, wantCatVersion uint64, wantNames []string, wantParamsSHA string) {
	t.Helper()
	assertRejectionShape(t, ev, wantCode)
	if ev.JobID != wantJobID || ev.CommandID != wantCommand {
		t.Errorf("job/command = %q/%q, want %q/%q", ev.JobID, ev.CommandID, wantJobID, wantCommand)
	}
	if ev.CatalogueVersion != wantCatVersion {
		t.Errorf("catalogue_version = %d, want %d", ev.CatalogueVersion, wantCatVersion)
	}
	if ev.SignerKeyID != keyIDOf(jobSigningTestKey()) {
		t.Errorf("signer_key_id = %q, want pinned", ev.SignerKeyID)
	}
	if len(ev.ParameterNames) != len(wantNames) {
		t.Errorf("parameter_names = %v, want %v", ev.ParameterNames, wantNames)
	} else {
		for i := range wantNames {
			if ev.ParameterNames[i] != wantNames[i] {
				t.Errorf("parameter_names = %v, want %v", ev.ParameterNames, wantNames)
				break
			}
		}
	}
	if ev.ParametersSHA256 != wantParamsSHA {
		t.Errorf("parameters_sha256 = %q, want %q", ev.ParametersSHA256, wantParamsSHA)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func assertSingleUnauthenticated(t *testing.T, events []audit.Event, wantCode string) audit.Event {
	t.Helper()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1: %+v", len(events), events)
	}
	assertUnauthenticated(t, events[0], wantCode)
	return events[0]
}

// assertNoSecrets asserts a distinctive parameter value appears
// in no audit event (marshalled) and no stderr line.
func assertNoSecrets(t *testing.T, e *env, secrets ...string) {
	t.Helper()
	events := e.faudit.snapshot()
	raw, _ := json.Marshal(events)
	for _, s := range secrets {
		if strings.Contains(string(raw), s) {
			t.Errorf("audit events contain parameter value %q", s)
		}
		if strings.Contains(e.stderr.String(), s) {
			t.Errorf("stderr contains parameter value %q", s)
		}
	}
}
