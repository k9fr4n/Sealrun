// Test-only mTLS fixture and signing helpers for catalogue sync
// tests, mirroring the transport package's fixture discipline:
// certificates are generated per run in memory, keys are labelled
// TEST ONLY deterministic seeds (never committed private key
// material beyond the public seed labels used across this
// repository), and the server is an httptest TLS server requiring
// a client certificate chained to the test CA. Signing exists only
// in tests; production code verifies only.
package cataloguesync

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
	"encoding/pem"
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
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// ---------- keys (TEST ONLY) ----------

func testKeyFromLabel(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func catalogueTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-catalogue-key-v1")
}

func secondCatalogueKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-catalogue-key-v2")
}

func unknownTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-unknown-key-v1")
}

// jobSigningTestKey is the bounded job-signing root's test stand-in.
// It is never placed in the catalogue trust directory by these
// tests except where a subtest proves separation.
func jobSigningTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-job-key-v1")
}

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

func keyIDOf(priv ed25519.PrivateKey) string {
	return catalogue.KeyID(pubOf(priv))
}

// pae builds the DSSE Pre-Auth-Encoding independently in the test.
func pae(payloadType string, payload []byte) []byte {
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

// signEnvelope signs payloadBytes with priv over the catalogue PAE.
func signEnvelope(t *testing.T, priv ed25519.PrivateKey, payloadBytes []byte) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, pae(catalogue.PayloadType, payloadBytes))
	env := map[string]any{
		"payloadType": catalogue.PayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payloadBytes),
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

const testIssuedAt = "2026-01-01T00:00:00Z"

func payloadBytes(version int, commandsRaw string) []byte {
	return []byte(fmt.Sprintf(
		`{"format_version":1,"version":%d,"issued_at":%q,"commands":%s}`,
		version, testIssuedAt, commandsRaw))
}

const systemInfoCommandRaw = `{"id":"system.info","platforms":["linux","windows"],"risk":"read-only","max_timeout_seconds":30,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}`

func systemInfoCommands() string { return "[" + systemInfoCommandRaw + "]" }

func payloadSHA256Hex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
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
	pemBytes    []byte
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
		Subject:               pkix.Name{CommonName: "cataloguesync test CA"},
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
	return testCA{
		cert: cert, key: key, der: der,
		pemBytes:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		fingerprint: hex.EncodeToString(sum[:]),
	}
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

type switchAuditWriter struct {
	mu      sync.Mutex
	inner   AuditWriter
	failNow bool
}

func (w *switchAuditWriter) Write(ev audit.Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.failNow {
		return fmt.Errorf("test: audit unavailable")
	}
	return w.inner.Write(ev)
}

func (w *switchAuditWriter) setFail(fail bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.failNow = fail
}

type fixture struct {
	server *httptest.Server
	ca     testCA

	mu            sync.Mutex
	status        int
	body          []byte
	contentType   string
	extraHeaders  map[string]string
	truncate      bool
	raw304Body    bool
	raw304Chunked bool
	blockCh       chan struct{}
	requestedCh   chan struct{}
	requests      int
	catalogueReqs int
	headers       []http.Header
	times         []time.Time
	heartbeats    [][]byte
	concurrent    int
	maxConcurrent int
	hintVersion   *uint64
}

func newFixture(t *testing.T, ca testCA) *fixture {
	t.Helper()
	fx := &fixture{ca: ca, status: http.StatusOK, contentType: "application/json", requestedCh: make(chan struct{}, 64)}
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

func (fx *fixture) serveEnvelope(env []byte) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.status = http.StatusOK
	fx.body = append([]byte(nil), env...)
	fx.contentType = "application/json"
	fx.truncate = false
	fx.extraHeaders = nil
}

func (fx *fixture) serveStatus(status int, body []byte) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.status = status
	fx.body = append([]byte(nil), body...)
	fx.contentType = "application/json"
	fx.truncate = false
}

func (fx *fixture) setContentType(ct string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.contentType = ct
}

func (fx *fixture) setHeader(name, value string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	if fx.extraHeaders == nil {
		fx.extraHeaders = map[string]string{}
	}
	fx.extraHeaders[name] = value
}

// setRaw304Body makes the next 304 responses carry their body via
// a hijacked raw response (Go's httptest server suppresses bodies
// on 304 by itself, which would hide the protocol violation under
// test).
func (fx *fixture) setRaw304Body(v bool) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.raw304Body = v
}

// setRaw304Chunked makes 304 responses carry a chunked body with
// no Content-Length (the form Go's client cannot surface at all).
func (fx *fixture) setRaw304Chunked(v bool) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.raw304Chunked = v
}

func (fx *fixture) setTruncate(v bool) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.truncate = v
}

func (fx *fixture) setBlock(ch chan struct{}) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.blockCh = ch
}

func (fx *fixture) setHint(v uint64) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.hintVersion = &v
}

func (fx *fixture) counts() (total, catalogue int) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.requests, fx.catalogueReqs
}

func (fx *fixture) catalogueTimes() []time.Time {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return append([]time.Time(nil), fx.times...)
}

func (fx *fixture) lastCatalogueHeader(name string) string {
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

func (fx *fixture) heartbeatBodies() [][]byte {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	out := make([][]byte, len(fx.heartbeats))
	for i, b := range fx.heartbeats {
		out[i] = append([]byte(nil), b...)
	}
	return out
}

func (fx *fixture) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	fx.mu.Lock()
	fx.requests++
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

	if r.URL.Path == "/v1/heartbeat" {
		fx.mu.Lock()
		fx.heartbeats = append(fx.heartbeats, append([]byte(nil), body...))
		hint := fx.hintVersion
		fx.mu.Unlock()
		resp := fmt.Sprintf(`{"protocol_version":"1","server_time":%q`,
			time.Now().UTC().Truncate(time.Second).Format(time.RFC3339))
		if hint != nil {
			resp += fmt.Sprintf(`,"catalogue_version":%d`, *hint)
		}
		resp += "}"
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(resp))
		return
	}

	fx.mu.Lock()
	fx.catalogueReqs++
	fx.headers = append(fx.headers, r.Header.Clone())
	fx.times = append(fx.times, time.Now())
	status := fx.status
	respBody := fx.body
	ct := fx.contentType
	extra := fx.extraHeaders
	truncate := fx.truncate
	raw304 := fx.raw304Body && status == http.StatusNotModified
	raw304Chunked := fx.raw304Chunked && status == http.StatusNotModified
	blockCh := fx.blockCh
	fx.mu.Unlock()

	select {
	case fx.requestedCh <- struct{}{}:
	default:
	}
	if blockCh != nil {
		<-blockCh
	}

	if truncate {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(bufrw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n")
		_, _ = bufrw.Write(respBody[:min(10, len(respBody))])
		_ = bufrw.Flush()
		_ = conn.Close()
		return
	}
	if raw304Chunked {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(bufrw, "HTTP/1.1 304 Not Modified\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(respBody), respBody)
		_ = bufrw.Flush()
		_ = conn.Close()
		return
	}
	if raw304 {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		conn, bufrw, err := hj.Hijack()
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(bufrw, "HTTP/1.1 304 Not Modified\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(respBody))
		_, _ = bufrw.Write(respBody)
		_ = bufrw.Flush()
		_ = conn.Close()
		return
	}
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(status)
	_, _ = w.Write(respBody)
}

// ---------- environment ----------

type env struct {
	configDir   string
	stateDir    string
	trustDir    string
	ca          testCA
	fx          *fixture
	client      *transport.Client
	syncer      *Syncer
	auditLog    *audit.Log
	auditSwitch *switchAuditWriter
	stderr      *syncBuffer
	catKey      ed25519.PrivateKey
	secondKey   ed25519.PrivateKey
	cfg         config.Config
}

func (e *env) cataloguePath() string { return filepath.Join(e.stateDir, paths.CatalogueFileName) }
func (e *env) statePath() string     { return filepath.Join(e.stateDir, paths.CatalogueStateFileName) }
func (e *env) auditPath() string     { return filepath.Join(e.stateDir, paths.AuditLogFileName) }

func writeTrustKey(t *testing.T, trustDir string, pub ed25519.PublicKey) {
	t.Helper()
	name := catalogue.KeyID(pub) + ".pub"
	content := base64.StdEncoding.EncodeToString(pub) + "\n"
	if err := os.WriteFile(filepath.Join(trustDir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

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
	material := transport.Material{
		Identity: id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  id.PrivateKey,
			Leaf:        cert,
		},
		Leaf:   cert,
		Bundle: []*x509.Certificate{ca.cert},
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
	auditLog, err := audit.Open(filepath.Join(stateDir, paths.AuditLogFileName), audit.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })
	sw := &switchAuditWriter{inner: auditLog}
	stderr := &syncBuffer{}
	e := &env{
		configDir: configDir, stateDir: stateDir, trustDir: trustDir,
		ca: ca, fx: fx, client: client, auditLog: auditLog,
		auditSwitch: sw, stderr: stderr,
		catKey: catalogueTestKey(), secondKey: secondCatalogueKey(), cfg: cfg,
	}
	writeTrustKey(t, trustDir, pubOf(e.catKey))
	syncer, err := New(transport.ServeDeps{
		Client: client, Audit: sw, Config: cfg,
		StateDir: stateDir, ConfigDir: configDir, Stderr: stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.syncer = syncer
	return e
}

// newSyncerOn rebuilds a Syncer over the same directories/client
// (fresh holder and status), as a process restart would.
func (e *env) newSyncerOn(t *testing.T) *Syncer {
	t.Helper()
	s, err := New(transport.ServeDeps{
		Client: e.client, Audit: e.auditSwitch, Config: e.cfg,
		StateDir: e.stateDir, ConfigDir: e.configDir, Stderr: e.stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (e *env) envelopeV(t *testing.T, version int) []byte {
	t.Helper()
	return signEnvelope(t, e.catKey, payloadBytes(version, systemInfoCommands()))
}

func (e *env) acceptV2(t *testing.T) []byte {
	t.Helper()
	envV2 := e.envelopeV(t, 2)
	e.fx.serveEnvelope(envV2)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindAccepted {
		t.Fatalf("setup accept v2: kind = %v code = %q, want accepted", out.kind, out.reasonCode)
	}
	return envV2
}

func readFileOpt(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return data
}

func readAuditEvents(t *testing.T, path string) []audit.Event {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var events []audit.Event
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			t.Fatalf("audit line does not parse: %v\nline: %q", err, line)
		}
		if ev.Event == audit.EventAuditCheckpoint {
			// Phase-3 chain checkpoint (genesis et al.):
			// these tests count outcome entries.
			continue
		}
		events = append(events, ev)
	}
	return events
}

func assertAuditShape(t *testing.T, ev audit.Event, wantCode string, wantVersion uint64, wantSigner string) {
	t.Helper()
	if ev.SchemaVersion != 2 || ev.Event != audit.EventRejection || ev.Status != "rejected" {
		t.Errorf("event shape = %+v, want schema2 rejection/rejected", ev)
	}
	if ev.JobID != "" || ev.CommandID != "" || ev.ParametersSHA256 != "" || len(ev.ParameterNames) != 0 {
		t.Errorf("empty shape fields = job %q cmd %q params %q names %v, want empty", ev.JobID, ev.CommandID, ev.ParametersSHA256, ev.ParameterNames)
	}
	if ev.ReasonCode != wantCode {
		t.Errorf("reason_code = %q, want %q", ev.ReasonCode, wantCode)
	}
	if ev.CatalogueVersion != wantVersion || ev.SignerKeyID != wantSigner {
		t.Errorf("catalogue_version/signer = %d/%q, want %d/%q", ev.CatalogueVersion, ev.SignerKeyID, wantVersion, wantSigner)
	}
	if ev.ExitCode != 3 {
		t.Errorf("exit_code = %d, want 3", ev.ExitCode)
	}
	if ev.DurationMs < 0 || ev.AgentVersion == "" || ev.TS == "" {
		t.Errorf("duration/agent/ts = %d/%q/%q, want measured/non-empty", ev.DurationMs, ev.AgentVersion, ev.TS)
	}
}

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

func assertNoTempFiles(t *testing.T, stateDir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(stateDir, "catalogue.json.tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Errorf("temporary files left behind: %v", matches)
	}
}
