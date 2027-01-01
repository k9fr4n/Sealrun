package transport

// Test-only mTLS fixtures, generated per run with crypto/x509 in
// memory (certificates) and t.TempDir() (identity/enrolment files).
// No production key material, no committed private keys, and no
// test hooks in production code: the fixture server is httptest
// with a custom TLS configuration requiring and verifying client
// certificates against a test CA. It ships only in _test.go files
// and is not the reference server of the final sibling issue.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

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

// testCA is a generated Ed25519 CA. Unless stated otherwise it
// plays the enrolment CA: it signs both server leaves (the pinned
// bundle) and client certificates.
type testCA struct {
	cert        *x509.Certificate
	key         ed25519.PrivateKey
	der         []byte
	pemBytes    []byte
	fingerprint string
}

func makeTestCA(t *testing.T, cn string) testCA {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randomSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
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

func signCert(t *testing.T, ca testCA, tmpl *x509.Certificate, pub any) ([]byte, *x509.Certificate) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, cert
}

func certPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

type serverCertOpts struct {
	dnsNames  []string
	ips       []net.IP
	cn        string
	notBefore time.Time
	notAfter  time.Time
	eku       []x509.ExtKeyUsage
	rsaKey    bool // RSA leaf key (TLS 1.2 ECDHE_RSA suites)
}

// makeServerCert mints a server leaf under ca, presented with the
// CA certificate, with the given SANs/validity/EKU.
func makeServerCert(t *testing.T, ca testCA, opts serverCertOpts) tls.Certificate {
	t.Helper()
	now := time.Now()
	notBefore := opts.notBefore
	if notBefore.IsZero() {
		notBefore = now.Add(-time.Hour)
	}
	notAfter := opts.notAfter
	if notAfter.IsZero() {
		notAfter = now.Add(24 * time.Hour)
	}
	cn := opts.cn
	if cn == "" {
		cn = "test server"
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     opts.dnsNames,
		IPAddresses:  opts.ips,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  opts.eku,
	}
	if opts.rsaKey {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := signCert(t, ca, tmpl, key.Public())
		return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := signCert(t, ca, tmpl, key.Public())
	return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}
}

func goodServerCert(t *testing.T, ca testCA) tls.Certificate {
	t.Helper()
	return makeServerCert(t, ca, serverCertOpts{
		dnsNames: []string{"localhost"},
		ips:      []net.IP{net.ParseIP("127.0.0.1")},
		eku:      []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
}

// mintClientCert issues the enrolment-shaped client certificate
// for id under ca: CN machine_id, single SAN URI, clientAuth EKU.
func mintClientCert(t *testing.T, ca testCA, id identity.Identity, notBefore, notAfter time.Time) (string, *x509.Certificate) {
	t.Helper()
	uri, err := url.Parse("urn:sealrun:machine:" + id.MachineID)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: randomSerial(t),
		Subject:      pkix.Name{CommonName: id.MachineID},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{uri},
	}
	der, cert := signCert(t, ca, tmpl, id.PublicKey)
	return certPEM(der), cert
}

// directMaterial builds Material in memory from a generated
// identity and pinned CA (client-certificate tests that do not
// exercise the on-disk loader).
func directMaterial(t *testing.T, stateDir string, ca testCA, notBefore, notAfter time.Time) (identity.Identity, Material) {
	t.Helper()
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	pemText, cert := mintClientCert(t, ca, id, notBefore, notAfter)
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		t.Fatal("client cert PEM did not decode")
	}
	return id, Material{
		Identity: id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{block.Bytes},
			PrivateKey:  id.PrivateKey,
			Leaf:        cert,
		},
		Leaf:   cert,
		Bundle: []*x509.Certificate{ca.cert},
	}
}

// enrolmentJSONFile mirrors the persisted enrolment.json shape.
type enrolmentJSONFile struct {
	ProtocolVersion     string `json:"protocol_version"`
	MachineID           string `json:"machine_id"`
	ServerURL           string `json:"server_url"`
	CAFingerprint       string `json:"ca_fingerprint"`
	JobSigningPublicKey string `json:"job_signing_public_key"`
	JobSigningKeyID     string `json:"job_signing_key_id"`
	MachineFingerprint  string `json:"machine_fingerprint"`
	EnrolledAt          string `json:"enrolled_at"`
	CertificateNotAfter string `json:"certificate_not_after"`
}

// writeEnrolmentFiles writes a complete, valid enrolment directory
// under stateDir for id: client.crt (certPEM), ca-bundle.pem
// (bundlePEM) and enrolment.json bound to serverURL/caFingerprint.
func writeEnrolmentFiles(t *testing.T, stateDir string, id identity.Identity, certPEM string, cert *x509.Certificate, bundlePEM []byte, serverURL, caFingerprint string) {
	t.Helper()
	_, jobKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jobPub := jobKey.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(jobPub)
	md := enrolmentJSONFile{
		ProtocolVersion:     "1",
		MachineID:           id.MachineID,
		ServerURL:           serverURL,
		CAFingerprint:       caFingerprint,
		JobSigningPublicKey: base64.StdEncoding.EncodeToString(jobPub),
		JobSigningKeyID:     hex.EncodeToString(sum[:]),
		MachineFingerprint:  id.Fingerprint,
		EnrolledAt:          time.Now().UTC().Truncate(time.Second).Format(time.RFC3339),
		CertificateNotAfter: cert.NotAfter.UTC().Format(time.RFC3339),
	}
	jsonBytes, err := json.Marshal(md)
	if err != nil {
		t.Fatal(err)
	}
	jsonBytes = append(jsonBytes, '\n')
	dir := paths.EnrolmentDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{
		"enrolment.json": jsonBytes,
		"client.crt":     []byte(certPEM),
		"ca-bundle.pem":  bundlePEM,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// enrolledState creates identity + enrolment files for the given
// server URL under a pinned CA, with a client certificate valid
// in [notBefore, notAfter]. It returns the identity.
func enrolledState(t *testing.T, stateDir string, ca testCA, serverURL string, notBefore, notAfter time.Time) identity.Identity {
	t.Helper()
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, cert := mintClientCert(t, ca, id, notBefore, notAfter)
	writeEnrolmentFiles(t, stateDir, id, certPEM, cert, ca.pemBytes, serverURL, ca.fingerprint)
	return id
}

func testConfig(serverURL string, ca testCA, stateDir string) config.Config {
	return config.Config{
		Version: 1,
		Server: config.Server{
			URL:           serverURL,
			CAFingerprint: ca.fingerprint,
		},
		Polling: config.Polling{
			HeartbeatIntervalSeconds:     60,
			JobPollIntervalSeconds:       30,
			CatalogueSyncIntervalSeconds: 300,
			RequestTimeoutSeconds:        30,
			BackoffInitialSeconds:        5,
			BackoffMaxSeconds:            300,
		},
		Paths: config.Paths{StateDir: stateDir},
	}
}

// fakeProvider is the test StatusProvider.
type fakeProvider struct {
	catalogue uint64
	completed uint64
	rejected  uint64
	failed    uint64
}

func (p fakeProvider) CatalogueVersion() uint64 { return p.catalogue }
func (p fakeProvider) JobCounters() (uint64, uint64, uint64) {
	return p.completed, p.rejected, p.failed
}

// hbFixture is the programmable heartbeat test server.
type hbFixture struct {
	server *httptest.Server
	ca     testCA

	mu         sync.Mutex
	requests   int
	lastBody   []byte
	lastHeader http.Header
	lastPeerCN string

	status         int // 0 means 200
	bodyOverride   []byte
	contentType    string
	extraHeaders   map[string]string
	rawHandler     func(w http.ResponseWriter, r *http.Request)
	responseTimeFn func() time.Time
}

func newHBFixture(t *testing.T, ca testCA, serverCert tls.Certificate) *hbFixture {
	t.Helper()
	return newHBFixtureOpts(t, ca, serverCert, nil)
}

func newHBFixtureOpts(t *testing.T, ca testCA, serverCert tls.Certificate, mutateTLS func(*tls.Config)) *hbFixture {
	t.Helper()
	fx := &hbFixture{ca: ca}
	fx.server = httptest.NewUnstartedServer(http.HandlerFunc(fx.handle))
	fx.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	fx.server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.pool(),
		MinVersion:   tls.VersionTLS12,
	}
	if mutateTLS != nil {
		mutateTLS(fx.server.TLS)
	}
	fx.server.StartTLS()
	t.Cleanup(fx.server.Close)
	return fx
}

func (fx *hbFixture) url() string { return fx.server.URL }

// port returns the fixture's TCP port (for hostnames that need a
// dial override to reach it).
func (fx *hbFixture) port() string {
	u, err := url.Parse(fx.server.URL)
	if err != nil {
		panic(err)
	}
	return u.Port()
}

func (fx *hbFixture) setStatus(status int) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.status = status
}

func (fx *hbFixture) setBody(body []byte) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.bodyOverride = append([]byte(nil), body...)
}

func (fx *hbFixture) setContentType(ct string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.contentType = ct
}

func (fx *hbFixture) setHeader(name, value string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	if fx.extraHeaders == nil {
		fx.extraHeaders = map[string]string{}
	}
	fx.extraHeaders[name] = value
}

func (fx *hbFixture) setResponseTimeFn(fn func() time.Time) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.responseTimeFn = fn
}

func (fx *hbFixture) setRawHandler(fn func(w http.ResponseWriter, r *http.Request)) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	fx.rawHandler = fn
}

func (fx *hbFixture) requestCount() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.requests
}

func (fx *hbFixture) snapshot() (body []byte, header http.Header, peerCN string) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	h := fx.lastHeader
	if h != nil {
		h = h.Clone()
	}
	return append([]byte(nil), fx.lastBody...), h, fx.lastPeerCN
}

func (fx *hbFixture) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	fx.mu.Lock()
	fx.requests++
	fx.lastBody = append([]byte(nil), body...)
	fx.lastHeader = r.Header.Clone()
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		fx.lastPeerCN = r.TLS.PeerCertificates[0].Subject.CommonName
	}
	rawHandler := fx.rawHandler
	status := fx.status
	bodyOverride := fx.bodyOverride
	contentType := fx.contentType
	extra := fx.extraHeaders
	timeFn := fx.responseTimeFn
	fx.mu.Unlock()

	if rawHandler != nil {
		rawHandler(w, r)
		return
	}
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if bodyOverride != nil {
		_, _ = w.Write(bodyOverride)
		return
	}
	nowFn := time.Now
	if timeFn != nil {
		nowFn = timeFn
	}
	_, _ = w.Write(validHeartbeatResponse(nowFn()))
}

// validHeartbeatResponse builds a minimal valid heartbeat response
// (required fields only) with the given server time.
func validHeartbeatResponse(serverTime time.Time) []byte {
	return []byte(fmt.Sprintf(
		`{"protocol_version":"1","server_time":%q}`,
		serverTime.UTC().Truncate(time.Second).Format(time.RFC3339)))
}

// dialTo overrides the client's dialer to always reach addr
// (for configured hostnames that do not resolve to the fixture).
func dialTo(c *Client, addr string) {
	d := net.Dialer{Timeout: 10 * time.Second}
	c.transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", addr)
	}
}

// fixtureAddr returns "127.0.0.1:<port>" for a fixture server.
func fixtureAddr(fx *hbFixture) string {
	return "127.0.0.1:" + fx.port()
}

// deadPort reserves and releases a port so dialling it is refused.
func deadPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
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

// readAuditEvents parses the audit file at path into events. A
// missing or empty file yields no events.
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
	for _, line := range splitLines(string(raw)) {
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line does not parse: %v\nline: %q", err, line)
		}
		if ev.Event == audit.EventAuditCheckpoint {
			continue // phase-3 genesis/checkpoints: outcome counting skips them
		}
		events = append(events, ev)
	}
	return events
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// assertTransportAuditShape checks the pinned empty-field shape of
// a transport rejection entry (issue #24) field by field, including
// the exact 18-field count.
func assertTransportAuditShape(t *testing.T, ev audit.Event, wantReason string) {
	t.Helper()
	if ev.SchemaVersion != 2 {
		t.Errorf("schema_version = %d, want 2", ev.SchemaVersion)
	}
	if ev.Event != audit.EventRejection {
		t.Errorf("event = %q, want rejection", ev.Event)
	}
	if ev.JobID != "" || ev.CommandID != "" {
		t.Errorf("job_id/command_id = %q/%q, want both empty", ev.JobID, ev.CommandID)
	}
	if ev.CatalogueVersion != 0 {
		t.Errorf("catalogue_version = %d, want 0", ev.CatalogueVersion)
	}
	if ev.SignerKeyID != "" {
		t.Errorf("signer_key_id = %q, want empty", ev.SignerKeyID)
	}
	if ev.ParameterNames == nil || len(ev.ParameterNames) != 0 {
		t.Errorf("parameter_names = %v, want []", ev.ParameterNames)
	}
	if ev.ParametersSHA256 != "" {
		t.Errorf("parameters_sha256 = %q, want empty", ev.ParametersSHA256)
	}
	if ev.Status != "rejected" {
		t.Errorf("status = %q, want rejected", ev.Status)
	}
	if ev.ReasonCode != wantReason {
		t.Errorf("reason_code = %q, want %q", ev.ReasonCode, wantReason)
	}
	if ev.ExitCode != ExitRefused {
		t.Errorf("exit_code = %d, want 3", ev.ExitCode)
	}
	if ev.DurationMs < 0 {
		t.Errorf("duration_ms = %d, want >= 0", ev.DurationMs)
	}
	if ev.AgentVersion == "" {
		t.Error("agent_version is empty")
	}
	if ev.TS == "" {
		t.Error("ts is empty")
	}
}

// assertAuditFieldCount re-reads the raw audit file and proves
// every entry carries exactly the 18 pinned fields.
func assertAuditFieldCount(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range splitLines(string(raw)) {
		if line == "" {
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatalf("audit line does not parse: %v", err)
		}
		if len(fields) != 18 {
			t.Errorf("audit entry has %d fields, want exactly 18: %v", len(fields), fields)
		}
	}
}

// connectProxy is a minimal test CONNECT proxy: reads one CONNECT
// head, dials the origin, answers 200, then pipes bytes.
type connectProxy struct {
	ln         net.Listener
	originAddr string

	mu       sync.Mutex
	connects int
	targets  []string
}

func startConnectProxy(t *testing.T, originAddr string) *connectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &connectProxy{ln: ln, originAddr: originAddr}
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
	first := true
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if first {
			first = false
			if len(line) < 8 || line[:8] != "CONNECT " {
				return
			}
			fields := strings.Fields(line[8:])
			target := ""
			if len(fields) > 0 {
				target = fields[0]
			}
			p.mu.Lock()
			p.connects++
			p.targets = append(p.targets, target)
			p.mu.Unlock()
		}
		if line == "\r\n" || line == "\n" {
			break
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
		_, _ = io.Copy(origin, client)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, origin)
		done <- struct{}{}
	}()
	<-done
}

func (p *connectProxy) snapshot() (int, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.connects, append([]string(nil), p.targets...)
}
