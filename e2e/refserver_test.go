package e2e

// Test-only reference server fixture for the phase-2 end-to-end
// suite. It implements the five protocol v1 endpoints from
// spec/protocol/ as an independent third-party peer would: real
// mTLS on loopback, real per-test keys, single-use enrolment
// tokens, strict request decoding, idempotent result storage and
// test-local mutation controls. It imports no agent package; all
// types here are written from the specification. This file is
// test code only and is never compiled into the shipped binary.

import (
	"bytes"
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
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	refJobPayloadType    = "application/vnd.sealrun.job.v1+json"
	refResultPayloadType = "application/vnd.sealrun.result.v1+json"
	refMachineURIPrefix  = "urn:sealrun:machine:"
)

// newRefUUID returns a fresh canonical UUIDv4 string.
func newRefUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("%s: generating a UUID: %v", t.Name(), err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return formatRefUUID(b)
}

func refRandomSerialNoT() *big.Int {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return big.NewInt(1)
	}
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b[:])
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}

func formatRefUUID(b [16]byte) string {
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func refRandomSerial(t *testing.T) *big.Int {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("%s: generating a serial number: %v", t.Name(), err)
	}
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b[:])
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}

// refCA is one generated enrolment CA (legitimate or foreign).
type refCA struct {
	cert        *x509.Certificate
	key         ed25519.PrivateKey
	der         []byte
	pemBytes    []byte
	fingerprint string
}

func makeRefCA(t *testing.T, cn string) refCA {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("%s: generating the CA key: %v", t.Name(), err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          refRandomSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("%s: creating the CA certificate: %v", t.Name(), err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("%s: parsing the CA certificate: %v", t.Name(), err)
	}
	sum := sha256.Sum256(der)
	return refCA{
		cert: cert, key: key, der: der,
		pemBytes:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		fingerprint: hex.EncodeToString(sum[:]),
	}
}

func makeRefServerCert(t *testing.T, ca refCA, dnsNames []string, ips []net.IP) tls.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("%s: generating the server key: %v", t.Name(), err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: refRandomSerial(t),
		Subject:      pkix.Name{CommonName: "sealrun reference server"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatalf("%s: creating the server certificate: %v", t.Name(), err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}
}

// --- strict JSON object helpers (fixture-side decoding) ---

// refStrictObject decodes data as exactly one JSON object whose
// keys are a subset of allowed, with no duplicate keys, no BOM,
// no trailing data. It returns the raw value per key.
func refStrictObject(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	if len(data) == 0 || bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, false
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := fields[key]; dup {
			return nil, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		fields[key] = raw
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, false
	}
	return fields, true
}

func refStringField(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func refIntField(raw json.RawMessage) (int64, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return 0, false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return 0, false
		}
		i = 1
	}
	if s[i] == '0' {
		if len(s) != i+1 {
			return 0, false
		}
	} else if s[i] < '1' || s[i] > '9' {
		return 0, false
	}
	for ; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func refNowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

// --- reference server ---

type refToken struct {
	expiresAt time.Time
	used      bool
}

type refMachine struct {
	pub         ed25519.PublicKey
	certSHA256  string
	certNotAftr string
}

type refStoredResult struct {
	payloadHash string
	payload     []byte
}

type refRequestLog struct {
	Method    string
	Path      string
	MachineID string
	Status    int
}

type refHeartbeatLog struct {
	MachineID        string
	CatalogueVersion int64
	Oversized        bool
	StatusReturned   int
}

type refResultAttempt struct {
	JobID        string
	MachineID    string
	BodySHA256   string
	PayloadSHA   string
	Payload      []byte
	Parsed       *refResultPayload
	StatusReturn int
}

type refResultPayload struct {
	ProtocolVersion   string          `json:"protocol_version"`
	JobID             string          `json:"job_id"`
	MachineID         string          `json:"machine_id"`
	CommandID         string          `json:"command_id"`
	CatalogueVersion  uint64          `json:"catalogue_version"`
	Status            string          `json:"status"`
	ExitCode          int             `json:"exit_code"`
	StartedAt         string          `json:"started_at"`
	FinishedAt        string          `json:"finished_at"`
	Stdout            string          `json:"stdout"`
	Stderr            string          `json:"stderr"`
	Data              json.RawMessage `json:"data"`
	AgentVersion      string          `json:"agent_version"`
	Error             json.RawMessage `json:"error"`
	StoreResultSHA256 string          `json:"-"`
}

// refServer is one isolated in-process reference server.
type refServer struct {
	ca        refCA
	foreignCA refCA

	catPriv  ed25519.PrivateKey
	catPub   ed25519.PublicKey
	catKeyID string

	jobPriv  ed25519.PrivateKey
	jobPub   ed25519.PublicKey
	jobKeyID string

	unknownJobPriv  ed25519.PrivateKey
	unknownJobPub   ed25519.PublicKey
	unknownJobKeyID string

	legitCert    tls.Certificate
	foreignCert  tls.Certificate
	wrongSANCert tls.Certificate

	mu              sync.Mutex
	tokens          map[string]*refToken
	machines        map[string]*refMachine
	servedCatalogue []byte
	servedJobs      [][]byte
	rawJobsBody     []byte
	heartbeatOver   bool
	storedResults   map[string]*refStoredResult
	requests        []refRequestLog
	counts          map[string]int
	heartbeats      []refHeartbeatLog
	resultAttempts  []refResultAttempt

	// Phase-3 publication surfaces (bytes set only by harness
	// mutation controls, never signed by handlers): revocation
	// lists, trust-anchor bundles, the update manifest and
	// update artefacts. Nil means the route answers 404, which
	// the agent loops treat as courier absence (backoff).
	servedRevocations    [][]byte
	servedBundles        map[string][]byte
	servedUpdateManifest []byte
	servedArtefacts      map[string][]byte

	srvMu   sync.Mutex
	httpSrv *http.Server
	done    chan error
	addr    string
	handler http.Handler
}

func (s *refServer) tlsConfigFor(cert tls.Certificate) *tls.Config {
	pool := x509.NewCertPool()
	pool.AddCert(s.ca.cert)
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
}

func newRefServer(t *testing.T) *refServer {
	t.Helper()
	ca := makeRefCA(t, "sealrun e2e enrolment CA")
	foreignCA := makeRefCA(t, "sealrun e2e foreign CA")
	catPriv, catPub, catKeyID := newKeyPair(t)
	jobPriv, jobPub, jobKeyID := newKeyPair(t)
	unkPriv, unkPub, unkKeyID := newKeyPair(t)

	s := &refServer{
		ca: ca, foreignCA: foreignCA,
		catPriv: catPriv, catPub: catPub, catKeyID: catKeyID,
		jobPriv: jobPriv, jobPub: jobPub, jobKeyID: jobKeyID,
		unknownJobPriv: unkPriv, unknownJobPub: unkPub, unknownJobKeyID: unkKeyID,
		legitCert: makeRefServerCert(t, ca,
			[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}),
		foreignCert: makeRefServerCert(t, foreignCA,
			[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}),
		wrongSANCert: makeRefServerCert(t, ca,
			[]string{"wrong.example"}, nil),
		tokens:        map[string]*refToken{},
		machines:      map[string]*refMachine{},
		storedResults: map[string]*refStoredResult{},
		counts:        map[string]int{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enrol", s.handleEnrol)
	mux.HandleFunc("POST /v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("GET /v1/catalogue", s.handleCatalogue)
	mux.HandleFunc("GET /v1/jobs", s.handleJobs)
	mux.HandleFunc("POST /v1/jobs/{job_id}/result", s.handleResult)
	mux.HandleFunc("GET /v1/revocations", s.handleRevocations)
	mux.HandleFunc("GET /v1/trust-anchors", s.handleTrustAnchors)
	mux.HandleFunc("GET /v1/update/manifest.json", s.handleUpdateManifest)
	mux.HandleFunc("GET /v1/update/{path...}", s.handleUpdateArtefact)
	s.handler = mux

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("%s: listening for the reference server: %v", t.Name(), err)
	}
	s.addr = ln.Addr().String()
	if err := s.startLocked(ln, s.legitCert); err != nil {
		t.Fatalf("%s: starting the reference server: %v", t.Name(), err)
	}
	t.Cleanup(func() { _ = s.close() })
	return s
}

// startLocked begins serving on ln with cert. The caller holds
// srvMu (or is constructing the server before publication).
func (s *refServer) startLocked(ln net.Listener, cert tls.Certificate) error {
	srv := &http.Server{
		Handler:  s.handler,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	done := make(chan error, 1)
	s.httpSrv = srv
	s.done = done
	tlsLn := tls.NewListener(ln, s.tlsConfigFor(cert))
	go func() { done <- srv.Serve(tlsLn) }()
	return nil
}

func (s *refServer) close() error {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	return s.closeLocked()
}

func (s *refServer) closeLocked() error {
	if s.httpSrv == nil {
		return nil
	}
	srv := s.httpSrv
	done := s.done
	s.httpSrv = nil
	s.done = nil
	err := srv.Close()
	if done != nil {
		<-done
	}
	return err
}

// swapServerCert restarts the listener on the same address with a
// different server certificate (foreign CA / wrong SAN attacks).
// Fixture state and logs are preserved.
func (s *refServer) swapServerCert(cert tls.Certificate) error {
	s.srvMu.Lock()
	defer s.srvMu.Unlock()
	if err := s.closeLocked(); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("re-listening on %s: %w", s.addr, err)
	}
	return s.startLocked(ln, cert)
}

func (s *refServer) url() string { return "https://" + s.addr }

// --- mutation controls (test-local only, never HTTP) ---

func (s *refServer) newToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is a broken environment; the
		// caller's test cannot proceed meaningfully. Panic is
		// avoided by returning a value the handler will reject,
		// but generation failure here is effectively impossible.
		panic(fmt.Sprintf("refserver: token generation: %v", err))
	}
	tok := hex.EncodeToString(b[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[tok] = &refToken{expiresAt: time.Now().Add(15 * time.Minute)}
	return tok
}

func (s *refServer) serveCatalogueBytes(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servedCatalogue = append([]byte(nil), b...)
}

func (s *refServer) serveJobs(envs [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rawJobsBody = nil
	s.servedJobs = nil
	for _, e := range envs {
		s.servedJobs = append(s.servedJobs, append([]byte(nil), e...))
	}
}

func (s *refServer) serveRawJobsBody(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rawJobsBody = append([]byte(nil), b...)
}

func (s *refServer) clearJobs() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.servedJobs = nil
	s.rawJobsBody = nil
}

func (s *refServer) setHeartbeatOversized(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.heartbeatOver = v
}

func (s *refServer) forceResultConflict(jobID, storedHash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.storedResults[jobID] = &refStoredResult{
		payloadHash: storedHash,
		payload:     []byte("pre-stored-conflicting-result"),
	}
}

// --- logs and accessors ---

func (s *refServer) noteRequest(method, path, machineID string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests = append(s.requests, refRequestLog{Method: method, Path: path, MachineID: machineID, Status: status})
	s.counts[method+" "+path]++
}

func (s *refServer) countRequests(method, path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[method+" "+path]
}

func (s *refServer) enrolledCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.machines)
}

func (s *refServer) tokenUsed(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.tokens[tok]
	return ok && rec.used
}

func (s *refServer) heartbeatLog() []refHeartbeatLog {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]refHeartbeatLog(nil), s.heartbeats...)
}

func (s *refServer) attemptsFor(jobID string) []refResultAttempt {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []refResultAttempt
	for _, a := range s.resultAttempts {
		if a.JobID == jobID {
			out = append(out, a)
		}
	}
	return out
}

func (s *refServer) storedHash(jobID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.storedResults[jobID]; ok {
		return rec.payloadHash
	}
	return ""
}

func (s *refServer) diagnostics() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "enrolled=%d catalogueGETs=%d jobsGETs=%d heartbeats=%d resultAttempts=%d\n",
		len(s.machines), s.counts["GET /v1/catalogue"], s.counts["GET /v1/jobs"],
		len(s.heartbeats), len(s.resultAttempts))
	ids := make([]string, 0, len(s.storedResults))
	for id := range s.storedResults {
		ids = append(ids, id)
	}
	fmt.Fprintf(&b, "storedResults=%v\n", ids)
	n := len(s.requests)
	start := 0
	if n > 30 {
		start = n - 30
	}
	for _, r := range s.requests[start:] {
		fmt.Fprintf(&b, "  %s %s machine=%s status=%d\n", r.Method, r.Path, r.MachineID, r.Status)
	}
	return b.String()
}

// --- HTTP helpers ---

type refErrorBody struct {
	ProtocolVersion string `json:"protocol_version"`
	RequestID       string `json:"request_id"`
	Error           struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		Retryable bool   `json:"retryable"`
	} `json:"error"`
}

func (s *refServer) writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-Id", newRefUUIDNoT())
	var body refErrorBody
	body.ProtocolVersion = "1"
	body.RequestID = newRefUUIDNoT()
	body.Error.Code = code
	body.Error.Message = message
	body.Error.Retryable = false
	w.WriteHeader(status)
	raw, _ := json.Marshal(body)
	_, _ = w.Write(raw)
}

// newRefUUIDNoT formats a UUID without a *testing.T (handlers).
func newRefUUIDNoT() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return formatRefUUID(b)
}

func writeRefJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-Id", newRefUUIDNoT())
	w.WriteHeader(status)
	raw, _ := json.Marshal(v)
	_, _ = w.Write(raw)
}

func readRefBody(r *http.Request, capBytes int64) ([]byte, bool) {
	data, err := io.ReadAll(io.LimitReader(r.Body, capBytes+1))
	if err != nil || int64(len(data)) > capBytes {
		return nil, false
	}
	return data, true
}

// authenticatedMachine returns the machine_id bound to the peer
// client certificate, if it is an enrolled machine's certificate.
func (s *refServer) authenticatedMachine(r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", false
	}
	leaf := r.TLS.PeerCertificates[0]
	machineID := ""
	for _, u := range leaf.URIs {
		str := u.String()
		if strings.HasPrefix(str, refMachineURIPrefix) {
			machineID = strings.TrimPrefix(str, refMachineURIPrefix)
		}
	}
	if machineID == "" {
		machineID = leaf.Subject.CommonName
	}
	sum := sha256.Sum256(leaf.Raw)
	fp := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.machines[machineID]
	if !ok || rec.certSHA256 != fp {
		return "", false
	}
	return machineID, true
}

// --- endpoints ---

var refEnrolFields = map[string]bool{
	"protocol_version": true, "machine_id": true, "csr_pem": true,
	"agent_version": true, "platform": true, "arch": true,
}

type refEnrolResponse struct {
	ProtocolVersion      string `json:"protocol_version"`
	MachineID            string `json:"machine_id"`
	ClientCertificatePEM string `json:"client_certificate_pem"`
	CABundlePEM          string `json:"ca_bundle_pem"`
	JobSigningPublicKey  string `json:"job_signing_public_key"`
	JobSigningKeyID      string `json:"job_signing_key_id"`
	ServerTime           string `json:"server_time"`
	CertificateNotAfter  string `json:"certificate_not_after"`
}

func (s *refServer) handleEnrol(w http.ResponseWriter, r *http.Request) {
	body, ok := readRefBody(r, 16<<10)
	if !ok {
		s.noteRequest(r.Method, "/v1/enrol", "", http.StatusRequestEntityTooLarge)
		s.writeError(w, http.StatusRequestEntityTooLarge, "enrolment_rejected", "enrolment rejected")
		return
	}
	fields, ok := refStrictObject(body, refEnrolFields)
	if !ok || len(fields) != len(refEnrolFields) {
		s.noteRequest(r.Method, "/v1/enrol", "", http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	proto, _ := refStringField(fields["protocol_version"])
	machineID, _ := refStringField(fields["machine_id"])
	csrPEM, _ := refStringField(fields["csr_pem"])
	agentVersion, _ := refStringField(fields["agent_version"])
	platform, _ := refStringField(fields["platform"])
	arch, _ := refStringField(fields["arch"])
	if proto != "1" || !isUUIDv4Shape(machineID) || agentVersion == "" || len(agentVersion) > 64 ||
		(platform != "windows" && platform != "linux") || (arch != "amd64" && arch != "arm64") {
		s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	auth := r.Header.Get("Authorization")
	token := strings.TrimPrefix(auth, "Bearer ")
	if token == auth || token == "" {
		s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusUnauthorized)
		s.writeError(w, http.StatusUnauthorized, "enrolment_rejected", "enrolment rejected")
		return
	}
	// Parse and verify the CSR before consuming the token.
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	pub, isEd := csr.PublicKey.(ed25519.PublicKey)
	if !isEd || csr.Subject.CommonName != machineID ||
		len(csr.URIs) != 1 || csr.URIs[0].String() != refMachineURIPrefix+machineID ||
		len(csr.DNSNames) != 0 || len(csr.IPAddresses) != 0 || len(csr.EmailAddresses) != 0 {
		s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}

	s.mu.Lock()
	tokRec, tokOK := s.tokens[token]
	if !tokOK || tokRec.used || time.Now().After(tokRec.expiresAt) {
		s.mu.Unlock()
		s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusUnauthorized)
		s.writeError(w, http.StatusUnauthorized, "enrolment_rejected", "enrolment rejected")
		return
	}
	if _, exists := s.machines[machineID]; exists {
		s.mu.Unlock()
		s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusConflict)
		s.writeError(w, http.StatusConflict, "enrolment_rejected", "enrolment rejected")
		return
	}
	now := time.Now()
	notAfter := now.Add(90 * 24 * time.Hour).UTC().Truncate(time.Second)
	certURI, _ := url.Parse(refMachineURIPrefix + machineID)
	tmpl := &x509.Certificate{
		SerialNumber: refRandomSerialNoT(),
		Subject:      pkix.Name{CommonName: machineID},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{certURI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, s.ca.cert, pub, s.ca.key)
	if err != nil {
		s.mu.Unlock()
		s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	// Consume the token only on successful issuance.
	tokRec.used = true
	certSum := sha256.Sum256(der)
	s.machines[machineID] = &refMachine{
		pub:         append(ed25519.PublicKey(nil), pub...),
		certSHA256:  hex.EncodeToString(certSum[:]),
		certNotAftr: notAfter.Format(time.RFC3339),
	}
	s.mu.Unlock()

	s.noteRequest(r.Method, "/v1/enrol", machineID, http.StatusCreated)
	writeRefJSON(w, http.StatusCreated, refEnrolResponse{
		ProtocolVersion:      "1",
		MachineID:            machineID,
		ClientCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CABundlePEM:          string(s.ca.pemBytes),
		JobSigningPublicKey:  base64.StdEncoding.EncodeToString(s.jobPub),
		JobSigningKeyID:      s.jobKeyID,
		ServerTime:           refNowRFC3339(),
		CertificateNotAfter:  notAfter.Format(time.RFC3339),
	})
}

var refHeartbeatFields = map[string]bool{
	"protocol_version": true, "machine_id": true, "agent_version": true,
	"catalogue_version": true, "uptime_seconds": true, "jobs": true,
	"capabilities": true, "sent_at": true,
	// Issue #44 amendment H.
	"trust_bundle_versions": true,
	// Issue #45 amendment H.
	"revocation_versions": true,
	// Signed-update amendment F.
	"agent_build_number": true,
	"update_outcome":     true,
}

var refTrustBundleVersionFields = map[string]bool{
	"catalogue": true, "job_signing": true, "operator": true,
	"update": true, "ca": true,
}

type refHeartbeatResponse struct {
	ProtocolVersion string `json:"protocol_version"`
	ServerTime      string `json:"server_time"`
}

func (s *refServer) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	machineID, authed := s.authenticatedMachine(r)
	if !authed {
		s.noteRequest(r.Method, "/v1/heartbeat", "", http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	body, ok := readRefBody(r, 16<<10)
	if !ok {
		s.noteRequest(r.Method, "/v1/heartbeat", machineID, http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed heartbeat")
		return
	}
	fields, ok := refStrictObject(body, refHeartbeatFields)
	if !ok || len(fields) != len(refHeartbeatFields) {
		s.noteRequest(r.Method, "/v1/heartbeat", machineID, http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed heartbeat")
		return
	}
	proto, _ := refStringField(fields["protocol_version"])
	bodyMachine, _ := refStringField(fields["machine_id"])
	catVersion, catOK := refIntField(fields["catalogue_version"])
	// Amendment H: trust_bundle_versions is a required
	// exact five-role unsigned object.
	tbvFields, tbvOK := refStrictObject(fields["trust_bundle_versions"], refTrustBundleVersionFields)
	if tbvOK && len(tbvFields) == len(refTrustBundleVersionFields) {
		for _, name := range []string{"catalogue", "job_signing", "operator", "update", "ca"} {
			v, ok := refIntField(tbvFields[name])
			if !ok || v < 0 {
				tbvOK = false
				break
			}
		}
	} else {
		tbvOK = false
	}
	// Amendment H (issue #45): revocation_versions is a
	// required exact five-role unsigned object, same shape.
	rvFields, rvOK := refStrictObject(fields["revocation_versions"], refTrustBundleVersionFields)
	if rvOK && len(rvFields) == len(refTrustBundleVersionFields) {
		for _, name := range []string{"catalogue", "job_signing", "operator", "update", "ca"} {
			v, ok := refIntField(rvFields[name])
			if !ok || v < 0 {
				rvOK = false
				break
			}
		}
	} else {
		rvOK = false
	}
	// Signed-update amendment F: agent_build_number is a
	// non-negative integer and update_outcome is one of the
	// pinned outcome strings.
	buildNumber, buildOK := refIntField(fields["agent_build_number"])
	outcomeText, outcomeOK := refStringField(fields["update_outcome"])
	switch outcomeText {
	case "none", "staged", "held", "installing", "committed", "rolled_back", "failed", "rejected":
	default:
		outcomeOK = false
	}
	if !buildOK || buildNumber < 0 {
		outcomeOK = false
	}
	if proto != "1" || !catOK || catVersion < 0 || !tbvOK || !rvOK || !outcomeOK {
		s.noteRequest(r.Method, "/v1/heartbeat", machineID, http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed heartbeat")
		return
	}
	if bodyMachine != machineID {
		s.noteRequest(r.Method, "/v1/heartbeat", machineID, http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "heartbeat for another machine")
		return
	}
	s.mu.Lock()
	oversized := s.heartbeatOver
	s.heartbeats = append(s.heartbeats, refHeartbeatLog{
		MachineID: machineID, CatalogueVersion: catVersion,
		Oversized: oversized, StatusReturned: http.StatusOK,
	})
	s.mu.Unlock()
	s.noteRequest(r.Method, "/v1/heartbeat", machineID, http.StatusOK)
	if oversized {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", newRefUUIDNoT())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("a"), 20<<10))
		return
	}
	writeRefJSON(w, http.StatusOK, refHeartbeatResponse{
		ProtocolVersion: "1",
		ServerTime:      refNowRFC3339(),
	})
}

func (s *refServer) handleCatalogue(w http.ResponseWriter, r *http.Request) {
	machineID, authed := s.authenticatedMachine(r)
	if !authed {
		s.noteRequest(r.Method, "/v1/catalogue", "", http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	s.mu.Lock()
	served := append([]byte(nil), s.servedCatalogue...)
	s.mu.Unlock()
	// Conditional fetch: the validator is the quoted SHA-256 of
	// the currently served payload, when it can be computed.
	status := http.StatusOK
	ifNoneMatch := strings.Trim(r.Header.Get("If-None-Match"), `"`)
	if ifNoneMatch != "" {
		var env struct {
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal(served, &env); err == nil {
			if payload, err := base64.StdEncoding.DecodeString(env.Payload); err == nil {
				sum := sha256.Sum256(payload)
				if hex.EncodeToString(sum[:]) == ifNoneMatch {
					status = http.StatusNotModified
				}
			}
		}
	}
	s.noteRequest(r.Method, "/v1/catalogue", machineID, status)
	if status == http.StatusNotModified {
		w.Header().Set("X-Request-Id", newRefUUIDNoT())
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-Id", newRefUUIDNoT())
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(served)
}

func (s *refServer) handleJobs(w http.ResponseWriter, r *http.Request) {
	machineID, authed := s.authenticatedMachine(r)
	if !authed {
		s.noteRequest(r.Method, "/v1/jobs", "", http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	s.mu.Lock()
	raw := append([]byte(nil), s.rawJobsBody...)
	envs := make([][]byte, len(s.servedJobs))
	for i, e := range s.servedJobs {
		envs[i] = append([]byte(nil), e...)
	}
	s.mu.Unlock()
	s.noteRequest(r.Method, "/v1/jobs", machineID, http.StatusOK)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-Id", newRefUUIDNoT())
	w.WriteHeader(http.StatusOK)
	if raw != nil {
		_, _ = w.Write(raw)
		return
	}
	var buf bytes.Buffer
	buf.WriteString(`{"protocol_version":"1","server_time":`)
	serverTime, _ := json.Marshal(refNowRFC3339())
	buf.Write(serverTime)
	buf.WriteString(`,"jobs":[`)
	for i, e := range envs {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(e)
	}
	buf.WriteString(`]}`)
	_, _ = w.Write(buf.Bytes())
}

var refResultPayloadFields = map[string]bool{
	"protocol_version": true, "job_id": true, "machine_id": true,
	"command_id": true, "catalogue_version": true, "status": true,
	"exit_code": true, "started_at": true, "finished_at": true,
	"stdout": true, "stderr": true, "data": true,
	"agent_version": true, "error": true,
}

type refResultAck struct {
	ProtocolVersion string `json:"protocol_version"`
	JobID           string `json:"job_id"`
	ResultSHA256    string `json:"result_sha256"`
	Status          string `json:"status"`
	ServerTime      string `json:"server_time"`
}

func (s *refServer) handleResult(w http.ResponseWriter, r *http.Request) {
	pathJobID := r.PathValue("job_id")
	machineID, authed := s.authenticatedMachine(r)
	if !authed {
		s.noteRequest(r.Method, "/v1/jobs/"+pathJobID+"/result", "", http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	body, ok := readRefBody(r, 1<<20)
	if !ok {
		s.noteRequest(r.Method, "/v1/jobs/"+pathJobID+"/result", machineID, http.StatusRequestEntityTooLarge)
		s.writeError(w, http.StatusRequestEntityTooLarge, "job_invalid", "result too large")
		return
	}
	bodySum := sha256.Sum256(body)
	attempt := refResultAttempt{
		JobID: pathJobID, MachineID: machineID,
		BodySHA256: hex.EncodeToString(bodySum[:]),
	}
	recordAttempt := func(status int) {
		attempt.StatusReturn = status
		s.mu.Lock()
		s.resultAttempts = append(s.resultAttempts, attempt)
		s.mu.Unlock()
		s.noteRequest(r.Method, "/v1/jobs/"+pathJobID+"/result", machineID, status)
	}

	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil || env.PayloadType != refResultPayloadType || len(env.Signatures) != 1 {
		recordAttempt(http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed result envelope")
		return
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || base64.StdEncoding.EncodeToString(payload) != env.Payload {
		recordAttempt(http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed result envelope")
		return
	}
	payloadSum := sha256.Sum256(payload)
	attempt.PayloadSHA = hex.EncodeToString(payloadSum[:])
	attempt.Payload = append([]byte(nil), payload...)
	fields, fieldsOK := refStrictObject(payload, refResultPayloadFields)
	if !fieldsOK || len(fields) != len(refResultPayloadFields) {
		recordAttempt(http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed result payload")
		return
	}
	var parsed refResultPayload
	if err := json.Unmarshal(payload, &parsed); err != nil || parsed.ProtocolVersion != "1" {
		recordAttempt(http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed result payload")
		return
	}
	parsedCopy := parsed
	attempt.Parsed = &parsedCopy
	if parsed.JobID != pathJobID || parsed.MachineID != machineID {
		recordAttempt(http.StatusForbidden)
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "result for another machine or job")
		return
	}
	s.mu.Lock()
	machinePub := append(ed25519.PublicKey(nil), s.machines[machineID].pub...)
	s.mu.Unlock()
	sigBytes, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	wantKeyID := keyIDForPublicKey(machinePub)
	if err != nil || len(sigBytes) != ed25519.SignatureSize || env.Signatures[0].KeyID != wantKeyID {
		recordAttempt(http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_unknown_key", "unknown result signing key")
		return
	}
	if !ed25519.Verify(machinePub, paeForPayload(refResultPayloadType, payload), sigBytes) {
		recordAttempt(http.StatusBadRequest)
		s.writeError(w, http.StatusBadRequest, "job_signature_invalid", "result signature does not verify")
		return
	}

	s.mu.Lock()
	stored, exists := s.storedResults[pathJobID]
	var status int
	var ackHash string
	var ackStatus string
	if !exists {
		s.storedResults[pathJobID] = &refStoredResult{
			payloadHash: attempt.PayloadSHA,
			payload:     append([]byte(nil), payload...),
		}
		status = http.StatusOK
		ackHash = attempt.PayloadSHA
		ackStatus = "stored"
	} else {
		status = http.StatusConflict
		ackHash = stored.payloadHash
		ackStatus = "duplicate"
	}
	s.mu.Unlock()
	recordAttempt(status)
	writeRefJSON(w, status, refResultAck{
		ProtocolVersion: "1",
		JobID:           pathJobID,
		ResultSHA256:    ackHash,
		Status:          ackStatus,
		ServerTime:      refNowRFC3339(),
	})
}
