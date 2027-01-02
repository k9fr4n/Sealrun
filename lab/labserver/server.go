// Lab server for the phase 4C installed-system proofs
// (issue #75): a test-only, standalone adaptation of the e2e
// reference server behaviour, driven by labtool-generated
// roots. Never shipped, never trusted by the agent beyond the
// merged verification pipeline (it is just a courier with
// lab keys). It opens exactly one listener (its own, unlike
// the agent) because a server must.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sealrun/sealrun-agent/lab/labtool"
)

const (
	jobPayloadType       = "application/vnd.sealrun.job.v1+json"
	resultPayloadType    = "application/vnd.sealrun.result.v1+json"
	eventPayloadType     = "application/vnd.sealrun.event.v1+json"
	operationPayloadType = "application/vnd.sealrun.operation-update.v1+json"
	machineURIPrefix     = "urn:sealrun:machine:"
)

// jobSpec is one scenario job from the jobs file: a plain
// description the labserver signs at serve time with the
// lab job-signing key, binding it to the enrolled machine
// (explicit machine_id in the spec wins; mismatched specs are
// not delivered to that machine).
//
// Two static alternatives support expiry/replay negatives
// (S4): RawEnvelope is a pre-signed raw job envelope
// (labtool-built) delivered byte-identical on every poll —
// never re-signed — so an already-expired envelope stays
// expired. OperatorAuthMint instead mints a bound operator
// authorisation at serve time (machine/job/command/
// effective-params/catalogue binding) with the roots
// operator key.
type jobSpec struct {
	JobID                       string          `json:"job_id"`
	MachineID                   string          `json:"machine_id"`
	CommandID                   string          `json:"command_id"`
	Parameters                  json.RawMessage `json:"parameters"`
	CatalogueVersion            uint64          `json:"catalogue_version"`
	ExpiresInSeconds            int             `json:"expires_in_seconds"`
	OperatorAuthorisation       json.RawMessage `json:"operator_authorisation"`
	RawEnvelope                 string          `json:"raw_envelope"`
	OperatorAuthMint            bool            `json:"operator_auth_mint"`
	OperatorAuthValiditySeconds int             `json:"operator_auth_validity_seconds"`
	Nonce                       string          `json:"-"`
}

type tokenRec struct {
	expiresAt time.Time
	used      bool
}

type machineRec struct {
	pub        ed25519.PublicKey
	certSHA256 string
}

type storedResult struct {
	payloadHash string
}

// server is the lab server state.
type server struct {
	roots            *labtool.Roots
	catalogueBytes   []byte
	catalogueVersion uint64
	jobs             []jobSpec
	outDir           string
	eventsOptIn      bool
	operationsOptIn  bool
	updateDir        string

	// Hostile lab modes (flags, see README): catalogue-widen,
	// wrong-root-update (applied to updateManifestBody at
	// startup), replay-job, forged-operator-auth.
	hostile  map[string]bool
	attacker *labtool.RoleKey // forged-operator-auth signer (ephemeral)

	// Prebuilt wire bodies for the optional surfaces; nil
	// means 404 (courier absence), matching the reference
	// server.
	revocationsBody    []byte
	trustAnchorsBody   []byte
	updateManifestBody []byte

	mu         sync.Mutex
	tokens     map[string]*tokenRec
	machines   map[string]*machineRec
	results    map[string]*storedResult // machine+"\x00"+job_id -> stored result (S-NEW3)
	issuedJobs map[string]bool          // machine+"\x00"+job_id delivered by handleJobs (S4)
	// builtEnvelopes caches the first-built job envelope per
	// (machine, job_id) so every poll redelivers byte-identical
	// bytes until the result is captured (B-NEW1): minted
	// operator authorisations carry a fresh authorisation_id/
	// nonce per mint, and re-minting per poll would break the
	// agent's AuthorisationID binding on redelivery of a long
	// operation (spurious job_replay). Binding-only redelivery
	// ignores temporal validity, so holding the bytes is safe.
	// Entries are dropped when the result is stored.
	builtEnvelopes map[string][]byte
	seenEvents     map[string]bool   // machine+"\x00"+event_id (S3 dedup)
	seenOps        map[string]string // machine|operation_id|seq -> update element hash (S3)
	captureMu      sync.Mutex
	captureErrs    int64 // atomic; loud-visible capture failures (S10)
	logger         *log.Logger
}

func newServer(roots *labtool.Roots, catalogueBytes []byte, catalogueVersion uint64, jobs []jobSpec, outDir string, eventsOptIn, operationsOptIn bool, updateDir string, revocationsBody, trustAnchorsBody, updateManifestBody []byte, hostile map[string]bool, attacker *labtool.RoleKey, logger *log.Logger) *server {
	if hostile == nil {
		hostile = map[string]bool{}
	}
	return &server{
		roots: roots, catalogueBytes: catalogueBytes, catalogueVersion: catalogueVersion,
		jobs: jobs, outDir: outDir, eventsOptIn: eventsOptIn, operationsOptIn: operationsOptIn,
		updateDir: updateDir, revocationsBody: revocationsBody, trustAnchorsBody: trustAnchorsBody,
		updateManifestBody: updateManifestBody, hostile: hostile, attacker: attacker,
		tokens: map[string]*tokenRec{}, machines: map[string]*machineRec{},
		results: map[string]*storedResult{}, issuedJobs: map[string]bool{},
		builtEnvelopes: map[string][]byte{},
		seenEvents:     map[string]bool{}, seenOps: map[string]string{},
		logger: logger,
	}
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enrol", s.handleEnrol)
	mux.HandleFunc("POST /v1/heartbeat", s.handleHeartbeat)
	mux.HandleFunc("GET /v1/catalogue", s.handleCatalogue)
	mux.HandleFunc("GET /v1/jobs", s.handleJobs)
	mux.HandleFunc("POST /v1/jobs/{job_id}/result", s.handleResult)
	mux.HandleFunc("POST /v1/events", s.handleEvents)
	mux.HandleFunc("POST /v1/operations", s.handleOperations)
	mux.HandleFunc("GET /v1/revocations", s.handleRevocations)
	mux.HandleFunc("GET /v1/trust-anchors", s.handleTrustAnchors)
	mux.HandleFunc("GET /v1/update/manifest.json", s.handleUpdateManifest)
	mux.HandleFunc("GET /v1/update/{path...}", s.handleUpdateArtefact)
	return mux
}

func (s *server) tlsConfig() (*tls.Config, error) {
	cert := tls.Certificate{
		Certificate: [][]byte{s.roots.ServerDER, s.roots.CAcertDER},
		PrivateKey:  s.roots.Server.Priv,
	}
	pool := x509.NewCertPool()
	pool.AddCert(s.roots.CAcert)
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

// addToken registers one single-use enrolment token.
func (s *server) addToken(tok string, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[tok] = &tokenRec{expiresAt: time.Now().Add(ttl)}
}

// setRequestID sets the X-Request-Id header. A UUID
// generation failure (broken crypto/rand) fails the request
// with 500 instead of falling back to a constant identifier.
func (s *server) setRequestID(w http.ResponseWriter) bool {
	id, err := labtool.NewUUIDv4()
	if err != nil {
		s.logger.Printf("request id generation: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return false
	}
	w.Header().Set("X-Request-Id", id)
	return true
}

func nowRFC3339() string { return time.Now().UTC().Truncate(time.Second).Format(time.RFC3339) }

// capture appends obj as one JSONL line under outDir. It
// returns any error (S10): loud log line plus a counter, and
// the caller decides — results/events/operations handlers
// fail the request with 500 (never acking stored/accepted
// for uncaptured bytes; the agent retains and retries, so
// no queue deadlocks), while enrol/heartbeat log and
// continue (their acks carry no stored-capture promise).
func (s *server) capture(name string, obj any) error {
	if s.outDir == "" {
		return nil
	}
	raw, err := json.Marshal(obj)
	if err != nil {
		atomic.AddInt64(&s.captureErrs, 1)
		s.logger.Printf("CAPTURE FAILURE %s marshal: %v", name, err)
		return err
	}
	s.captureMu.Lock()
	defer s.captureMu.Unlock()
	if err := os.MkdirAll(s.outDir, 0o755); err != nil {
		atomic.AddInt64(&s.captureErrs, 1)
		s.logger.Printf("CAPTURE FAILURE %s mkdir: %v", name, err)
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.outDir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		atomic.AddInt64(&s.captureErrs, 1)
		s.logger.Printf("CAPTURE FAILURE %s open: %v", name, err)
		return err
	}
	if _, err := f.Write(append(raw, '\n')); err != nil {
		atomic.AddInt64(&s.captureErrs, 1)
		s.logger.Printf("CAPTURE FAILURE %s write: %v", name, err)
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		atomic.AddInt64(&s.captureErrs, 1)
		s.logger.Printf("CAPTURE FAILURE %s close: %v", name, err)
		return err
	}
	return nil
}

// --- small wire helpers (mirroring the reference server) ---

type errorBody struct {
	ProtocolVersion string `json:"protocol_version"`
	RequestID       string `json:"request_id"`
	Error           struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		Retryable bool   `json:"retryable"`
	} `json:"error"`
}

func (s *server) writeError(w http.ResponseWriter, status int, code, message string) {
	reqID, err := labtool.NewUUIDv4()
	if err != nil {
		s.logger.Printf("request id generation: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Request-Id", reqID)
	var body errorBody
	body.ProtocolVersion = "1"
	body.RequestID = reqID
	body.Error.Code = code
	body.Error.Message = message
	body.Error.Retryable = false
	w.WriteHeader(status)
	raw, _ := json.Marshal(body)
	_, _ = w.Write(raw)
}

func (s *server) writeJSON(w http.ResponseWriter, status int, v any) {
	if !s.setRequestID(w) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	raw, _ := json.Marshal(v)
	_, _ = w.Write(raw)
}

func readBody(r *http.Request, capBytes int64) ([]byte, bool) {
	data, err := io.ReadAll(io.LimitReader(r.Body, capBytes+1))
	if err != nil || int64(len(data)) > capBytes {
		return nil, false
	}
	return data, true
}

// strictObject decodes exactly one JSON object with keys a
// subset of allowed, rejecting duplicates and trailing data.
func strictObject(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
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
	// Consume-then-EOF (agent/internal/checks/delivery.go
	// strictObject): any further token, or a decode error other
	// than EOF (trailing garbage), is refused.
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return fields, true
}

func stringField(raw json.RawMessage) (string, bool) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", false
	}
	return s, true
}

// authenticatedMachine resolves the peer certificate to an
// enrolled machine, as in the reference server.
func (s *server) authenticatedMachine(r *http.Request) (string, ed25519.PublicKey, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", nil, false
	}
	leaf := r.TLS.PeerCertificates[0]
	machineID := ""
	for _, u := range leaf.URIs {
		if strings.HasPrefix(u.String(), machineURIPrefix) {
			machineID = strings.TrimPrefix(u.String(), machineURIPrefix)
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
		return "", nil, false
	}
	return machineID, rec.pub, true
}

// --- enrolment ---

var enrolFields = map[string]bool{
	"protocol_version": true, "machine_id": true, "csr_pem": true,
	"agent_version": true, "platform": true, "arch": true,
}

type enrolResponse struct {
	ProtocolVersion      string `json:"protocol_version"`
	MachineID            string `json:"machine_id"`
	ClientCertificatePEM string `json:"client_certificate_pem"`
	CABundlePEM          string `json:"ca_bundle_pem"`
	JobSigningPublicKey  string `json:"job_signing_public_key"`
	JobSigningKeyID      string `json:"job_signing_key_id"`
	ServerTime           string `json:"server_time"`
	CertificateNotAfter  string `json:"certificate_not_after"`
}

func (s *server) handleEnrol(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(r, 16<<10)
	if !ok {
		s.writeError(w, http.StatusRequestEntityTooLarge, "enrolment_rejected", "enrolment rejected")
		return
	}
	fields, ok := strictObject(body, enrolFields)
	if !ok || len(fields) != len(enrolFields) {
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	proto, _ := stringField(fields["protocol_version"])
	machineID, _ := stringField(fields["machine_id"])
	csrPEM, _ := stringField(fields["csr_pem"])
	agentVersion, _ := stringField(fields["agent_version"])
	platform, _ := stringField(fields["platform"])
	arch, _ := stringField(fields["arch"])
	if proto != "1" || !labtool.IsUUIDv4(machineID) || agentVersion == "" || len(agentVersion) > 64 ||
		(platform != "windows" && platform != "linux") || (arch != "amd64" && arch != "arm64") {
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	auth := r.Header.Get("Authorization")
	token := strings.TrimPrefix(auth, "Bearer ")
	if token == auth || token == "" {
		s.writeError(w, http.StatusUnauthorized, "enrolment_rejected", "enrolment rejected")
		return
	}
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	pub, isEd := csr.PublicKey.(ed25519.PublicKey)
	if !isEd || csr.Subject.CommonName != machineID ||
		len(csr.URIs) != 1 || csr.URIs[0].String() != machineURIPrefix+machineID ||
		len(csr.DNSNames) != 0 || len(csr.IPAddresses) != 0 || len(csr.EmailAddresses) != 0 {
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	s.mu.Lock()
	tokRec, tokOK := s.tokens[token]
	if !tokOK || tokRec.used || time.Now().After(tokRec.expiresAt) {
		s.mu.Unlock()
		s.writeError(w, http.StatusUnauthorized, "enrolment_rejected", "enrolment rejected")
		return
	}
	if _, exists := s.machines[machineID]; exists {
		s.mu.Unlock()
		s.writeError(w, http.StatusConflict, "enrolment_rejected", "enrolment rejected")
		return
	}
	der, notAfter, err := s.roots.IssueClientCertificate(pub, machineID, time.Now())
	if err != nil {
		s.mu.Unlock()
		s.writeError(w, http.StatusBadRequest, "enrolment_rejected", "enrolment rejected")
		return
	}
	tokRec.used = true
	certSum := sha256.Sum256(der)
	s.machines[machineID] = &machineRec{pub: append(ed25519.PublicKey(nil), pub...), certSHA256: hex.EncodeToString(certSum[:])}
	s.mu.Unlock()

	s.logger.Printf("enrolled machine %s (%s/%s agent %s)", machineID, platform, arch, agentVersion)
	// Enrol/heartbeat capture is a lab side-channel: failures
	// are logged loudly by capture but do not fail the
	// protocol exchange (no stored-ack promise is made).
	_ = s.capture("enrolments.jsonl", map[string]any{
		"received_at": nowRFC3339(), "machine_id": machineID,
		"agent_version": agentVersion, "platform": platform, "arch": arch,
	})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.roots.CAcertDER})
	s.writeJSON(w, http.StatusCreated, enrolResponse{
		ProtocolVersion:      "1",
		MachineID:            machineID,
		ClientCertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		CABundlePEM:          string(caPEM),
		JobSigningPublicKey:  base64.StdEncoding.EncodeToString(s.roots.JobSigning.Pub),
		JobSigningKeyID:      s.roots.JobSigning.KeyID,
		ServerTime:           nowRFC3339(),
		CertificateNotAfter:  notAfter.Format(time.RFC3339),
	})
}

// --- heartbeat ---

var heartbeatFields = map[string]bool{
	"protocol_version": true, "machine_id": true, "agent_version": true,
	"catalogue_version": true, "uptime_seconds": true, "jobs": true,
	"capabilities": true, "sent_at": true,
	"trust_bundle_versions": true, "revocation_versions": true,
	"agent_build_number": true, "update_outcome": true,
	// Phase-4B counters: present exactly when the agent has
	// seen operations_v1 opted in
	// (agent/internal/transport/heartbeat.go operationsBody
	// {active, unacked_terminal}).
	"operations": true,
}

// heartbeatRequiredFields are the twelve always-present
// heartbeat request fields.
var heartbeatRequiredFields = []string{
	"protocol_version", "machine_id", "agent_version",
	"catalogue_version", "uptime_seconds", "jobs",
	"capabilities", "sent_at", "trust_bundle_versions",
	"revocation_versions", "agent_build_number", "update_outcome",
}

func (s *server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	machineID, _, authed := s.authenticatedMachine(r)
	if !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	body, ok := readBody(r, 16<<10)
	if !ok {
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed heartbeat")
		return
	}
	fields, ok := strictObject(body, heartbeatFields)
	if !ok || len(fields) < len(heartbeatRequiredFields) {
		s.logger.Printf("heartbeat malformed from %s: fields=%v", machineID, sortedFieldNames(body))
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed heartbeat")
		return
	}
	for _, req := range heartbeatRequiredFields {
		if _, present := fields[req]; !present {
			s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed heartbeat")
			return
		}
	}
	proto, _ := stringField(fields["protocol_version"])
	bodyMachine, _ := stringField(fields["machine_id"])
	if proto != "1" {
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed heartbeat")
		return
	}
	if bodyMachine != machineID {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "heartbeat for another machine")
		return
	}
	var parsed json.RawMessage = body
	_ = s.capture("heartbeats.jsonl", map[string]any{
		"received_at": nowRFC3339(), "machine_id": machineID, "heartbeat": parsed,
	})
	resp := map[string]any{
		"protocol_version": "1",
		"server_time":      nowRFC3339(),
		"events_v1":        s.eventsOptIn,
		"operations_v1":    s.operationsOptIn,
	}
	s.writeJSON(w, http.StatusOK, resp)
}

// sortedFieldNames returns the top-level key names of a JSON
// object body (names only, for rejection diagnostics).
func sortedFieldNames(body []byte) []string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return []string{"<unparseable>"}
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// --- catalogue ---

func (s *server) handleCatalogue(w http.ResponseWriter, r *http.Request) {
	machineID, _, authed := s.authenticatedMachine(r)
	if !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	_ = machineID
	status := http.StatusOK
	ifNoneMatch := strings.Trim(r.Header.Get("If-None-Match"), `"`)
	if ifNoneMatch != "" {
		var env struct {
			Payload string `json:"payload"`
		}
		if err := json.Unmarshal(s.catalogueBytes, &env); err == nil {
			if payload, err := base64.StdEncoding.DecodeString(env.Payload); err == nil {
				sum := sha256.Sum256(payload)
				if hex.EncodeToString(sum[:]) == ifNoneMatch {
					status = http.StatusNotModified
				}
			}
		}
	}
	if !s.setRequestID(w) {
		return
	}
	if status == http.StatusNotModified {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.catalogueBytes)
}

// --- jobs ---

type jobPayloadWire struct {
	ProtocolVersion       string          `json:"protocol_version"`
	JobID                 string          `json:"job_id"`
	MachineID             string          `json:"machine_id"`
	CommandID             string          `json:"command_id"`
	Parameters            json.RawMessage `json:"parameters"`
	IssuedAt              string          `json:"issued_at"`
	ExpiresAt             string          `json:"expires_at"`
	Nonce                 string          `json:"nonce"`
	CatalogueVersion      uint64          `json:"catalogue_version"`
	OperatorAuthorisation json.RawMessage `json:"operator_authorisation,omitempty"`
}

// buildJobEnvelope signs one spec for one machine. A spec
// with RawEnvelope is returned byte-identical (static mode:
// never re-signed, so expiry negatives stay expired). A spec
// with OperatorAuthMint (and no static authorisation) gets a
// minted authorisation bound to this delivery — signed by
// the attacker key instead under the forged-operator-auth
// hostile mode. handleJobs caches the first-built envelope
// per (machine, job) and redelivers those exact bytes until
// the result is captured (B-NEW1), so buildJobEnvelope runs
// once per (machine, job) in the serving path.
func (s *server) buildJobEnvelope(spec jobSpec, machineID string, now time.Time) ([]byte, error) {
	if spec.RawEnvelope != "" {
		return []byte(spec.RawEnvelope), nil
	}
	params := spec.Parameters
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	expiresIn := spec.ExpiresInSeconds
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	catVersion := spec.CatalogueVersion
	if catVersion == 0 {
		catVersion = s.catalogueVersion
	}
	issued := now.Add(-30 * time.Second).Truncate(time.Second)
	operatorAuth := spec.OperatorAuthorisation
	if spec.OperatorAuthMint && len(operatorAuth) == 0 {
		signer := s.roots.Operator
		if s.hostile["forged-operator-auth"] && s.attacker != nil {
			signer = *s.attacker
		}
		validity := spec.OperatorAuthValiditySeconds
		if validity == 0 {
			validity = 600
		}
		auth, err := labtool.SignOperatorAuthorisation(signer, labtool.OperatorAuthOptions{
			MachineID:        machineID,
			JobID:            spec.JobID,
			CommandID:        spec.CommandID,
			Parameters:       params,
			CatalogueVersion: catVersion,
			IssuedAt:         issued,
			ValiditySeconds:  validity,
		})
		if err != nil {
			return nil, err
		}
		operatorAuth = json.RawMessage(auth)
	}
	payload, err := json.Marshal(jobPayloadWire{
		ProtocolVersion:       "1",
		JobID:                 spec.JobID,
		MachineID:             machineID,
		CommandID:             spec.CommandID,
		Parameters:            params,
		IssuedAt:              issued.Format(time.RFC3339),
		ExpiresAt:             issued.Add(time.Duration(expiresIn) * time.Second).Format(time.RFC3339),
		Nonce:                 spec.Nonce,
		CatalogueVersion:      catVersion,
		OperatorAuthorisation: operatorAuth,
	})
	if err != nil {
		return nil, err
	}
	return labtool.SignDSSE(s.roots.JobSigning, jobPayloadType, payload)
}

func (s *server) handleJobs(w http.ResponseWriter, r *http.Request) {
	machineID, _, authed := s.authenticatedMachine(r)
	if !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	// Done set is machine-scoped (S-NEW3): results are keyed
	// machine+"\x00"+job_id, so one machine's captured result
	// never starves the same job_id on another machine.
	s.mu.Lock()
	done := make(map[string]bool, len(s.results))
	for key := range s.results {
		done[key] = true
	}
	s.mu.Unlock()
	var buf bytes.Buffer
	buf.WriteString(`{"protocol_version":"1","server_time":`)
	st, _ := json.Marshal(nowRFC3339())
	buf.Write(st)
	buf.WriteString(`,"jobs":[`)
	first := true
	now := time.Now()
	for _, spec := range s.jobs {
		issuedJobID := spec.JobID
		if issuedJobID == "" && spec.RawEnvelope != "" {
			if id, _, jerr := labtool.JobIDFromEnvelope([]byte(spec.RawEnvelope)); jerr == nil {
				issuedJobID = id
			}
		}
		if done[machineID+"\x00"+issuedJobID] {
			continue
		}
		if spec.MachineID != "" && spec.MachineID != machineID {
			continue
		}
		// Byte-identical redelivery (B-NEW1): the first-built
		// envelope (including any minted operator
		// authorisation) is cached per (machine, job) and
		// served verbatim on every poll until the result is
		// captured, instead of re-minting a fresh
		// authorisation_id/nonce per poll.
		cacheKey := machineID + "\x00" + issuedJobID
		s.mu.Lock()
		envelope, cached := s.builtEnvelopes[cacheKey]
		s.mu.Unlock()
		if !cached {
			built, err := s.buildJobEnvelope(spec, machineID, now)
			if err != nil {
				s.logger.Printf("building job %s: %v", spec.JobID, err)
				continue
			}
			envelope = built
			s.mu.Lock()
			s.builtEnvelopes[cacheKey] = envelope
			s.mu.Unlock()
		}
		// Record issuance for result binding (S4): a result
		// for a job never issued to this machine is refused.
		s.mu.Lock()
		s.issuedJobs[cacheKey] = true
		s.mu.Unlock()
		copies := 1
		if s.hostile["replay-job"] {
			copies = 2 // hostile: redeliver the identical envelope twice
		}
		for i := 0; i < copies; i++ {
			if !first {
				buf.WriteByte(',')
			}
			first = false
			buf.Write(envelope)
		}
	}
	buf.WriteString(`]}`)
	if !s.setRequestID(w) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

// --- results ---

var resultPayloadFields = map[string]bool{
	"protocol_version": true, "job_id": true, "machine_id": true,
	"command_id": true, "catalogue_version": true, "status": true,
	"exit_code": true, "started_at": true, "finished_at": true,
	"stdout": true, "stderr": true, "data": true,
	"agent_version": true, "error": true,
}

func (s *server) handleResult(w http.ResponseWriter, r *http.Request) {
	pathJobID := r.PathValue("job_id")
	machineID, pub, authed := s.authenticatedMachine(r)
	if !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	body, ok := readBody(r, 1<<20)
	if !ok {
		s.writeError(w, http.StatusRequestEntityTooLarge, "job_invalid", "result too large")
		return
	}
	env, payload, sigBytes, ok := decodeAndCheckEnvelope(body, resultPayloadType)
	if !ok {
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed result envelope")
		return
	}
	_ = env
	fields, fieldsOK := strictObject(payload, resultPayloadFields)
	if !fieldsOK || len(fields) != len(resultPayloadFields) {
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed result payload")
		return
	}
	bodyJobID, _ := stringField(fields["job_id"])
	bodyMachine, _ := stringField(fields["machine_id"])
	if bodyJobID != pathJobID || bodyMachine != machineID {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "result for another machine or job")
		return
	}
	if !ed25519.Verify(pub, labtool.PAE(resultPayloadType, payload), sigBytes) {
		s.writeError(w, http.StatusBadRequest, "job_signature_invalid", "result signature does not verify")
		return
	}
	payloadSum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadSum[:])
	// Result binding (S4): the job must have been issued to
	// this machine by handleJobs. A never-issued job_id is
	// refused 409-as-duplicate with a zero hash — the agent
	// transmitter reads 409+duplicate with a non-matching
	// hash as its pinned terminal conflict outcome (it stops
	// retrying instead of deadlocking the queue, and the
	// result is NOT captured as stored).
	resultKey := machineID + "\x00" + pathJobID
	s.mu.Lock()
	_, issued := s.issuedJobs[resultKey]
	stored, exists := s.results[resultKey]
	s.mu.Unlock()
	var status int
	var ackStatus string
	var ackHash string
	commitStored := false
	switch {
	case !issued:
		status = http.StatusConflict
		ackStatus = "duplicate"
		ackHash = strings.Repeat("0", 64)
	case !exists:
		status = http.StatusOK
		ackStatus = "stored"
		ackHash = payloadHash
		commitStored = true
	default:
		status = http.StatusConflict
		ackStatus = "duplicate"
		ackHash = stored.payloadHash
	}
	captureStatus := ackStatus
	if !issued {
		captureStatus = "never_issued_refused"
	}
	var parsed json.RawMessage = payload
	// Capture BEFORE acking (S10): if capture fails the
	// handler answers 500 (retryable for the agent result
	// transmitter) and stores nothing — never a stored ack
	// for bytes the lab did not capture.
	if err := s.capture("results.jsonl", map[string]any{
		"received_at":    nowRFC3339(),
		"job_id":         pathJobID,
		"machine_id":     machineID,
		"payload_sha256": payloadHash,
		"ack_status":     captureStatus,
		"payload":        parsed,
	}); err != nil {
		s.writeError(w, http.StatusInternalServerError, "job_invalid", "result capture failed; retry")
		return
	}
	if commitStored {
		s.mu.Lock()
		s.results[resultKey] = &storedResult{payloadHash: payloadHash}
		// Result captured: the cached envelope is never
		// served again (B-NEW1 lifetime end).
		delete(s.builtEnvelopes, resultKey)
		s.mu.Unlock()
	}
	s.logger.Printf("result job=%s machine=%s ack=%s", pathJobID, machineID, ackStatus)
	s.writeJSON(w, status, map[string]any{
		"protocol_version": "1",
		"job_id":           pathJobID,
		"result_sha256":    ackHash,
		"status":           ackStatus,
		"server_time":      nowRFC3339(),
	})
}

type dsseWire struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

// decodeAndCheckEnvelope strictly decodes a one-signature DSSE
// envelope of the pinned payload type, returning the decoded
// payload and signature bytes.
func decodeAndCheckEnvelope(body []byte, wantType string) (dsseWire, []byte, []byte, bool) {
	var env dsseWire
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil || env.PayloadType != wantType || len(env.Signatures) != 1 {
		return env, nil, nil, false
	}
	// No trailing data (agent strictObject pattern): a second
	// token (err == nil) or a non-EOF decode error (trailing
	// garbage) both refuse.
	if _, err := dec.Token(); err != io.EOF {
		return env, nil, nil, false
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil || base64.StdEncoding.EncodeToString(payload) != env.Payload {
		return env, nil, nil, false
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return env, nil, nil, false
	}
	return env, payload, sig, true
}

// --- events and operations capture ---
//
// Dedup + validation (S3). Agent bounds (verified in
// agent/internal/checks/types.go and operations.go): events
// batch <= 50 events / 256 KiB payload; operations batch
// <= 20 updates / 256 KiB payload. Batch shape (envelope,
// signature, machine, batch id, caps) is validated BEFORE
// any acknowledgement. Dispositions:
//   - Whole-batch malformed (bad signature, wrong machine,
//     bad batch_id/sent_at, over-cap, element without a
//     partitionable identity): HTTP 400 with the in-set
//     error code (event_invalid / job_invalid). The agent
//     treats every non-200 for these channels as
//     retain-and-retry (checks engine / operations
//     delivery), never as delivery — the queue survives
//     until the server is fixed, it does not deadlock on a
//     misread ack body.
//   - Per-element invalid (identity present but shape
//     wrong): elements must carry the EXACT agent field set
//     (15 event fields / 12 operation fields) and pass the
//     agent enum/range checks mirrored in validEventElement /
//     validOperationElement below (check type/severity/state/
//     summary enums, strict-second timestamps, occurrence and
//     percent ranges, operation family/phase/cancellable/result
//     rules). Invalid elements partition into rejected
//     [{event_id, reason_code:"event_invalid"}] (the only
//     reason the agent ack decoder accepts; rejected ids
//     leave the agent queue) / operations
//     {disposition:"rejected", reason:"invalid"} — never an
//     accepted ack for a malformed element. Elements whose
//     identity itself is unpartitionable (no string
//     event_id; no operation_id/seq, or seq < 1) keep the
//     whole-batch 400 above.
//   - Redelivery: events keyed (machine,event_id) partition
//     duplicate; operations keyed
//     (machine,operation_id,seq,payload-hash) partition
//     duplicate on identical bytes and rejected
//     sequence_conflict on same key with different bytes.
// Capture happens before ack commit (S10): a capture
// failure answers 500 and commits nothing, so the agent
// retry replays the same partition decision later.

var eventBatchFields = map[string]bool{
	"protocol_version": true, "machine_id": true, "batch_id": true,
	"sent_at": true, "events": true,
}

var eventElemFields = map[string]bool{
	"protocol_version": true, "machine_id": true, "event_id": true,
	"check_id": true, "check_type": true, "state": true,
	"severity": true, "observed_at": true, "first_seen_at": true,
	"last_seen_at": true, "occurrence_count": true,
	"catalogue_version": true, "summary_code": true,
	"metrics": true, "target_id": true,
}

var operationBatchFields = map[string]bool{
	"protocol_version": true, "batch_id": true, "machine_id": true,
	"sent_at": true, "updates": true,
}

var operationElemFields = map[string]bool{
	"operation_id": true, "job_id": true, "command_id": true,
	"family": true, "seq": true, "state": true, "phase": true,
	"percent": true, "execute_at": true, "updated_at": true,
	"cancellable": true, "result": true,
}

const (
	maxEventsBatch     = 50
	maxOperationsBatch = 20
	maxBatchPayload    = 256 << 10
)

// parseSignedBatch strictly validates the batch envelope
// payload shared shape and returns batch_id plus the raw
// list elements of listField.
func parseSignedBatch(payload []byte, machineID string, allowed map[string]bool, listField string) (string, []json.RawMessage, bool) {
	if len(payload) > maxBatchPayload {
		return "", nil, false
	}
	fields, ok := strictObject(payload, allowed)
	if !ok || len(fields) != len(allowed) {
		return "", nil, false
	}
	proto, _ := stringField(fields["protocol_version"])
	bodyMachine, _ := stringField(fields["machine_id"])
	batchID, _ := stringField(fields["batch_id"])
	sentAt, _ := stringField(fields["sent_at"])
	if proto != "1" || bodyMachine != machineID || !labtool.IsUUIDv4(batchID) {
		return "", nil, false
	}
	if _, err := time.Parse(time.RFC3339, sentAt); err != nil {
		return "", nil, false
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(fields[listField], &elems); err != nil || elems == nil {
		return "", nil, false
	}
	return batchID, elems, true
}

func strictInt64Value(raw json.RawMessage) (int64, bool) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return 0, false
	}
	digits := strings.TrimPrefix(text, "-")
	if len(digits) == 0 || (len(digits) > 1 && digits[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(text, 10, 64)
	return n, err == nil
}

// --- element validation (S-NEW4) ---
//
// The validators below mirror the agent's closed wire rules
// (agent/internal/checks Event + queue decode bounds and
// agent/internal/operations Update + validateUpdate), which
// lab code cannot import (internal rule). Reason-code
// *membership* for terminal operation results stays an
// agent-side registry check; the labserver mirrors the
// shape/result pairing and the token grammar only.

var eventCheckTypes = map[string]bool{
	"disk_free_percent": true, "service_state": true,
	"certificate_expiry": true, "security_updates_pending_age": true,
	"reboot_pending_age": true, "memory_used_percent": true,
	"cpu_used_percent": true, "antivirus_state": true,
	"server_contact_age": true,
}

var eventSeverities = map[string]bool{
	"info": true, "warning": true, "critical": true,
}

var eventStates = map[string]bool{
	"opened": true, "updated": true, "resolved": true,
}

// eventSummaryCodes is the closed summary-code set from
// agent/internal/checks/types.go.
var eventSummaryCodes = map[string]bool{
	"threshold_crossed": true, "service_not_running": true,
	"service_not_stopped": true, "service_not_found": true,
	"certificate_expiring": true, "certificate_expired": true,
	"updates_pending_too_long": true, "reboot_pending_too_long": true,
	"antivirus_disabled": true, "server_contact_lost": true,
	"recovered": true, "check_removed": true, "check_disabled": true,
	"check_redefined": true, "check_unavailable": true,
	"still_failing": true,
}

const maxOccurrenceWire = 1000000

// parseStrictSecondsLab mirrors operations parseStrictSeconds:
// canonical RFC 3339 UTC at second precision, round-tripping.
func parseStrictSecondsLab(s string) bool {
	if len(s) == 0 || s[len(s)-1] != 'Z' {
		return false
	}
	t, err := time.Parse(time.RFC3339, s)
	return err == nil && t.Format(time.RFC3339) == s
}

func isLowerHex64Lab(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

// validCheckIDLab mirrors catalogue validCheckID.
func validCheckIDLab(s string) bool {
	if len(s) < 1 || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validDetailTokenLab(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// validCommandIDLab mirrors operations isCommandID.
func validCommandIDLab(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	segments := strings.Split(s, ".")
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments {
		if segment == "" || segment[0] < 'a' || segment[0] > 'z' {
			return false
		}
		for i := 1; i < len(segment); i++ {
			c := segment[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
				return false
			}
		}
	}
	return true
}

func isNullRawLab(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

// validEventElement reports whether fields (already the exact
// 15-field set) pass the agent event rules for this machine.
func validEventElement(fields map[string]json.RawMessage, machineID string) bool {
	proto, ok1 := stringField(fields["protocol_version"])
	elemMachine, ok2 := stringField(fields["machine_id"])
	eventID, ok3 := stringField(fields["event_id"])
	checkID, ok4 := stringField(fields["check_id"])
	checkType, ok5 := stringField(fields["check_type"])
	state, ok6 := stringField(fields["state"])
	severity, ok7 := stringField(fields["severity"])
	observedAt, ok8 := stringField(fields["observed_at"])
	firstSeenAt, ok9 := stringField(fields["first_seen_at"])
	lastSeenAt, ok10 := stringField(fields["last_seen_at"])
	summary, ok11 := stringField(fields["summary_code"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 || !ok10 || !ok11 {
		return false
	}
	if proto != "1" || elemMachine != machineID || !labtool.IsUUIDv4(eventID) ||
		!validCheckIDLab(checkID) || !eventCheckTypes[checkType] ||
		!eventStates[state] || !eventSeverities[severity] ||
		!eventSummaryCodes[summary] {
		return false
	}
	if !parseStrictSecondsLab(observedAt) || !parseStrictSecondsLab(firstSeenAt) ||
		!parseStrictSecondsLab(lastSeenAt) {
		return false
	}
	occ, ok := strictInt64Value(fields["occurrence_count"])
	if !ok || occ < 1 || occ > maxOccurrenceWire {
		return false
	}
	catVer, ok := strictInt64Value(fields["catalogue_version"])
	if !ok || catVer < 1 {
		return false
	}
	// metrics: an object of at most 8 integer values (the
	// agent queue cap), never null.
	metricsRaw := strings.TrimSpace(string(fields["metrics"]))
	if !strings.HasPrefix(metricsRaw, "{") {
		return false
	}
	var metrics map[string]json.RawMessage
	if err := json.Unmarshal(fields["metrics"], &metrics); err != nil || len(metrics) > 8 {
		return false
	}
	for _, v := range metrics {
		if _, ok := strictInt64Value(v); !ok {
			return false
		}
	}
	// target_id: null or the opaque 64-hex HMAC identifier.
	if !isNullRawLab(fields["target_id"]) {
		targetID, ok := stringField(fields["target_id"])
		if !ok || !isLowerHex64Lab(targetID) {
			return false
		}
	}
	return true
}

var operationFamilies = map[string]map[string]bool{
	"service_control": {
		"queued": true, "dispatching": true, "waiting_state": true,
		"verifying": true, "terminal": true,
	},
	"system_reboot": {
		"scheduled": true, "initiating": true, "awaiting_return": true,
		"verifying_boot": true, "terminal": true,
	},
	"process_terminate": {
		"queued": true, "signalling": true, "waiting_exit": true,
		"forcing": true, "terminal": true,
	},
	"updates_install": {
		"queued": true, "preparing": true, "downloading": true,
		"installing": true, "verifying": true, "terminal": true,
	},
}

var operationStates = map[string]bool{
	"admitted": true, "scheduled": true, "running": true,
	"cancelling": true, "succeeded": true, "failed": true,
	"cancelled": true, "outcome_unknown": true,
}

func operationTerminalState(state string) bool {
	switch state {
	case "succeeded", "failed", "cancelled", "outcome_unknown":
		return true
	}
	return false
}

// validOperationResult mirrors validateUpdate's result rules:
// non-terminal results are null; terminal results are the
// outcome object (or the strict updates_install object).
func validOperationResult(fields map[string]json.RawMessage, family, state string) bool {
	raw := fields["result"]
	if !operationTerminalState(state) {
		return isNullRawLab(raw)
	}
	if isNullRawLab(raw) {
		return false
	}
	if family == "updates_install" {
		return validUpdatesTerminalResult(raw)
	}
	outcomeFields := map[string]bool{
		"result": true, "reason_code": true, "detail": true,
	}
	ofields, ok := strictObject(raw, outcomeFields)
	if !ok || len(ofields) != 3 {
		return false
	}
	result, ok := stringField(ofields["result"])
	if !ok || result != state {
		return false
	}
	reasonNull := isNullRawLab(ofields["reason_code"])
	switch state {
	case "succeeded", "cancelled":
		if !reasonNull {
			return false
		}
	default:
		if reasonNull {
			return false
		}
		reason, ok := stringField(ofields["reason_code"])
		if !ok || !validDetailTokenLab(reason) {
			return false
		}
	}
	if !isNullRawLab(ofields["detail"]) {
		detail, ok := stringField(ofields["detail"])
		if !ok || !validDetailTokenLab(detail) {
			return false
		}
	}
	return true
}

// validUpdatesTerminalResult mirrors the shape-level pins of
// helperipc.ValidateUpdatesTerminalResult (exact five-field
// object, source/reboot_policy enums, bool flags, bounded
// items with the exact three-field item shape). The per-item
// rules mirror agent/internal/helperipc/updates.go:
// ParseUpdatesTerminalResult lines 250-269 (grammar-valid
// unique update_id, null-or-pinned category, pinned outcome),
// UpdateIDValid lines 52-76, UpdatesOutcomeValid lines
// 163-172 and UpdatesCategoryValid lines 174-178.
func validUpdatesTerminalResult(raw json.RawMessage) bool {
	fields, ok := strictObject(raw, map[string]bool{
		"source": true, "reboot_policy": true, "reboot_pending": true,
		"reboot_performed": true, "items": true,
	})
	if !ok || len(fields) != 5 {
		return false
	}
	source, ok1 := stringField(fields["source"])
	policy, ok2 := stringField(fields["reboot_policy"])
	if !ok1 || (source != "windows_update" && source != "packagekit") || !ok2 {
		return false
	}
	switch policy {
	case "never", "if_required_in_window", "schedule_separately":
	default:
		return false
	}
	for _, name := range []string{"reboot_pending", "reboot_performed"} {
		v := strings.TrimSpace(string(fields[name]))
		if v != "true" && v != "false" {
			return false
		}
	}
	var items []json.RawMessage
	if err := json.Unmarshal(fields["items"], &items); err != nil || items == nil || len(items) > 200 {
		return false
	}
	seen := map[string]bool{}
	for _, item := range items {
		ifields, ok := strictObject(item, map[string]bool{
			"update_id": true, "category": true, "outcome": true,
		})
		if !ok || len(ifields) != 3 {
			return false
		}
		id, ok1 := stringField(ifields["update_id"])
		if !ok1 || !validUpdateIDLab(id) {
			return false
		}
		// Category is JSON null or one pinned value
		// (helperipc updates.go:258-265, grammar at
		// 174-178); a JSON null decodes to "" through
		// stringField, so test the raw form first.
		if !isNullRawLab(ifields["category"]) {
			category, ok := stringField(ifields["category"])
			if !ok || !updatesCategoryValidLab(category) {
				return false
			}
		}
		outcome, ok3 := stringField(ifields["outcome"])
		if !ok3 || !updatesOutcomeValidLab(outcome) {
			return false
		}
		if seen[id] {
			return false
		}
		seen[id] = true
	}
	return true
}

// validUpdateIDLab mirrors helperipc.UpdateIDValid
// (agent/internal/helperipc/updates.go:52-76): 1..256 bytes,
// first char alphanumeric, the rest alphanumeric or one of
// '.' '_' '+' ':' '-'.
func validUpdateIDLab(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		if i == 0 {
			if !alpha {
				return false
			}
			continue
		}
		if !alpha && c != '.' && c != '_' && c != '+' && c != ':' && c != '-' {
			return false
		}
	}
	return true
}

// updatesOutcomeValidLab mirrors helperipc.UpdatesOutcomeValid
// (agent/internal/helperipc/updates.go:163-172): the closed
// eight-value per-item outcome set.
func updatesOutcomeValidLab(s string) bool {
	switch s {
	case "installed", "already_present", "not_applicable", "failed",
		"reboot_required", "eula_required", "interaction_required", "outcome_unknown":
		return true
	}
	return false
}

// updatesCategoryValidLab mirrors
// helperipc.UpdatesCategoryValid
// (agent/internal/helperipc/updates.go:174-178).
func updatesCategoryValidLab(s string) bool {
	return s == "security" || s == "critical" || s == "other"
}

// validOperationElement reports whether fields (already the
// exact 12-field set) pass the agent validateUpdate rules.
// seq >= 1 is guaranteed by the partition pre-check.
func validOperationElement(fields map[string]json.RawMessage) bool {
	opID, ok1 := stringField(fields["operation_id"])
	jobID, ok2 := stringField(fields["job_id"])
	commandID, ok3 := stringField(fields["command_id"])
	family, ok4 := stringField(fields["family"])
	state, ok5 := stringField(fields["state"])
	phase, ok6 := stringField(fields["phase"])
	executeAt, ok7 := stringField(fields["execute_at"])
	updatedAt, ok8 := stringField(fields["updated_at"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 {
		return false
	}
	phases, familyOK := operationFamilies[family]
	if !familyOK || !labtool.IsUUIDv4(opID) || !labtool.IsUUIDv4(jobID) ||
		!validCommandIDLab(commandID) || !operationStates[state] {
		return false
	}
	if operationTerminalState(state) {
		if phase != "terminal" {
			return false
		}
	} else if phase == "terminal" || !phases[phase] {
		return false
	}
	if !isNullRawLab(fields["percent"]) {
		pct, ok := strictInt64Value(fields["percent"])
		if !ok || pct < 0 || pct > 100 {
			return false
		}
	}
	if !parseStrictSecondsLab(executeAt) || !parseStrictSecondsLab(updatedAt) {
		return false
	}
	cancellableRaw := strings.TrimSpace(string(fields["cancellable"]))
	wantCancellable := family == "system_reboot" && state == "scheduled"
	if cancellableRaw != "true" && cancellableRaw != "false" {
		return false
	}
	if (cancellableRaw == "true") != wantCancellable {
		return false
	}
	return validOperationResult(fields, family, state)
}

// looseElementID extracts a partition identity from a raw
// element even when strict decoding fails, so malformed
// elements with a recoverable identity partition per-element
// rejected instead of failing the whole batch.
func looseStringField(raw []byte, key string) (string, bool) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return "", false
	}
	v, present := probe[key]
	if !present {
		return "", false
	}
	return stringField(v)
}

func (s *server) handleEvents(w http.ResponseWriter, r *http.Request) {
	machineID, pub, authed := s.authenticatedMachine(r)
	if !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	body, ok := readBody(r, 512<<10)
	if !ok {
		s.writeError(w, http.StatusBadRequest, "event_invalid", "malformed events batch")
		return
	}
	_, payload, sigBytes, ok := decodeAndCheckEnvelope(body, eventPayloadType)
	if !ok || !ed25519.Verify(pub, labtool.PAE(eventPayloadType, payload), sigBytes) {
		s.writeError(w, http.StatusBadRequest, "event_invalid", "events signature does not verify")
		return
	}
	batchID, elems, ok := parseSignedBatch(payload, machineID, eventBatchFields, "events")
	if !ok || len(elems) == 0 || len(elems) > maxEventsBatch {
		s.writeError(w, http.StatusBadRequest, "event_invalid", "malformed events batch")
		return
	}
	// Partition first (tentative), commit after capture. The
	// state lock is held across capture+commit so two
	// concurrent deliveries of the same event cannot both
	// partition tentative-accepted against a stale seen-set
	// (commit-before-capture race): capture failure under the
	// lock still commits nothing and answers 500.
	var accepted, duplicates []string
	var rejected []map[string]any
	seenInBatch := map[string]bool{}
	var toCommit []string
	s.mu.Lock()
	for _, elem := range elems {
		fields, fieldsOK := strictObject(elem, eventElemFields)
		if fieldsOK && len(fields) != len(eventElemFields) {
			fieldsOK = false
		}
		if !fieldsOK {
			// Malformed element shape: partition rejected
			// when the event_id is recoverable; an element
			// without a string event_id cannot be carried
			// by the ack grammar, so the batch fails whole.
			eventID, isStr := looseStringField(elem, "event_id")
			if !isStr || eventID == "" {
				s.mu.Unlock()
				s.writeError(w, http.StatusBadRequest, "event_invalid", "malformed events batch")
				return
			}
			if seenInBatch[eventID] {
				continue
			}
			seenInBatch[eventID] = true
			rejected = append(rejected, map[string]any{
				"event_id": eventID, "reason_code": "event_invalid",
			})
			continue
		}
		eventID, isStr := stringField(fields["event_id"])
		if !isStr || eventID == "" {
			s.mu.Unlock()
			s.writeError(w, http.StatusBadRequest, "event_invalid", "malformed events batch")
			return
		}
		if seenInBatch[eventID] {
			continue // ack partitions each sent id exactly once
		}
		seenInBatch[eventID] = true
		switch {
		case !validEventElement(fields, machineID):
			rejected = append(rejected, map[string]any{
				"event_id": eventID, "reason_code": "event_invalid",
			})
		case s.seenEvents[machineID+"\x00"+eventID]:
			duplicates = append(duplicates, eventID)
		default:
			accepted = append(accepted, eventID)
			toCommit = append(toCommit, eventID)
		}
	}
	if accepted == nil {
		accepted = []string{}
	}
	if duplicates == nil {
		duplicates = []string{}
	}
	if rejected == nil {
		rejected = []map[string]any{}
	}
	var parsed json.RawMessage = payload
	if err := s.capture("events.jsonl", map[string]any{
		"received_at": nowRFC3339(), "machine_id": machineID, "batch_id": batchID, "payload": parsed,
	}); err != nil {
		s.mu.Unlock()
		s.writeError(w, http.StatusInternalServerError, "event_invalid", "events capture failed; retry")
		return
	}
	for _, id := range toCommit {
		s.seenEvents[machineID+"\x00"+id] = true
	}
	s.mu.Unlock()
	s.writeJSON(w, http.StatusOK, map[string]any{
		"protocol_version":    "1",
		"machine_id":          machineID,
		"batch_id":            batchID,
		"accepted_event_ids":  accepted,
		"duplicate_event_ids": duplicates,
		"rejected":            rejected,
	})
}

func (s *server) handleOperations(w http.ResponseWriter, r *http.Request) {
	machineID, pub, authed := s.authenticatedMachine(r)
	if !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	body, ok := readBody(r, 512<<10)
	if !ok {
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed operations batch")
		return
	}
	_, payload, sigBytes, ok := decodeAndCheckEnvelope(body, operationPayloadType)
	if !ok || !ed25519.Verify(pub, labtool.PAE(operationPayloadType, payload), sigBytes) {
		s.writeError(w, http.StatusBadRequest, "job_invalid", "operations signature does not verify")
		return
	}
	batchID, elems, ok := parseSignedBatch(payload, machineID, operationBatchFields, "updates")
	if !ok || len(elems) == 0 || len(elems) > maxOperationsBatch {
		s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed operations batch")
		return
	}
	type commitEntry struct{ key, hash string }
	var results []map[string]any
	var toCommit []commitEntry
	seenInBatch := map[string]bool{}
	// State lock held across capture+commit (events race
	// note): partition, capture and commit are one atomic
	// step against the dedup store.
	s.mu.Lock()
	for _, elem := range elems {
		fields, strictOK := strictObject(elem, operationElemFields)
		exactShape := strictOK && len(fields) == len(operationElemFields)
		// Recover the partition identity (operation_id, seq):
		// from the strict fields on an exact-shape element,
		// else loosely (malformed shape, recoverable identity).
		opID, opOK := "", false
		seq, seqOK := int64(0), false
		if exactShape {
			opID, opOK = stringField(fields["operation_id"])
			seq, seqOK = strictInt64Value(fields["seq"])
		} else {
			opID, opOK = looseStringField(elem, "operation_id")
			var probe map[string]json.RawMessage
			if json.Unmarshal(elem, &probe) == nil {
				if rawSeq, present := probe["seq"]; present {
					seq, seqOK = strictInt64Value(rawSeq)
				}
			}
		}
		if !opOK || opID == "" || !seqOK || seq < 1 {
			// The agent ack grammar cannot carry an entry
			// without (operation_id, seq>=1); the whole
			// batch stays unacked (agent retains retries).
			s.mu.Unlock()
			s.writeError(w, http.StatusBadRequest, "job_invalid", "malformed operations batch")
			return
		}
		refKey := opID + "\x00" + strconv.FormatInt(seq, 10)
		if seenInBatch[refKey] {
			continue
		}
		seenInBatch[refKey] = true
		exactOK := exactShape && validOperationElement(fields)
		elemHashSum := sha256.Sum256(elem)
		elemHash := hex.EncodeToString(elemHashSum[:])
		storeKey := machineID + "|" + refKey
		switch prevHash, seen := s.seenOps[storeKey]; {
		case !exactOK:
			results = append(results, map[string]any{
				"operation_id": opID, "seq": seq,
				"disposition": "rejected", "reason": "invalid",
			})
		case seen && prevHash == elemHash:
			results = append(results, map[string]any{
				"operation_id": opID, "seq": seq, "disposition": "duplicate",
			})
		case seen:
			results = append(results, map[string]any{
				"operation_id": opID, "seq": seq,
				"disposition": "rejected", "reason": "sequence_conflict",
			})
		default:
			results = append(results, map[string]any{
				"operation_id": opID, "seq": seq, "disposition": "accepted",
			})
			toCommit = append(toCommit, commitEntry{key: storeKey, hash: elemHash})
		}
	}
	var parsed json.RawMessage = payload
	if err := s.capture("operations.jsonl", map[string]any{
		"received_at": nowRFC3339(), "machine_id": machineID, "batch_id": batchID, "payload": parsed,
	}); err != nil {
		s.mu.Unlock()
		s.writeError(w, http.StatusInternalServerError, "job_invalid", "operations capture failed; retry")
		return
	}
	for _, c := range toCommit {
		s.seenOps[c.key] = c.hash
	}
	s.mu.Unlock()
	s.writeJSON(w, http.StatusOK, map[string]any{
		"protocol_version": "1",
		"machine_id":       machineID,
		"batch_id":         batchID,
		"results":          results,
	})
}

// --- optional publication surfaces ---

func (s *server) handleRevocations(w http.ResponseWriter, r *http.Request) {
	if _, _, authed := s.authenticatedMachine(r); !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	if s.revocationsBody == nil {
		s.writeError(w, http.StatusNotFound, "job_invalid", "no revocation lists served")
		return
	}
	s.writeRawJSON(w, s.revocationsBody)
}

func (s *server) handleTrustAnchors(w http.ResponseWriter, r *http.Request) {
	if _, _, authed := s.authenticatedMachine(r); !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	if s.trustAnchorsBody == nil {
		s.writeError(w, http.StatusNotFound, "job_invalid", "no trust bundles served")
		return
	}
	s.writeRawJSON(w, s.trustAnchorsBody)
}

func (s *server) handleUpdateManifest(w http.ResponseWriter, r *http.Request) {
	if _, _, authed := s.authenticatedMachine(r); !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	if len(s.updateManifestBody) == 0 {
		s.writeError(w, http.StatusNotFound, "job_invalid", "no update manifest served")
		return
	}
	s.writeRawJSON(w, s.updateManifestBody)
}

func (s *server) handleUpdateArtefact(w http.ResponseWriter, r *http.Request) {
	if _, _, authed := s.authenticatedMachine(r); !authed {
		s.writeError(w, http.StatusForbidden, "job_wrong_target", "unknown machine certificate")
		return
	}
	if s.updateDir == "" {
		s.writeError(w, http.StatusNotFound, "job_invalid", "unknown update artefact")
		return
	}
	name := r.PathValue("path")
	data, ok := s.readUpdateArtefact(name)
	if !ok {
		s.writeError(w, http.StatusNotFound, "job_invalid", "unknown update artefact")
		return
	}
	if !s.setRequestID(w) {
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// readUpdateArtefact resolves one requested artefact name
// inside the update dir with traversal defences: backslashes
// refused, the joined path must stay under the (symlink-
// resolved) update dir, and the artefact file itself must
// not be a symlink (symlink policy: refuse, mirroring the
// agent's guarded reads).
func (s *server) readUpdateArtefact(name string) ([]byte, bool) {
	if name == "" || strings.Contains(name, "\\") || strings.Contains(name, "%5c") || strings.Contains(name, "%5C") {
		return nil, false
	}
	clean := strings.TrimPrefix(name, "/")
	if clean == "" || strings.HasPrefix(clean, "/") || filepath.IsAbs(filepath.FromSlash(clean)) {
		return nil, false
	}
	joined := filepath.Join(s.updateDir, filepath.FromSlash(clean))
	// Lexical containment first, comparing paths in the same
	// spelling (joined derives from updateDir as supplied).
	// Do not compare the symlink-resolved dir against this
	// unresolved joined path: on Windows EvalSymlinks expands
	// 8.3 short names (e.g. the RUNNER~1 temp dir on GitHub
	// windows-latest runners) to their long forms and may
	// return a \\?\ long-path form, so a resolved-vs-
	// unresolved Rel manufactures ".." segments up to the
	// common ancestor and refuses plain artefacts. The
	// resolved-vs-resolved check below canonicalises both
	// sides consistently.
	if rel, err := filepath.Rel(s.updateDir, joined); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, false
	}
	// The resolved path must remain within the update dir.
	resolvedDir, err := filepath.EvalSymlinks(s.updateDir)
	if err != nil {
		return nil, false
	}
	info, err := os.Lstat(joined)
	if err != nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false
	}
	resolvedFile, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return nil, false
	}
	relResolved, err := filepath.Rel(resolvedDir, resolvedFile)
	if err != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) {
		return nil, false
	}
	data, err := os.ReadFile(joined)
	if err != nil {
		return nil, false
	}
	return data, true
}

func (s *server) writeRawJSON(w http.ResponseWriter, body []byte) {
	if !s.setRequestID(w) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// validateCatalogueEnvelope fail-fast checks the catalogue
// file at startup: parseable one-signature DSSE envelope of
// the catalogue payload type, signature verifies under the
// catalogue root, payload format_version is 1 or 2 and
// version >= 1. It returns the catalogue version. (The
// agent remains the authority; this stops serving garbage.)
func validateCatalogueEnvelope(roots *labtool.Roots, envelope []byte) (uint64, error) {
	env, payload, sigBytes, ok := decodeAndCheckEnvelope(envelope, labtool.PayloadTypeCatalogue)
	if !ok {
		return 0, fmt.Errorf("catalogue envelope does not decode as one signed %s envelope", labtool.PayloadTypeCatalogue)
	}
	if len(env.Signatures) != 1 || env.Signatures[0].KeyID != roots.Catalogue.KeyID {
		return 0, fmt.Errorf("catalogue signer keyid does not match the catalogue root")
	}
	if !ed25519.Verify(roots.Catalogue.Pub, labtool.PAE(labtool.PayloadTypeCatalogue, payload), sigBytes) {
		return 0, fmt.Errorf("catalogue signature does not verify")
	}
	var body struct {
		FormatVersion int    `json:"format_version"`
		Version       uint64 `json:"version"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return 0, fmt.Errorf("catalogue payload is not JSON: %w", err)
	}
	if body.FormatVersion != 1 && body.FormatVersion != 2 {
		return 0, fmt.Errorf("catalogue format_version %d is not 1 or 2", body.FormatVersion)
	}
	if body.Version < 1 {
		return 0, fmt.Errorf("catalogue version %d is below 1", body.Version)
	}
	return body.Version, nil
}

// validateServerIdentity fail-fast checks cert/key pairing
// at startup: the server private key matches the server
// certificate public key, the enrolment CA key matches the
// CA certificate, and the server certificate is signed by
// the CA.
func (s *server) validateServerIdentity() error {
	serverPub, ok := s.roots.Server.Priv.Public().(ed25519.PublicKey)
	if !ok || !ed25519PublicEqual(serverPub, s.roots.ServerCert.PublicKey) {
		return fmt.Errorf("labserver: server key does not match server certificate")
	}
	caPub, ok := s.roots.EnrolmentCA.Priv.Public().(ed25519.PublicKey)
	if !ok || !ed25519PublicEqual(caPub, s.roots.CAcert.PublicKey) {
		return fmt.Errorf("labserver: enrolment CA key does not match CA certificate")
	}
	if err := s.roots.ServerCert.CheckSignatureFrom(s.roots.CAcert); err != nil {
		return fmt.Errorf("labserver: server certificate does not chain to enrolment CA: %w", err)
	}
	return nil
}

func ed25519PublicEqual(a ed25519.PublicKey, b any) bool {
	bPub, ok := b.(ed25519.PublicKey)
	if !ok || len(a) != len(bPub) {
		return false
	}
	for i := range a {
		if a[i] != bPub[i] {
			return false
		}
	}
	return true
}
