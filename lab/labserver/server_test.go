package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/lab/labtool"
)

func testRoots(t *testing.T) (*labtool.Roots, string) {
	t.Helper()
	roots, err := labtool.GenerateRoots(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := roots.WriteRoots(dir, 1, false); err != nil {
		t.Fatal(err)
	}
	return roots, dir
}

func testServer(t *testing.T) (*server, *labtool.Roots) {
	t.Helper()
	roots, dir := testRoots(t)
	catBytes, err := os.ReadFile(filepath.Join(dir, "catalogue.json"))
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(roots, catBytes, 1, nil, t.TempDir(), true, true, "", nil, nil, nil, nil, nil,
		log.New(io.Discard, "", 0))
	return srv, roots
}

func TestBuildJobEnvelopeVerifies(t *testing.T) {
	srv, roots := testServer(t)
	machineID, _ := labtool.NewUUIDv4()
	jobID, _ := labtool.NewUUIDv4()
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	spec := jobSpec{
		JobID: jobID, CommandID: "system.info",
		Parameters: json.RawMessage(`{}`), Nonce: hex.EncodeToString(nonce[:]),
	}
	envBytes, err := srv.buildJobEnvelope(spec, machineID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, payload, sigBytes, ok := decodeAndCheckEnvelope(envBytes, jobPayloadType)
	if !ok {
		t.Fatal("envelope does not decode")
	}
	if !ed25519.Verify(roots.JobSigning.Pub, labtool.PAE(jobPayloadType, payload), sigBytes) {
		t.Fatal("job signature does not verify")
	}
	var body struct {
		ProtocolVersion  string `json:"protocol_version"`
		JobID            string `json:"job_id"`
		MachineID        string `json:"machine_id"`
		CommandID        string `json:"command_id"`
		CatalogueVersion uint64 `json:"catalogue_version"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	if body.JobID != jobID || body.MachineID != machineID || body.CommandID != "system.info" || body.CatalogueVersion != 1 || body.ProtocolVersion != "1" {
		t.Fatalf("job payload mismatch: %+v", body)
	}
}

func makeCSR(t *testing.T, machineID string) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse(machineURIPrefix + machineID)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: machineID},
		URIs:    []*url.URL{uri},
	}, priv)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), priv
}

func TestEnrolTokenSingleUse(t *testing.T) {
	srv, roots := testServer(t)
	machineID, _ := labtool.NewUUIDv4()
	csrPEM, _ := makeCSR(t, machineID)
	srv.addToken("lab-token-1", time.Minute)
	doEnrol := func(token string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{
			"protocol_version": "1", "machine_id": machineID, "csr_pem": csrPEM,
			"agent_version": "0.1.0-dev", "platform": "linux", "arch": "arm64",
		})
		req := httptest.NewRequest("POST", "/v1/enrol", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.handleEnrol(rec, req)
		return rec
	}
	if rec := doEnrol("wrong-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: status %d, want 401", rec.Code)
	}
	rec := doEnrol("lab-token-1")
	if rec.Code != http.StatusCreated {
		t.Fatalf("enrol: status %d body %s", rec.Code, rec.Body.String())
	}
	var resp enrolResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.MachineID != machineID || resp.JobSigningKeyID != roots.JobSigning.KeyID {
		t.Fatalf("enrol response mismatch: %+v", resp)
	}
	block, _ := pem.Decode([]byte(resp.ClientCertificatePEM))
	if block == nil {
		t.Fatal("client certificate PEM undecodable")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(roots.CAcert)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("issued client cert does not chain to lab CA: %v", err)
	}
	// Single-use: the same token (and same machine) now fails.
	if rec := doEnrol("lab-token-1"); rec.Code == http.StatusCreated {
		t.Fatal("token reused successfully")
	}
}

func TestEventsAckPartitions(t *testing.T) {
	srv, roots := testServer(t)
	machineID, _ := labtool.NewUUIDv4()
	// Fabricate an enrolled machine: key, cert, server record.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _, err := roots.IssueClientCertificate(pub, machineID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sumArr := sha256.Sum256(der)
	sum := hex.EncodeToString(sumArr[:])
	srv.machines[machineID] = &machineRec{pub: pub, certSHA256: sum}

	batchID, _ := labtool.NewUUIDv4()
	ev1, _ := labtool.NewUUIDv4()
	ev2, _ := labtool.NewUUIDv4()
	mkEvent := func(id string) map[string]any {
		now := time.Now().UTC().Format(time.RFC3339)
		return map[string]any{
			"protocol_version": "1", "machine_id": machineID, "event_id": id,
			"check_id": "lab-memory", "check_type": "memory_used_percent",
			"state": "opened", "severity": "warning",
			"observed_at": now, "first_seen_at": now, "last_seen_at": now,
			"occurrence_count": 1, "catalogue_version": 1,
			"summary_code": "threshold_crossed", "metrics": map[string]any{}, "target_id": nil,
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"protocol_version": "1", "machine_id": machineID, "batch_id": batchID,
		"sent_at": time.Now().UTC().Format(time.RFC3339),
		"events":  []map[string]any{mkEvent(ev1), mkEvent(ev2)},
	})
	machineKey := labtool.RoleKey{Role: "machine", Priv: priv, Pub: pub, KeyID: labtool.KeyID(pub)}
	envBytes, err := labtool.SignDSSE(machineKey, eventPayloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/v1/events", bytes.NewReader(envBytes))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	rec := httptest.NewRecorder()
	srv.handleEvents(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("events: status %d body %s", rec.Code, rec.Body.String())
	}
	var ack struct {
		BatchID  string   `json:"batch_id"`
		Accepted []string `json:"accepted_event_ids"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.BatchID != batchID || len(ack.Accepted) != 2 || ack.Accepted[0] != ev1 || ack.Accepted[1] != ev2 {
		t.Fatalf("ack mismatch: %+v", ack)
	}
	// Tampered signature refuses.
	bad, _ := labtool.SignDSSE(labtool.RoleKey{Role: "x", Priv: mustKey(t), Pub: pub, KeyID: labtool.KeyID(pub)}, eventPayloadType, payload)
	req2 := httptest.NewRequest("POST", "/v1/events", bytes.NewReader(bad))
	req2.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	rec2 := httptest.NewRecorder()
	srv.handleEvents(rec2, req2)
	if rec2.Code == http.StatusOK {
		t.Fatal("forged events batch accepted")
	}
	if !strings.Contains(rec.Body.String(), "accepted_event_ids") {
		t.Fatal("ack lacks accepted_event_ids")
	}
}

func mustKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func TestLoadJobsFileForms(t *testing.T) {
	dir := t.TempDir()
	arr := filepath.Join(dir, "arr.json")
	if err := os.WriteFile(arr, []byte(`[{"command_id":"system.info"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	jobs, err := loadJobsFile(arr)
	if err != nil || len(jobs) != 1 || jobs[0].CommandID != "system.info" {
		t.Fatalf("array form: %v %+v", err, jobs)
	}
	obj := filepath.Join(dir, "obj.json")
	if err := os.WriteFile(obj, []byte(`{"jobs":[{"command_id":"system.resources","parameters":{"sample_window_ms":250}}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	jobs, err = loadJobsFile(obj)
	if err != nil || len(jobs) != 1 || jobs[0].CommandID != "system.resources" {
		t.Fatalf("object form: %v %+v", err, jobs)
	}
}
