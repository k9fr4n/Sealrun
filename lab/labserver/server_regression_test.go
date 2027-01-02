package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/lab/labtool"
)

// fakeMachine enrols a fabricated machine directly in the
// server maps (same seam the events test used).
func fakeMachine(t *testing.T, srv *server, roots *labtool.Roots) (string, *x509.Certificate, ed25519.PrivateKey) {
	t.Helper()
	machineID, _ := labtool.NewUUIDv4()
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
	sum := sha256.Sum256(der)
	srv.machines[machineID] = &machineRec{pub: pub, certSHA256: hex.EncodeToString(sum[:])}
	return machineID, cert, priv
}

func authedRequest(method, path string, body []byte, cert *x509.Certificate) *http.Request {
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	return req
}

func signedEnvelope(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, payloadType string, payload []byte) []byte {
	t.Helper()
	mk := labtool.RoleKey{Role: "machine", Priv: priv, Pub: pub, KeyID: labtool.KeyID(pub)}
	envBytes, err := labtool.SignDSSE(mk, payloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	return envBytes
}

func mkEventForTest(machineID, eventID string) map[string]any {
	now := time.Now().UTC().Format(time.RFC3339)
	return map[string]any{
		"protocol_version": "1", "machine_id": machineID, "event_id": eventID,
		"check_id": "lab-memory", "check_type": "memory_used_percent",
		"state": "opened", "severity": "warning",
		"observed_at": now, "first_seen_at": now, "last_seen_at": now,
		"occurrence_count": 1, "catalogue_version": 1,
		"summary_code": "threshold_crossed", "metrics": map[string]any{},
		"target_id": nil,
	}
}

// S3: events redelivery partitions duplicate; invalid ids
// partition rejected; oversize batch refuses whole-batch.
func TestEventsDedupAndValidation(t *testing.T) {
	srv, roots := testServer(t)
	machineID, cert, priv := fakeMachine(t, srv, roots)
	pub := priv.Public().(ed25519.PublicKey)
	batchID, _ := labtool.NewUUIDv4()
	ev1, _ := labtool.NewUUIDv4()
	ev2, _ := labtool.NewUUIDv4()
	payload, _ := json.Marshal(map[string]any{
		"protocol_version": "1", "machine_id": machineID, "batch_id": batchID,
		"sent_at": nowRFC3339(),
		"events":  []map[string]any{mkEventForTest(machineID, ev1), mkEventForTest(machineID, ev2)},
	})
	envBytes := signedEnvelope(t, priv, pub, eventPayloadType, payload)
	post := func(body []byte) *httptest.ResponseRecorder {
		req := authedRequest("POST", "/v1/events", body, cert)
		rec := httptest.NewRecorder()
		srv.handleEvents(rec, req)
		return rec
	}
	rec := post(envBytes)
	if rec.Code != http.StatusOK {
		t.Fatalf("first events post: %d %s", rec.Code, rec.Body.String())
	}
	var ack1 struct {
		Accepted   []string `json:"accepted_event_ids"`
		Duplicates []string `json:"duplicate_event_ids"`
		Rejected   []any    `json:"rejected"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ack1); err != nil {
		t.Fatal(err)
	}
	if len(ack1.Accepted) != 2 || len(ack1.Duplicates) != 0 || len(ack1.Rejected) != 0 {
		t.Fatalf("first ack partition wrong: %+v", ack1)
	}
	// Redelivery of the identical batch partitions duplicate.
	rec2 := post(envBytes)
	if rec2.Code != http.StatusOK {
		t.Fatalf("redelivery: %d %s", rec2.Code, rec2.Body.String())
	}
	var ack2 struct {
		Accepted   []string `json:"accepted_event_ids"`
		Duplicates []string `json:"duplicate_event_ids"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &ack2); err != nil {
		t.Fatal(err)
	}
	if len(ack2.Accepted) != 0 || len(ack2.Duplicates) != 2 {
		t.Fatalf("redelivery partition wrong: %+v", ack2)
	}
	// Non-UUID event_id partitions rejected (event_invalid);
	// the valid sibling is accepted.
	ev3, _ := labtool.NewUUIDv4()
	payloadBad, _ := json.Marshal(map[string]any{
		"protocol_version": "1", "machine_id": machineID, "batch_id": mustUUID(t),
		"sent_at": nowRFC3339(),
		"events":  []map[string]any{mkEventForTest(machineID, "not-a-uuid"), mkEventForTest(machineID, ev3)},
	})
	rec3 := post(signedEnvelope(t, priv, pub, eventPayloadType, payloadBad))
	if rec3.Code != http.StatusOK {
		t.Fatalf("mixed batch: %d %s", rec3.Code, rec3.Body.String())
	}
	var ack3 struct {
		Accepted []string `json:"accepted_event_ids"`
		Rejected []struct {
			EventID    string `json:"event_id"`
			ReasonCode string `json:"reason_code"`
		} `json:"rejected"`
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &ack3); err != nil {
		t.Fatal(err)
	}
	if len(ack3.Accepted) != 1 || ack3.Accepted[0] != ev3 ||
		len(ack3.Rejected) != 1 || ack3.Rejected[0].EventID != "not-a-uuid" ||
		ack3.Rejected[0].ReasonCode != "event_invalid" {
		t.Fatalf("mixed partition wrong: %+v", ack3)
	}
	// Over-cap batch (51 events) refuses whole-batch 400.
	many := make([]map[string]any, 0, 51)
	for i := 0; i < 51; i++ {
		id, _ := labtool.NewUUIDv4()
		many = append(many, mkEventForTest(machineID, id))
	}
	payloadMany, _ := json.Marshal(map[string]any{
		"protocol_version": "1", "machine_id": machineID, "batch_id": mustUUID(t),
		"sent_at": nowRFC3339(), "events": many,
	})
	rec4 := post(signedEnvelope(t, priv, pub, eventPayloadType, payloadMany))
	if rec4.Code != http.StatusBadRequest {
		t.Fatalf("51-event batch: status %d, want 400 (%s)", rec4.Code, rec4.Body.String())
	}
}

func mustUUID(t *testing.T) string {
	t.Helper()
	id, err := labtool.NewUUIDv4()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// S3: operations dedup by (machine, operation, seq,
// payload-hash); same key different bytes conflicts.
func TestOperationsDedupAndConflict(t *testing.T) {
	srv, roots := testServer(t)
	machineID, cert, priv := fakeMachine(t, srv, roots)
	pub := priv.Public().(ed25519.PublicKey)
	opID, _ := labtool.NewUUIDv4()
	jobID, _ := labtool.NewUUIDv4()
	// Agent-valid update (S-NEW4 rules): family/phase enums,
	// cancellable only for system_reboot+scheduled, terminal
	// updates carry phase terminal + the outcome object.
	mkUpdate := func(state string) map[string]any {
		u := map[string]any{
			"operation_id": opID, "job_id": jobID, "command_id": "service.start",
			"family": "service_control", "seq": 1, "state": state, "phase": "queued",
			"percent": nil, "execute_at": nowRFC3339(), "updated_at": nowRFC3339(),
			"cancellable": false, "result": nil,
		}
		if state == "succeeded" {
			u["phase"] = "terminal"
			u["result"] = map[string]any{
				"result": "succeeded", "reason_code": nil, "detail": nil,
			}
		}
		return u
	}
	mkBatch := func(updates []map[string]any) []byte {
		payload, _ := json.Marshal(map[string]any{
			"protocol_version": "1", "batch_id": mustUUID(t), "machine_id": machineID,
			"sent_at": nowRFC3339(), "updates": updates,
		})
		return signedEnvelope(t, priv, pub, operationPayloadType, payload)
	}
	post := func(body []byte) *httptest.ResponseRecorder {
		req := authedRequest("POST", "/v1/operations", body, cert)
		rec := httptest.NewRecorder()
		srv.handleOperations(rec, req)
		return rec
	}
	type opsAck struct {
		Results []struct {
			Disposition string `json:"disposition"`
			Reason      string `json:"reason"`
		} `json:"results"`
	}
	rec := post(mkBatch([]map[string]any{mkUpdate("running")}))
	if rec.Code != http.StatusOK {
		t.Fatalf("ops first: %d %s", rec.Code, rec.Body.String())
	}
	var ack opsAck
	if err := json.Unmarshal(rec.Body.Bytes(), &ack); err != nil || len(ack.Results) != 1 || ack.Results[0].Disposition != "accepted" {
		t.Fatalf("ops ack1 wrong: %+v err=%v body=%s", ack, err, rec.Body.String())
	}
	// Identical redelivery → duplicate.
	rec2 := post(mkBatch([]map[string]any{mkUpdate("running")}))
	if err := json.Unmarshal(rec2.Body.Bytes(), &ack); err != nil || len(ack.Results) != 1 || ack.Results[0].Disposition != "duplicate" {
		t.Fatalf("ops redelivery wrong: %+v body=%s", ack, rec2.Body.String())
	}
	// Same (op, seq) different payload → rejected/sequence_conflict.
	rec3 := post(mkBatch([]map[string]any{mkUpdate("succeeded")}))
	if err := json.Unmarshal(rec3.Body.Bytes(), &ack); err != nil || len(ack.Results) != 1 ||
		ack.Results[0].Disposition != "rejected" || ack.Results[0].Reason != "sequence_conflict" {
		t.Fatalf("ops conflict wrong: %+v body=%s", ack, rec3.Body.String())
	}
	// Bad operation UUID → rejected/invalid (ackable partition).
	bad := mkUpdate("running")
	bad["operation_id"] = "not-a-uuid"
	rec4 := post(mkBatch([]map[string]any{bad}))
	if err := json.Unmarshal(rec4.Body.Bytes(), &ack); err != nil || len(ack.Results) != 1 ||
		ack.Results[0].Disposition != "rejected" || ack.Results[0].Reason != "invalid" {
		t.Fatalf("ops invalid wrong: %+v body=%s", ack, rec4.Body.String())
	}
	// seq 0 cannot be ack-partitioned → whole-batch 400.
	zero := mkUpdate("running")
	op2, _ := labtool.NewUUIDv4()
	zero["operation_id"] = op2
	zero["seq"] = 0
	rec5 := post(mkBatch([]map[string]any{zero}))
	if rec5.Code != http.StatusBadRequest {
		t.Fatalf("seq=0 batch: status %d, want 400", rec5.Code)
	}
}

func resultPayloadForTest(jobID, machineID string) []byte {
	payload, _ := json.Marshal(map[string]any{
		"protocol_version": "1", "job_id": jobID, "machine_id": machineID,
		"command_id": "system.info", "catalogue_version": 1, "status": "success",
		"exit_code": 0, "started_at": nowRFC3339(), "finished_at": nowRFC3339(),
		"stdout": "", "stderr": "", "data": map[string]any{},
		"agent_version": "0.1.0", "error": nil,
	})
	return payload
}

// S4: results for never-issued jobs are refused 409 and not
// stored; issued jobs store then duplicate. S10: capture
// failure answers 500 and stores nothing.
func TestResultBindingAndCaptureFailure(t *testing.T) {
	srv, roots := testServer(t)
	machineID, cert, priv := fakeMachine(t, srv, roots)
	pub := priv.Public().(ed25519.PublicKey)
	jobID, _ := labtool.NewUUIDv4()
	payload := resultPayloadForTest(jobID, machineID)
	envBytes := signedEnvelope(t, priv, pub, resultPayloadType, payload)
	postResult := func() *httptest.ResponseRecorder {
		req := authedRequest("POST", "/v1/jobs/"+jobID+"/result", envBytes, cert)
		req.SetPathValue("job_id", jobID)
		rec := httptest.NewRecorder()
		srv.handleResult(rec, req)
		return rec
	}
	// Never issued → 409 duplicate with zero hash, not stored.
	rec := postResult()
	if rec.Code != http.StatusConflict {
		t.Fatalf("never-issued result: status %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	var ack struct {
		Status       string `json:"status"`
		ResultSHA256 string `json:"result_sha256"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Status != "duplicate" || ack.ResultSHA256 != strings.Repeat("0", 64) {
		t.Fatalf("never-issued ack wrong: %+v", ack)
	}
	srv.mu.Lock()
	storedCount := len(srv.results)
	srv.mu.Unlock()
	if storedCount != 0 {
		t.Fatal("never-issued result was stored")
	}
	// Issue it, then the same POST stores.
	srv.mu.Lock()
	srv.issuedJobs[machineID+"\x00"+jobID] = true
	srv.mu.Unlock()
	rec2 := postResult()
	if rec2.Code != http.StatusOK {
		t.Fatalf("issued result: status %d (%s)", rec2.Code, rec2.Body.String())
	}
	sum := sha256.Sum256(payload)
	if err := json.Unmarshal(rec2.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Status != "stored" || ack.ResultSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("stored ack wrong: %+v", ack)
	}
	// Again → duplicate with the stored hash.
	rec3 := postResult()
	if rec3.Code != http.StatusConflict {
		t.Fatalf("duplicate result: status %d, want 409", rec3.Code)
	}
	if err := json.Unmarshal(rec3.Body.Bytes(), &ack); err != nil {
		t.Fatal(err)
	}
	if ack.Status != "duplicate" || ack.ResultSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("duplicate ack wrong: %+v", ack)
	}
}

// S10: unwritable capture dir → results answer 500, nothing
// stored.
func TestResultCaptureFailureAnswers500(t *testing.T) {
	srv, roots := testServer(t)
	machineID, cert, priv := fakeMachine(t, srv, roots)
	pub := priv.Public().(ed25519.PublicKey)
	jobID, _ := labtool.NewUUIDv4()
	srv.mu.Lock()
	srv.issuedJobs[machineID+"\x00"+jobID] = true
	srv.mu.Unlock()
	// Point the capture dir at a regular file: MkdirAll fails.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv.outDir = blocker
	payload := resultPayloadForTest(jobID, machineID)
	envBytes := signedEnvelope(t, priv, pub, resultPayloadType, payload)
	req := authedRequest("POST", "/v1/jobs/"+jobID+"/result", envBytes, cert)
	req.SetPathValue("job_id", jobID)
	rec := httptest.NewRecorder()
	srv.handleResult(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("capture-failure result: status %d, want 500 (%s)", rec.Code, rec.Body.String())
	}
	srv.mu.Lock()
	_, stored := srv.results[machineID+"\x00"+jobID]
	srv.mu.Unlock()
	if stored {
		t.Fatal("result stored despite capture failure")
	}
}

// S4/E4: raw envelopes deliver byte-identical; replay-job
// hostile delivers twice; forged mint signs with attacker.
func TestRawEnvelopeReplayAndForgedMint(t *testing.T) {
	srv, roots := testServer(t)
	machineID, cert, _ := fakeMachine(t, srv, roots)
	jobID, _ := labtool.NewUUIDv4()
	raw, err := labtool.BuildJobEnvelope(roots.JobSigning, labtool.JobOptions{
		MachineID: machineID, JobID: jobID, CommandID: "system.info",
		CatalogueVersion: 1, ExpiresInSeconds: 60,
		IssuedAt: time.Now().Add(-2 * time.Hour), // already expired: stays expired
	})
	if err != nil {
		// Lifetime cap is 3600s in the builder; use a valid
		// long expired-by-delivery envelope instead via a
		// short-lived one built earlier — simply rebuild
		// with a fresh issue time for the identity checks.
		raw, err = labtool.BuildJobEnvelope(roots.JobSigning, labtool.JobOptions{
			MachineID: machineID, JobID: jobID, CommandID: "system.info",
			CatalogueVersion: 1, ExpiresInSeconds: 3600,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	srv.jobs = []jobSpec{{JobID: jobID, MachineID: machineID, RawEnvelope: string(raw)}}
	getJobs := func() string {
		req := authedRequest("GET", "/v1/jobs", nil, cert)
		rec := httptest.NewRecorder()
		srv.handleJobs(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("handleJobs: %d %s", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	body := getJobs()
	if !strings.Contains(body, `"payloadType":"application/vnd.sealrun.job.v1+json"`) {
		t.Fatalf("raw envelope not delivered: %s", body)
	}
	if got := strings.Count(body, string(raw)); got != 1 {
		t.Fatalf("raw envelope occurrences = %d, want 1 byte-identical delivery", got)
	}
	// Issued tracking recorded the raw job.
	srv.mu.Lock()
	issued := srv.issuedJobs[machineID+"\x00"+jobID]
	srv.mu.Unlock()
	if !issued {
		t.Fatal("raw job not recorded as issued")
	}
	// Replay hostile: two copies in one poll.
	srv.hostile["replay-job"] = true
	body2 := getJobs()
	if got := strings.Count(body2, string(raw)); got != 2 {
		t.Fatalf("replay occurrences = %d, want 2", got)
	}
	delete(srv.hostile, "replay-job")

	// Forged mint: auth envelope keyid is the attacker key.
	attacker, err := labtool.NewRoleKey("attacker")
	if err != nil {
		t.Fatal(err)
	}
	srv.attacker = &attacker
	srv.hostile["forged-operator-auth"] = true
	spec := jobSpec{
		JobID: mustUUID(t), CommandID: "service.restart",
		Parameters: json.RawMessage(`{"service_name":"fixture-svc"}`),
		Nonce:      strings.Repeat("a", 64), OperatorAuthMint: true,
	}
	envBytes, err := srv.buildJobEnvelope(spec, machineID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	keyID := authSignerKeyID(t, envBytes)
	if keyID != attacker.KeyID {
		t.Fatalf("forged auth signer = %s, want attacker %s", keyID, attacker.KeyID)
	}
	// Honest mint: operator key.
	delete(srv.hostile, "forged-operator-auth")
	envBytes2, err := srv.buildJobEnvelope(spec, machineID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if got := authSignerKeyID(t, envBytes2); got != roots.Operator.KeyID {
		t.Fatalf("minted auth signer = %s, want operator %s", got, roots.Operator.KeyID)
	}
}

func authSignerKeyID(t *testing.T, jobEnvelope []byte) string {
	t.Helper()
	_, payload, _, ok := decodeAndCheckEnvelope(jobEnvelope, jobPayloadType)
	if !ok {
		t.Fatal("job envelope does not decode")
	}
	var body struct {
		OperatorAuthorisation json.RawMessage `json:"operator_authorisation"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.OperatorAuthorisation) == 0 {
		t.Fatal("job payload has no operator_authorisation")
	}
	var authEnv struct {
		Signatures []struct {
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(body.OperatorAuthorisation, &authEnv); err != nil {
		t.Fatal(err)
	}
	if len(authEnv.Signatures) != 1 {
		t.Fatal("auth envelope signatures != 1")
	}
	return authEnv.Signatures[0].KeyID
}

// Update artefact guard: symlinks refused, backslash refused.
func TestReadUpdateArtefactGuard(t *testing.T) {
	srv, _ := testServer(t)
	dir := t.TempDir()
	srv.updateDir = dir
	if err := os.WriteFile(filepath.Join(dir, "sealrun.exe"), []byte("agent"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.readUpdateArtefact("sealrun.exe"); !ok {
		t.Fatal("plain artefact refused")
	}
	if _, ok := srv.readUpdateArtefact(`..\sealrun.exe`); ok {
		t.Fatal("backslash traversal accepted")
	}
	if _, ok := srv.readUpdateArtefact("../outside"); ok {
		t.Fatal("dot-dot traversal accepted")
	}
	// Symlinked artefact file refused (policy: refuse symlinks).
	if err := os.Symlink(filepath.Join(dir, "sealrun.exe"), filepath.Join(dir, "link.exe")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, ok := srv.readUpdateArtefact("link.exe"); ok {
		t.Fatal("symlinked artefact accepted")
	}
}

// Startup validation: garbage catalogue and mismatched
// identity fail fast.
func TestStartupValidation(t *testing.T) {
	srv, roots := testServer(t)
	if _, err := validateCatalogueEnvelope(roots, []byte("{}")); err == nil {
		t.Fatal("garbage catalogue accepted at startup validation")
	}
	good, _, err := labtool.BuildCatalogue(roots.Catalogue, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	version, err := validateCatalogueEnvelope(roots, good)
	if err != nil || version != 1 {
		t.Fatalf("valid catalogue refused: version=%d err=%v", version, err)
	}
	other, err := labtool.NewRoleKey("other")
	if err != nil {
		t.Fatal(err)
	}
	wrongSigner, _, err := labtool.BuildCatalogue(other, 1, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateCatalogueEnvelope(roots, wrongSigner); err == nil {
		t.Fatal("catalogue signed by a foreign key accepted")
	}
	if err := srv.validateServerIdentity(); err != nil {
		t.Fatalf("valid identity refused: %v", err)
	}
}

// pollJobsRaw returns the raw job envelopes of one GET /v1/jobs.
func pollJobsRaw(t *testing.T, srv *server, cert *x509.Certificate) []json.RawMessage {
	t.Helper()
	req := authedRequest("GET", "/v1/jobs", nil, cert)
	rec := httptest.NewRecorder()
	srv.handleJobs(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("handleJobs: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Jobs []json.RawMessage `json:"jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	return body.Jobs
}

func authorisationIDOf(t *testing.T, jobEnvelope []byte) string {
	t.Helper()
	_, payload, _, ok := decodeAndCheckEnvelope(jobEnvelope, jobPayloadType)
	if !ok {
		t.Fatal("job envelope does not decode")
	}
	var body struct {
		OperatorAuthorisation json.RawMessage `json:"operator_authorisation"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.OperatorAuthorisation) == 0 {
		t.Fatal("job payload has no operator_authorisation")
	}
	var authEnv struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(body.OperatorAuthorisation, &authEnv); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(authEnv.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var auth struct {
		AuthorisationID string `json:"authorisation_id"`
	}
	if err := json.Unmarshal(raw, &auth); err != nil {
		t.Fatal(err)
	}
	return auth.AuthorisationID
}

// B-NEW1: minted operator authorisations are cached per
// (job, machine); every poll redelivers byte-identical bytes
// (same authorisation_id) until the result is captured, then
// the spec is no longer served.
func TestMintedEnvelopeByteIdenticalAcrossPolls(t *testing.T) {
	srv, roots := testServer(t)
	machineID, cert, priv := fakeMachine(t, srv, roots)
	pub := priv.Public().(ed25519.PublicKey)
	jobID := mustUUID(t)
	srv.jobs = []jobSpec{{
		JobID: jobID, CommandID: "service.restart",
		Parameters:       json.RawMessage(`{"service_name":"fixture-svc"}`),
		Nonce:            strings.Repeat("a", 64),
		OperatorAuthMint: true,
	}}
	first := pollJobsRaw(t, srv, cert)
	if len(first) != 1 {
		t.Fatalf("first poll jobs = %d, want 1", len(first))
	}
	second := pollJobsRaw(t, srv, cert)
	if len(second) != 1 {
		t.Fatalf("second poll jobs = %d, want 1", len(second))
	}
	if !bytes.Equal(first[0], second[0]) {
		t.Fatalf("minted envelope changed across polls:\n%s\n%s", first[0], second[0])
	}
	if authorisationIDOf(t, first[0]) != authorisationIDOf(t, second[0]) {
		t.Fatal("authorisation_id changed across polls")
	}
	// Capture the result: the spec must no longer be served.
	payload := resultPayloadForTest(jobID, machineID)
	envBytes := signedEnvelope(t, priv, pub, resultPayloadType, payload)
	req := authedRequest("POST", "/v1/jobs/"+jobID+"/result", envBytes, cert)
	req.SetPathValue("job_id", jobID)
	rec := httptest.NewRecorder()
	srv.handleResult(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("result post: %d %s", rec.Code, rec.Body.String())
	}
	if jobs := pollJobsRaw(t, srv, cert); len(jobs) != 0 {
		t.Fatalf("spec still served after result capture: %d jobs", len(jobs))
	}
}

// S-NEW3: results are machine-scoped; the same job_id on two
// machines stores independently and neither starves the other.
func TestResultsMachineScoped(t *testing.T) {
	srv, roots := testServer(t)
	machineA, certA, privA := fakeMachine(t, srv, roots)
	machineB, certB, privB := fakeMachine(t, srv, roots)
	jobID := mustUUID(t)
	srv.jobs = []jobSpec{{
		JobID: jobID, CommandID: "system.info",
		Parameters: json.RawMessage(`{}`), Nonce: strings.Repeat("b", 64),
	}}
	postResult := func(machineID string, cert *x509.Certificate, priv ed25519.PrivateKey) (int, map[string]any) {
		payload := resultPayloadForTest(jobID, machineID)
		envBytes := signedEnvelope(t, priv, priv.Public().(ed25519.PublicKey), resultPayloadType, payload)
		req := authedRequest("POST", "/v1/jobs/"+jobID+"/result", envBytes, cert)
		req.SetPathValue("job_id", jobID)
		rec := httptest.NewRecorder()
		srv.handleResult(rec, req)
		var ack map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &ack)
		return rec.Code, ack
	}
	// Issue to both machines via real polls (per-machine cache).
	if jobs := pollJobsRaw(t, srv, certA); len(jobs) != 1 {
		t.Fatalf("machine A poll jobs = %d, want 1", len(jobs))
	}
	if jobs := pollJobsRaw(t, srv, certB); len(jobs) != 1 {
		t.Fatalf("machine B poll jobs = %d, want 1", len(jobs))
	}
	codeA, ackA := postResult(machineA, certA, privA)
	if codeA != http.StatusOK || ackA["status"] != "stored" {
		t.Fatalf("machine A result: code=%d ack=%v", codeA, ackA)
	}
	// A is done; B must still be served the job (no cross-starve).
	if jobs := pollJobsRaw(t, srv, certA); len(jobs) != 0 {
		t.Fatalf("machine A still served after its result: %d jobs", len(jobs))
	}
	if jobs := pollJobsRaw(t, srv, certB); len(jobs) != 1 {
		t.Fatalf("machine B starved by machine A result: %d jobs, want 1", len(jobs))
	}
	codeB, ackB := postResult(machineB, certB, privB)
	if codeB != http.StatusOK || ackB["status"] != "stored" {
		t.Fatalf("machine B result: code=%d ack=%v (cross-machine duplicate?)", codeB, ackB)
	}
	if ackA["result_sha256"] == ackB["result_sha256"] {
		t.Fatal("both machines acked with the same stored hash")
	}
	if jobs := pollJobsRaw(t, srv, certB); len(jobs) != 0 {
		t.Fatalf("machine B still served after its result: %d jobs", len(jobs))
	}
}

// S-NEW4 (events): exact field set + agent enum/range checks;
// every malformed element class partitions rejected
// event_invalid, never accepted.
func TestEventsElementValidationRejected(t *testing.T) {
	srv, roots := testServer(t)
	machineID, cert, priv := fakeMachine(t, srv, roots)
	pub := priv.Public().(ed25519.PublicKey)
	post := func(elems []map[string]any) (int, string) {
		payload, _ := json.Marshal(map[string]any{
			"protocol_version": "1", "machine_id": machineID, "batch_id": mustUUID(t),
			"sent_at": nowRFC3339(), "events": elems,
		})
		envBytes := signedEnvelope(t, priv, pub, eventPayloadType, payload)
		req := authedRequest("POST", "/v1/events", envBytes, cert)
		rec := httptest.NewRecorder()
		srv.handleEvents(rec, req)
		return rec.Code, rec.Body.String()
	}
	cases := []struct {
		name   string
		mutate func(ev map[string]any)
	}{
		{"bad severity", func(ev map[string]any) { ev["severity"] = "fatal" }},
		{"bad check type", func(ev map[string]any) { ev["check_type"] = "bogus_type" }},
		{"bad state", func(ev map[string]any) { ev["state"] = "pending" }},
		{"bad summary code", func(ev map[string]any) { ev["summary_code"] = "made_up" }},
		{"occurrence zero", func(ev map[string]any) { ev["occurrence_count"] = 0 }},
		{"occurrence over cap", func(ev map[string]any) { ev["occurrence_count"] = 1000001 }},
		{"bad timestamp", func(ev map[string]any) { ev["observed_at"] = "2027-01-02 10:00:00" }},
		{"fractional timestamp", func(ev map[string]any) { ev["first_seen_at"] = "2027-01-02T10:00:00.5Z" }},
		{"offset timestamp", func(ev map[string]any) { ev["last_seen_at"] = "2027-01-02T10:00:00+01:00" }},
		{"metrics over cap", func(ev map[string]any) {
			m := map[string]any{}
			for i := 0; i < 9; i++ {
				m["m_"+string(rune('a'+i))] = 1
			}
			ev["metrics"] = m
		}},
		{"metrics non-integer", func(ev map[string]any) { ev["metrics"] = map[string]any{"x": "one"} }},
		{"target id not hex64", func(ev map[string]any) { ev["target_id"] = "not-hex" }},
		{"missing field", func(ev map[string]any) { delete(ev, "severity") }},
		{"extra field", func(ev map[string]any) { ev["bogus"] = 1 }},
		{"wrong machine", func(ev map[string]any) { ev["machine_id"] = mustUUID(t) }},
		{"bad protocol version", func(ev map[string]any) { ev["protocol_version"] = "2" }},
		{"catalogue version zero", func(ev map[string]any) { ev["catalogue_version"] = 0 }},
		{"bad check id grammar", func(ev map[string]any) { ev["check_id"] = "Bad ID!" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			evID := mustUUID(t)
			ev := mkEventForTest(machineID, evID)
			tc.mutate(ev)
			code, body := post([]map[string]any{ev})
			if code != http.StatusOK {
				t.Fatalf("status %d, want 200 partition (%s)", code, body)
			}
			var ack struct {
				Accepted []string `json:"accepted_event_ids"`
				Rejected []struct {
					EventID    string `json:"event_id"`
					ReasonCode string `json:"reason_code"`
				} `json:"rejected"`
			}
			if err := json.Unmarshal([]byte(body), &ack); err != nil {
				t.Fatal(err)
			}
			if len(ack.Accepted) != 0 || len(ack.Rejected) != 1 ||
				ack.Rejected[0].EventID != evID || ack.Rejected[0].ReasonCode != "event_invalid" {
				t.Fatalf("ack = %+v, want single event_invalid rejection of %s", ack, evID)
			}
		})
	}
	// Mixed batch: valid sibling still accepted.
	goodID := mustUUID(t)
	badID := mustUUID(t)
	bad := mkEventForTest(machineID, badID)
	bad["severity"] = "fatal"
	code, body := post([]map[string]any{mkEventForTest(machineID, goodID), bad})
	if code != http.StatusOK || !strings.Contains(body, goodID) || !strings.Contains(body, badID) {
		t.Fatalf("mixed batch: code=%d body=%s", code, body)
	}
}

// S-NEW4 (operations): exact field set + agent enum/range
// checks; every malformed element class partitions
// rejected/invalid, never accepted.
func TestOperationsElementValidationRejected(t *testing.T) {
	srv, roots := testServer(t)
	machineID, cert, priv := fakeMachine(t, srv, roots)
	pub := priv.Public().(ed25519.PublicKey)
	validUpdate := func(opID string) map[string]any {
		return map[string]any{
			"operation_id": opID, "job_id": mustUUID(t), "command_id": "service.start",
			"family": "service_control", "seq": 1, "state": "running", "phase": "queued",
			"percent": nil, "execute_at": nowRFC3339(), "updated_at": nowRFC3339(),
			"cancellable": false, "result": nil,
		}
	}
	post := func(updates []map[string]any) (int, string) {
		payload, _ := json.Marshal(map[string]any{
			"protocol_version": "1", "batch_id": mustUUID(t), "machine_id": machineID,
			"sent_at": nowRFC3339(), "updates": updates,
		})
		envBytes := signedEnvelope(t, priv, pub, operationPayloadType, payload)
		req := authedRequest("POST", "/v1/operations", envBytes, cert)
		rec := httptest.NewRecorder()
		srv.handleOperations(rec, req)
		return rec.Code, rec.Body.String()
	}
	type opsAck struct {
		Results []struct {
			OperationID string `json:"operation_id"`
			Seq         int64  `json:"seq"`
			Disposition string `json:"disposition"`
			Reason      string `json:"reason"`
		} `json:"results"`
	}
	assertRejected := func(t *testing.T, upd map[string]any, opID string) {
		t.Helper()
		code, body := post([]map[string]any{upd})
		if code != http.StatusOK {
			t.Fatalf("status %d, want 200 partition (%s)", code, body)
		}
		var ack opsAck
		if err := json.Unmarshal([]byte(body), &ack); err != nil {
			t.Fatal(err)
		}
		if len(ack.Results) != 1 || ack.Results[0].OperationID != opID ||
			ack.Results[0].Disposition != "rejected" || ack.Results[0].Reason != "invalid" {
			t.Fatalf("ack = %+v, want single rejected/invalid for %s", ack, opID)
		}
	}
	cases := []struct {
		name   string
		mutate func(u map[string]any)
	}{
		{"bad family", func(u map[string]any) { u["family"] = "service" }},
		{"bad state", func(u map[string]any) { u["state"] = "pending" }},
		{"phase outside family", func(u map[string]any) { u["phase"] = "running" }},
		{"percent over range", func(u map[string]any) { u["percent"] = 101 }},
		{"percent fractional", func(u map[string]any) { u["percent"] = 1.5 }},
		{"bad execute_at", func(u map[string]any) { u["execute_at"] = "now" }},
		{"bad updated_at", func(u map[string]any) { u["updated_at"] = "2027-01-02T10:00:00.25Z" }},
		{"cancellable mismatch", func(u map[string]any) { u["cancellable"] = true }},
		{"non-terminal result", func(u map[string]any) { u["result"] = map[string]any{"result": "running"} }},
		{"bad command grammar", func(u map[string]any) { u["command_id"] = "nodot" }},
		{"job id not uuid", func(u map[string]any) { u["job_id"] = "not-a-uuid" }},
		{"missing field", func(u map[string]any) { delete(u, "phase") }},
		{"extra field", func(u map[string]any) { u["bogus"] = 1 }},
		{"terminal phase mismatch", func(u map[string]any) {
			u["state"] = "failed"
			u["result"] = map[string]any{"result": "failed", "reason_code": "execution_failed", "detail": nil}
		}},
		{"terminal result null", func(u map[string]any) {
			u["state"] = "succeeded"
			u["phase"] = "terminal"
		}},
		{"terminal outcome mismatch", func(u map[string]any) {
			u["state"] = "succeeded"
			u["phase"] = "terminal"
			u["result"] = map[string]any{"result": "failed", "reason_code": nil, "detail": nil}
		}},
		{"terminal reason missing", func(u map[string]any) {
			u["state"] = "failed"
			u["phase"] = "terminal"
			u["result"] = map[string]any{"result": "failed", "reason_code": nil, "detail": nil}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opID := mustUUID(t)
			upd := validUpdate(opID)
			tc.mutate(upd)
			assertRejected(t, upd, opID)
		})
	}
	// Controls: valid running and valid terminal updates are
	// accepted (terminal failed carries its reason_code).
	{
		opID := mustUUID(t)
		code, body := post([]map[string]any{validUpdate(opID)})
		var ack opsAck
		if err := json.Unmarshal([]byte(body), &ack); err != nil {
			t.Fatal(err)
		}
		if code != http.StatusOK || len(ack.Results) != 1 || ack.Results[0].Disposition != "accepted" {
			t.Fatalf("valid running update: code=%d ack=%+v body=%s", code, ack, body)
		}
	}
	{
		opID := mustUUID(t)
		upd := validUpdate(opID)
		upd["state"] = "failed"
		upd["phase"] = "terminal"
		upd["result"] = map[string]any{"result": "failed", "reason_code": "execution_failed", "detail": nil}
		code, body := post([]map[string]any{upd})
		var ack opsAck
		if err := json.Unmarshal([]byte(body), &ack); err != nil {
			t.Fatal(err)
		}
		if code != http.StatusOK || len(ack.Results) != 1 || ack.Results[0].Disposition != "accepted" {
			t.Fatalf("valid terminal update: code=%d ack=%+v body=%s", code, ack, body)
		}
	}
}

// S-NEW6: trailing data after a strict object or a DSSE
// envelope is refused (consume-then-EOF probe).
func TestTrailingDataRefused(t *testing.T) {
	allowed := map[string]bool{"a": true}
	if _, ok := strictObject([]byte(`{"a":1} garbage`), allowed); ok {
		t.Fatal("trailing garbage after object accepted")
	}
	if _, ok := strictObject([]byte(`{"a":1} {"b":2}`), allowed); ok {
		t.Fatal("trailing object after object accepted")
	}
	if _, ok := strictObject([]byte(`{"a":1}`), allowed); !ok {
		t.Fatal("plain object refused")
	}
	srv, roots := testServer(t)
	_, cert, priv := fakeMachine(t, srv, roots)
	pub := priv.Public().(ed25519.PublicKey)
	payload := resultPayloadForTest(mustUUID(t), mustUUID(t))
	envBytes := signedEnvelope(t, priv, pub, resultPayloadType, payload)
	if _, _, _, ok := decodeAndCheckEnvelope(envBytes, resultPayloadType); !ok {
		t.Fatal("valid envelope refused")
	}
	if _, _, _, ok := decodeAndCheckEnvelope(append(append([]byte{}, envBytes...), []byte(" garbage")...), resultPayloadType); ok {
		t.Fatal("envelope with trailing garbage accepted")
	}
	if _, _, _, ok := decodeAndCheckEnvelope(append(append([]byte{}, envBytes...), []byte(" {}")...), resultPayloadType); ok {
		t.Fatal("envelope with trailing object accepted")
	}
	// Through the handler: a trailing-garbage events envelope
	// is a whole-batch 400, never an ack.
	req := authedRequest("POST", "/v1/events", append(append([]byte{}, envBytes...), []byte(" x")...), cert)
	rec := httptest.NewRecorder()
	srv.handleEvents(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("trailing-garbage events envelope acked")
	}
}

// NIT: jobs-file strict decoding (unknown/duplicate fields,
// trailing data) and raw_envelope identity consistency are
// startup errors.
func TestLoadJobsFileStrictAndRawMismatch(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, content := range map[string]string{
		"unknown spec field":  `[{"command_id":"system.info","bogus":1}]`,
		"duplicate spec key":  `[{"command_id":"system.info","command_id":"system.resources"}]`,
		"trailing garbage":    `[{"command_id":"system.info"}] garbage`,
		"wrapper extra field": `{"jobs":[],"extra":1}`,
		"wrapper dup jobs":    `{"jobs":[],"jobs":[]}`,
	} {
		if _, err := loadJobsFile(write("jobs.json", content)); err == nil {
			t.Fatalf("%s: jobs file accepted", name)
		}
	}
	if jobs, err := loadJobsFile(write("jobs.json", `[{"command_id":"system.info"}]`)); err != nil || len(jobs) != 1 {
		t.Fatalf("clean jobs file refused: %v (%+v)", err, jobs)
	}
	// Raw-envelope identity consistency at startup resolution.
	srv, roots := testServer(t)
	_ = srv
	machineID := mustUUID(t)
	jobID := mustUUID(t)
	raw, err := labtool.BuildJobEnvelope(roots.JobSigning, labtool.JobOptions{
		MachineID: machineID, JobID: jobID, CommandID: "system.info",
		CatalogueVersion: 1, ExpiresInSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := resolveRawEnvelopeSpec(jobSpec{RawEnvelope: string(raw)})
	if err != nil || resolved.JobID != jobID || resolved.MachineID != machineID {
		t.Fatalf("undeclared raw spec resolution: %+v err=%v", resolved, err)
	}
	if _, err := resolveRawEnvelopeSpec(jobSpec{JobID: mustUUID(t), RawEnvelope: string(raw)}); err == nil {
		t.Fatal("job_id mismatch with raw_envelope accepted")
	}
	if _, err := resolveRawEnvelopeSpec(jobSpec{MachineID: mustUUID(t), RawEnvelope: string(raw)}); err == nil {
		t.Fatal("machine_id mismatch with raw_envelope accepted")
	}
	if _, err := resolveRawEnvelopeSpec(jobSpec{JobID: jobID, MachineID: machineID, RawEnvelope: string(raw)}); err != nil {
		t.Fatalf("matching raw spec refused: %v", err)
	}
}

// L1: validUpdatesTerminalResult must mirror the agent's
// per-item rules (helperipc/updates.go ParseUpdatesTerminalResult
// lines 250-269): category is JSON null or one of
// security|critical|other, outcome is one of the closed
// eight values, and update_id matches UpdateIDValid. Pre-fix
// the lab mirror required a non-empty category string (so a
// null category was rejected) and accepted any non-empty
// category/outcome/update_id strings (so bogus values were
// accepted).
func TestValidUpdatesTerminalResultMirror(t *testing.T) {
	mk := func(item string) json.RawMessage {
		return json.RawMessage(`{"source":"windows_update","reboot_policy":"never","reboot_pending":false,"reboot_performed":false,"items":[` + item + `]}`)
	}
	cases := []struct {
		name string
		raw  json.RawMessage
		want bool
	}{
		{"valid full element", mk(`{"update_id":"abc-123:1","category":"security","outcome":"installed"}`), true},
		{"null category", mk(`{"update_id":"abc-123:1","category":null,"outcome":"failed"}`), true},
		{"bogus category", mk(`{"update_id":"abc-123:1","category":"bogus","outcome":"installed"}`), false},
		{"bogus outcome", mk(`{"update_id":"abc-123:1","category":"other","outcome":"bogus"}`), false},
		{"bogus update_id", mk(`{"update_id":"bad id!","category":"other","outcome":"installed"}`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := validUpdatesTerminalResult(tc.raw); got != tc.want {
				t.Fatalf("validUpdatesTerminalResult = %v, want %v (%s)", got, tc.want, tc.raw)
			}
		})
	}
}
