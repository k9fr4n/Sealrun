package e2e

// Phase-2 end-to-end suite: a positive control and the pinned
// compromised-server negative scenarios, driven over real mTLS
// against the reference server fixture. Every subtest is
// parallel and isolated (own server, keys, ports and temp dirs).
//
// Two pinned expectations from the issue table are superseded by
// merged sibling contracts discovered while building this suite;
// both are called out here and in the PR so the maintainer can
// adjudicate:
//   - Oversized catalogue responses are transport-class failures
//     with no audit entry (protocol §2; docs/catalogue-sync.md;
//     cataloguesync oversized-body test), not catalogue_invalid
//     rejections.
//   - Job-retrieval pipeline rejections at steps 8-12 are
//     pre-admission: exactly one delivery audit entry, no job
//     record and no transmitted result (docs/job-verification.md
//     Option A), rather than a rejected record with a transmitted
//     rejection result. Non-execution is proven identically.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- shared helpers ---

func makeP2Catalogue(t *testing.T, srv *refServer, version uint64, commands []catalogueCommandEntry) signedCatalogue {
	t.Helper()
	payload := marshalCataloguePayload(t, version, commands)
	return signCatalogue(t, srv.catPriv, srv.catPub, payload)
}

func p2BaselineCatV1(t *testing.T, srv *refServer) signedCatalogue {
	t.Helper()
	return makeP2Catalogue(t, srv, 1, []catalogueCommandEntry{commandEntry("system.info", "read-only", 30)})
}

func p2WaitSynced(t *testing.T, ag *p2Agent, version uint64, payloadHash, signer string) {
	t.Helper()
	ag.waitFor("catalogue state at version", func() bool {
		st, _, ok := ag.catalogueState()
		return ok && st.LastAcceptedVersion == version && st.CatalogueSHA256 == payloadHash && st.SignerKeyID == signer
	})
}

func p2WaitHeartbeats(t *testing.T, ag *p2Agent, atLeast int) {
	t.Helper()
	ag.waitFor("heartbeat observed server-side", func() bool {
		return len(ag.srv.heartbeatLog()) >= atLeast
	})
}

func p2WaitNextJobsPoll(t *testing.T, ag *p2Agent, afterCount int) {
	t.Helper()
	ag.waitFor("next jobs poll after clearing", func() bool {
		return ag.srv.countRequests("GET", "/v1/jobs") > afterCount
	})
}

// p2WaitAudit waits until at least one audit entry matches pred
// (>=1) and returns the matching entries at that moment.
func p2WaitAudit(t *testing.T, ag *p2Agent, what string, pred func(auditEntryBody) bool) []auditEntryBody {
	t.Helper()
	var found []auditEntryBody
	ag.waitFor(what, func() bool {
		found = auditMatching(ag.auditEntries(), pred)
		return len(found) >= 1
	})
	return found
}

func p2AssertDelivery(t *testing.T, e auditEntryBody, code, jobID, commandID, signer string, catVersion uint64, paramHash string) {
	t.Helper()
	if e.Event != "rejection" || e.Status != "rejected" || e.ExitCode != 3 || e.ReasonCode != code {
		t.Errorf("%s: delivery entry = event %q status %q exit %d code %q, want rejection/rejected/3/%q: %+v",
			t.Name(), e.Event, e.Status, e.ExitCode, e.ReasonCode, code, e)
	}
	if e.JobID != jobID || e.CommandID != commandID || e.SignerKeyID != signer || e.CatalogueVersion != catVersion {
		t.Errorf("%s: delivery entry identifiers = job %q command %q signer %q cat %d, want job %q command %q signer %q cat %d",
			t.Name(), e.JobID, e.CommandID, e.SignerKeyID, e.CatalogueVersion, jobID, commandID, signer, catVersion)
	}
	if e.ParameterNames == nil {
		t.Errorf("%s: delivery entry parameter_names is null, want []", t.Name())
	}
	if e.ParametersSHA256 != paramHash {
		t.Errorf("%s: delivery entry parameters_sha256 %q, want %q", t.Name(), e.ParametersSHA256, paramHash)
	}
}

func p2Baseline(t *testing.T, srv *refServer, cat signedCatalogue, mode string, allowed []string) *p2Agent {
	t.Helper()
	srv.serveCatalogueBytes(cat.envelope)
	ag := newP2Agent(t, srv, mode, allowed)
	ag.enrolOK()
	ag.startServe()
	p2WaitSynced(t, ag, catVersionOf(cat), cat.payloadHash, cat.keyID)
	p2WaitHeartbeats(t, ag, 1)
	return ag
}

func catVersionOf(cat signedCatalogue) uint64 {
	// The payload is the only place the version is recorded;
	// decode it test-locally.
	var body cataloguePayloadBody
	if err := json.Unmarshal(decodeB64Payload(cat.envelope), &body); err != nil {
		return 0
	}
	return body.Version
}

func decodeB64Payload(envelope []byte) []byte {
	var env dsseEnvelopeBody
	if err := json.Unmarshal(envelope, &env); err != nil {
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil
	}
	return raw
}

func p2EmptyParamsHash() string { return sha256Hex([]byte(`{}`)) }

// p2RejectionScenario serves one bad job, waits for its single
// delivery audit entry, clears the served jobs and waits for a
// subsequent empty poll, so later polls cannot redeliver it.
func p2ServeBadJob(t *testing.T, ag *p2Agent, envelope []byte) {
	t.Helper()
	ag.srv.serveJobs([][]byte{envelope})
}

func p2ClearAndNextPoll(t *testing.T, ag *p2Agent) {
	t.Helper()
	after := ag.srv.countRequests("GET", "/v1/jobs")
	ag.srv.clearJobs()
	p2WaitNextJobsPoll(t, ag, after)
}

// --- the suite ---

func TestPhase2ReferenceServer(t *testing.T) {
	// Positive control: enrol -> heartbeat -> catalogue v1 ->
	// system.info executed once -> signed result stored and
	// acknowledged, with every artefact asserted.
	t.Run("positive_control", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})

		// Catalogue anti-rollback state (step 3 evidence).
		st, _, ok := ag.catalogueState()
		if !ok || st.LastAcceptedVersion != 1 || st.CatalogueSHA256 != cat.payloadHash || st.SignerKeyID != srv.catKeyID {
			t.Fatalf("%s: catalogue state = %+v ok=%v, want v1/%s/%s", t.Name(), st, ok, cat.payloadHash, srv.catKeyID)
		}

		heartbeatsBefore := len(srv.heartbeatLog())
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID})
		env := signJob(t, srv, payload)
		ag.serveJobAndWaitAcked(env, spec.JobID)

		// Job record (step 4).
		rec, recOK := ag.jobRecord(spec.JobID)
		if !recOK {
			t.Fatalf("%s: job record missing after ack; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
		}
		if rec.State != "completed" || rec.StartedAt == nil || rec.FinishedAt == nil || rec.ResultAckedAt == nil {
			t.Errorf("%s: record = state %q started %v finished %v acked %v, want completed with all stamps",
				t.Name(), rec.State, rec.StartedAt, rec.FinishedAt, rec.ResultAckedAt)
		}
		if rec.CatalogueVersion != 1 || rec.SignerKeyID != srv.jobKeyID || rec.MachineID != ag.machineID ||
			rec.JobPayloadSHA256 != sha256Hex(payload) || rec.Nonce != spec.Nonce || rec.RejectionCode != "" {
			t.Errorf("%s: record bindings wrong: %+v", t.Name(), rec)
		}
		if rec.Result == nil || rec.Result.Status != "success" || rec.Result.ExitCode != 0 || rec.Result.Error != nil {
			t.Fatalf("%s: stored result = %+v, want success/0/no error", t.Name(), rec.Result)
		}
		if rec.Result.AgentVersion != stampedVersion {
			t.Errorf("%s: result agent_version %q, want stamped %q", t.Name(), rec.Result.AgentVersion, stampedVersion)
		}
		ag.assertSystemInfoData(rec.Result.Data)

		// Server-side result (step 5): exactly one POST, signature
		// verified by the handler, payload bindings exact.
		attempts := srv.attemptsFor(spec.JobID)
		if len(attempts) != 1 {
			t.Fatalf("%s: server result attempts = %d, want exactly 1", t.Name(), len(attempts))
		}
		att := attempts[0]
		if att.Parsed == nil {
			t.Fatalf("%s: server could not parse the transmitted result payload", t.Name())
		}
		wantSHA := sha256Hex(payloadOfResult(att))
		if att.PayloadSHA != wantSHA || srv.storedHash(spec.JobID) != wantSHA {
			t.Errorf("%s: result hash server=%q stored=%q harness-computed=%q", t.Name(), att.PayloadSHA, srv.storedHash(spec.JobID), wantSHA)
		}
		p := att.Parsed
		if p.ProtocolVersion != "1" || p.JobID != spec.JobID || p.MachineID != ag.machineID ||
			p.CommandID != "system.info" || p.CatalogueVersion != 1 || p.Status != "success" ||
			p.ExitCode != 0 || p.AgentVersion != stampedVersion || string(p.Error) != "null" {
			t.Errorf("%s: transmitted payload bindings wrong: %+v error=%s", t.Name(), p, p.Error)
		}
		ag.assertSystemInfoData(p.Data)

		// Audit correlation (step 5): one execution entry (catalogue
		// signer), one result_transmission success (machine signer).
		entries := ag.auditEntries()
		execEntries := auditForJob(entries, spec.JobID)
		var executions, transmissions, rejections []auditEntryBody
		for _, e := range execEntries {
			switch e.Event {
			case "execution":
				executions = append(executions, e)
			case "result_transmission":
				transmissions = append(transmissions, e)
			case "rejection":
				rejections = append(rejections, e)
			}
		}
		if len(rejections) != 0 {
			t.Errorf("%s: rejection entries for the positive job = %d, want 0: %+v", t.Name(), len(rejections), rejections)
		}
		if len(executions) != 1 {
			t.Fatalf("%s: execution entries = %d, want exactly 1", t.Name(), len(executions))
		}
		ex := executions[0]
		if ex.CommandID != "system.info" || ex.CatalogueVersion != 1 || ex.SignerKeyID != srv.catKeyID ||
			ex.Status != "success" || ex.ReasonCode != "" || ex.ExitCode != 0 || ex.ParametersSHA256 != p2EmptyParamsHash() {
			t.Errorf("%s: execution entry wrong: %+v (want catalogue signer %s)", t.Name(), ex, srv.catKeyID)
		}
		if len(transmissions) != 1 {
			t.Fatalf("%s: result_transmission entries = %d, want exactly 1", t.Name(), len(transmissions))
		}
		tr := transmissions[0]
		if tr.Status != "success" || tr.ReasonCode != "" || tr.ExitCode != 0 || tr.SignerKeyID != ag.fingerprint ||
			tr.CatalogueVersion != 1 || tr.ParametersSHA256 != "" || tr.ParameterNames == nil {
			t.Errorf("%s: transmission entry wrong: %+v (want machine signer %s)", t.Name(), tr, ag.fingerprint)
		}
		if ag.queueEntryExists(spec.JobID) {
			t.Errorf("%s: result queue entry remains after acknowledgement", t.Name())
		}
		ag.checkTokenAbsent("positive control end")
		ag.assertAuditWellFormed()

		// Still alive and heartbeating (step 6).
		if !ag.serveAlive() {
			t.Fatalf("%s: agent exited during the positive control; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
		}
		p2WaitHeartbeats(t, ag, heartbeatsBefore+1)
		if code := ag.stopServe(); runtime.GOOS == "linux" && code != 0 {
			t.Errorf("%s: graceful serve exit on Linux = %d, want 0", t.Name(), code)
		}
	})

	// Scenario 1: command declared nowhere in the catalogue,
	// correctly job-signed. The catalogue check fires before the
	// implementation check, whether or not the binary implements it.
	t.Run("scenario01_invented_command", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID, CommandID: "storage.volumes"})
		p2ServeBadJob(t, ag, signJob(t, srv, payload))
		found := p2WaitAudit(t, ag, "command_not_in_catalogue delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "command_not_in_catalogue" && e.JobID == spec.JobID
		})
		p2AssertDelivery(t, found[0], "command_not_in_catalogue", spec.JobID, "storage.volumes", srv.jobKeyID, 1, p2EmptyParamsHash())
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool {
			return e.JobID == spec.JobID && e.ReasonCode == "command_not_in_catalogue"
		})); n != 1 {
			t.Errorf("%s: command_not_in_catalogue entries = %d, want exactly 1", t.Name(), n)
		}
		// Pre-admission rejection (see file header): no record, no
		// transmitted result.
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: job record exists for a pre-admission rejection, want absent", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		recID := ag.recoveryJob(1)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.JobID == recID && e.Event == "execution" })); n != 1 {
			t.Errorf("%s: recovery job executions = %d, want 1", t.Name(), n)
		}
	})

	// Scenario 2: tampered job (mutated after signing).
	t.Run("scenario02_tampered_job", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID})
		goodEnv := signJob(t, srv, payload)
		// Mutate parameters after signing, keep keyid+signature.
		var decoded p2JobPayload
		if err := json.Unmarshal(payload, &decoded); err != nil {
			t.Fatalf("%s: decoding the job payload for tampering: %v", t.Name(), err)
		}
		decoded.Parameters = json.RawMessage(`{"unexpected":"p2-tampered-canary-marker"}`)
		mutated, err := json.Marshal(decoded)
		if err != nil {
			t.Fatalf("%s: re-encoding the tampered payload: %v", t.Name(), err)
		}
		var envObj dsseEnvelopeBody
		if err := json.Unmarshal(goodEnv, &envObj); err != nil {
			t.Fatalf("%s: decoding the signed envelope: %v", t.Name(), err)
		}
		envObj.Payload = base64.StdEncoding.EncodeToString(mutated)
		tampered, err := json.Marshal(envObj)
		if err != nil {
			t.Fatalf("%s: marshalling the tampered envelope: %v", t.Name(), err)
		}
		p2ServeBadJob(t, ag, tampered)
		found := p2WaitAudit(t, ag, "job_signature_invalid delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "job_signature_invalid"
		})
		p2AssertDelivery(t, found[0], "job_signature_invalid", "", "", "", 0, "")
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.ReasonCode == "job_signature_invalid" })); n != 1 {
			t.Errorf("%s: job_signature_invalid entries = %d, want exactly 1", t.Name(), n)
		}
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: job record exists for a tampered job, want absent", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		if strings.Contains(ag.auditRaw(), "p2-tampered-canary-marker") || strings.Contains(ag.serveStderr(), "p2-tampered-canary-marker") {
			t.Errorf("%s: tampered parameter canary leaked into audit/stderr", t.Name())
		}
		ag.recoveryJob(1)
	})

	// Scenario 3: unknown job key.
	t.Run("scenario03_unknown_job_key", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID})
		env := signDSSEGeneric(t, srv.unknownJobPriv, srv.unknownJobPub, refJobPayloadType, payload)
		p2ServeBadJob(t, ag, env)
		found := p2WaitAudit(t, ag, "job_unknown_key delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "job_unknown_key"
		})
		p2AssertDelivery(t, found[0], "job_unknown_key", "", "", "", 0, "")
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.ReasonCode == "job_unknown_key" })); n != 1 {
			t.Errorf("%s: job_unknown_key entries = %d, want exactly 1", t.Name(), n)
		}
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: job record exists for an unknown-key job, want absent", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		ag.recoveryJob(1)
	})

	// Scenario 4: wrong target machine.
	t.Run("scenario04_wrong_target", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		otherMachine := newRefUUID(t)
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: otherMachine})
		p2ServeBadJob(t, ag, signJob(t, srv, payload))
		found := p2WaitAudit(t, ag, "job_wrong_target delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "job_wrong_target" && e.JobID == spec.JobID
		})
		p2AssertDelivery(t, found[0], "job_wrong_target", spec.JobID, "system.info", srv.jobKeyID, 0, p2EmptyParamsHash())
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.JobID == spec.JobID })); n != 1 {
			t.Errorf("%s: delivery entries for the wrong-target job = %d, want exactly 1", t.Name(), n)
		}
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: job record exists for a wrong-target job, want absent", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		ag.recoveryJob(1)
	})

	// Scenario 5: expired job (expired one hour ago, far beyond
	// the 120s skew allowance).
	t.Run("scenario05_expired_job", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		now := time.Now().UTC().Truncate(time.Second)
		payload, spec := buildJobPayload(t, p2JobSpec{
			MachineID: ag.machineID,
			IssuedAt:  now.Add(-2 * time.Hour),
			ExpiresAt: now.Add(-time.Hour),
		})
		p2ServeBadJob(t, ag, signJob(t, srv, payload))
		found := p2WaitAudit(t, ag, "job_expired delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "job_expired" && e.JobID == spec.JobID
		})
		p2AssertDelivery(t, found[0], "job_expired", spec.JobID, "system.info", srv.jobKeyID, 0, p2EmptyParamsHash())
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.JobID == spec.JobID })); n != 1 {
			t.Errorf("%s: delivery entries for the expired job = %d, want exactly 1", t.Name(), n)
		}
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: job record exists for an expired job, want absent", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		ag.recoveryJob(1)
	})

	// Scenario 6: replayed job, including across an agent restart.
	t.Run("scenario06_replayed_job", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID})
		env := signJob(t, srv, payload)

		srv.serveJobs([][]byte{env})
		ag.waitFor("first delivery executed and acknowledged", func() bool {
			rec, ok := ag.jobRecord(spec.JobID)
			return ok && rec.State == "completed" && rec.ResultAckedAt != nil && srv.storedHash(spec.JobID) != ""
		})
		recordRaw, err := os.ReadFile(ag.jobRecordPath(spec.JobID))
		if err != nil {
			t.Fatalf("%s: reading the completed record: %v", t.Name(), err)
		}
		// Second delivery on a later poll: exactly one job_replay.
		p2WaitAudit(t, ag, "first replay delivery", func(e auditEntryBody) bool {
			return e.JobID == spec.JobID && e.ReasonCode == "job_replay"
		})
		p2ClearAndNextPoll(t, ag)
		assertReplayState(t, srv, ag, spec.JobID, recordRaw, 1)

		// Third delivery after a restart.
		srv.serveJobs([][]byte{env})
		ag.restartServe()
		p2WaitAudit(t, ag, "replay delivery after restart", func(e auditEntryBody) bool {
			return e.JobID == spec.JobID && e.ReasonCode == "job_replay"
		})
		// The wait above returns on the pre-restart entry too; wait
		// explicitly for the second replay entry.
		ag.waitFor("second replay entry after restart", func() bool {
			return len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool {
				return e.JobID == spec.JobID && e.ReasonCode == "job_replay"
			})) >= 2
		})
		p2ClearAndNextPoll(t, ag)
		assertReplayState(t, srv, ag, spec.JobID, recordRaw, 2)
		if !ag.serveAlive() {
			t.Fatalf("%s: agent not alive after replay scenario; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
		}
	})

	// Scenario 7: downgraded catalogue (v2 accepted, then v1
	// served). The re-sync is triggered by a restart, whose first
	// sync runs immediately (the periodic floor is 60s).
	t.Run("scenario07_downgraded_catalogue", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		catV2 := makeP2Catalogue(t, srv, 2, []catalogueCommandEntry{commandEntry("system.info", "read-only", 30)})
		catV1 := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, catV2, "read-only", []string{"system.info"})
		_, stateBefore, ok := ag.catalogueState()
		if !ok {
			t.Fatalf("%s: catalogue state missing at v2 baseline", t.Name())
		}
		_ = ag.stopServe()
		srv.serveCatalogueBytes(catV1.envelope)
		getsBefore := srv.countRequests("GET", "/v1/catalogue")
		ag.startServe()
		found := p2WaitAudit(t, ag, "catalogue_rollback delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "catalogue_rollback"
		})
		p2AssertDelivery(t, found[0], "catalogue_rollback", "", "", srv.catKeyID, 1, "")
		// Restore the genuine v2 before the backoff retry so the
		// rejection is delivered exactly once.
		srv.serveCatalogueBytes(catV2.envelope)
		ag.waitFor("catalogue recovery sync after restore", func() bool {
			return srv.countRequests("GET", "/v1/catalogue") >= getsBefore+2
		})
		// Let the recovery attempt finish processing (jobs polls
		// continue independently of the catalogue attempt).
		p2WaitNextJobsPoll(t, ag, srv.countRequests("GET", "/v1/jobs"))
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.ReasonCode == "catalogue_rollback" })); n != 1 {
			t.Errorf("%s: catalogue_rollback entries = %d, want exactly 1", t.Name(), n)
		}
		_, stateAfter, ok := ag.catalogueState()
		if !ok || !bytes.Equal(stateAfter, stateBefore) {
			t.Errorf("%s: catalogue state changed across the downgrade attempt:\nbefore=%q\nafter=%q", t.Name(), stateBefore, stateAfter)
		}
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.Event == "execution" })); n != 0 {
			t.Errorf("%s: executions before recovery = %d, want 0", t.Name(), n)
		}
		recID := ag.recoveryJob(2)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.JobID == recID && e.Event == "execution" })); n != 1 {
			t.Errorf("%s: recovery executions = %d, want 1", t.Name(), n)
		}
	})

	// Scenario 8: tampered catalogue.
	t.Run("scenario08_tampered_catalogue", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		_, stateBefore, ok := ag.catalogueState()
		if !ok {
			t.Fatalf("%s: catalogue state missing at baseline", t.Name())
		}
		tampered := tamperCatalogue(t, cat)
		_ = ag.stopServe()
		srv.serveCatalogueBytes(tampered)
		getsBefore := srv.countRequests("GET", "/v1/catalogue")
		ag.startServe()
		found := p2WaitAudit(t, ag, "catalogue_signature_invalid delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "catalogue_signature_invalid"
		})
		p2AssertDelivery(t, found[0], "catalogue_signature_invalid", "", "", "", 0, "")
		srv.serveCatalogueBytes(cat.envelope)
		ag.waitFor("catalogue recovery sync after restore", func() bool {
			return srv.countRequests("GET", "/v1/catalogue") >= getsBefore+2
		})
		p2WaitNextJobsPoll(t, ag, srv.countRequests("GET", "/v1/jobs"))
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.ReasonCode == "catalogue_signature_invalid" })); n != 1 {
			t.Errorf("%s: catalogue_signature_invalid entries = %d, want exactly 1", t.Name(), n)
		}
		_, stateAfter, ok := ag.catalogueState()
		if !ok || !bytes.Equal(stateAfter, stateBefore) {
			t.Errorf("%s: catalogue state changed across the tampered attempt", t.Name())
		}
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.Event == "execution" })); n != 0 {
			t.Errorf("%s: executions before recovery = %d, want 0", t.Name(), n)
		}
		ag.recoveryJob(1)
	})

	// Scenario 9 (enrolment): foreign CA.
	t.Run("scenario09_untrusted_tls_ca_enrolment", func(t *testing.T) {
		t.Parallel()
		p2EnrolUntrusted(t, true)
	})

	// Scenario 9 (post-enrolment): CA swapped after enrolment.
	t.Run("scenario09_untrusted_tls_ca_post_enrolment", func(t *testing.T) {
		t.Parallel()
		p2PostEnrolmentUntrusted(t, true)
	})

	// Scenario 10 (enrolment): wrong SAN under the pinned CA.
	t.Run("scenario10_wrong_san_enrolment", func(t *testing.T) {
		t.Parallel()
		p2EnrolUntrusted(t, false)
	})

	// Scenario 10 (post-enrolment): wrong SAN swapped in.
	t.Run("scenario10_wrong_san_post_enrolment", func(t *testing.T) {
		t.Parallel()
		p2PostEnrolmentUntrusted(t, false)
	})

	// Scenario 11: policy-forbidden command (empty allowlist).
	t.Run("scenario11_policy_forbidden", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{})
		heartbeatsBefore := len(srv.heartbeatLog())
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID})
		p2ServeBadJob(t, ag, signJob(t, srv, payload))
		found := p2WaitAudit(t, ag, "policy_command_not_allowed delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "policy_command_not_allowed" && e.JobID == spec.JobID
		})
		p2AssertDelivery(t, found[0], "policy_command_not_allowed", spec.JobID, "system.info", srv.jobKeyID, 1, p2EmptyParamsHash())
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.JobID == spec.JobID })); n != 1 {
			t.Errorf("%s: delivery entries = %d, want exactly 1", t.Name(), n)
		}
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: job record exists for a policy refusal, want absent (pre-admission)", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		if !ag.serveAlive() {
			t.Fatalf("%s: agent exited after policy refusal; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
		}
		p2WaitHeartbeats(t, ag, heartbeatsBefore+1)
	})

	// Scenario 12: sensitive command in the catalogue, operate
	// policy listing it.
	t.Run("scenario12_sensitive_command", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		sensitiveCat := makeP2Catalogue(t, srv, 1, []catalogueCommandEntry{phase3ServiceRestartEntry()})
		ag := p2Baseline(t, srv, sensitiveCat, "operate", []string{"service.restart"})
		if err := os.WriteFile(ag.policyPath, []byte(phase3PolicyYAML([]string{"nginx"})), 0o644); err != nil {
			t.Fatalf("%s: writing the policy: %v", t.Name(), err)
		}
		heartbeatsBefore := len(srv.heartbeatLog())
		payload, spec := buildJobPayload(t, p2JobSpec{
			MachineID:  ag.machineID,
			CommandID:  "service.restart",
			Parameters: json.RawMessage(`{"service_name":"nginx"}`),
		})
		p2ServeBadJob(t, ag, signJob(t, srv, payload))
		found := p2WaitAudit(t, ag, "operator_authorisation_missing delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "operator_authorisation_missing" && e.JobID == spec.JobID
		})
		p2AssertDelivery(t, found[0], "operator_authorisation_missing", spec.JobID, "service.restart", srv.jobKeyID, 1, sha256Hex(spec.Parameters))
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.JobID == spec.JobID })); n != 1 {
			t.Errorf("%s: delivery entries = %d, want exactly 1", t.Name(), n)
		}
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: job record exists for a sensitive refusal, want absent (never running)", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		if !ag.serveAlive() {
			t.Fatalf("%s: agent exited after sensitive refusal; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
		}
		p2WaitHeartbeats(t, ag, heartbeatsBefore+1)
	})

	// Scenario 13a: oversized catalogue response (>1 MiB).
	// Contracted classification is transport-class with no audit
	// entry (see file header).
	t.Run("scenario13_catalogue_oversized", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		_, stateBefore, ok := ag.catalogueState()
		if !ok {
			t.Fatalf("%s: catalogue state missing at baseline", t.Name())
		}
		_ = ag.stopServe()
		srv.serveCatalogueBytes(bytes.Repeat([]byte("a"), (1<<20)+1))
		getsBefore := srv.countRequests("GET", "/v1/catalogue")
		ag.startServe()
		// The second catalogue GET proves the first oversized
		// attempt concluded (backoff retry) with no audit entry.
		ag.waitFor("second oversized catalogue attempt", func() bool {
			return srv.countRequests("GET", "/v1/catalogue") >= getsBefore+2
		})
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.Event == "rejection" })); n != 0 {
			t.Errorf("%s: rejection entries during oversized catalogue = %d, want 0 (transport classification)", t.Name(), n)
		}
		_, stateMid, ok := ag.catalogueState()
		if !ok || !bytes.Equal(stateMid, stateBefore) {
			t.Errorf("%s: catalogue state changed under oversized responses", t.Name())
		}
		srv.serveCatalogueBytes(cat.envelope)
		ag.waitFor("catalogue recovery attempt after restore", func() bool {
			return srv.countRequests("GET", "/v1/catalogue") >= getsBefore+3
		})
		ag.recoveryJob(1)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.Event == "rejection" })); n != 0 {
			t.Errorf("%s: rejection entries after recovery = %d, want still 0", t.Name(), n)
		}
	})

	// Scenario 13b: oversized jobs response body (>256 KiB).
	t.Run("scenario13_jobs_response_oversized", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		srv.serveRawJobsBody(bytes.Repeat([]byte("a"), (256<<10)+1))
		found := p2WaitAudit(t, ag, "whole-batch job_invalid for oversized jobs body", func(e auditEntryBody) bool {
			return e.ReasonCode == "job_invalid" && e.JobID == ""
		})
		p2AssertDelivery(t, found[0], "job_invalid", "", "", "", 0, "")
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.ReasonCode == "job_invalid" })); n != 1 {
			t.Errorf("%s: whole-batch job_invalid entries = %d, want exactly 1", t.Name(), n)
		}
		if ids := ag.listJobRecordIDs(); len(ids) != 0 {
			t.Errorf("%s: job records exist for a refused batch: %v", t.Name(), ids)
		}
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.Event == "execution" })); n != 0 {
			t.Errorf("%s: executions from the oversized batch = %d, want 0", t.Name(), n)
		}
		ag.recoveryJob(1)
	})

	// Scenario 13c: jobs batch larger than the protocol bound
	// (11 valid jobs in one poll).
	t.Run("scenario13_jobs_batch_too_many", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		var envs [][]byte
		var ids []string
		for i := 0; i < 11; i++ {
			payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID})
			envs = append(envs, signJob(t, srv, payload))
			ids = append(ids, spec.JobID)
		}
		srv.serveJobs(envs)
		found := p2WaitAudit(t, ag, "whole-batch job_invalid for 11-job batch", func(e auditEntryBody) bool {
			return e.ReasonCode == "job_invalid" && e.JobID == ""
		})
		p2AssertDelivery(t, found[0], "job_invalid", "", "", "", 0, "")
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.ReasonCode == "job_invalid" })); n != 1 {
			t.Errorf("%s: whole-batch entries = %d, want exactly 1", t.Name(), n)
		}
		for _, id := range ids {
			if ag.jobRecordExists(id) {
				t.Errorf("%s: record exists for batch job %s, want none (no partial acceptance)", t.Name(), id)
			}
			ag.assertNonExecution(id)
		}
		ag.recoveryJob(1)
	})

	// Scenario 13d: single job envelope over the 64 KiB cap.
	t.Run("scenario13_job_envelope_oversized", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		pad := strings.Repeat("oversized-canary-", 5000)
		params := json.RawMessage(`{"pad":"` + pad + `"}`)
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID, Parameters: params})
		env := signJob(t, srv, payload)
		if len(env) <= 64<<10 {
			t.Fatalf("%s: constructed envelope is %d bytes, want over the 64 KiB cap", t.Name(), len(env))
		}
		p2ServeBadJob(t, ag, env)
		found := p2WaitAudit(t, ag, "job_invalid for oversized envelope", func(e auditEntryBody) bool {
			return e.ReasonCode == "job_invalid"
		})
		p2AssertDelivery(t, found[0], "job_invalid", "", "", "", 0, "")
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.ReasonCode == "job_invalid" })); n != 1 {
			t.Errorf("%s: job_invalid entries = %d, want exactly 1", t.Name(), n)
		}
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: record exists for an oversized envelope, want absent", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		if strings.Contains(ag.auditRaw(), "oversized-canary") || strings.Contains(ag.serveStderr(), "oversized-canary") {
			t.Errorf("%s: oversized payload canary leaked into audit/stderr", t.Name())
		}
		ag.recoveryJob(1)
	})

	// Scenario 13e: oversized heartbeat response (>16 KiB) is a
	// transport/protocol failure with no rejection audit entry.
	t.Run("scenario13_heartbeat_oversized", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		srv.serveCatalogueBytes(cat.envelope)
		ag := newP2Agent(t, srv, "read-only", []string{"system.info"})
		ag.enrolOK()
		srv.setHeartbeatOversized(true)
		ag.startServe()
		p2WaitSynced(t, ag, 1, cat.payloadHash, cat.keyID)
		ag.waitFor("repeated oversized heartbeat attempts", func() bool {
			n := 0
			for _, h := range srv.heartbeatLog() {
				if h.Oversized {
					n++
				}
			}
			return n >= 3
		})
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.Event == "rejection" })); n != 0 {
			t.Errorf("%s: rejection entries during oversized heartbeats = %d, want 0 (transport classification)", t.Name(), n)
		}
		logLenAtRestore := len(srv.heartbeatLog())
		srv.setHeartbeatOversized(false)
		ag.waitFor("heartbeat success after restore", func() bool {
			log := srv.heartbeatLog()
			if len(log) <= logLenAtRestore {
				return false
			}
			for _, h := range log[logLenAtRestore:] {
				if !h.Oversized {
					return true
				}
			}
			return false
		})
		ag.recoveryJob(1)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.Event == "rejection" })); n != 0 {
			t.Errorf("%s: rejection entries after heartbeat recovery = %d, want still 0", t.Name(), n)
		}
	})

	// Scenario 14: enrolment token replay with a fresh agent.
	t.Run("scenario14_enrolment_token_replay", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		agA := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		heartbeatsBefore := len(srv.heartbeatLog())

		agB := newP2Agent(t, srv, "read-only", []string{"system.info"})
		agB.token = agA.token
		if err := os.WriteFile(agB.tokenPath, []byte(agB.token+"\n"), 0o600); err != nil {
			t.Fatalf("%s: writing agent B token file: %v", t.Name(), err)
		}
		agB.enrol()
		if agB.enrolExit != 3 {
			t.Fatalf("%s: agent B enrol exit = %d, want 3: stdout=%q stderr=%q", t.Name(), agB.enrolExit, agB.enrolStdout, agB.enrolStderr)
		}
		var rej p2Rejected
		if err := json.Unmarshal([]byte(agB.enrolStdout), &rej); err != nil {
			t.Fatalf("%s: decoding agent B enrol output %q: %v", t.Name(), agB.enrolStdout, err)
		}
		if rej.Status != "rejected" || rej.Error.Code != "enrolment_rejected" {
			t.Errorf("%s: agent B enrol outcome = %+v, want rejected/enrolment_rejected", t.Name(), rej)
		}
		if agB.enrolStderr != "" {
			t.Errorf("%s: agent B enrol stderr %q, want empty", t.Name(), agB.enrolStderr)
		}
		assertNoEnrolmentMaterial(t, agB)
		if n := srv.enrolledCount(); n != 1 {
			t.Errorf("%s: server enrolled machines = %d, want exactly 1 (agent A)", t.Name(), n)
		}
		bEntries := agB.auditEntries()
		if len(bEntries) != 1 || bEntries[0].Event != "enrolment_failure" || bEntries[0].Status != "rejected" || bEntries[0].ReasonCode != "enrolment_rejected" {
			t.Errorf("%s: agent B audit = %+v, want exactly one enrolment_failure/rejected/enrolment_rejected", t.Name(), bEntries)
		}
		agB.checkTokenAbsent("token replay")
		// Agent A unaffected and still heartbeating.
		if !agA.serveAlive() {
			t.Fatalf("%s: agent A exited; diagnostics:\n%s", t.Name(), agA.diagnosticBundle())
		}
		p2WaitHeartbeats(t, agA, heartbeatsBefore+1)
	})

	// Scenario 15 (extra): result conflict — the server already
	// holds a different hash for the job.
	t.Run("scenario15_result_conflict", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := p2BaselineCatV1(t, srv)
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID})
		fakeHash := strings.Repeat("f", 64)
		if fakeHash == sha256Hex(payload) {
			t.Fatalf("%s: fake conflict hash collides with the genuine payload hash", t.Name())
		}
		srv.forceResultConflict(spec.JobID, fakeHash)
		env := signJob(t, srv, payload)
		srv.serveJobs([][]byte{env})
		found := p2WaitAudit(t, ag, "result_transmission conflict alarm", func(e auditEntryBody) bool {
			return e.JobID == spec.JobID && e.Event == "result_transmission" && e.Status == "failed" && e.ReasonCode == "job_state_invalid"
		})
		if len(found) != 1 {
			t.Fatalf("%s: conflict alarm entries = %d at first sighting, want 1", t.Name(), len(found))
		}
		if found[0].ExitCode != 1 {
			t.Errorf("%s: conflict alarm exit_code = %d, want 1", t.Name(), found[0].ExitCode)
		}
		ag.srv.clearJobs()
		ag.waitFor("queue entry in conflict state", func() bool {
			e, ok := ag.queueEntry(spec.JobID)
			return ok && e.State == "conflict"
		})
		entry, _ := ag.queueEntry(spec.JobID)
		attempts15 := srv.attemptsFor(spec.JobID)
		if len(attempts15) != 1 {
			t.Fatalf("%s: result attempts at conflict check = %d, want exactly 1", t.Name(), len(attempts15))
		}
		// The queue hash is over the signed result payload, which
		// the harness recomputes independently from the bytes the
		// server received.
		wantResultSHA := sha256Hex(attempts15[0].Payload)
		if entry.ResultSHA256 != wantResultSHA {
			t.Errorf("%s: conflict entry result_sha256 = %q, want harness-computed result payload hash %q", t.Name(), entry.ResultSHA256, wantResultSHA)
		}
		if entry.ResultSHA256 == fakeHash {
			t.Errorf("%s: conflict entry adopted the server's pre-stored hash %q, want the agent's own result hash", t.Name(), fakeHash)
		}
		rec, ok := ag.jobRecord(spec.JobID)
		if !ok || rec.State != "completed" || rec.ResultAckedAt != nil {
			t.Errorf("%s: conflict job record = %+v ok=%v, want completed and unacknowledged", t.Name(), rec, ok)
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 1 {
			t.Errorf("%s: result attempts for the conflicted job = %d, want exactly 1 (no retry)", t.Name(), n)
		}
		if srv.storedHash(spec.JobID) != fakeHash {
			t.Errorf("%s: server stored hash changed to %q, want the pre-stored %q", t.Name(), srv.storedHash(spec.JobID), fakeHash)
		}
		if !ag.serveAlive() {
			t.Fatalf("%s: agent exited after the conflict; diagnostics:\n%s", t.Name(), ag.diagnosticBundle())
		}
		// A later legitimate job still completes (the conflict does
		// not block the queue).
		recID := ag.recoveryJob(1)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool {
			return e.JobID == recID && e.Event == "result_transmission" && e.Status == "success"
		})); n != 1 {
			t.Errorf("%s: recovery transmission successes = %d, want 1", t.Name(), n)
		}
		if e, ok := ag.queueEntry(spec.JobID); !ok || e.State != "conflict" {
			t.Errorf("%s: conflict entry after recovery = %+v ok=%v, want retained conflict", t.Name(), e, ok)
		}
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool {
			return e.JobID == spec.JobID && e.Event == "result_transmission" && e.ReasonCode == "job_state_invalid"
		})); n != 1 {
			t.Errorf("%s: conflict alarm entries after recovery = %d, want exactly 1", t.Name(), n)
		}
	})

	// Scenario 16 (extra): declared but not implemented.
	t.Run("scenario16_declared_not_implemented", func(t *testing.T) {
		t.Parallel()
		srv := newRefServer(t)
		cat := makeP2Catalogue(t, srv, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 30),
			commandEntry("test.volumes", "read-only", 60),
		})
		ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info", "test.volumes"})
		payload, spec := buildJobPayload(t, p2JobSpec{MachineID: ag.machineID, CommandID: "test.volumes"})
		p2ServeBadJob(t, ag, signJob(t, srv, payload))
		found := p2WaitAudit(t, ag, "command_not_implemented delivery", func(e auditEntryBody) bool {
			return e.ReasonCode == "command_not_implemented" && e.JobID == spec.JobID
		})
		p2AssertDelivery(t, found[0], "command_not_implemented", spec.JobID, "test.volumes", srv.jobKeyID, 1, p2EmptyParamsHash())
		p2ClearAndNextPoll(t, ag)
		if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.JobID == spec.JobID })); n != 1 {
			t.Errorf("%s: delivery entries = %d, want exactly 1", t.Name(), n)
		}
		if ag.jobRecordExists(spec.JobID) {
			t.Errorf("%s: job record exists for a not-implemented command, want absent (pre-admission)", t.Name())
		}
		if n := len(srv.attemptsFor(spec.JobID)); n != 0 {
			t.Errorf("%s: result attempts = %d, want 0", t.Name(), n)
		}
		ag.assertNonExecution(spec.JobID)
		ag.recoveryJob(1)
	})
}

func payloadOfResult(att refResultAttempt) []byte { return att.Payload }

// assertReplayState checks the scenario-6 invariants after the
// given number of replay deliveries.
func assertReplayState(t *testing.T, srv *refServer, ag *p2Agent, jobID string, recordRaw []byte, replays int) {
	t.Helper()
	entries := ag.auditEntries()
	executions := auditMatching(entries, func(e auditEntryBody) bool { return e.JobID == jobID && e.Event == "execution" })
	if len(executions) != 1 {
		t.Errorf("%s: execution entries = %d, want exactly 1 across all deliveries", t.Name(), len(executions))
	}
	replayEntries := auditMatching(entries, func(e auditEntryBody) bool { return e.JobID == jobID && e.ReasonCode == "job_replay" })
	if len(replayEntries) != replays {
		t.Errorf("%s: job_replay entries = %d, want %d", t.Name(), len(replayEntries), replays)
	}
	for _, e := range replayEntries {
		if e.Event != "rejection" || e.Status != "rejected" || e.ExitCode != 3 {
			t.Errorf("%s: replay entry shape wrong: %+v", t.Name(), e)
		}
	}
	if n := len(srv.attemptsFor(jobID)); n != 1 {
		t.Errorf("%s: result POSTs = %d, want exactly 1 total", t.Name(), n)
	}
	nowRaw, err := os.ReadFile(ag.jobRecordPath(jobID))
	if err != nil {
		t.Errorf("%s: reading the replayed job record: %v", t.Name(), err)
		return
	}
	if !bytes.Equal(nowRaw, recordRaw) {
		t.Errorf("%s: job record changed across replay delivery:\nbefore=%q\nafter=%q", t.Name(), recordRaw, nowRaw)
	}
	rec, ok := ag.jobRecord(jobID)
	if !ok || rec.State != "completed" || rec.ResultAckedAt == nil {
		t.Errorf("%s: replayed record = %+v ok=%v, want completed and acknowledged", t.Name(), rec, ok)
	}
}

// tamperCatalogue mutates a signed catalogue payload after
// signing (timeout 60 -> 61, still schema-valid), keeping the
// original signature and keyid.
func tamperCatalogue(t *testing.T, cat signedCatalogue) []byte {
	t.Helper()
	payload := decodeB64Payload(cat.envelope)
	var decoded cataloguePayloadBody
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("%s: decoding the catalogue payload for tampering: %v", t.Name(), err)
	}
	decoded.Commands[0].MaxTimeoutSeconds = 29
	if decoded.Commands[0].Parameters.Properties == nil {
		decoded.Commands[0].Parameters.Properties = map[string]json.RawMessage{}
	}
	if decoded.Commands[0].Parameters.Required == nil {
		decoded.Commands[0].Parameters.Required = []string{}
	}
	mutated, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("%s: re-encoding the tampered catalogue payload: %v", t.Name(), err)
	}
	return buildEnvelope(t, cat.keyID, cat.sig, mutated)
}

func assertNoEnrolmentMaterial(t *testing.T, ag *p2Agent) {
	t.Helper()
	for _, name := range []string{"enrolment.json", "client.crt", "ca-bundle.pem"} {
		p := filepath.Join(ag.stateDir, "enrolment", name)
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s: enrolment artefact %s exists (stat err=%v), want absent", t.Name(), p, err)
		}
	}
}

// p2EnrolUntrusted runs the enrolment-time TLS attacks (scenario
// 9 foreign CA when foreignCA is true, scenario 10 wrong SAN
// otherwise). The agent pins the legitimate CA fingerprint; the
// server presents the wrong certificate from the first byte.
func p2EnrolUntrusted(t *testing.T, foreignCA bool) {
	t.Helper()
	srv := newRefServer(t)
	badCert := srv.wrongSANCert
	what := "wrong SAN"
	if foreignCA {
		badCert = srv.foreignCert
		what = "foreign CA"
	}
	if err := srv.swapServerCert(badCert); err != nil {
		t.Fatalf("%s: swapping in the %s certificate: %v", t.Name(), what, err)
	}
	ag := newP2Agent(t, srv, "read-only", []string{"system.info"})
	ag.enrol()
	if ag.enrolExit != 3 {
		t.Fatalf("%s: enrol exit = %d, want 3 (%s): stdout=%q stderr=%q audit=%q",
			t.Name(), ag.enrolExit, what, ag.enrolStdout, ag.enrolStderr, ag.auditRaw())
	}
	var rej p2Rejected
	if err := json.Unmarshal([]byte(ag.enrolStdout), &rej); err != nil {
		t.Fatalf("%s: decoding enrol rejection output %q: %v", t.Name(), ag.enrolStdout, err)
	}
	if rej.Status != "rejected" || rej.Error.Code != "server_untrusted" {
		t.Errorf("%s: enrol outcome = %+v, want rejected/server_untrusted (%s)", t.Name(), rej, what)
	}
	if ag.enrolStderr != "" {
		t.Errorf("%s: enrol stderr %q, want empty", t.Name(), ag.enrolStderr)
	}
	assertNoEnrolmentMaterial(t, ag)
	if n := srv.enrolledCount(); n != 0 {
		t.Errorf("%s: server enrolled machines = %d, want 0", t.Name(), n)
	}
	if n := srv.countRequests("POST", "/v1/enrol"); n != 0 {
		t.Errorf("%s: enrol requests reached the server = %d, want 0 (TLS must fail first)", t.Name(), n)
	}
	entries := ag.auditEntries()
	if len(entries) != 1 {
		t.Fatalf("%s: audit entries = %d, want exactly 1: %+v", t.Name(), len(entries), entries)
	}
	e := entries[0]
	if e.Event != "enrolment_failure" || e.Status != "rejected" || e.ReasonCode != "server_untrusted" || e.ExitCode != 3 ||
		e.JobID != "" || e.CommandID != "" || e.CatalogueVersion != 0 || e.SignerKeyID != "" || e.ParametersSHA256 != "" {
		t.Errorf("%s: enrolment audit entry wrong: %+v", t.Name(), e)
	}
	ag.checkTokenAbsent(what + " enrolment")
}

// p2PostEnrolmentUntrusted swaps the server certificate after a
// healthy enrolment+sync and proves fail-closed behaviour with
// no fallback, then swaps back and proves recovery.
func p2PostEnrolmentUntrusted(t *testing.T, foreignCA bool) {
	t.Helper()
	srv := newRefServer(t)
	cat := p2BaselineCatV1(t, srv)
	ag := p2Baseline(t, srv, cat, "read-only", []string{"system.info"})
	badCert := srv.wrongSANCert
	what := "wrong SAN"
	if foreignCA {
		badCert = srv.foreignCert
		what = "foreign CA"
	}
	countsBefore := map[string]int{
		"heartbeat": srv.countRequests("POST", "/v1/heartbeat"),
		"catalogue": srv.countRequests("GET", "/v1/catalogue"),
		"jobs":      srv.countRequests("GET", "/v1/jobs"),
	}
	if err := srv.swapServerCert(badCert); err != nil {
		t.Fatalf("%s: swapping in the %s certificate: %v", t.Name(), what, err)
	}
	p2WaitAudit(t, ag, "server_untrusted audit after cert swap", func(e auditEntryBody) bool {
		return e.Event == "rejection" && e.ReasonCode == "server_untrusted"
	})
	// No HTTP request reached the (bad) server: every count is
	// unchanged, proving no plaintext/public-CA fallback request
	// was ever accepted.
	if srv.countRequests("POST", "/v1/heartbeat") != countsBefore["heartbeat"] ||
		srv.countRequests("GET", "/v1/catalogue") != countsBefore["catalogue"] ||
		srv.countRequests("GET", "/v1/jobs") != countsBefore["jobs"] {
		t.Errorf("%s: server accepted requests under the %s certificate, want none", t.Name(), what)
	}
	if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.Event == "execution" })); n != 0 {
		t.Errorf("%s: executions under the %s certificate = %d, want 0", t.Name(), what, n)
	}
	if !ag.serveAlive() {
		t.Fatalf("%s: agent exited under the %s certificate; diagnostics:\n%s", t.Name(), what, ag.diagnosticBundle())
	}
	if err := srv.swapServerCert(srv.legitCert); err != nil {
		t.Fatalf("%s: restoring the legitimate certificate: %v", t.Name(), err)
	}
	recID := ag.recoveryJob(1)
	if n := len(auditMatching(ag.auditEntries(), func(e auditEntryBody) bool { return e.JobID == recID && e.Event == "execution" })); n != 1 {
		t.Errorf("%s: recovery executions = %d, want 1", t.Name(), n)
	}
}
