package e2e

// Phase-3 black-box fixture helpers: the offline roots that
// never enter the reference server process, and the builders
// for the artefacts those roots sign (operator authorisations,
// revocation lists, trust-anchor bundles, update manifests).
// Everything here is test code: keys are generated per test
// from crypto/rand, artefacts are signed with an independent
// test-local DSSE implementation, and private keys exist only
// in memory inside the test process.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	phase3OperatorPayloadType  = "application/vnd.sealrun.operator-authorisation.v1+json"
	phase3RevocationPayloadTyp = "application/vnd.sealrun.revocations.v1+json"
	phase3TrustBundlePayloadTy = "application/vnd.sealrun.trust-bundle.v1+json"
	phase3UpdatePayloadType    = "application/vnd.sealrun.update.v1+json"
	phase3FixtureService       = "fixture-svc"
)

// refOfflineRoots holds the private keys that must never be
// present in the server process: two operator keys (the
// second is the revocable / stealable one), the update root,
// an attacker key that is provisioned nowhere, and the
// catalogue successor key produced by rotation. The serving
// process is constructed without any of them.
type refOfflineRoots struct {
	operatorPriv      ed25519.PrivateKey
	operatorPub       ed25519.PublicKey
	operatorKeyID     string
	operator2Priv     ed25519.PrivateKey
	operator2Pub      ed25519.PublicKey
	operator2KeyID    string
	attackerPriv      ed25519.PrivateKey
	attackerPub       ed25519.PublicKey
	attackerKeyID     string
	updatePriv        ed25519.PrivateKey
	updatePub         ed25519.PublicKey
	updateKeyID       string
	successorCatPriv  ed25519.PrivateKey
	successorCatPub   ed25519.PublicKey
	successorCatKeyID string
}

func newRefOfflineRoots(t *testing.T) *refOfflineRoots {
	t.Helper()
	mk := func() (ed25519.PrivateKey, ed25519.PublicKey, string) {
		priv, pub, id := newKeyPair(t)
		return priv, pub, id
	}
	opPriv, opPub, opID := mk()
	op2Priv, op2Pub, op2ID := mk()
	atPriv, atPub, atID := mk()
	upPriv, upPub, upID := mk()
	suPriv, suPub, suID := mk()
	return &refOfflineRoots{
		operatorPriv: opPriv, operatorPub: opPub, operatorKeyID: opID,
		operator2Priv: op2Priv, operator2Pub: op2Pub, operator2KeyID: op2ID,
		attackerPriv: atPriv, attackerPub: atPub, attackerKeyID: atID,
		updatePriv: upPriv, updatePub: upPub, updateKeyID: upID,
		successorCatPriv: suPriv, successorCatPub: suPub, successorCatKeyID: suID,
	}
}

// signPhase3Envelope signs payload bytes with priv over the
// independent test PAE for an arbitrary payload type.
func signPhase3Envelope(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, payloadType string, payload []byte) []byte {
	t.Helper()
	return signDSSEGeneric(t, priv, pub, payloadType, payload)
}

// signPhase3EnvelopeKeyID is signPhase3Envelope with an
// explicit envelope keyid (the ca revocation role signs with
// the certificate-DER keyid, the one pinned exception to the
// raw-key derivation).
func signPhase3EnvelopeKeyID(t *testing.T, priv ed25519.PrivateKey, payloadType string, payload []byte, keyID string) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, paeForPayload(payloadType, payload))
	env := dsseEnvelopeBody{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []dsseSignatureEntry{
			{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("%s: marshalling envelope: %v", t.Name(), err)
	}
	return raw
}

func phase3ServiceRestartEntry() catalogueCommandEntry {
	entry := commandEntry("service.restart", "sensitive", 120)
	entry.Parameters = catalogueParamSchema{
		Type: "object",
		Properties: map[string]json.RawMessage{
			"service_name": json.RawMessage(`{"type":"string","min_length":1,"max_length":128}`),
		},
		Required:             []string{"service_name"},
		AdditionalProperties: false,
	}
	return entry
}

func phase3Catalogue(t *testing.T, srv *refServer) signedCatalogue {
	t.Helper()
	return makeP2Catalogue(t, srv, 1, []catalogueCommandEntry{
		commandEntry("system.info", "read-only", 30),
		phase3ServiceRestartEntry(),
	})
}

func phase3PolicyYAML(services []string) string {
	var b strings.Builder
	b.WriteString("version: 1\nmode: operate\nallowed_commands: [\"system.info\", \"service.restart\"]\n")
	quoted := make([]string, 0, len(services))
	for _, s := range services {
		quoted = append(quoted, fmt.Sprintf("%q", s))
	}
	b.WriteString("sensitive_services: [" + strings.Join(quoted, ", ") + "]\n")
	return b.String()
}

// writePhase3Anchors writes one role's anchor store file in
// the exact provisioned format (role, key_id, public_key,
// provisioned_at, revoked).
func writePhase3Anchors(t *testing.T, path, role string, pubs []ed25519.PublicKey) {
	t.Helper()
	type anchorRecord struct {
		Role          string `json:"role"`
		KeyID         string `json:"key_id"`
		PublicKey     string `json:"public_key"`
		ProvisionedAt string `json:"provisioned_at"`
		Revoked       bool   `json:"revoked"`
	}
	records := make([]anchorRecord, 0, len(pubs))
	for _, pub := range pubs {
		records = append(records, anchorRecord{
			Role:          role,
			KeyID:         keyIDForPublicKey(pub),
			PublicKey:     base64.StdEncoding.EncodeToString(pub),
			ProvisionedAt: "2026-01-01T00:00:00Z",
			Revoked:       false,
		})
	}
	raw, err := json.Marshal(map[string]any{"anchors": records})
	if err != nil {
		t.Fatalf("%s: marshalling anchors: %v", t.Name(), err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("%s: creating anchor dir: %v", t.Name(), err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("%s: writing anchors: %v", t.Name(), err)
	}
}

// phase3RevocationEntry is one revocation list entry in the
// exact payload shape.
type phase3RevocationEntry struct {
	KeyID             string `json:"key_id"`
	CertificateSerial string `json:"certificate_serial"`
	MachineID         string `json:"machine_id"`
	Reason            string `json:"reason"`
	RevokedAt         string `json:"revoked_at"`
}

// signRevocationList builds and signs one role's revocation
// list envelope. issued/nextUpdate pin the freshness window
// the scenario needs (fresh, stale or already-expired).
func signRevocationList(t *testing.T, signerPriv ed25519.PrivateKey, signerPub ed25519.PublicKey, role, signerKeyID string, version uint64, entries []phase3RevocationEntry, issuedAt, nextUpdate time.Time) []byte {
	t.Helper()
	if entries == nil {
		entries = []phase3RevocationEntry{}
	}
	payloadObj := map[string]any{
		"format_version": 1,
		"root_role":      role,
		"signer_key_id":  signerKeyID,
		"list_version":   version,
		"issued_at":      issuedAt.UTC().Format(time.RFC3339),
		"next_update":    nextUpdate.UTC().Format(time.RFC3339),
		"entries":        entries,
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		t.Fatalf("%s: marshalling revocation payload: %v", t.Name(), err)
	}
	if role == "ca" {
		return signPhase3EnvelopeKeyID(t, signerPriv, phase3RevocationPayloadTyp, payload, signerKeyID)
	}
	return signPhase3Envelope(t, signerPriv, signerPub, phase3RevocationPayloadTyp, payload)
}

func phase3CAKeyID(srv *refServer) string {
	sum := sha256.Sum256(srv.ca.der)
	return hex.EncodeToString(sum[:])
}

// freshRevocationLists returns one empty, fresh list per role
// signed by that role's own key: the minimum the agent needs
// before sensitive admission can pass its freshness gate.
func freshRevocationLists(t *testing.T, srv *refServer, roots *refOfflineRoots) [][]byte {
	t.Helper()
	return revocationLists(t, srv, roots, 1, nil, time.Now().Add(-time.Minute), time.Now().Add(23*time.Hour))
}

// revocationLists builds the five-role set at one version.
// operatorEntries, when non-nil, replaces the operator list
// entries (the genuine-revocation scenario).
func revocationLists(t *testing.T, srv *refServer, roots *refOfflineRoots, version uint64, operatorEntries []phase3RevocationEntry, issuedAt, nextUpdate time.Time) [][]byte {
	t.Helper()
	return [][]byte{
		signRevocationList(t, srv.catPriv, srv.catPub, "catalogue", srv.catKeyID, version, nil, issuedAt, nextUpdate),
		signRevocationList(t, srv.jobPriv, srv.jobPub, "job-signing", srv.jobKeyID, version, nil, issuedAt, nextUpdate),
		signRevocationList(t, roots.operatorPriv, roots.operatorPub, "operator", roots.operatorKeyID, version, operatorEntries, issuedAt, nextUpdate),
		signRevocationList(t, roots.updatePriv, roots.updatePub, "update", roots.updateKeyID, version, nil, issuedAt, nextUpdate),
		signRevocationList(t, srv.ca.key, srv.ca.key.Public().(ed25519.PublicKey), "ca", phase3CAKeyID(srv), version, nil, issuedAt, nextUpdate),
	}
}

// signTrustBundle builds one role's rotation bundle envelope:
// the successor active, optionally the predecessor retiring
// with the pinned 30-day retire-after.
func signTrustBundle(t *testing.T, signerPriv ed25519.PrivateKey, signerPub ed25519.PublicKey, role string, version uint64, successorPub ed25519.PublicKey, predecessorPub ed25519.PublicKey) []byte {
	t.Helper()
	issuedAt := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	expiresAt := issuedAt.Add(180 * 24 * time.Hour)
	entry := func(pub ed25519.PublicKey, status string, retireAfter time.Time) map[string]any {
		e := map[string]any{
			"key_id":     keyIDForPublicKey(pub),
			"public_key": base64.StdEncoding.EncodeToString(pub),
			"not_before": issuedAt.Add(-time.Hour).Format(time.RFC3339),
			"not_after":  issuedAt.Add(365 * 24 * time.Hour).Format(time.RFC3339),
			"status":     status,
		}
		if status == "retiring" {
			e["retire_after"] = retireAfter.Format(time.RFC3339)
		}
		return e
	}
	keys := []any{entry(successorPub, "active", time.Time{})}
	if predecessorPub != nil {
		keys = append(keys, entry(predecessorPub, "retiring", issuedAt.Add(30*24*time.Hour)))
	}
	payloadObj := map[string]any{
		"protocol_version": "1",
		"role":             role,
		"bundle_version":   version,
		"issued_at":        issuedAt.Format(time.RFC3339),
		"expires_at":       expiresAt.Format(time.RFC3339),
		"keys":             keys,
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		t.Fatalf("%s: marshalling trust bundle: %v", t.Name(), err)
	}
	return signPhase3Envelope(t, signerPriv, signerPub, phase3TrustBundlePayloadTy, payload)
}

// phase3AuthSpec carries every authorisation binding the
// scenario controls.
type phase3AuthSpec struct {
	SignerPriv       ed25519.PrivateKey
	SignerPub        ed25519.PublicKey
	MachineID        string
	JobID            string
	ServiceName      string
	CatalogueVersion uint64
	AuthorisationID  string
	NonceSeed        string
	IssuedAt         time.Time
	ExpiresAt        time.Time
}

// signOperatorAuth builds and signs one operator
// authorisation envelope bound to the spec, with the
// canonical single-parameter digest computed here.
func signOperatorAuth(t *testing.T, spec phase3AuthSpec) []byte {
	t.Helper()
	if spec.CatalogueVersion == 0 {
		spec.CatalogueVersion = 1
	}
	if spec.AuthorisationID == "" {
		spec.AuthorisationID = newRefUUID(t)
	}
	if spec.NonceSeed == "" {
		spec.NonceSeed = spec.AuthorisationID
	}
	paramsRaw, err := json.Marshal(map[string]string{"service_name": spec.ServiceName})
	if err != nil {
		t.Fatalf("%s: marshalling auth parameters: %v", t.Name(), err)
	}
	digestSum := sha256.Sum256(paramsRaw)
	nonceSum := sha256.Sum256([]byte(spec.NonceSeed))
	payloadObj := map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  spec.AuthorisationID,
		"machine_id":        spec.MachineID,
		"job_id":            spec.JobID,
		"command_id":        "service.restart",
		"parameters_sha256": hex.EncodeToString(digestSum[:]),
		"catalogue_version": spec.CatalogueVersion,
		"issued_at":         spec.IssuedAt.UTC().Format(time.RFC3339),
		"expires_at":        spec.ExpiresAt.UTC().Format(time.RFC3339),
		"nonce":             base64.StdEncoding.EncodeToString(nonceSum[:]),
		"operator_key_id":   keyIDForPublicKey(spec.SignerPub),
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		t.Fatalf("%s: marshalling authorisation payload: %v", t.Name(), err)
	}
	return signPhase3Envelope(t, spec.SignerPriv, spec.SignerPub, phase3OperatorPayloadType, payload)
}

// phase3RestartJob builds and job-signs one service.restart
// job envelope carrying authEnv (nil = no carriage).
func phase3RestartJob(t *testing.T, srv *refServer, ag *p2Agent, jobID, service string, authEnv []byte) []byte {
	t.Helper()
	params, err := json.Marshal(map[string]string{"service_name": service})
	if err != nil {
		t.Fatalf("%s: marshalling restart parameters: %v", t.Name(), err)
	}
	nonceSum := sha256.Sum256([]byte("job-nonce-" + jobID))
	payload, spec := buildJobPayload(t, p2JobSpec{
		JobID:                 jobID,
		MachineID:             ag.machineID,
		CommandID:             "service.restart",
		Parameters:            params,
		Nonce:                 hex.EncodeToString(nonceSum[:]),
		CatalogueVersion:      1,
		OperatorAuthorisation: authEnv,
	})
	_ = spec
	return signJob(t, srv, payload)
}

// phase3ArtefactPair is one platform's downloadable pair.
type phase3ArtefactPair struct {
	OS, Arch string
	Agent    []byte
	Helper   []byte
}

func phase3ArtefactRef(osName, arch, kind string) string {
	return "artefacts/" + kind + "-" + osName + "-" + arch
}

// buildUpdateManifest signs a manifest for the given pairs
// and returns the envelope, its payload hash, and the served
// artefact map keyed by request path.
func buildUpdateManifest(t *testing.T, signerPriv ed25519.PrivateKey, signerPub ed25519.PublicKey, version string, build uint64, issuedAt, expiresAt time.Time, pairs []phase3ArtefactPair) ([]byte, string, map[string][]byte) {
	t.Helper()
	artefact := func(ref string, data []byte) map[string]any {
		sum := sha256.Sum256(data)
		return map[string]any{
			"sha256":     hex.EncodeToString(sum[:]),
			"size_bytes": len(data),
			"url":        ref,
		}
	}
	entries := make([]any, 0, len(pairs))
	served := make(map[string][]byte)
	for _, pair := range pairs {
		agentRef := phase3ArtefactRef(pair.OS, pair.Arch, "agent")
		helperRef := phase3ArtefactRef(pair.OS, pair.Arch, "helper")
		entries = append(entries, map[string]any{
			"os": pair.OS, "arch": pair.Arch,
			"agent":  artefact(agentRef, pair.Agent),
			"helper": artefact(helperRef, pair.Helper),
		})
		served["/v1/update/"+agentRef] = pair.Agent
		served["/v1/update/"+helperRef] = pair.Helper
	}
	payloadObj := map[string]any{
		"protocol_version":      "1",
		"version":               version,
		"build_number":          build,
		"issued_at":             issuedAt.UTC().Format(time.RFC3339),
		"expires_at":            expiresAt.UTC().Format(time.RFC3339),
		"min_catalogue_version": 0,
		"min_protocol_version":  "1",
		"artefacts":             entries,
	}
	payload, err := json.Marshal(payloadObj)
	if err != nil {
		t.Fatalf("%s: marshalling update manifest: %v", t.Name(), err)
	}
	payloadSum := sha256.Sum256(payload)
	envelope := signPhase3Envelope(t, signerPriv, signerPub, phase3UpdatePayloadType, payload)
	return envelope, hex.EncodeToString(payloadSum[:]), served
}

// phase3FixturePairs returns the four platform pairs with
// deterministic fixture contents.
func phase3FixturePairs() []phase3ArtefactPair {
	pairs := make([]phase3ArtefactPair, 0, 4)
	for _, osName := range []string{"linux", "windows"} {
		for _, arch := range []string{"amd64", "arm64"} {
			pairs = append(pairs, phase3ArtefactPair{
				OS:     osName,
				Arch:   arch,
				Agent:  []byte("phase3-fixture-agent-" + osName + "-" + arch + "-v2"),
				Helper: []byte("phase3-fixture-helper-" + osName + "-" + arch + "-v2"),
			})
		}
	}
	return pairs
}

// phase3Env bundles one suite scenario's server, roots,
// agent and catalogue.
type phase3Env struct {
	srv   *refServer
	roots *refOfflineRoots
	ag    *p2Agent
	cat   signedCatalogue
}

// newPhase3Env builds an enrolled, serving agent against a
// fresh reference server: operate policy with the fixture
// service allowlisted, both operator anchors and the update
// anchor provisioned locally, and fresh revocation lists
// served unless the caller replaces them before start.
func newPhase3Env(t *testing.T) *phase3Env {
	t.Helper()
	env := newPhase3EnvWithLists(t, func(srv *refServer, roots *refOfflineRoots) [][]byte {
		return freshRevocationLists(t, srv, roots)
	})
	waitPhase3Revocations(t, env.ag)
	return env
}

// newPhase3EnvWithLists is newPhase3Env with a caller-built
// revocation surface (forged, stale or withheld lists) in
// place from the first startup fetch.
func newPhase3EnvWithLists(t *testing.T, lists func(srv *refServer, roots *refOfflineRoots) [][]byte) *phase3Env {
	t.Helper()
	srv := newRefServer(t)
	roots := newRefOfflineRoots(t)
	cat := phase3Catalogue(t, srv)
	srv.serveCatalogueBytes(cat.envelope)
	if lists != nil {
		srv.serveRevocationLists(lists(srv, roots))
	}

	ag := newP2Agent(t, srv, "operate", []string{"system.info", "service.restart"})
	if err := os.WriteFile(ag.policyPath, []byte(phase3PolicyYAML([]string{phase3FixtureService})), 0o644); err != nil {
		t.Fatalf("%s: writing phase3 policy: %v", t.Name(), err)
	}
	writePhase3Anchors(t, filepath.Join(ag.configDir, "operator-trust.json"), "operator",
		[]ed25519.PublicKey{roots.operatorPub, roots.operator2Pub})
	writePhase3Anchors(t, filepath.Join(ag.configDir, "update-trust.json"), "update",
		[]ed25519.PublicKey{roots.updatePub})
	env := &phase3Env{srv: srv, roots: roots, ag: ag, cat: cat}
	ag.enrolOK()
	ag.startServe()
	p2WaitSynced(t, ag, catVersionOf(cat), cat.payloadHash, cat.keyID)
	p2WaitHeartbeats(t, ag, 1)
	return env
}

// waitPhase3Revocations waits until the agent's audit log
// shows an acceptance entry for every role event named.
func waitPhase3Revocations(t *testing.T, ag *p2Agent) {
	t.Helper()
	roles := []string{
		"revocation_catalogue", "revocation_job_signing",
		"revocation_operator", "revocation_update", "revocation_ca",
	}
	ag.waitFor("revocation lists accepted for all roles", func() bool {
		seen := map[string]bool{}
		for _, e := range ag.auditEntries() {
			if e.Status == "success" {
				seen[e.Event] = true
			}
		}
		for _, role := range roles {
			if !seen[role] {
				return false
			}
		}
		return true
	})
}

// phase3ValidAuth returns a correctly bound authorisation
// from the primary operator key for one job and service.
func phase3ValidAuth(t *testing.T, env *phase3Env, jobID, service string) []byte {
	t.Helper()
	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	return signOperatorAuth(t, phase3AuthSpec{
		SignerPriv:  env.roots.operatorPriv,
		SignerPub:   env.roots.operatorPub,
		MachineID:   env.ag.machineID,
		JobID:       jobID,
		ServiceName: service,
		IssuedAt:    now,
		ExpiresAt:   now.Add(10 * time.Minute),
	})
}

// phase3ServeAndWaitCode serves one job envelope, waits for
// its delivery audit entry with the exact reason code, then
// clears the served jobs and waits for a subsequent empty
// poll so the job cannot be redelivered.
func phase3ServeAndWaitCode(t *testing.T, env *phase3Env, envelope []byte, jobID, wantCode string) {
	t.Helper()
	env.srv.serveJobs([][]byte{envelope})
	p2WaitAudit(t, env.ag, "delivery audit for job "+jobID, func(e auditEntryBody) bool {
		return e.JobID == jobID && e.ReasonCode == wantCode
	})
	phase3ClearJobs(t, env)
}

func phase3ClearJobs(t *testing.T, env *phase3Env) {
	t.Helper()
	after := env.srv.countRequests("GET", "/v1/jobs")
	env.srv.clearJobs()
	p2WaitNextJobsPoll(t, env.ag, after)
}

// phase3Recover proves the agent still executes a legitimate
// read-only job after an attack scenario.
func phase3Recover(t *testing.T, env *phase3Env) {
	t.Helper()
	phase3RecoverV(t, env, 1)
}

// phase3RecoverV is phase3Recover at a specific accepted
// catalogue version (after a genuine rotation).
//
// Hardening against the Windows store latch flake: a
// transient job-store persist failure at admission sets the
// store degraded by design, after which every admission is
// refused `job_state_invalid` until a restart revalidates
// the store. On loaded Windows runners that transient
// failure was observed at recovery-job admission, turning a
// healthy agent into a 30-second refusal loop. The recovery
// therefore runs bounded attempts: one attempt, and only
// when the refusal signature is exactly that latch (repeat
// `job_state_invalid` audits for the recovery job itself),
// one serve restart — the designed recovery — and one retry
// with a fresh job. Any other failure shape fails at once
// with full diagnostics, so a real regression is never
// masked by the retry.
func phase3RecoverV(t *testing.T, env *phase3Env, catalogueVersion uint64) {
	t.Helper()
	for attempt := 0; ; attempt++ {
		jobID, acked := phase3RecoveryAttempt(t, env, catalogueVersion)
		if acked {
			return
		}
		if attempt == 1 || !phase3StoreLatchSignature(env.ag, jobID) {
			t.Fatalf("%s: recovery job %s not acknowledged (attempt %d); diagnostics:\n%s",
				t.Name(), jobID, attempt+1, env.ag.diagnosticBundle())
		}
		t.Logf("%s: recovery job %s hit the degraded-store latch; restarting serve once (designed recovery) and retrying",
			t.Name(), jobID)
		env.ag.restartServe()
	}
}

// phase3RecoveryAttempt serves one legitimate read-only job
// and waits, with a bounded deadline, for the same settled
// outcome serveJobAndWaitAcked waits for: completed record,
// acknowledgement marked, queue entry gone, result stored
// server-side. It returns acked=false without failing the
// test when the deadline expires or the degraded-latch
// signature is confirmed (two `job_state_invalid` refusal
// audits for this job), leaving the decision to the caller.
func phase3RecoveryAttempt(t *testing.T, env *phase3Env, catalogueVersion uint64) (string, bool) {
	t.Helper()
	payload, spec := buildJobPayload(t, p2JobSpec{
		MachineID:        env.ag.machineID,
		CatalogueVersion: catalogueVersion,
	})
	envelope := signJob(t, env.srv, payload)
	env.srv.serveJobs([][]byte{envelope})
	jobID := spec.JobID
	deadline := time.Now().Add(25 * time.Second)
	acked := false
	for time.Now().Before(deadline) {
		rec, ok := env.ag.jobRecord(jobID)
		if ok && rec.State == "completed" && rec.ResultAckedAt != nil &&
			!env.ag.queueEntryExists(jobID) && env.srv.storedHash(jobID) != "" {
			acked = true
			break
		}
		if phase3StoreLatchCount(env.ag, jobID) >= 2 {
			break
		}
		if exited, _ := env.ag.procExited(); exited {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	env.srv.clearJobs()
	return jobID, acked
}

// phase3StoreLatchCount counts `job_state_invalid` refusal
// audits for one job: the admission-refusal signature of
// the degraded-store latch (catalogue version 0 entries
// written by the store-side refusal path).
func phase3StoreLatchCount(ag *p2Agent, jobID string) int {
	count := 0
	for _, e := range ag.auditEntries() {
		if e.JobID == jobID && e.ReasonCode == "job_state_invalid" {
			count++
		}
	}
	return count
}

func phase3StoreLatchSignature(ag *p2Agent, jobID string) bool {
	return phase3StoreLatchCount(ag, jobID) >= 2
}
