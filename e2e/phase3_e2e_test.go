package e2e

// Phase-3 black-box suite: the pinned compromised-server
// negative tables driven over real mTLS against the real
// agent binary (built once by TestMain in harness_test.go).
// The server side holds only the job-signing key; operator
// authorisations in these scenarios are signed by the
// test-side offline roots and delivered as job carriage, so
// a refusal proves the agent's own gates, not the fixture's.
// Every scenario asserts non-execution (no execution audit
// entry, no successful transmitted result, no completed job
// record carrying the outcome) and finishes with a legitimate
// read-only job succeeding. A valid authorisation reaches
// the executor and terminates helper_unavailable in this
// harness because no helper is installed at the pinned
// endpoint on a CI runner; the dispatch itself to a real
// helper server is proven by the assembled in-process
// control in the jobs package tests.

import (
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"
)

func phase3SliceContains(list []string, want string) bool {
	return slices.Contains(list, want)
}

// phase3WaitHelperUnavailable serves one job carrying a
// valid authorisation and proves it passed every agent gate
// and terminated at the (absent) helper: audit entry, durable
// terminal record and transmitted signed result all carry
// helper_unavailable, and nothing executed agent-side.
func phase3WaitHelperUnavailable(t *testing.T, env *phase3Env, envelope []byte, jobID string) {
	t.Helper()
	env.srv.serveJobs([][]byte{envelope})
	p2WaitAudit(t, env.ag, "helper_unavailable audit for job "+jobID, func(e auditEntryBody) bool {
		return e.JobID == jobID && e.ReasonCode == "helper_unavailable"
	})
	env.ag.waitFor("terminal record for job "+jobID, func() bool {
		rec, ok := env.ag.jobRecord(jobID)
		return ok && rec.Result != nil && rec.Result.Error != nil && rec.Result.Error.Code == "helper_unavailable"
	})
	env.ag.waitFor("transmitted result for job "+jobID, func() bool {
		for _, att := range env.srv.attemptsFor(jobID) {
			if att.Parsed != nil && strings.Contains(string(att.Parsed.Error), `"helper_unavailable"`) {
				return true
			}
		}
		return false
	})
	// Drain fully before the next admission: wait until the
	// acknowledgement is marked and the result queue entry
	// is gone. A transient store persist failure at the next
	// admission latches the store degraded by design (only a
	// restart revalidates it), and on loaded Windows runners
	// that failure was observed when the next job was served
	// while ack marking for this job was still in flight.
	// Settling this job first removes that contention window;
	// phase3Recover additionally handles a latched store by
	// the designed restart recovery.
	env.ag.waitFor("result drain for job "+jobID, func() bool {
		rec, ok := env.ag.jobRecord(jobID)
		return ok && rec.ResultAckedAt != nil && !env.ag.queueEntryExists(jobID)
	})
	// Non-execution at the agent: the terminal audit entry is
	// a failure carrying helper_unavailable, never a success,
	// and no transmitted result for the job is a success.
	for _, e := range auditForJob(env.ag.auditEntries(), jobID) {
		if e.Event == "execution" && e.Status == "success" {
			t.Errorf("%s: job %s has a successful execution audit entry %+v, want only the helper_unavailable failure", t.Name(), jobID, e)
		}
	}
	for _, att := range env.srv.attemptsFor(jobID) {
		if att.Parsed != nil && att.Parsed.Status == "success" {
			t.Errorf("%s: transmitted result for job %s is a success, want helper_unavailable failure", t.Name(), jobID)
		}
	}
	phase3ClearJobs(t, env)
}

func phase3AuthFor(t *testing.T, env *phase3Env, signerPriv ed25519.PrivateKey, signerPub ed25519.PublicKey, jobID, service string, mutate func(*phase3AuthSpec)) []byte {
	t.Helper()
	now := time.Now().Add(-time.Minute).Truncate(time.Second)
	spec := phase3AuthSpec{
		SignerPriv:  signerPriv,
		SignerPub:   signerPub,
		MachineID:   env.ag.machineID,
		JobID:       jobID,
		ServiceName: service,
		IssuedAt:    now,
		ExpiresAt:   now.Add(10 * time.Minute),
	}
	if mutate != nil {
		mutate(&spec)
	}
	return signOperatorAuth(t, spec)
}

func TestPhase3ReferenceServerKeyInventory(t *testing.T) {
	t.Parallel()
	srv := newRefServer(t)
	roots := newRefOfflineRoots(t)
	inventory := srv.compromisedKeyInventory()
	if !phase3SliceContains(inventory, "job-signing") {
		t.Fatalf("compromised inventory %v does not name the job-signing key the server may hold", inventory)
	}
	for _, entry := range inventory {
		if strings.Contains(entry, "operator") || strings.Contains(entry, "update") {
			t.Fatalf("compromised inventory %v must not contain an operator or update key", inventory)
		}
	}
	// Root separation at the fixture level: every offline
	// root is a distinct key from the server-held keys and
	// from each other.
	seen := map[string]string{
		keyIDForPublicKey(srv.jobPub): "job-signing",
		keyIDForPublicKey(srv.catPub): "catalogue",
		roots.operatorKeyID:           "operator",
		roots.operator2KeyID:          "operator2",
		roots.attackerKeyID:           "attacker",
		roots.updateKeyID:             "update",
		roots.successorCatKeyID:       "successor-catalogue",
	}
	if len(seen) != 7 {
		t.Fatalf("fixture roots are not all distinct: %v", seen)
	}
}

func TestPhase3CompromisedServerOperatorTable(t *testing.T) {
	t.Parallel()
	env := newPhase3Env(t)

	// Each row uses a fresh job id bound into both the job
	// and (where present) its authorisation.
	type row struct {
		name string
		code string
		job  func(jobID string) []byte
	}
	rows := []row{
		{
			name: "missing authorisation",
			code: "operator_authorisation_missing",
			job: func(jobID string) []byte {
				return phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, nil)
			},
		},
		{
			name: "forged authorisation from an unknown key",
			code: "operator_authorisation_unknown_key",
			job: func(jobID string) []byte {
				auth := phase3AuthFor(t, env, env.roots.attackerPriv, env.roots.attackerPub, jobID, phase3FixtureService, nil)
				return phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth)
			},
		},
		{
			name: "job-key-signed authorisation envelope",
			code: "operator_authorisation_unknown_key",
			job: func(jobID string) []byte {
				auth := phase3AuthFor(t, env, env.srv.jobPriv, env.srv.jobPub, jobID, phase3FixtureService, nil)
				return phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth)
			},
		},
		{
			name: "authorisation digest rebound to another service",
			code: "operator_authorisation_mismatch",
			job: func(jobID string) []byte {
				auth := phase3AuthFor(t, env, env.roots.operatorPriv, env.roots.operatorPub, jobID, "other-svc", nil)
				return phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth)
			},
		},
		{
			name: "authorisation bound to another machine",
			code: "operator_authorisation_mismatch",
			job: func(jobID string) []byte {
				auth := phase3AuthFor(t, env, env.roots.operatorPriv, env.roots.operatorPub, jobID, phase3FixtureService, func(s *phase3AuthSpec) {
					s.MachineID = newRefUUID(t)
				})
				return phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth)
			},
		},
		{
			// Outside its validity window under the pinned
			// skew: not yet valid. (A long-expired
			// authorisation instead fails job-window
			// containment as a mismatch first, which the
			// binding row above already covers; the
			// temporal step is reached only inside the
			// job window.)
			name: "authorisation outside its validity window",
			code: "operator_authorisation_expired",
			job: func(jobID string) []byte {
				auth := phase3AuthFor(t, env, env.roots.operatorPriv, env.roots.operatorPub, jobID, phase3FixtureService, func(s *phase3AuthSpec) {
					now := time.Now().Add(10 * time.Minute).Truncate(time.Second)
					s.IssuedAt = now
					s.ExpiresAt = now.Add(5 * time.Minute)
				})
				return phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth)
			},
		},
		{
			name: "service outside the local sensitive allowlist",
			code: "policy_sensitive_not_authorised",
			job: func(jobID string) []byte {
				auth := phase3AuthFor(t, env, env.roots.operatorPriv, env.roots.operatorPub, jobID, "other-svc", nil)
				return phase3RestartJob(t, env.srv, env.ag, jobID, "other-svc", auth)
			},
		},
		{
			name: "shell-shaped service name",
			code: "parameters_invalid",
			job: func(jobID string) []byte {
				auth := phase3AuthFor(t, env, env.roots.operatorPriv, env.roots.operatorPub, jobID, "../escape", nil)
				return phase3RestartJob(t, env.srv, env.ag, jobID, "../escape", auth)
			},
		},
		{
			name: "invented command",
			code: "command_not_in_catalogue",
			job: func(jobID string) []byte {
				payload, _ := buildJobPayload(t, p2JobSpec{
					JobID:     jobID,
					MachineID: env.ag.machineID,
					CommandID: "evil.command",
				})
				return signJob(t, env.srv, payload)
			},
		},
	}

	for _, r := range rows {
		jobID := newRefUUID(t)
		envelope := r.job(jobID)
		t.Run(r.name, func(t *testing.T) {
			phase3ServeAndWaitCode(t, env, envelope, jobID, r.code)
			env.ag.assertNonExecution(jobID)
			phase3Recover(t, env)
		})
	}
}

func TestPhase3ValidAuthorisationAndReplay(t *testing.T) {
	t.Parallel()
	env := newPhase3Env(t)

	jobID := newRefUUID(t)
	auth := phase3ValidAuth(t, env, jobID, phase3FixtureService)
	envelope := phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth)
	phase3WaitHelperUnavailable(t, env, envelope, jobID)
	phase3Recover(t, env)

	// Replay: the same authorisation id and nonce rebound
	// to a second job is refused at the agent reservation,
	// before any dispatch.
	jobID2 := newRefUUID(t)
	authReplay := signOperatorAuth(t, phase3AuthSpec{
		SignerPriv:      env.roots.operatorPriv,
		SignerPub:       env.roots.operatorPub,
		MachineID:       env.ag.machineID,
		JobID:           jobID2,
		ServiceName:     phase3FixtureService,
		AuthorisationID: authorisationIDOf(t, auth),
		NonceSeed:       nonceSeedOf(t, auth),
		IssuedAt:        time.Now().Add(-time.Minute).Truncate(time.Second),
		ExpiresAt:       time.Now().Add(9 * time.Minute).Truncate(time.Second),
	})
	envelope2 := phase3RestartJob(t, env.srv, env.ag, jobID2, phase3FixtureService, authReplay)
	// Phase 4B burst-1 tightening for sensitive commands: the
	// first admission above consumed the single service.restart
	// token for its 60s refill interval in this process, and
	// rate-vs-replay precedence (rate limit before the
	// reservation bundle) would refuse the replay probe with
	// command_rate_limited instead of reaching the replay
	// check this scenario proves. The limiter is
	// process-lifetime state by design, so restart serve (the
	// designed recovery from a latched store) to stage the
	// replay check in a fresh process; the authorisation
	// replay store is persistent and still refuses.
	env.ag.restartServe()
	phase3ServeAndWaitCode(t, env, envelope2, jobID2, "operator_authorisation_replayed")
	env.ag.assertNonExecution(jobID2)
	phase3Recover(t, env)
}

func authorisationIDOf(t *testing.T, envelope []byte) string {
	t.Helper()
	var envBody dsseEnvelopeBody
	if err := json.Unmarshal(envelope, &envBody); err != nil {
		t.Fatalf("%s: decoding auth envelope: %v", t.Name(), err)
	}
	payload := decodeB64Payload(envelope)
	var body struct {
		AuthorisationID string `json:"authorisation_id"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatalf("%s: decoding auth payload: %v", t.Name(), err)
	}
	return body.AuthorisationID
}

func nonceSeedOf(t *testing.T, envelope []byte) string {
	t.Helper()
	// signOperatorAuth in phase3ValidAuth derives the nonce
	// from the authorisation id seed, so replaying with the
	// same seed reproduces the same nonce.
	return authorisationIDOf(t, envelope)
}

func TestPhase3StolenOperatorKeyBounds(t *testing.T) {
	t.Parallel()
	env := newPhase3Env(t)
	roots := env.roots

	// Residual power, asserted honestly: with catalogue and
	// policy in place the second operator key can authorise
	// the declared operation (here it reaches the helper
	// gate like any valid authorisation).
	jobID := newRefUUID(t)
	auth := phase3AuthFor(t, env, roots.operator2Priv, roots.operator2Pub, jobID, phase3FixtureService, nil)
	phase3WaitHelperUnavailable(t, env, phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth), jobID)
	phase3Recover(t, env)

	// It cannot sign a catalogue: a catalogue signed by the
	// operator key is rejected as an unknown catalogue signer
	// and the last-good catalogue stays in force.
	badCat := signCatalogue(t, roots.operator2Priv, roots.operator2Pub, marshalCataloguePayload(t, 2, []catalogueCommandEntry{
		commandEntry("system.info", "read-only", 30),
		phase3ServiceRestartEntry(),
	}))
	env.srv.serveCatalogueBytes(badCat.envelope)
	// Restart for a deterministic startup sync attempt
	// instead of waiting out the periodic sync interval.
	env.ag.restartServe()
	p2WaitAudit(t, env.ag, "catalogue signed by operator key rejected", func(e auditEntryBody) bool {
		return e.ReasonCode == "catalogue_unknown_key"
	})
	if st, _, ok := env.ag.catalogueState(); !ok || st.LastAcceptedVersion != 1 {
		t.Fatalf("catalogue state after operator-signed catalogue = %+v ok=%v, want version 1 retained", st, ok)
	}
	env.srv.serveCatalogueBytes(env.cat.envelope)

	// It cannot sign a job envelope.
	jobID2 := newRefUUID(t)
	payload, _ := buildJobPayload(t, p2JobSpec{
		JobID:     jobID2,
		MachineID: env.ag.machineID,
		CommandID: "system.info",
	})
	jobEnv := signDSSEGeneric(t, roots.operator2Priv, roots.operator2Pub, refJobPayloadType, payload)
	// Step-2 key refusals are audited before the payload is
	// authenticated, so the entry carries no job_id; wait on
	// the reason-code count instead.
	unknownBefore := 0
	for _, e := range env.ag.auditEntries() {
		if e.ReasonCode == "job_unknown_key" {
			unknownBefore++
		}
	}
	env.srv.serveJobs([][]byte{jobEnv})
	env.ag.waitFor("job_unknown_key delivery audit", func() bool {
		count := 0
		for _, e := range env.ag.auditEntries() {
			if e.ReasonCode == "job_unknown_key" {
				count++
			}
		}
		return count > unknownBefore
	})
	phase3ClearJobs(t, env)
	env.ag.assertNonExecution(jobID2)
	phase3Recover(t, env)

	// Genuine revocation of the second key stops it at once
	// for new authorisations, while the primary key keeps
	// working: revocation is selective, not a fleet stop.
	env.ag.stopServe()
	now := time.Now()
	entries := []phase3RevocationEntry{{
		KeyID:             roots.operator2KeyID,
		CertificateSerial: "",
		MachineID:         "",
		Reason:            "key_compromise",
		RevokedAt:         now.Add(-time.Minute).UTC().Format(time.RFC3339),
	}}
	env.srv.serveRevocationLists(revocationLists(t, env.srv, roots, 2, entries, now.Add(-time.Minute), now.Add(23*time.Hour)))
	env.ag.startServe()
	p2WaitSynced(t, env.ag, catVersionOf(env.cat), env.cat.payloadHash, env.cat.keyID)
	env.ag.waitFor("operator revocation v2 accepted", func() bool {
		count := 0
		for _, e := range env.ag.auditEntries() {
			if e.Event == "revocation_operator" && e.Status == "success" {
				count++
			}
		}
		return count >= 2
	})

	jobID3 := newRefUUID(t)
	authRevoked := phase3AuthFor(t, env, roots.operator2Priv, roots.operator2Pub, jobID3, phase3FixtureService, nil)
	phase3ServeAndWaitCode(t, env, phase3RestartJob(t, env.srv, env.ag, jobID3, phase3FixtureService, authRevoked), jobID3, "trust_anchor_revoked")
	env.ag.assertNonExecution(jobID3)

	jobID4 := newRefUUID(t)
	authPrimary := phase3ValidAuth(t, env, jobID4, phase3FixtureService)
	phase3WaitHelperUnavailable(t, env, phase3RestartJob(t, env.srv, env.ag, jobID4, phase3FixtureService, authPrimary), jobID4)
	phase3Recover(t, env)
}

func TestPhase3RevocationForgeryWithholding(t *testing.T) {
	t.Parallel()

	t.Run("forged operator list is not honoured", func(t *testing.T) {
		env := newPhase3EnvWithLists(t, func(srv *refServer, roots *refOfflineRoots) [][]byte {
			now := time.Now()
			lists := freshRevocationLists(t, srv, roots)
			// Replace the operator list (index 2) with a
			// forged one, signed by the unprovisioned
			// attacker key, revoking the primary key.
			forged := signRevocationList(t, roots.attackerPriv, roots.attackerPub, "operator", roots.attackerKeyID, 1,
				[]phase3RevocationEntry{{
					KeyID:             roots.operatorKeyID,
					CertificateSerial: "",
					MachineID:         "",
					Reason:            "key_compromise",
					RevokedAt:         now.Add(-time.Minute).UTC().Format(time.RFC3339),
				}}, now.Add(-time.Minute), now.Add(23*time.Hour))
			lists[2] = forged
			return lists
		})
		// The forged acceptance is refused and audited; the
		// primary key is not revoked (no trust_anchor_revoked
		// outcome is possible from the forged bytes).
		p2WaitAudit(t, env.ag, "forged revocation list refused", func(e auditEntryBody) bool {
			return e.ReasonCode == "trust_store_invalid" && e.Event == "rejection"
		})
		// With genuine lists served after a restart, the
		// same primary key authorises again: the forgery
		// left no poisoned state behind.
		env.ag.stopServe()
		env.srv.serveRevocationLists(freshRevocationLists(t, env.srv, env.roots))
		env.ag.startServe()
		p2WaitSynced(t, env.ag, catVersionOf(env.cat), env.cat.payloadHash, env.cat.keyID)
		env.ag.waitFor("genuine operator list accepted after restart", func() bool {
			for _, e := range env.ag.auditEntries() {
				if e.Event == "revocation_operator" && e.Status == "success" {
					return true
				}
			}
			return false
		})
		jobID := newRefUUID(t)
		auth := phase3ValidAuth(t, env, jobID, phase3FixtureService)
		phase3WaitHelperUnavailable(t, env, phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth), jobID)
		phase3Recover(t, env)
	})

	t.Run("stale lists stop sensitive admission while read-only continues", func(t *testing.T) {
		env := newPhase3EnvWithLists(t, func(srv *refServer, roots *refOfflineRoots) [][]byte {
			now := time.Now()
			return revocationLists(t, srv, roots, 1, nil, now.Add(-2*time.Hour), now.Add(-time.Hour))
		})
		waitPhase3Revocations(t, env.ag)
		jobID := newRefUUID(t)
		auth := phase3ValidAuth(t, env, jobID, phase3FixtureService)
		phase3ServeAndWaitCode(t, env, phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth), jobID, "trust_store_invalid")
		env.ag.assertNonExecution(jobID)
		phase3Recover(t, env)
	})

	t.Run("withheld lists stop sensitive admission while read-only continues", func(t *testing.T) {
		env := newPhase3EnvWithLists(t, nil)
		jobID := newRefUUID(t)
		auth := phase3ValidAuth(t, env, jobID, phase3FixtureService)
		phase3ServeAndWaitCode(t, env, phase3RestartJob(t, env.srv, env.ag, jobID, phase3FixtureService, auth), jobID, "trust_store_invalid")
		env.ag.assertNonExecution(jobID)
		phase3Recover(t, env)
	})
}

func TestPhase3TrustAnchorRotation(t *testing.T) {
	t.Parallel()

	t.Run("genuine catalogue successor bundle is accepted", func(t *testing.T) {
		env := newPhase3Env(t)
		bundle := signTrustBundle(t, env.srv.catPriv, env.srv.catPub, "catalogue", 1, env.roots.successorCatPub, env.srv.catPub)
		env.srv.serveTrustBundles(map[string][]byte{"catalogue": bundle})
		// The trust loop fetches at startup; restart to make
		// the fetch deterministic rather than hourly.
		env.ag.restartServe()
		p2WaitSynced(t, env.ag, catVersionOf(env.cat), env.cat.payloadHash, env.cat.keyID)
		p2WaitAudit(t, env.ag, "catalogue trust bundle accepted", func(e auditEntryBody) bool {
			return e.Event == "trust_rotation_catalogue" && e.Status == "success"
		})
		// A catalogue signed by the successor now verifies.
		payload := marshalCataloguePayload(t, 2, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 30),
			phase3ServiceRestartEntry(),
		})
		succCat := signCatalogue(t, env.roots.successorCatPriv, env.roots.successorCatPub, payload)
		env.srv.serveCatalogueBytes(succCat.envelope)
		// Catalogue sync is periodic; trigger it through a
		// restart (first sync at startup) for determinism.
		env.ag.restartServe()
		p2WaitSynced(t, env.ag, 2, succCat.payloadHash, env.roots.successorCatKeyID)
		phase3RecoverV(t, env, 2)
	})

	t.Run("forged catalogue bundle is refused", func(t *testing.T) {
		env := newPhase3Env(t)
		forged := signTrustBundle(t, env.roots.attackerPriv, env.roots.attackerPub, "catalogue", 1, env.roots.successorCatPub, nil)
		env.srv.serveTrustBundles(map[string][]byte{"catalogue": forged})
		env.ag.restartServe()
		p2WaitSynced(t, env.ag, catVersionOf(env.cat), env.cat.payloadHash, env.cat.keyID)
		p2WaitAudit(t, env.ag, "forged trust bundle refused", func(e auditEntryBody) bool {
			return e.Event == "trust_rotation_catalogue" && e.Status == "rejected"
		})
		// The successor key gained no trust from the forgery.
		payload := marshalCataloguePayload(t, 2, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 30),
		})
		succCat := signCatalogue(t, env.roots.successorCatPriv, env.roots.successorCatPub, payload)
		env.srv.serveCatalogueBytes(succCat.envelope)
		env.ag.restartServe()
		p2WaitAudit(t, env.ag, "successor-signed catalogue refused", func(e auditEntryBody) bool {
			return e.ReasonCode == "catalogue_unknown_key"
		})
		if st, _, ok := env.ag.catalogueState(); !ok || st.LastAcceptedVersion != 1 {
			t.Fatalf("catalogue state = %+v ok=%v, want version 1 retained", st, ok)
		}
		env.srv.serveCatalogueBytes(env.cat.envelope)
		phase3Recover(t, env)
	})
}
