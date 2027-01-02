// The verification pipeline (exact order, first failure wins):
//
//	0 batch strict decoding             job_invalid (whole batch)
//	1 envelope strict decoding          job_invalid
//	2 keyid equals the pinned keyid     job_unknown_key
//	3 Ed25519 signature over the PAE    job_signature_invalid
//	4 payload strict decoding + rules   job_invalid
//	5 machine_id equals this machine    job_wrong_target
//	6 temporal validity (120s skew)     job_expired
//	7 in-batch duplicate id/nonce       job_replay
//	8 snapshot + version minimum +
//	  command declared                  catalogue_missing /
//	                                    command_not_in_catalogue
//	9 implemented in the registry       command_not_implemented
//	10 platform supported               platform_not_supported
//	11a local policy loads; allowlisted policy_missing / invalid /
//	  command_not_allowed
//	11b sensitive + mode not operate    policy_sensitive_not_authorised
//	12 parameters satisfy the schema    parameters_invalid
//	  (+ canonical digest for sensitive commands;
//	  service.restart and service.status: service_name grammar)
//	12b service.restart exact           policy_sensitive_not_authorised
//	  sensitive_services membership
//	13 authorisation presence           missing / mismatch
//	14-19 envelope, anchor, signature,  invalid / unknown_key /
//	  payload, binding, temporal        revoked / mismatch / expired
//	20-21 replay check + reservation    replayed / job_state_invalid
//	13 hand read-only jobs to the Store; verified sensitive jobs
//	  to the NextStage (step 21)        store/next-stage outcomes
//
// One catalogue snapshot is captured at batch start (the pinned
// step-8 re-capture after a triggered sync is the only
// exception). Policy is loaded fresh for each batch on first
// use. Jobs are verified sequentially in received order on this
// goroutine; there is no goroutine per job.
package jobs

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/processterminate"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatesinstall"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// batchOutcome is the scheduling outcome of one poll.
type batchOutcome struct {
	outcome    string // token recorded in status
	retryAfter time.Duration
}

func (o batchOutcome) success() bool { return o.outcome == "success" }

// batchState is the per-batch verification context.
type batchState struct {
	snapshot   *cataloguesync.Snapshot
	seenJobs   map[string]struct{}
	seenNonces map[string]struct{}
	// jobKeys is the effective job-signing set captured
	// once per batch (issue #44 amendment I).
	jobKeys []JobSigningKey

	policyLoaded bool
	policy       *policy.Policy
	policyCode   string // load-failure code, "" when loaded
	allowedSet   map[string]struct{}

	anchorsLoaded bool
	anchors       *operatorauth.AnchorStore
}

// anchorsFor returns the operator anchor store for this batch,
// loading it fresh (once per batch) when a loader is wired, so
// local provisioning/revocation applies from the next batch.
func (bs *batchState) anchorsFor(p *Poller) *operatorauth.AnchorStore {
	if !bs.anchorsLoaded {
		bs.anchorsLoaded = true
		bs.anchors = p.currentAnchors()
		p.updateOperatorAnchorCounts(bs.anchors)
	}
	return bs.anchors
}

func (bs *batchState) policyFor(p *Poller) (*policy.Policy, string) {
	if !bs.policyLoaded {
		bs.policyLoaded = true
		pol, err := p.loadPolicy()
		if err != nil {
			code := rejection.CodeOf(err)
			if code != rejection.CodePolicyMissing && code != rejection.CodePolicyInvalid {
				code = rejection.CodePolicyInvalid
			}
			bs.policyCode = code
		} else {
			bs.policy = pol
			bs.allowedSet = make(map[string]struct{}, len(pol.AllowedCommands()))
			for _, id := range pol.AllowedCommands() {
				bs.allowedSet[id] = struct{}{}
			}
			// Keep the cached status capability honest against
			// the policy in force for this batch.
			p.statusMu.Lock()
			p.status.OperatorCapabilityAdvertised =
				p.currentAnchors().NonRevokedCount() > 0 &&
					pol.Mode() == policy.ModeOperate
			p.statusMu.Unlock()
		}
	}
	return bs.policy, bs.policyCode
}

// verdict is the outcome of pipeline steps 1–12 for one job:
// either a rejection (code/step set) or a verified job ready
// for the Store (step 13).
type verdict struct {
	rejected bool
	code     string
	detail   string // stderr-only distinction (steps 6/19), never a new code
	step     int
	payload  *jobPayload
	jobKey   JobSigningKey // effective signing key that verified (steps 2-3)
	// sensitive marks a verified sensitive job (steps 13-21
	// passed); verifiedSensitive is its step-21 hand-over.
	sensitive bool
	// redelivered marks a step-20c proven-identical
	// redelivery of an admitting long-operation job: counted
	// accepted without any NextStage hand-over.
	redelivered bool
	// operateCancel marks a verified reboot-cancel job for
	// the poller-level OperateNext stage (issue #70
	// iteration 2), bypassing the Store/runner path.
	operateCancel     bool
	verifiedSensitive *operatorauth.VerifiedSensitive
	opKeyID           string // operator key id for stderr, when known
	// catVersion is the snapshot version for audit: set only
	// when step 8 was reached with a snapshot in force.
	catVersion uint64
	now        time.Time
	job        VerifiedJob
}

// auditEvent builds the single rejection entry for a verdict in
// the existing 14-field schema. Field rules: job_id/command_id
// only when the payload was authenticated (steps 5–12, and store
// duplicate rejections which pass step 12); signer_key_id the
// pinned keyid when the signature verified (steps 4–12);
// parameter names/hash only for authenticated payloads.
// Parameter values are never written.
func (v verdict) auditEvent(realStart time.Time) audit.Event {
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               time.Now().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            audit.EventRejection,
		CommandID:        "",
		CatalogueVersion: 0,
		SignerKeyID:      "",
		ParameterNames:   []string{},
		ParametersSHA256: "",
		Status:           "rejected",
		ReasonCode:       v.code,
		ExitCode:         3,
		DurationMs:       time.Since(realStart).Milliseconds(),
		AgentVersion:     buildinfo.Version,
	}
	if v.step >= 4 {
		ev.SignerKeyID = v.signerKeyID()
	}
	if v.step >= 5 && v.payload != nil {
		ev.JobID = v.payload.JobID
		ev.CommandID = v.payload.CommandID
		ev.ParameterNames = append([]string{}, v.payload.ParameterNames...)
		ev.ParametersSHA256 = v.payload.ParametersSHA256
		ev.CatalogueVersion = v.catVersion
	}
	if ev.DurationMs < 0 {
		ev.DurationMs = 0
	}
	return ev
}

func (v verdict) signerKeyID() string { return v.job.SignerKeyID }

// processBatch verifies envelopes sequentially in received
// order against one captured snapshot and hands verified jobs
// to the store. Every envelope is accounted exactly once:
// admitted, rejected (one audit entry), or deferred (store
// backpressure / store error / audit failure stops the batch
// and every unprocessed remainder counts deferred).
func (p *Poller) processBatch(ctx context.Context, envelopes [][]byte) batchOutcome {
	if ctx == nil {
		ctx = context.Background()
	}
	bs := &batchState{
		snapshot:   p.holder.Current(),
		seenJobs:   map[string]struct{}{},
		seenNonces: map[string]struct{}{},
		jobKeys:    p.currentJobKeys(),
	}
	for i, raw := range envelopes {
		if ctx.Err() != nil {
			p.addDeferred(uint64(len(envelopes) - i))
			return batchOutcome{outcome: "cancelled"}
		}
		realStart := time.Now()
		v := p.verifyJob(raw, bs)
		if v.rejected {
			p.addRejected(v.code)
			if v.code == rejection.CodeJobReplay {
				p.addDuplicate()
			}
			if err := p.audit.Write(v.auditEvent(realStart)); err != nil {
				p.logLine("audit_unavailable (job rejection could not be recorded)")
				p.addDeferred(uint64(len(envelopes) - i - 1))
				return batchOutcome{outcome: "audit_unavailable"}
			}
			p.logRejection(v)
			continue
		}
		if v.sensitive {
			if v.redelivered {
				// Step 20c: the operation already exists and
				// its admission result was re-enqueued by the
				// redelivery hook; nothing is reserved,
				// rated or dispatched again.
				p.addAccepted()
				p.addSensitiveAccepted()
				continue
			}
			// Step 21 hand-over: the authorisation is already
			// reserved and burned whatever happens next. With
			// no next stage wired (production in this issue) or
			// a next-stage error the job is deferred, never
			// executed here.
			if p.sensitiveNext == nil {
				p.logLine(fmt.Sprintf("sensitive job %s verified but no next stage is wired; not executed", v.payload.JobID))
				p.addDeferred(1)
				continue
			}
			if err := p.sensitiveNext.ReceiveSensitive(ctx, *v.verifiedSensitive); err != nil {
				p.logLine(fmt.Sprintf("sensitive job %s deferred (next stage unavailable)", v.payload.JobID))
				p.addDeferred(1)
				continue
			}
			p.addAccepted()
			p.addSensitiveAccepted()
			continue
		}
		if v.operateCancel {
			// Operate stage (issue #70 iteration 2): the hook
			// owns jobstate persistence and any helper contact.
			// Rejected outcomes audit exactly once here (the
			// hook writes no rejection audit); failed/success
			// outcomes are audited by the executor's terminal /
			// cancellation entries, so the poller writes none.
			if p.operateNext == nil {
				p.logLine(fmt.Sprintf("operate cancel job %s verified but no operate next stage is wired; not executed", v.payload.JobID))
				p.addDeferred(1)
				continue
			}
			outcome, err := p.operateNext.ReceiveOperateCancel(ctx, operations.OperateCancelInput{
				JobID:            v.job.JobID,
				MachineID:        v.job.MachineID,
				CommandID:        v.job.CommandID,
				Parameters:       append([]byte(nil), v.job.Parameters...),
				CatalogueVersion: v.job.CatalogueVersion,
				Nonce:            v.job.Nonce,
				PayloadSHA256:    v.job.PayloadSHA256,
				SignerKeyID:      v.job.SignerKeyID,
				IssuedAt:         v.job.IssuedAt,
				ExpiresAt:        v.job.ExpiresAt,
				ReceivedAt:       v.job.ReceivedAt,
			})
			if err != nil {
				p.logLine(fmt.Sprintf("operate cancel job %s deferred (next stage unavailable)", v.payload.JobID))
				p.addDeferred(1)
				continue
			}
			switch outcome.Kind {
			case operations.CancelOutcomeRejected:
				code := outcome.Code
				switch code {
				case rejection.CodeOperationNotFound, rejection.CodeOperationNotCancellable, rejection.CodeParametersInvalid, rejection.CodeJobReplay:
				default:
					code = rejection.CodeExecutionFailed
				}
				p.addRejected(code)
				if code == rejection.CodeJobReplay {
					p.addDuplicate()
				}
				rej := verdict{
					code:       code,
					step:       21,
					payload:    v.payload,
					catVersion: v.catVersion,
					now:        v.now,
					job:        v.job,
				}
				if err := p.audit.Write(rej.auditEvent(realStart)); err != nil {
					p.logLine("audit_unavailable (job rejection could not be recorded)")
					p.addDeferred(uint64(len(envelopes) - i - 1))
					return batchOutcome{outcome: "audit_unavailable"}
				}
				p.logRejection(rej)
			case operations.CancelOutcomeCancelled, operations.CancelOutcomeFailed, operations.CancelOutcomeRedelivered:
				p.addAccepted()
			default:
				p.logLine(fmt.Sprintf("operate cancel job %s deferred (unknown next-stage outcome)", v.payload.JobID))
				p.addDeferred(1)
			}
			continue
		}
		admission, err := p.store.Admit(ctx, v.job)
		if err != nil {
			code := rejection.CodeOf(err)
			token := code
			if token == "" {
				token = "internal error"
			}
			p.logLine(fmt.Sprintf("job deferred (%s)", token))
			p.addDeferred(uint64(len(envelopes) - i))
			return batchOutcome{outcome: "store_error"}
		}
		switch admission {
		case Admitted:
			p.addAccepted()
		case DuplicateKnown, DuplicateConflict:
			p.addDuplicate()
			p.addRejected(rejection.CodeJobReplay)
			dup := verdict{
				code:       rejection.CodeJobReplay,
				step:       13,
				payload:    v.payload,
				catVersion: v.catVersion,
				now:        v.now,
				job:        v.job,
			}
			if err := p.audit.Write(dup.auditEvent(realStart)); err != nil {
				p.logLine("audit_unavailable (job rejection could not be recorded)")
				p.addDeferred(uint64(len(envelopes) - i - 1))
				return batchOutcome{outcome: "audit_unavailable"}
			}
			p.logRejection(dup)
		case QueueFull:
			p.logLine("job deferred (store queue full)")
			p.addDeferred(uint64(len(envelopes) - i))
			return batchOutcome{outcome: "success"}
		default:
			p.logLine("job deferred (internal error)")
			p.addDeferred(uint64(len(envelopes) - i))
			return batchOutcome{outcome: "store_error"}
		}
	}
	return batchOutcome{outcome: "success"}
}

// rejectWholeBatch audits the single whole-batch job_invalid
// entry (empty identifiers) and counts one batch processed. A
// write failure leaves the rejection standing, reports
// audit_unavailable on stderr and backs off.
func (p *Poller) rejectWholeBatch(realStart time.Time) batchOutcome {
	p.addBatch()
	p.addRejected(rejection.CodeJobInvalid)
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               time.Now().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            audit.EventRejection,
		CommandID:        "",
		CatalogueVersion: 0,
		SignerKeyID:      "",
		ParameterNames:   []string{},
		ParametersSHA256: "",
		Status:           "rejected",
		ReasonCode:       rejection.CodeJobInvalid,
		ExitCode:         3,
		DurationMs:       time.Since(realStart).Milliseconds(),
		AgentVersion:     buildinfo.Version,
	}
	if ev.DurationMs < 0 {
		ev.DurationMs = 0
	}
	if err := p.audit.Write(ev); err != nil {
		p.logLine("audit_unavailable (job rejection could not be recorded)")
		return batchOutcome{outcome: "audit_unavailable"}
	}
	p.logLine("job batch rejected (job_invalid)")
	return batchOutcome{outcome: "success"}
}

// logRejection writes one stderr line for a rejection. It never
// contains parameter values, payload bytes or secrets; the
// job_id appears only for authenticated payloads (steps 5+),
// where it is a verified identifier.
func (p *Poller) logRejection(v verdict) {
	// Stderr carries reason codes and the public operator key id
	// only: never parameter values, payload bytes, secrets or the
	// nonce.
	if v.step >= 5 && v.payload != nil {
		switch {
		case v.detail != "" && v.opKeyID != "":
			p.logLine(fmt.Sprintf("job %s rejected (%s: %s, operator_key_id %s)", v.payload.JobID, v.code, v.detail, v.opKeyID))
		case v.detail != "":
			p.logLine(fmt.Sprintf("job %s rejected (%s: %s)", v.payload.JobID, v.code, v.detail))
		case v.opKeyID != "":
			p.logLine(fmt.Sprintf("job %s rejected (%s, operator_key_id %s)", v.payload.JobID, v.code, v.opKeyID))
		default:
			p.logLine(fmt.Sprintf("job %s rejected (%s)", v.payload.JobID, v.code))
		}
		return
	}
	p.logLine(fmt.Sprintf("job rejected (%s)", v.code))
}

// verifyJob runs pipeline steps 1–12 for one envelope.
func (p *Poller) verifyJob(raw []byte, bs *batchState) verdict {
	reject := func(code string, step int) verdict {
		return verdict{rejected: true, code: code, step: step}
	}

	// Step 1: envelope strict decoding and caps.
	env, ok := decodeEnvelope(raw)
	if !ok {
		return reject(rejection.CodeJobInvalid, 1)
	}
	// Step 2: effective pinned keys only (issue #44
	// amendments F/I: the per-batch set from the rotation
	// store, else the static enrolment pin). Any other key —
	// catalogue, CA, identity, operator, unknown, removed,
	// or a key past its step-2 usability bound — is
	// job_unknown_key however valid its signature.
	var jobKey *JobSigningKey
	stepNow := p.nowFn().UTC()
	for i := range bs.jobKeys {
		if bs.jobKeys[i].KeyID == env.keyID {
			jobKey = &bs.jobKeys[i]
			break
		}
	}
	if jobKey == nil || !jobKeyUsableAtStep2(*jobKey, stepNow) {
		return reject(rejection.CodeJobUnknownKey, 2)
	}
	// Step 3: Ed25519 over the PAE of the exact decoded payload.
	if !ed25519.Verify(jobKey.PublicKey, pae(env.payloadType, env.payload), env.signature) {
		return reject(rejection.CodeJobSignatureInvalid, 3)
	}
	// Amendment J insertion points, after signature-invalid:
	// revoked job-signing key, then revoked catalogue signer
	// of the batch-start snapshot (re-checked at step 8 if a
	// sync recapture changed the snapshot). Unknown and
	// signature-invalid already won above; revoked now beats
	// expiry, policy, parameters and every later check.
	if p.revocationRevoked != nil {
		if p.revocationRevoked("job-signing", jobKey.KeyID) {
			r := reject(rejection.CodeTrustAnchorRevoked, 4)
			r.job.SignerKeyID = jobKey.KeyID
			r.jobKey = *jobKey
			return r
		}
		if snap0 := bs.snapshot; snap0 != nil && snap0.Catalogue != nil && snap0.SignerKeyID != "" &&
			p.revocationRevoked("catalogue", snap0.SignerKeyID) {
			r := reject(rejection.CodeTrustAnchorRevoked, 4)
			r.job.SignerKeyID = jobKey.KeyID
			r.jobKey = *jobKey
			return r
		}
	}
	// Step 4: payload strict decoding and field rules. The
	// payload is authenticated from here on; unauthenticated
	// identifiers are still never written for this step.
	payload, ok := decodePayload(env.payload)
	if !ok {
		v := reject(rejection.CodeJobInvalid, 4)
		v.job.SignerKeyID = jobKey.KeyID
		v.jobKey = *jobKey
		return v
	}
	v := verdict{payload: payload, jobKey: *jobKey}
	v.job.SignerKeyID = jobKey.KeyID
	v.job.PayloadSHA256 = payloadSHA256Hex(env.payload)
	// Step 5: target.
	if payload.MachineID != p.machine {
		r := reject(rejection.CodeJobWrongTarget, 5)
		r.payload, r.job = payload, v.job
		return r
	}
	// Step 6: temporal validity against the local clock only.
	now := p.nowFn().UTC()
	v.now = now
	if now.After(payload.ExpiresAt.Add(jobClockSkew)) {
		r := reject(rejection.CodeJobExpired, 6)
		r.payload, r.job, r.now = payload, v.job, now
		r.detail = "job expired"
		return r
	}
	if payload.IssuedAt.After(now.Add(jobClockSkew)) {
		r := reject(rejection.CodeJobExpired, 6)
		r.payload, r.job, r.now = payload, v.job, now
		r.detail = "job not yet valid"
		return r
	}
	// Step 7: in-batch duplicates. The first occurrence that
	// reaches this step is recorded; later occurrences of the
	// same job_id, or of the same nonce under any job_id, are
	// job_replay.
	if _, dup := bs.seenJobs[payload.JobID]; dup {
		r := reject(rejection.CodeJobReplay, 7)
		r.payload, r.job, r.now = payload, v.job, now
		return r
	}
	if _, dup := bs.seenNonces[payload.Nonce]; dup {
		r := reject(rejection.CodeJobReplay, 7)
		r.payload, r.job, r.now = payload, v.job, now
		return r
	}
	bs.seenJobs[payload.JobID] = struct{}{}
	bs.seenNonces[payload.Nonce] = struct{}{}
	// Step 8: catalogue snapshot, version minimum, declaration.
	snap := bs.snapshot
	if snap == nil || snap.Catalogue == nil {
		r := reject(rejection.CodeCatalogueMissing, 8)
		r.payload, r.job, r.now = payload, v.job, now
		return r
	}
	if snap.Version < payload.CatalogueVersion {
		if p.trigger != nil {
			p.trigger.RequestSync()
		}
		if recaptured := p.holder.Current(); recaptured != nil && recaptured.Catalogue != nil {
			bs.snapshot = recaptured
			snap = recaptured
		}
		if snap.Version < payload.CatalogueVersion {
			r := reject(rejection.CodeCommandNotInCatalogue, 8)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
	}
	v.catVersion = snap.Version
	// Amendment J re-check with the final (possibly
	// recaptured) snapshot signer, before declaration and
	// before the 72-hour grace: revocation always wins over
	// grace, and a revoked key never enters grace.
	if p.revocationRevoked != nil && snap.SignerKeyID != "" &&
		p.revocationRevoked("catalogue", snap.SignerKeyID) {
		r := reject(rejection.CodeTrustAnchorRevoked, 8)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	catCmd, declared := snap.Catalogue.Lookup(payload.CommandID)
	if !declared {
		r := reject(rejection.CodeCommandNotInCatalogue, 8)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// Issue #44 amendment F grace bounds, evaluated once the
	// catalogue risk is known. They exist only for
	// bundle-issued anchors carrying not_after (bootstrap
	// anchors never enter grace): sensitive work is refused
	// the moment an anchor expires (zero grace); new
	// read-only jobs run only inside the 72-hour grace,
	// only against a catalogue accepted before expiry, and
	// only when the job's own expiry falls inside grace.
	if p.catalogueAnchorWindow != nil {
		if window, known := p.catalogueAnchorWindow(snap.SignerKeyID); known && window.HasWindow && !now.Before(window.NotAfter) {
			graceEnd := window.NotAfter.Add(72 * time.Hour)
			var detail string
			switch {
			case catCmd.Risk != catalogue.RiskReadOnly:
				detail = "catalogue anchor expired"
			case now.After(graceEnd):
				detail = "catalogue grace expired"
			case snap.AcceptedAt.After(window.NotAfter):
				detail = "catalogue accepted after anchor expiry"
			case payload.ExpiresAt.After(graceEnd):
				detail = "job expiry beyond catalogue grace"
			}
			if detail != "" {
				r := reject(rejection.CodeCatalogueUnknownKey, 8)
				r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
				r.detail = detail
				return r
			}
		}
	}
	if jobKey.HasWindow && !now.Before(jobKey.NotAfter) {
		graceEnd := jobKey.NotAfter.Add(72 * time.Hour)
		var detail string
		switch {
		case catCmd.Risk != catalogue.RiskReadOnly:
			detail = "job-signing anchor expired"
		case payload.ExpiresAt.After(graceEnd):
			detail = "job expiry beyond job-signing grace"
		}
		if detail != "" {
			r := reject(rejection.CodeJobUnknownKey, 8)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			r.detail = detail
			return r
		}
	}
	// Issue #41 defence in depth: a service.restart declaration
	// that diverges from the compiled-in contract (accepted
	// under an older binary, before acceptance enforced it) is
	// refused here and never honoured, whatever its risk label.
	if !p.contracts().Consistent(catCmd) {
		r := reject(rejection.CodeCommandNotInCatalogue, 8)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	if catCmd.Risk == "sensitive" {
		// From here the catalogue risk is known: a sensitive
		// job's audit digest is the canonical effective-
		// parameter digest whenever the presented parameters
		// canonicalise (it equals the authorisation digest
		// once step 12 validates them). Read-only jobs keep
		// the phase-2 raw-bytes digest unchanged.
		if digest, _, err := operatorauth.ParametersDigest(payload.Parameters); err == nil {
			payload.ParametersSHA256 = digest
		}
	}
	// Step 9: implemented in the binary registry.
	if _, implemented := p.registry.Lookup(payload.CommandID); !implemented {
		r := reject(rejection.CodeCommandNotImplemented, 9)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// Step 10: platform. Mirrors the runner: the running GOOS
	// must be windows or linux and listed by the catalogue.
	if !platformSupported(p.goos, catCmd) {
		r := reject(rejection.CodePlatformNotSupported, 10)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// Step 11a: local policy, loaded fresh for this batch; the
	// allowlist is checked first, before any sensitive-mode or
	// authorisation check. A load failure rejects with its
	// policy code.
	pol, policyCode := bs.policyFor(p)
	if policyCode != "" {
		r := reject(policyCode, 11)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	if pol == nil {
		r := reject(rejection.CodePolicyMissing, 11)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	if _, allowed := bs.allowedSet[payload.CommandID]; !allowed {
		r := reject(rejection.CodePolicyCommandNotAllowed, 11)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// Step 11b: a sensitive command in a non-operate mode is
	// refused here, before parameters or any authorisation
	// parsing. Read-only mode always refuses sensitive work.
	if catCmd.Risk == "sensitive" && pol.Mode() != policy.ModeOperate {
		r := reject(rejection.CodePolicySensitiveNotAuthorised, 11)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	if catCmd.Risk == catalogue.RiskOperate && pol.Mode() != policy.ModeOperate {
		r := reject(rejection.CodePolicyOperateNotAuthorised, 11)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// Step 11c: data sensitivity, before any parameter is read.
	if !pol.DataAllowed(catCmd.DataSensitivity) {
		r := reject(rejection.CodePolicyDataNotAllowed, 11)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	if catCmd.Risk != "sensitive" {
		// Read-only path: policy.Authorize keeps its pinned
		// decision (the allowlist was just re-checked above, so
		// it allows). Sensitive+operate deliberately does not
		// go through Authorize, which refuses every sensitive
		// command in this version; steps 13-21 decide instead.
		decision, authErr := pol.Authorize(catCmd)
		if authErr != nil || !decision.Allowed {
			code := decision.ReasonCode
			if code == "" {
				code = rejection.CodeOf(authErr)
			}
			switch code {
			case rejection.CodePolicyMissing,
				rejection.CodePolicyCommandNotAllowed,
				rejection.CodePolicySensitiveNotAuthorised,
				rejection.CodePolicyOperateNotAuthorised,
				rejection.CodePolicyDataNotAllowed:
				// pinned step-11 codes, used as-is
			default:
				code = rejection.CodePolicyInvalid
			}
			r := reject(code, 11)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
	}
	// Step 12: parameters against the catalogue schema, then
	// (sensitive only) the canonical effective-parameter digest.
	// A non-integer number in sensitive parameters has no
	// canonical form and is parameters_invalid here, before any
	// authorisation check.
	if err := catalogue.ValidateParameters(catCmd.Parameters, payload.Parameters); err != nil {
		r := reject(rejection.CodeParametersInvalid, 12)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	if contract, ok := p.contracts().Lookup(catCmd.ID); ok && len(contract.Defaults) > 0 {
		payload.Parameters = p.contracts().WithDefaults(catCmd.ID, payload.Parameters)
		payload.ParametersSHA256 = parametersSHA256(payload.Parameters)
	}
	var canonicalDigest string
	var canonicalBytes []byte
	if catCmd.Risk == "sensitive" {
		digest, canonical, err := operatorauth.ParametersDigest(payload.Parameters)
		if err != nil {
			r := reject(rejection.CodeParametersInvalid, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		canonicalDigest = digest
		canonicalBytes = canonical
		payload.ParametersSHA256 = digest
	}
	// Steps 12 (grammar) and 12b (exact sensitive_services),
	// Step 12b: a requested gated field needs its local opt-in; it is
	// refused, never silently redacted.
	contract, _ := p.contracts().Lookup(catCmd.ID)
	if !pol.GatedFieldsAllowed(contract.GatedFields, payload.Parameters) {
		r := reject(rejection.CodePolicyDataNotAllowed, 12)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// logs.query only: the effective source must be an exact
	// member of logs.allowed_sources, decided before any log
	// source is touched. This gate and the gated-field check
	// above refuse with the same code, so their relative order
	// is not observable.
	if payload.CommandID == catalogue.LogsQueryCommandID {
		source, ok := logsQuerySource(payload.Parameters)
		if !ok || !pol.LogSourceAllowed(source) {
			r := reject(rejection.CodePolicyDataNotAllowed, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
	}
	// service.restart only, after schema validation and the
	// canonical digest, before any authorisation presence
	// check: the local veto still precedes operator
	// verification. The service name is extracted strictly
	// (exactly one string field) and judged by the shared
	// pinned grammar; the allowlist comparison is exact byte
	// equality, never normalised.
	if payload.CommandID == catalogue.ServiceRestartCommandID {
		serviceName, ok := serviceRestartName(payload.Parameters)
		if !ok || !helperipc.ServiceNameValid(serviceName) {
			r := reject(rejection.CodeParametersInvalid, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		if !pol.SensitiveServiceAllowed(serviceName) {
			r := reject(rejection.CodePolicySensitiveNotAuthorised, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		// Issue #70: a restart for a service with a
		// non-terminal service_control operation is refused
		// operation_conflict here, before authorisation
		// verification or reservation, so the restart never
		// interleaves with a running start/stop.
		if p.operations != nil && p.operations.LockHeld(operations.LockKeyFor(operations.FamilyServiceControl, payload.Parameters)) {
			r := reject(rejection.CodeOperationConflict, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		// Issue #72 iteration 3: a restart during a
		// non-terminal updates_install operation is
		// refused here, before reservation (the
		// reciprocal of the step-20f cross-family rule).
		if p.operations != nil {
			for _, active := range p.operations.List() {
				if active.Family == operations.FamilyUpdatesInstall && !active.IsTerminal() {
					r := reject(rejection.CodeOperationConflict, 12)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					return r
				}
			}
		}
	}
	// service.start / service.stop only (issue #70): the same
	// strict extraction and shared grammar as service.restart,
	// then the shared sensitive_services allowlist, then the
	// compiled critical-service denylist, in that order. The
	// denylist deliberately does not apply to service.restart.
	if payload.CommandID == catalogue.ServiceStartCommandID || payload.CommandID == catalogue.ServiceStopCommandID {
		serviceName, ok := serviceRestartName(payload.Parameters)
		if !ok || !helperipc.ServiceNameValid(serviceName) {
			r := reject(rejection.CodeParametersInvalid, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		if !pol.SensitiveServiceAllowed(serviceName) {
			r := reject(rejection.CodePolicySensitiveNotAuthorised, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		if helperipc.ServiceDenied(serviceName) {
			r := reject(rejection.CodePolicySensitiveNotAuthorised, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
	}
	// process.terminate only (issue #71): strict identity
	// grammar via the shared helperipc validators (the schema
	// subset already rejected nulls, so a spelled null
	// session_id is parameters_invalid at step 12), then the
	// exact sensitive_processes allowlist for process_name,
	// then the process.allow_force gate for force:true. All
	// three precede any platform read or authorisation check.
	if payload.CommandID == catalogue.ProcessTerminateCommandID {
		termParams, ok := helperipc.OperationTerminateParams(payload.Parameters)
		if !ok || !helperipc.ProcessNameValid(termParams.ProcessName) ||
			!helperipc.StartedAtValid(termParams.StartedAt, now) {
			r := reject(rejection.CodeParametersInvalid, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		if !pol.SensitiveProcessAllowed(termParams.ProcessName) {
			r := reject(rejection.CodePolicySensitiveNotAuthorised, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		if termParams.Force && !pol.ProcessAllowForce() {
			r := reject(rejection.CodePolicySensitiveNotAuthorised, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
	}
	// updates.install only (issue #72): strict typed
	// parameters via the shared helperipc validators
	// (identifier grammar, uniqueness, list bounds, reboot
	// policy enumeration, duration range), then the policy
	// bounds: list length at most
	// updates.max_updates_per_operation, a non-empty
	// allowed_categories, and updates.allow_reboot for any
	// reboot policy other than never. All three precede
	// any platform read or authorisation check.
	if payload.CommandID == catalogue.UpdatesInstallCommandID {
		updParams, ok := helperipc.OperationUpdatesParams(payload.Parameters)
		if !ok {
			r := reject(rejection.CodeParametersInvalid, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
		if len(updParams.UpdateIDs) > pol.UpdatesMaxPerOperation() ||
			len(pol.UpdatesAllowedCategories()) == 0 ||
			(updParams.RebootPolicy != helperipc.RebootPolicyNever && !pol.UpdatesAllowReboot()) {
			r := reject(rejection.CodePolicySensitiveNotAuthorised, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
	}
	// system.reboot_cancel only (issue #70): operation_id
	// must be in lowercase hyphenated UUIDv4 form, checked at
	// step 12 (before the authorisation-presence and rate
	// steps), mirroring the service.status grammar placement.
	// Existence and scheduled-state checks happen at execution
	// in the mapping layer, where redelivery dedupe lives.
	if payload.CommandID == catalogue.RebootCancelCommandID {
		operationID, ok := helperipc.OperationIDParam(payload.Parameters)
		if !ok || !helperipc.IsUUIDv4(operationID) {
			r := reject(rejection.CodeParametersInvalid, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
	}
	// service.status only: the same strict single-field
	// extraction and shared bare-name grammar as
	// service.restart, but no sensitive-services allowlist
	// applies to this read-only inventory command. A grammar
	// failure is parameters_invalid here, before the
	// authorisation-presence check (step 13); standalone
	// execution re-validates the same grammar.
	if payload.CommandID == catalogue.ServiceStatusCommandID {
		serviceName, ok := serviceRestartName(payload.Parameters)
		if !ok || !helperipc.ServiceNameValid(serviceName) {
			r := reject(rejection.CodeParametersInvalid, 12)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			return r
		}
	}
	// Read-only revocation freshness (issue #45): past the
	// 7-day grace (or corrupt/malformed-emergency state) no
	// new read-only work is admitted. Sensitive jobs are
	// gated separately after operator verification below.
	if catCmd.Risk != "sensitive" && p.readOnlyFresh != nil && !p.readOnlyFresh() {
		r := reject(rejection.CodeTrustStoreInvalid, 12)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// An operate command changes state, so it also needs the
	// stricter revocation freshness of sensitive work.
	if catCmd.Risk == catalogue.RiskOperate && p.sensitiveFresh != nil && !p.sensitiveFresh() {
		r := reject(rejection.CodeTrustStoreInvalid, 12)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// Step 13: authorisation presence. Read-only with an
	// authorisation is a mismatch (never silently ignored);
	// sensitive without one is missing. Null already failed
	// step 4 as job_invalid.
	if catCmd.Risk != "sensitive" && payload.OperatorAuthorisationPresent {
		r := reject(rejection.CodeOperatorAuthorisationMismatch, 13)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	if catCmd.Risk == "sensitive" && !payload.OperatorAuthorisationPresent {
		r := reject(rejection.CodeOperatorAuthorisationMissing, 13)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	if catCmd.Risk == "sensitive" {
		// Steps 14-21: envelope, anchor, signature, payload,
		// binding, temporal, replay check and reservation.
		binding := operatorauth.Binding{
			MachineID:           p.machine,
			JobID:               payload.JobID,
			CommandID:           payload.CommandID,
			ParametersSHA256:    canonicalDigest,
			CatalogueVersion:    snap.Version,
			JobCatalogueVersion: payload.CatalogueVersion,
			JobIssuedAt:         payload.IssuedAt,
			JobExpiresAt:        payload.ExpiresAt,
		}
		var opRevoked func(keyID string) bool
		if p.revocationRevoked != nil {
			opRevoked = func(keyID string) bool { return p.revocationRevoked("operator", keyID) }
		}
		contract, _ := p.contracts().Lookup(payload.CommandID)
		isLong := contract.OperationFamily != ""
		// Step 20c (phase 4B amendment B/I): a redelivered
		// admitting job whose job_id matches a stored
		// operation is verified binding-only (envelope,
		// anchor, signature, payload, exact binding, static
		// job-window containment) and returns the stored
		// admission outcome BEFORE the replay check, the rate
		// limit and the reservation. Step-19 temporal
		// validity and the revocation-freshness gate are not
		// re-applied on this proven-identical path: no
		// authorisation is consumed and no helper is
		// contacted. The same job_id with any differing
		// binding field is job_replay.
		if isLong && p.operations != nil {
			if op, found := p.operations.LookupByJob(payload.JobID); found {
				rb := binding
				rb.CatalogueVersion = op.CatalogueVersion
				bverified, bfailure := operatorauth.VerifyBindingOnlyWithRevocation(
					payload.OperatorAuthorisation, bs.anchorsFor(p), rb, now, opRevoked)
				if bfailure != nil {
					code := bfailure.Code
					if code == rejection.CodeOperatorAuthorisationMismatch {
						code = rejection.CodeJobReplay
					}
					r := reject(code, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.detail = bfailure.Detail
					r.opKeyID = bfailure.OperatorKeyID
					return r
				}
				vp := bverified.Payload
				if vp.AuthorisationID != op.AuthorisationID ||
					vp.CommandID != op.CommandID ||
					vp.ParametersSHA256 != op.ParametersSHA256 ||
					vp.CatalogueVersion != op.CatalogueVersion {
					r := reject(rejection.CodeJobReplay, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.opKeyID = bverified.KeyID
					return r
				}
				if p.operationRedelivered != nil {
					_ = p.operationRedelivered(context.Background(), payload.JobID)
				}
				v.step = 21
				v.catVersion = snap.Version
				v.sensitive = true
				v.redelivered = true
				v.opKeyID = bverified.KeyID
				vs := p.verifiedSensitive(payload, env, snap, canonicalBytes, canonicalDigest, bverified, now, pol, catCmd)
				if execAt, err := time.Parse(time.RFC3339, op.ExecuteAt); err == nil {
					vs.OperationExecuteAt = execAt
				}
				v.verifiedSensitive = vs
				return v
			}
		}
		verified, failure := operatorauth.VerifyWithRevocation(
			payload.OperatorAuthorisation, bs.anchorsFor(p), binding, now, opRevoked)
		if failure != nil {
			r := reject(failure.Code, 14)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			r.detail = failure.Detail
			r.opKeyID = failure.OperatorKeyID
			return r
		}
		// Sensitive freshness gate (issue #45 amendment J/D):
		// after operator verification (revoked already won
		// inside it) and before reservation burns the
		// authorisation, every depended-on role must be
		// revocation-fresh; the job is never dispatched to
		// the helper on stale data.
		if p.sensitiveFresh != nil && !p.sensitiveFresh() {
			r := reject(rejection.CodeTrustStoreInvalid, 14)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			r.opKeyID = verified.KeyID
			return r
		}
		// Step 20b: before the reservation, so a refused job
		// keeps its single-use authorisation.
		if !p.admitRate(catCmd, pol) {
			r := reject(rejection.CodeCommandRateLimited, 20)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			r.opKeyID = verified.KeyID
			return r
		}
		// Phase-4B long-operation steps 20d-20f (fresh jobs
		// only): channel/opt-in and capacity, maintenance
		// window and policy ceilings, concurrency slot and
		// family lock — all before reservation, so a remediable
		// refusal never burns the single-use authorisation.
		executeAt := now.UTC().Truncate(time.Second)
		var updatesEndText string
		var updatesContext json.RawMessage
		if isLong {
			if logReject, code := p.longOperationGate(contract, payload, pol, now); logReject {
				r := reject(code, 20)
				r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
				r.opKeyID = verified.KeyID
				return r
			}
			if contract.OperationFamily == catalogue.OperationFamilySystemReboot {
				delay, ok := rebootDelaySeconds(payload.Parameters)
				if !ok {
					r := reject(rejection.CodeParametersInvalid, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.opKeyID = verified.KeyID
					return r
				}
				executeAt = executeAt.Add(time.Duration(delay) * time.Second)
			}
			// Step 20g (issue #71): the agent identity
			// pre-check for process.terminate, after the
			// long-operation gate (channel, window, lock)
			// and before authorisation reservation, so a
			// lock or channel refusal always wins over an
			// identity refusal and no refusal here consumes
			// the authorisation. A nil hook fails closed as
			// mismatch.
			if contract.OperationFamily == catalogue.OperationFamilyProcessTerminate {
				classification := processterminate.ClassificationMismatch
				if termParams, ok := helperipc.OperationTerminateParams(payload.Parameters); ok && p.processIdentityCheck != nil {
					classification = p.processIdentityCheck(termParams)
				}
				switch classification {
				case processterminate.ClassificationOK:
				case processterminate.ClassificationCritical:
					r := reject(rejection.CodePolicySensitiveNotAuthorised, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.opKeyID = verified.KeyID
					return r
				default:
					r := reject(rejection.CodeProcessIdentityMismatch, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.opKeyID = verified.KeyID
					return r
				}
			}
			// Step 20f (issue #72): admission
			// re-collection and classification for
			// updates.install, after the channel, window
			// and lock checks and before authorisation
			// reservation, so no refusal here consumes
			// the authorisation. A nil hook fails closed
			// execution_failed.
			if contract.OperationFamily == catalogue.OperationFamilyUpdatesInstall {
				windowEnd, windowOK := updatesWindowEnd(pol, now)
				if !windowOK {
					r := reject(rejection.CodeMaintenanceWindowClosed, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.opKeyID = verified.KeyID
					return r
				}
				updatesEndText = windowEnd
				updParams, paramsOK := helperipc.OperationUpdatesParams(payload.Parameters)
				if !paramsOK {
					r := reject(rejection.CodeParametersInvalid, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.opKeyID = verified.KeyID
					return r
				}
				if p.updatesAdmissionCheck == nil {
					r := reject(rejection.CodeExecutionFailed, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.detail = updatesinstall.OutcomeSourceUnavailable
					r.opKeyID = verified.KeyID
					return r
				}
				outputCap := contract.OutputCapBytes
				if catCmd.MaxOutputBytes > 0 && catCmd.MaxOutputBytes < outputCap {
					outputCap = catCmd.MaxOutputBytes
				}
				res := p.updatesAdmissionCheck(context.Background(), updatesinstall.AdmissionInput{
					Params:            updParams,
					AllowedCategories: pol.UpdatesAllowedCategories(),
					WindowEndsAt:      windowEnd,
					OutputCapBytes:    outputCap,
					MarshalFrame: func(w string) ([]byte, error) {
						return (&helperipc.OperationRequest{
							Version:               helperipc.Version,
							RequestID:             updatesDummyUUID,
							Operation:             helperipc.OperationInstallUpdates,
							Parameters:            append(json.RawMessage(nil), payload.Parameters...),
							JobID:                 payload.JobID,
							MachineID:             payload.MachineID,
							CommandID:             payload.CommandID,
							CatalogueVersion:      snap.Version,
							ParametersSHA256:      canonicalDigest,
							OperatorAuthorisation: append(json.RawMessage(nil), payload.OperatorAuthorisation...),
							DeadlineAt:            now.Add(30 * time.Second),
							OperationID:           updatesDummyUUID,
							ExecuteAt:             now,
							WindowEndsAtText:      w,
						}).Marshal()
					},
				})
				switch res.Outcome {
				case updatesinstall.OutcomeInstallable, updatesinstall.OutcomeAdmissionOnly:
					updatesContext = res.ContextJSON(windowEnd)
				case updatesinstall.OutcomeCategoryForbidden:
					r := reject(rejection.CodePolicySensitiveNotAuthorised, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.opKeyID = verified.KeyID
					return r
				case updatesinstall.OutcomeOutputTooLarge:
					r := reject(rejection.CodeOutputTooLarge, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					r.opKeyID = verified.KeyID
					return r
				default:
					// source_unavailable,
					// all_not_applicable and
					// registration_too_large refuse
					// execution_failed with the
					// internal outcome in the log
					// detail only.
					r := reject(rejection.CodeExecutionFailed, 20)
					r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
					if res.Outcome != "" {
						r.detail = res.Outcome
					}
					r.opKeyID = verified.KeyID
					return r
				}
			}
		}
		if failure := operatorauth.ReserveVerified(verified, p.operatorReplay, now); failure != nil {
			r := reject(failure.Code, 14)
			r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
			r.detail = failure.Detail
			r.opKeyID = failure.OperatorKeyID
			return r
		}
		v.step = 21
		v.catVersion = snap.Version
		v.sensitive = true
		v.opKeyID = verified.KeyID
		vs := p.verifiedSensitive(payload, env, snap, canonicalBytes, canonicalDigest, verified, now, pol, catCmd)
		if isLong {
			vs.OperationExecuteAt = executeAt
		}
		if updatesEndText != "" {
			vs.UpdatesWindowEndsAt = updatesEndText
			vs.UpdatesContext = updatesContext
		}
		v.verifiedSensitive = vs
		return v
	}
	// Step 20b: rate limit.
	if !p.admitRate(catCmd, pol) {
		r := reject(rejection.CodeCommandRateLimited, 20)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	v.step = 12
	v.catVersion = snap.Version
	v.job = p.verifiedJob(payload, env, snap, pol, catCmd, now)
	if contract, known := p.contracts().Lookup(catCmd.ID); known && isOperateCancelContract(contract) {
		v.operateCancel = true
	}
	return v
}

// isOperateCancelContract reports whether c is the single
// pinned operate-with-helper exception (issue #70 iteration
// 2): operate risk, the cancel_reboot helper operation, and
// no operation family. Dispatch keys on the compiled
// contract, never on a command-ID string literal.
func isOperateCancelContract(c catalogue.Contract) bool {
	return c.Risk == catalogue.RiskOperate &&
		c.HelperOperation == catalogue.RebootCancelHelperOperation &&
		c.OperationFamily == ""
}

// verifiedSensitive builds the step-21 hand-over value.
func (p *Poller) verifiedSensitive(payload *jobPayload, env *envelope, snap *cataloguesync.Snapshot, canonical []byte, digest string, verified *operatorauth.Verified, now time.Time, pol *policy.Policy, catCmd catalogue.Command) *operatorauth.VerifiedSensitive {
	vj := p.verifiedJob(payload, env, snap, pol, catCmd, now)
	ap := verified.Payload
	return &operatorauth.VerifiedSensitive{
		JobID:                  payload.JobID,
		JobNonce:               payload.Nonce,
		MachineID:              payload.MachineID,
		CommandID:              payload.CommandID,
		Parameters:             append(json.RawMessage(nil), payload.Parameters...),
		OperatorAuthorisation:  append(json.RawMessage(nil), payload.OperatorAuthorisation...),
		CanonicalParameters:    append([]byte(nil), canonical...),
		ParametersSHA256:       digest,
		CatalogueVersion:       snap.Version,
		JobCatalogueVersion:    payload.CatalogueVersion,
		AuthorisationID:        ap.AuthorisationID,
		Nonce:                  ap.Nonce,
		OperatorKeyID:          ap.OperatorKeyID,
		AuthorisationIssuedAt:  ap.IssuedAt,
		AuthorisationExpiresAt: ap.ExpiresAt,
		JobIssuedAt:            payload.IssuedAt,
		JobExpiresAt:           payload.ExpiresAt,
		SignerKeyID:            env.keyID,
		PayloadSHA256:          vj.PayloadSHA256,
		EffectiveTimeout:       vj.EffectiveTimeout,
		ReceivedAt:             now,
	}
}

// verifiedJob builds the step-13 hand-over value.
func (p *Poller) verifiedJob(payload *jobPayload, env *envelope, snap *cataloguesync.Snapshot, pol *policy.Policy, catCmd catalogue.Command, now time.Time) VerifiedJob {
	effective := pol.EffectiveTimeout(catCmd)
	third := time.Duration(pol.Limits().DefaultTimeoutSeconds) * time.Second
	if payload.RequestedTimeout != nil {
		third = time.Duration(*payload.RequestedTimeout) * time.Second
	}
	if third < effective {
		effective = third
	}
	sum := sha256.Sum256(env.payload)
	return VerifiedJob{
		JobID:               payload.JobID,
		MachineID:           payload.MachineID,
		CommandID:           payload.CommandID,
		Parameters:          append([]byte(nil), payload.Parameters...),
		IssuedAt:            payload.IssuedAt,
		ExpiresAt:           payload.ExpiresAt,
		Nonce:               payload.Nonce,
		SignerKeyID:         env.keyID,
		PayloadSHA256:       hex.EncodeToString(sum[:]),
		CatalogueVersion:    snap.Version,
		CatalogueVersionMin: payload.CatalogueVersion,
		EffectiveTimeout:    effective,
		ReceivedAt:          now,
	}
}

// serviceRestartName strictly extracts service_name from a
// schema-validated service.restart parameter object: exactly
// one field, a string. Duplicate keys cannot survive (step 4
// scanned the whole payload), and the canonical digest above
// commits to the same effective value.
func serviceRestartName(raw json.RawMessage) (string, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil || len(obj) != 1 {
		return "", false
	}
	field, present := obj["service_name"]
	if !present {
		return "", false
	}
	var name string
	if err := json.Unmarshal(field, &name); err != nil {
		return "", false
	}
	return name, true
}

// logsQuerySource extracts the effective source from a
// schema-validated, defaults-applied logs.query parameter
// object. Any extraction failure fails closed at the caller.
func logsQuerySource(raw json.RawMessage) (string, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return "", false
	}
	field, present := obj["source"]
	if !present {
		return "", false
	}
	var source string
	if err := json.Unmarshal(field, &source); err != nil {
		return "", false
	}
	return source, true
}

func platformSupported(goos string, cmd catalogue.Command) bool {
	if goos != "windows" && goos != "linux" {
		return false
	}
	for _, platform := range cmd.Platforms {
		if platform == goos {
			return true
		}
	}
	return false
}

func payloadSHA256Hex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// longOperationGate applies phase-4B steps 20d-20f for a fresh
// long-operation job that already passed rate limiting
// (step 20b): server opt-in and queue/state capacity (20d),
// the maintenance-window rule and command-specific policy
// ceilings (20e), and the concurrency slot plus family lock
// (20f). It returns (true, code) on refusal with the pinned
// code; every refusal here consumes no authorisation.
func (p *Poller) longOperationGate(contract catalogue.Contract, payload *jobPayload, pol *policy.Policy, now time.Time) (bool, string) {
	if p.operations == nil {
		return true, rejection.CodeOperationChannelUnavailable
	}
	if p.operations.StateCorrupt() {
		return true, rejection.CodeJobStateInvalid
	}
	if !p.operations.OptedIn() {
		return true, rejection.CodeOperationChannelUnavailable
	}
	if err := p.operations.CanAdmit(); err != nil {
		if err == operations.ErrStateCorrupt {
			return true, rejection.CodeJobStateInvalid
		}
		return true, rejection.CodeOperationChannelUnavailable
	}
	// Step 20e: window rules. Computed again for the reboot
	// execute_at (admission + delay) by the caller; the
	// delay ceiling itself is checked there against the same
	// execute_at. service_control and process_terminate
	// require no window; their allowlists arrive with their
	// owning issues and are not decided here.
	switch contract.OperationFamily {
	case catalogue.OperationFamilySystemReboot:
		delay, ok := rebootDelaySeconds(payload.Parameters)
		if !ok {
			return true, rejection.CodeParametersInvalid
		}
		if delay > int64(pol.RebootMaxDelaySeconds()) {
			return true, rejection.CodePolicySensitiveNotAuthorised
		}
		executeAt := now.UTC().Truncate(time.Second).Add(time.Duration(delay) * time.Second)
		if !pol.MaintenanceWindowContains(executeAt) {
			return true, rejection.CodeMaintenanceWindowClosed
		}
	case catalogue.OperationFamilyUpdatesInstall:
		if !pol.MaintenanceWindowContains(now) {
			return true, rejection.CodeMaintenanceWindowClosed
		}
	}
	// Step 20f: concurrency slot and family lock.
	if p.operations.ActiveCount() >= pol.OperationsMaxConcurrent() {
		return true, rejection.CodeOperationConflict
	}
	// Cross-family rule (issue #72): updates_install
	// refuses while a service_control operation or a
	// system_reboot operation (scheduled counts: every
	// non-terminal record) is active. The reciprocal rule
	// is enforced helper-side at registration.
	if contract.OperationFamily == catalogue.OperationFamilyUpdatesInstall {
		for _, rec := range p.operations.List() {
			if rec.IsTerminal() {
				continue
			}
			if rec.Family == operations.FamilyServiceControl || rec.Family == operations.FamilySystemReboot {
				return true, rejection.CodeOperationConflict
			}
		}
	}
	// Reciprocal admission rule (issue #72 iteration 3):
	// service_control and system_reboot refuse while any
	// updates_install operation is non-terminal.
	if contract.OperationFamily == catalogue.OperationFamilyServiceControl ||
		contract.OperationFamily == catalogue.OperationFamilySystemReboot {
		for _, rec := range p.operations.List() {
			if rec.Family == operations.FamilyUpdatesInstall && !rec.IsTerminal() {
				return true, rejection.CodeOperationConflict
			}
		}
	}
	if p.operations.LockHeld(operations.LockKeyFor(contract.OperationFamily, payload.Parameters)) {
		return true, rejection.CodeOperationConflict
	}
	return false, ""
}

// rebootDelaySeconds extracts the effective delay_seconds
// parameter of a system.reboot job: absent means 0, a present
// value must be a plain non-negative integer. The catalogue
// schema of the owning issue bounds the range further; a
// larger-than-policy delay is the caller's policy refusal.
// updatesDummyUUID stands in for the request and
// operation identifiers when the registration frame
// length is measured before the operation exists: only
// the encoded length matters, and its form is the pinned
// 36-character identifier shape.
const updatesDummyUUID = "00000000-0000-4000-8000-000000000000"

// updatesWindowEnd returns the RFC 3339 UTC end instant
// of the latest maintenance window containing now, for
// updates.install admission (issue #72).
func updatesWindowEnd(pol *policy.Policy, now time.Time) (string, bool) {
	utc := now.UTC()
	var best time.Time
	found := false
	for _, window := range pol.MaintenanceWindows() {
		if !window.Contains(utc) {
			continue
		}
		hour, minute, ok := parseHHMM(window.End)
		if !ok {
			continue
		}
		end := time.Date(utc.Year(), utc.Month(), utc.Day(), hour, minute, 0, 0, time.UTC)
		if !found || end.After(best) {
			best, found = end, true
		}
	}
	if !found {
		return "", false
	}
	return best.Format(time.RFC3339), true
}

func parseHHMM(s string) (hour, minute int, ok bool) {
	if len(s) != 5 || s[2] != ':' {
		return 0, 0, false
	}
	digit := func(c byte) bool { return '0' <= c && c <= '9' }
	if !digit(s[0]) || !digit(s[1]) || !digit(s[3]) || !digit(s[4]) {
		return 0, 0, false
	}
	hour = int(s[0]-'0')*10 + int(s[1]-'0')
	minute = int(s[3]-'0')*10 + int(s[4]-'0')
	if hour > 23 || minute > 59 {
		return 0, 0, false
	}
	return hour, minute, true
}

func rebootDelaySeconds(raw json.RawMessage) (int64, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return 0, false
	}
	field, present := obj["delay_seconds"]
	if !present {
		return 0, true
	}
	text := string(field)
	neg := false
	if len(text) > 0 && text[0] == '-' {
		neg = true
	}
	v, ok := plainIntValue(text)
	if !ok || (neg && v != 0) {
		return 0, false
	}
	if neg {
		v = 0
	}
	return v, true
}

func plainIntValue(text string) (int64, bool) {
	if text == "" {
		return 0, false
	}
	i := 0
	if text[0] == '-' {
		if len(text) == 1 {
			return 0, false
		}
		i = 1
	}
	if text[i] < '0' || text[i] > '9' {
		return 0, false
	}
	var v int64
	for ; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
		v = v*10 + int64(text[i]-'0')
		if v > 1<<62 {
			return 0, false
		}
	}
	return v, true
}
