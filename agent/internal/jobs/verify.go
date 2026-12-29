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
//	11 local policy (fresh per batch)   policy_* codes
//	12 parameters satisfy the schema    parameters_invalid
//	13 hand to the Store                store outcomes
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
	"fmt"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/audit"
	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/catalogue"
	"github.com/k9fr4n/sealrun/agent/internal/cataloguesync"
	"github.com/k9fr4n/sealrun/agent/internal/policy"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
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

	policyLoaded bool
	policy       *policy.Policy
	policyCode   string // load-failure code, "" when loaded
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
	detail   string // stderr-only distinction (step 6), never a new code
	step     int
	payload  *jobPayload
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
		SchemaVersion:    1,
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
		SchemaVersion:    1,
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
	if v.step >= 5 && v.payload != nil {
		if v.detail != "" {
			p.logLine(fmt.Sprintf("job %s rejected (%s: %s)", v.payload.JobID, v.code, v.detail))
		} else {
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
	// Step 2: pinned key only. Any other key — catalogue, CA,
	// identity, operator, unknown — is job_unknown_key however
	// valid its signature.
	if env.keyID != p.jobKeyID {
		return reject(rejection.CodeJobUnknownKey, 2)
	}
	// Step 3: Ed25519 over the PAE of the exact decoded payload.
	if !ed25519.Verify(p.jobPub, pae(env.payloadType, env.payload), env.signature) {
		return reject(rejection.CodeJobSignatureInvalid, 3)
	}
	// Step 4: payload strict decoding and field rules. The
	// payload is authenticated from here on; unauthenticated
	// identifiers are still never written for this step.
	payload, ok := decodePayload(env.payload)
	if !ok {
		v := reject(rejection.CodeJobInvalid, 4)
		v.job.SignerKeyID = p.jobKeyID
		return v
	}
	v := verdict{payload: payload}
	v.job.SignerKeyID = p.jobKeyID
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
	catCmd, declared := snap.Catalogue.Lookup(payload.CommandID)
	if !declared {
		r := reject(rejection.CodeCommandNotInCatalogue, 8)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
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
	// Step 11: local policy, loaded fresh for this batch.
	// Sensitive refusal precedes Authorize's listed check so a
	// sensitive command is refused with
	// policy_sensitive_not_authorised in both modes, listed or
	// not (the pinned rule); Authorize decides every other
	// case. A load failure rejects with its policy code.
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
	if catCmd.Risk == "sensitive" {
		r := reject(rejection.CodePolicySensitiveNotAuthorised, 11)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	decision, authErr := pol.Authorize(catCmd)
	if authErr != nil || !decision.Allowed {
		code := decision.ReasonCode
		if code == "" {
			code = rejection.CodeOf(authErr)
		}
		switch code {
		case rejection.CodePolicyMissing,
			rejection.CodePolicyCommandNotAllowed,
			rejection.CodePolicySensitiveNotAuthorised:
			// pinned step-11 codes, used as-is
		default:
			code = rejection.CodePolicyInvalid
		}
		r := reject(code, 11)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	// Step 12: parameters against the catalogue schema.
	if err := catalogue.ValidateParameters(catCmd.Parameters, payload.Parameters); err != nil {
		r := reject(rejection.CodeParametersInvalid, 12)
		r.payload, r.job, r.now, r.catVersion = payload, v.job, now, snap.Version
		return r
	}
	v.step = 12
	v.catVersion = snap.Version
	v.job = p.verifiedJob(payload, env, snap, pol, catCmd, now)
	return v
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
		SignerKeyID:         p.jobKeyID,
		PayloadSHA256:       hex.EncodeToString(sum[:]),
		CatalogueVersion:    snap.Version,
		CatalogueVersionMin: payload.CatalogueVersion,
		EffectiveTimeout:    effective,
		ReceivedAt:          now,
	}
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
