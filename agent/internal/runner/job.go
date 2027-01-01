package runner

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// JobRequest is one managed-mode job execution: the v0.1 pipeline
// in its merged stage order, but with the verified job's job_id
// and parameters, and with audit deferred to the caller.
//
// The caller mediates ordering (see docs/job-state.md): it
// persists the received record before RunJob, holds the policy
// concurrency slot, persists the running transition via
// BeforeExecute immediately before Execute, then persists the
// terminal record, appends the audit entry from the returned
// JobOutcome fields, and only then persists audit_recorded and
// exposes the result. RunJob itself writes no audit entry and
// opens no audit log; the standalone Run path is unchanged.
type JobRequest struct {
	JobID      string
	CommandID  string
	Parameters json.RawMessage
	// SignerKeyID is the verified job-signing keyid from
	// admission (execution-start revocation check, issue
	// #45). Empty skips the job-signing half of the check.
	SignerKeyID string
	// TimeoutCap is the verified job's effective timeout from
	// job retrieval (which already folds in any
	// requested_timeout_seconds shortening, a shortening that
	// can only ever reduce the timeout). The job-mode effective
	// timeout is min(TimeoutCap when positive, the recomputed
	// min(catalogue max, policy max)): the more restrictive
	// pinned value wins and a requested timeout can never be
	// lengthened past either bound.
	TimeoutCap time.Duration
	// BeforeExecute, when set, is called immediately before the
	// command's Execute, after every pipeline check passed. An
	// error aborts execution (nothing runs) and yields an
	// AbortedBeforeExecute outcome rejected/job_state_invalid.
	BeforeExecute func() error
	// AuditCheck, when set, is the caller's pre-execution audit
	// availability check (the shared audit log in managed mode).
	// Failure refuses execution exactly like the standalone
	// audit-open failure: rejected/audit_unavailable.
	AuditCheck func() error
	// AuditSetLimits, when set, applies the policy audit
	// rotation limits to the caller's audit log right after the
	// policy loads, mirroring the standalone pipeline. Failure
	// is audit_unavailable before execution.
	AuditSetLimits func(cfg audit.Config) error
}

// JobOutcome is the result envelope plus the audit-event fields
// the caller needs to append the delivery audit entry after
// persisting the terminal record.
type JobOutcome struct {
	Result           Result
	Event            string // "execution" or "rejection"
	CatalogueVersion uint64
	SignerKeyID      string
	ParameterNames   []string
	ParametersSHA256 string
	DurationMs       int64
	// FinishedRaw is the raw (untruncated) finish instant for
	// the audit ts field (RFC3339Nano), clamped to the start.
	FinishedRaw          time.Time
	AbortedBeforeExecute bool
}

// logsQuerySourceParam extracts the effective source from a
// schema-validated, defaults-applied logs.query parameter
// object. Any extraction failure fails closed at the caller.
func logsQuerySourceParam(raw json.RawMessage) string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return ""
	}
	var source string
	if err := json.Unmarshal(obj["source"], &source); err != nil {
		return ""
	}
	return source
}

func logsSourceAllowed(pol *policy.Policy, params json.RawMessage) bool {
	return pol.LogSourceAllowed(logsQuerySourceParam(params))
}

// RunJob executes one managed-mode job through the v0.1 pipeline
// stages in merged order: trust store, catalogue verify+accept
// with anti-rollback, in-catalogue, implemented, platform,
// policy load+authorise, parameter validation, execute under
// the effective timeout and output cap. Catalogue acceptance
// advances anti-rollback state exactly as in standalone run,
// even if policy or parameters then refuse the job. No audit
// entry is written here.
func (r *Runner) RunJob(ctx context.Context, req JobRequest) JobOutcome {
	if ctx == nil {
		ctx = context.Background()
	}
	rawStarted := r.rawNow()
	started := normalizeTime(rawStarted)
	res := Result{
		JobID:        req.JobID,
		StartedAt:    formatTime(started),
		Stdout:       "",
		Stderr:       "",
		Data:         nil,
		AgentVersion: r.agentVersion(),
	}
	params, paramNames, paramsHash := effectiveParams(r.contracts().WithDefaults(req.CommandID, req.Parameters))

	var verifiedVersion uint64
	var verifiedSigner string

	finish := func(event, status string, exit int, code string, catVersion uint64, signer string, data json.RawMessage, aborted bool) JobOutcome {
		rawFinished := r.rawNow()
		resCopy := res
		if data != nil {
			resCopy.Data = data
		}
		finishedRes, clampedRaw := r.finishWithRaw(resCopy, started, rawStarted, rawFinished, status, exit, code)
		outCode := code
		if finishedRes.Error != nil {
			outCode = finishedRes.Error.Code
		}
		_ = outCode
		durationMs := clampedRaw.Sub(rawStarted).Milliseconds()
		if durationMs < 0 {
			durationMs = 0
		}
		return JobOutcome{
			Result:               finishedRes,
			Event:                event,
			CatalogueVersion:     catVersion,
			SignerKeyID:          signer,
			ParameterNames:       paramNames,
			ParametersSHA256:     paramsHash,
			DurationMs:           durationMs,
			FinishedRaw:          clampedRaw,
			AbortedBeforeExecute: aborted,
		}
	}
	rejected := func(code string) JobOutcome {
		return finish("rejection", "rejected", 3, code, verifiedVersion, verifiedSigner, nil, false)
	}
	rejectedUnverified := func(code string) JobOutcome {
		return finish("rejection", "rejected", 3, code, 0, "", nil, false)
	}
	failed := func(code string) JobOutcome {
		return finish("execution", "failed", 1, code, verifiedVersion, verifiedSigner, nil, false)
	}
	timedOut := func() JobOutcome {
		return finish("execution", "timeout", 1, rejection.CodeExecutionTimeout, verifiedVersion, verifiedSigner, nil, false)
	}
	auditUnavailable := func() JobOutcome {
		return finish("rejection", "rejected", 3, rejection.CodeAuditUnavailable, verifiedVersion, verifiedSigner, nil, false)
	}

	// Stage 1: ensure the state dir exists; load the trust store
	// (same deferred-missing-trust semantics as standalone).
	if err := os.MkdirAll(r.cfg.StateDir, 0o700); err != nil {
		return rejected(rejection.CodeCatalogueStateInvalid)
	}
	trustStore, trustErr := r.loadTrustStore()
	if trustErr != nil {
		switch rejection.CodeOf(trustErr) {
		case rejection.CodeTrustStoreInvalid:
			return rejected(rejection.CodeTrustStoreInvalid)
		case rejection.CodeCatalogueUnknownKey:
			trustStore = nil
		default:
			return rejected(rejection.CodeTrustStoreInvalid)
		}
	}

	// Stage 2: verify + accept the catalogue (anti-rollback
	// state advances here even if a later stage refuses).
	envelopeBytes, readErr := catalogue.ReadEnvelopeFile(r.cfg.CataloguePath)
	if readErr != nil {
		switch rejection.CodeOf(readErr) {
		case rejection.CodeCatalogueMissing, rejection.CodeCatalogueInvalid:
			return rejected(rejection.CodeOf(readErr))
		default:
			return rejected(rejection.CodeCatalogueInvalid)
		}
	}
	var revokedFn func(keyID string) bool
	if r.cfg.RevocationRevoked != nil {
		revokedFn = func(keyID string) bool { return r.cfg.RevocationRevoked("catalogue", keyID) }
	}
	cat, verifyErr := catalogue.VerifyAndAcceptWithVerifiedRevoked(envelopeBytes, trustStore, r.cfg.StateDir, revokedFn)
	if verifyErr != nil {
		code := rejection.CodeOf(verifyErr)
		switch code {
		case rejection.CodeCatalogueMissing,
			rejection.CodeCatalogueInvalid,
			rejection.CodeTrustStoreInvalid,
			rejection.CodeCatalogueStateInvalid,
			rejection.CodeCatalogueSignatureInvalid,
			rejection.CodeCatalogueUnknownKey,
			rejection.CodeTrustAnchorRevoked:
			return rejectedUnverified(code)
		case rejection.CodeCatalogueRollback:
			if cat != nil {
				return finish("rejection", "rejected", 3, code, cat.Version, cat.SignerKeyID, nil, false)
			}
			return rejectedUnverified(code)
		default:
			return rejectedUnverified(rejection.CodeCatalogueInvalid)
		}
	}
	verifiedVersion = cat.Version
	verifiedSigner = cat.SignerKeyID

	// Execution-start revocation re-check (issue #45): a job
	// admitted before a revocation and started after it is
	// treated as not admitted. The catalogue signer is the
	// recorded signer of the installed catalogue verified
	// above; the job-signing signer is the admission one.
	if r.cfg.RevocationRevoked != nil {
		if req.SignerKeyID != "" && r.cfg.RevocationRevoked("job-signing", req.SignerKeyID) {
			return rejected(rejection.CodeTrustAnchorRevoked)
		}
		if r.cfg.RevocationRevoked("catalogue", cat.SignerKeyID) {
			return rejected(rejection.CodeTrustAnchorRevoked)
		}
	}
	if r.cfg.ReadOnlyOK != nil && !r.cfg.ReadOnlyOK() {
		return rejected(rejection.CodeTrustStoreInvalid)
	}

	// Stage 3: declared in the verified catalogue?
	catCmd, ok := cat.Lookup(req.CommandID)
	if !ok {
		return rejected(rejection.CodeCommandNotInCatalogue)
	}

	// Stage 4: implemented in the binary?
	impl, ok := r.cfg.Registry.Lookup(req.CommandID)
	if !ok {
		return rejected(rejection.CodeCommandNotImplemented)
	}

	// Stage 5: platform matches and is supported.
	goos := r.goos()
	platformOK := goos == "windows" || goos == "linux"
	if platformOK {
		platformOK = false
		for _, p := range catCmd.Platforms {
			if p == goos {
				platformOK = true
				break
			}
		}
	}
	if !platformOK {
		return rejected(rejection.CodePlatformNotSupported)
	}

	// Stage 6: local policy load + authorise (sensitive refused
	// in both modes, exactly as standalone).
	pol, polErr := policy.Load(r.cfg.PolicyPath)
	if polErr != nil {
		switch rejection.CodeOf(polErr) {
		case rejection.CodePolicyMissing, rejection.CodePolicyInvalid:
			return rejected(rejection.CodeOf(polErr))
		default:
			return rejected(rejection.CodePolicyInvalid)
		}
	}
	// Phase 4B: long-operation commands never execute through
	// the runner pipeline (the operations executor admits
	// them in managed mode); refuse before any execution.
	if contract, known := r.contracts().Lookup(req.CommandID); known && contract.OperationFamily != "" {
		return rejected(rejection.CodeOperationChannelUnavailable)
	}
	if req.AuditSetLimits != nil {
		polAudit := pol.AuditLimits()
		if err := req.AuditSetLimits(audit.Config{MaxSizeBytes: polAudit.MaxSizeBytes, MaxFiles: polAudit.MaxFiles}); err != nil {
			return auditUnavailable()
		}
	}
	decision, authErr := pol.Authorize(catCmd)
	if authErr != nil {
		code := rejection.CodeOf(authErr)
		if code == "" {
			code = decision.ReasonCode
		}
		if code == "" {
			code = rejection.CodePolicyInvalid
		}
		return rejected(code)
	}
	if !decision.Allowed {
		code := decision.ReasonCode
		if code == "" {
			code = rejection.CodePolicyInvalid
		}
		return rejected(code)
	}

	// Stage 7: validate parameters against the catalogue schema.
	if err := catalogue.ValidateParameters(catCmd.Parameters, params); err != nil {
		return rejected(rejection.CodeParametersInvalid)
	}
	if contract, _ := r.contracts().Lookup(catCmd.ID); !pol.GatedFieldsAllowed(contract.GatedFields, params) {
		return rejected(rejection.CodePolicyDataNotAllowed)
	}
	// logs.query only: the effective source must be listed in
	// logs.allowed_sources before any log source is touched.
	if catCmd.ID == catalogue.LogsQueryCommandID && !logsSourceAllowed(pol, params) {
		return rejected(rejection.CodePolicyDataNotAllowed)
	}

	// Stage 8: effective timeout. The recomputed
	// min(catalogue max, policy max) is further capped by the
	// verified job's effective timeout when positive, so a
	// requested timeout (already folded into that value by job
	// retrieval) can only shorten, never lengthen.
	effective := pol.EffectiveTimeout(catCmd)
	if req.TimeoutCap > 0 && req.TimeoutCap < effective {
		effective = req.TimeoutCap
	}
	if effective <= 0 {
		return failed(rejection.CodeExecutionFailed)
	}

	// Pre-execution audit check (caller's shared log). A
	// broken chain refuses as audit_chain_invalid (phase 3
	// fail-closed admission gate); other failures keep the
	// merged audit_unavailable mapping.
	if req.AuditCheck != nil {
		if err := req.AuditCheck(); err != nil {
			if audit.IsChainInvalid(err) {
				return finish("rejection", "rejected", 3, rejection.CodeAuditChainInvalid, verifiedVersion, verifiedSigner, nil, false)
			}
			return auditUnavailable()
		}
	}

	// The caller persists the running transition here; failure
	// means no execution and a job_state_invalid rejection.
	if req.BeforeExecute != nil {
		if err := req.BeforeExecute(); err != nil {
			return finish("rejection", "rejected", 3, rejection.CodeJobStateInvalid, verifiedVersion, verifiedSigner, nil, true)
		}
	}

	// Stage 9: execute under the effective timeout, mirroring
	// the standalone goroutine+buffered-channel discipline. The
	// caller owns the concurrency slot, so no semaphore wait
	// happens here.
	execCtx, cancel := context.WithTimeout(ctx, effective)
	defer cancel()
	// Carry the effective output ceiling (the same min the
	// post-execution check below applies) so a command can
	// budget its result to a tighter catalogue/policy cap.
	execCtx = datacontract.WithOutputCap(execCtx, min(pol.EffectiveOutputCap(catCmd), catalogue.ManagedMaxOutputBytes))
	resultCh := make(chan execResult, 1)
	go func() {
		defer func() {
			if recover() != nil {
				resultCh <- execResult{data: nil, err: errExecutionFailedInternal}
			}
		}()
		data, err := impl.Execute(execCtx, params)
		resultCh <- execResult{data: data, err: err}
	}()

	select {
	case <-execCtx.Done():
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		return failed(rejection.CodeExecutionFailed)
	case execRes := <-resultCh:
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		if execRes.err != nil {
			if errors.Is(execRes.err, context.DeadlineExceeded) {
				return timedOut()
			}
			if code := rejection.CodeOf(execRes.err); code != "" {
				// Job-mode divergence from standalone, pinned by
				// the state machine: running is already durable,
				// so a command-returned parameters_invalid is a
				// completed (failed) outcome, never a rejected
				// record with started_at set.
				if code == rejection.CodeParametersInvalid {
					return failed(rejection.CodeExecutionFailed)
				}
				if _, known := fixedMessages[code]; known {
					return failed(code)
				}
				return failed(rejection.CodeExecutionFailed)
			}
			return failed(rejection.CodeExecutionFailed)
		}
		if execCtx.Err() != nil {
			return failed(rejection.CodeExecutionFailed)
		}
		if execRes.data == nil {
			return failed(rejection.CodeExecutionFailed)
		}
		serialised, marshalErr := json.Marshal(execRes.data)
		if marshalErr != nil || len(serialised) == 0 || serialised[0] != '{' {
			return failed(rejection.CodeExecutionFailed)
		}
		if len(serialised) > min(pol.EffectiveOutputCap(catCmd), catalogue.ManagedMaxOutputBytes) {
			return failed(rejection.CodeOutputTooLarge)
		}
		return finish("execution", "success", 0, "", verifiedVersion, verifiedSigner, json.RawMessage(serialised), false)
	}
}
