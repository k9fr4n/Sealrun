// The independent verification pipeline (issue #40, exact
// order, first failure wins, later steps do not run):
//
//	1  peer authentication (done in Accept)     helper_rejected
//	2  framing + strict request decoding       helper_rejected
//	3  version/UUID/enum/grammar/digest form +
//	   deadline bounds                         helper_rejected
//	4  helper allowlist                        helper_rejected
//	5  envelope strict decoding                operator_authorisation_invalid
//	6  known operator anchor (window)          operator_authorisation_unknown_key
//	7  Ed25519 signature over the PAE          operator_authorisation_invalid
//	6b revoked (anchor flag, mirrored list,    trust_anchor_revoked
//	   own emergency file — issue #45 J/D)
//	8  payload strict decoding                 operator_authorisation_invalid
//	9  binding incl. digest recomputed here
//	   from typed parameters; operator_key_id
//	   inconsistency is invalid               mismatch / invalid
//	10 temporal validity, 120s skew, helper
//	   clock                                   operator_authorisation_expired
//	11 idempotency (exact retry returns the
//	   recorded outcome; conflicting bytes
//	   refuse)                                 recorded / helper_rejected
//	12 replay reserve + persist before acting  operator_authorisation_replayed
//	13 intent audit, dispatch, outcome audit,
//	   respond                                 audit failure: no action / failure
//
// Steps 5-10 run as operatorauth.VerifyHelper, the shared core
// of the agent verifier minus job-window containment (which
// the helper cannot know). The agent's verdict is nowhere in
// the request and no verified flag is accepted.
package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
)

// auditContext stages authenticated fields into audit entries.
// Unauthenticated identifiers stay empty: job_id,
// authorisation_id, operator_key_id and parameters_sha256 are
// recorded only once the signed payload has verified and bound.
type auditContext struct {
	requestID       string
	jobID           string
	operation       string
	commandID       string
	serviceName     string
	catalogueVer    uint64
	operatorKeyID   string
	authorisationID string
	paramsSHA       string
}

func (a *auditContext) entry(base AuditEntry, event, status, reason string, started time.Time) AuditEntry {
	base.RequestID = a.requestID
	base.JobID = a.jobID
	base.Operation = a.operation
	base.CommandID = a.commandID
	base.ServiceName = a.serviceName
	base.CatalogueVersion = a.catalogueVer
	base.OperatorKeyID = a.operatorKeyID
	base.AuthorisationID = a.authorisationID
	base.ParametersSHA256 = a.paramsSHA
	base.Event = event
	base.Status = status
	base.ReasonCode = reason
	base.DurationMs = time.Since(started).Milliseconds()
	if base.DurationMs < 0 {
		base.DurationMs = 0
	}
	return base
}

// handle processes exactly one accepted connection: one
// request, one response, close. It runs on the accept-loop
// goroutine, which is what makes handling strictly sequential.
func (s *Server) handle(acc acceptedConn) {
	started := time.Now()
	acceptAt := acc.acceptedAt
	if acceptAt.IsZero() {
		acceptAt = s.nowFn()
	}
	conn := acc.conn
	defer func() { _ = conn.Close() }()
	var actx auditContext
	base := baseEntry(acc.peer.Description, s.nowFn())

	// Step 1: peer authentication (verdict from Accept). An
	// unauthenticated peer gets exactly one refusal audit
	// entry (peer identity recorded, all identifiers empty)
	// and a closed connection: no response is written to a
	// peer that has not authenticated as the agent.
	if !acc.peerOK {
		if acc.peer.detail != "" {
			fmt.Fprintf(s.stderr, "sealrun-helper: peer refused (%s): %s\n", acc.peer.detail, acc.peer.Description)
		}
		entry := actx.entry(base, EventRefusal, helperipc.StatusRejected, rejection.CodeHelperRejected, started)
		if err := s.audit.Write(entry); err != nil {
			s.markBroken(err)
			fmt.Fprintf(s.stderr, "sealrun-helper: audit unavailable (peer refusal could not be recorded)\n")
		}
		return
	}

	// Step 2: framing. The complete frame must arrive within
	// the read deadline of acceptance; oversized lengths are
	// refused from the prefix without reading the body.
	frame, err := readFrameWithTimeout(conn, s.readTimeout())
	if err != nil {
		fmt.Fprintf(s.stderr, "sealrun-helper: frame read failed: %v\n", err)
		s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, helperipc.NilUUIDv4, acceptAt)
		return
	}
	// Signed-update branch (amendment C): the decoder
	// discriminates on operation; apply_update has its own
	// shape and pipeline with no operator envelope.
	if op, perr := helperipc.PeekOperation(frame); perr == nil && op == helperipc.OperationApplyUpdate {
		s.handleApplyUpdate(conn, acc, frame, base, started, acceptAt)
		return
	}
	// Long-operation branch (issue #69): the six typed
	// operations present through the operation pipeline;
	// restart_service and apply_update shapes are unchanged.
	if op, perr := helperipc.PeekOperation(frame); perr == nil && helperipc.IsOperationName(op) {
		s.handleOperation(conn, acc, frame, base, started, acceptAt)
		return
	}
	req, err := helperipc.DecodeRequest(frame)
	if err != nil {
		fmt.Fprintf(s.stderr, "sealrun-helper: request decode failed: %v\n", err)
		s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, helperipc.NilUUIDv4, acceptAt)
		return
	}
	if helperipc.IsUUIDv4(req.RequestID) {
		actx.requestID = req.RequestID
	}

	// Step 3: schema + deadline bounds.
	if !req.ValidateSchema() || !deadlineInBounds(req.DeadlineAt, acceptAt) {
		echo := actx.requestID
		if echo == "" {
			echo = helperipc.NilUUIDv4
		}
		s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, echo, acceptAt)
		return
	}
	actx.operation = req.Operation
	actx.commandID = req.CommandID
	actx.serviceName = req.Parameters.ServiceName
	actx.catalogueVer = req.CatalogueVersion

	// Step 4: helper allowlist (independent local veto).
	if !s.allowlist.Allows(req.Operation, req.Parameters.ServiceName, req.MachineID, req.CatalogueVersion) {
		s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID, acceptAt)
		return
	}

	// Issue #70 iteration 3 (L6): restart serialisation. A
	// restart must never interleave with a non-terminal
	// start/stop long operation on the same exact service:
	// consult the operation store after the allowlist and
	// before any authorisation reservation or backend contact.
	// A missing/corrupt operation store refuses fail-closed,
	// mirroring the long-operation pipeline's posture.
	if s.opsStore == nil || s.opsStore.Corrupt() || s.serviceControlBusy(req.Parameters.ServiceName) {
		s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID, acceptAt)
		return
	}

	// Steps 5-10: independent authorisation verification with
	// the digest recomputed here from the typed parameters.
	recomputed, err := helperipc.ParametersDigest(req.Parameters.ServiceName)
	if err != nil {
		// The grammar-valid name always canonicalises; this
		// is defence in depth, never reachable today.
		s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID, acceptAt)
		return
	}
	now := s.nowFn()
	// Helper revocation union (issue #45 amendment D): the
	// mirrored operator list loaded at startup plus this
	// invocation's own emergency file. A malformed helper
	// emergency file refuses every sensitive operation.
	emergencyEntries, emergencyMalformed := loadHelperEmergency(s.cfg.RevocationEmergencyPath)
	if emergencyMalformed {
		s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID, acceptAt)
		return
	}
	emergencySet := verify.EmergencyEntrySet(emergencyEntries, verify.RoleOperator)
	revokedCheck := func(keyID string) bool {
		return s.mirrorSet.KeyRevoked(keyID) || emergencySet.KeyRevoked(keyID)
	}
	verified, failure := operatorauth.VerifyHelperWithRevocation(
		req.OperatorAuthorisation, s.anchors, operatorauth.HelperBinding{
			MachineID:        req.MachineID,
			JobID:            req.JobID,
			CommandID:        req.CommandID,
			ParametersSHA256: recomputed,
			CatalogueVersion: req.CatalogueVersion,
		}, now, revokedCheck)
	if failure != nil {
		code := failure.Code
		if !helperipc.EmittableReasonCode(code) {
			code = rejection.CodeHelperRejected
		}
		s.refuse(conn, base, actx, started, code, req.RequestID, acceptAt)
		return
	}
	// Step 9 (request side): the presented digest must equal
	// the recomputed digest; the payload side already bound
	// to the recomputed digest inside VerifyHelper.
	if req.ParametersSHA256 != recomputed {
		s.refuse(conn, base, actx, started, rejection.CodeOperatorAuthorisationMismatch, req.RequestID, acceptAt)
		return
	}
	actx.jobID = verified.Payload.JobID
	actx.operatorKeyID = verified.Payload.OperatorKeyID
	actx.authorisationID = verified.Payload.AuthorisationID
	actx.paramsSHA = recomputed

	// Step 11: idempotency.
	frameSum := sha256.Sum256(frame)
	frameSHA := hex.EncodeToString(frameSum[:])
	if recorded, found := s.state.IdempotencyLookup(req.RequestID); found {
		if recorded.FrameSHA256 != frameSHA {
			s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID, acceptAt)
			return
		}
		if recorded.Status == "" {
			// Pending: reservation persisted but no final
			// outcome (crash or audit failure after
			// reservation). The authorisation is burned;
			// refuse without a second dispatch.
			s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID, acceptAt)
			return
		}
		// Exact retry: one audit entry naming the original
		// audit id, and the recorded outcome is returned.
		retry := actx.entry(base, EventIdempotentRetry, recorded.Status, recorded.ReasonCode, started)
		retry.AuditID = recorded.AuditID
		if err := s.audit.Write(retry); err != nil {
			s.markBroken(err)
		}
		completedAt := recorded.CompletedAt
		if t, ok := parseStrictUTC(completedAt); ok {
			completedAt = helperipc.FormatCompletedAt(t)
		}
		s.respond(conn, &helperipc.Response{
			Version:     helperipc.Version,
			RequestID:   req.RequestID,
			Status:      recorded.Status,
			ReasonCode:  recorded.ReasonCode,
			AuditID:     recorded.AuditID,
			CompletedAt: mustParseUTC(completedAt),
		}, started)
		return
	}

	// Step 12: replay reservation, persisted before acting.
	outcomeAuditID := newAuditEntryID()
	reservedAt := now.UTC().Format(time.RFC3339)
	pending := IdempotencyRecord{
		RequestID:   req.RequestID,
		FrameSHA256: frameSHA,
		Status:      "",
		ReasonCode:  "",
		AuditID:     outcomeAuditID,
		CompletedAt: reservedAt,
	}
	replayed, err := s.state.Reserve(operatorauth.RecordFor(verified.Payload, now), pending)
	if err != nil {
		// Store failure fails closed with no action, and the
		// helper stops accepting until an administrator
		// repairs state.
		s.markBroken(err)
		s.refuse(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID, acceptAt)
		return
	}
	if replayed {
		s.refuse(conn, base, actx, started, rejection.CodeOperatorAuthorisationReplayed, req.RequestID, acceptAt)
		return
	}

	// Step 13: intent audit, dispatch, outcome audit, respond.
	intent := actx.entry(base, EventIntent, "pending", "", started)
	if err := s.audit.Write(intent); err != nil {
		// No dispatch without an intent entry. The pending
		// idempotency record stays burned; stop accepting.
		s.markBroken(err)
		echo := intent.AuditID
		s.respond(conn, &helperipc.Response{
			Version: helperipc.Version, RequestID: req.RequestID,
			Status: helperipc.StatusRejected, ReasonCode: rejection.CodeHelperRejected,
			AuditID: echo, CompletedAt: s.nowFn(),
		}, started)
		return
	}
	opDeadline := req.DeadlineAt
	if cap := acceptAt.Add(maxOperationWindow); cap.Before(opDeadline) {
		opDeadline = cap
	}
	ctx, cancel := context.WithDeadline(context.Background(), opDeadline)
	outcome := s.controller.RestartService(ctx, req.Parameters.ServiceName)
	cancel()
	// The typed internal outcome (kind/detail/prior state)
	// maps here to the closed IPC pair; detail never crosses
	// the wire and is not copied into any audit field.
	status, reason := outcome.StatusReason()
	completedAt := s.nowFn()
	outcomeEntry := actx.entry(base, EventOutcome, status, reason, started)
	outcomeEntry.AuditID = outcomeAuditID
	outcomeEntry.TS = completedAt.UTC().Format(time.RFC3339Nano)
	if err := s.audit.Write(outcomeEntry); err != nil {
		// Outcome-audit failure: report failure, keep the
		// authorisation burned (pending record), stop
		// accepting new requests.
		s.markBroken(err)
		s.respond(conn, &helperipc.Response{
			Version: helperipc.Version, RequestID: req.RequestID,
			Status: helperipc.StatusFailed, ReasonCode: rejection.CodeHelperRejected,
			AuditID: outcomeAuditID, CompletedAt: completedAt,
		}, started)
		return
	}
	final := IdempotencyRecord{
		RequestID:   req.RequestID,
		FrameSHA256: frameSHA,
		Status:      status,
		ReasonCode:  reason,
		AuditID:     outcomeAuditID,
		CompletedAt: helperipc.FormatCompletedAt(completedAt),
	}
	if err := s.state.Finalise(final); err != nil {
		// The outcome is audited but not durably recorded for
		// idempotent retry: report failure and stop accepting
		// rather than claim a success we cannot remember.
		s.markBroken(err)
		s.respond(conn, &helperipc.Response{
			Version: helperipc.Version, RequestID: req.RequestID,
			Status: helperipc.StatusFailed, ReasonCode: rejection.CodeHelperRejected,
			AuditID: outcomeAuditID, CompletedAt: completedAt,
		}, started)
		return
	}
	s.respond(conn, &helperipc.Response{
		Version: helperipc.Version, RequestID: req.RequestID,
		Status: status, ReasonCode: reason,
		AuditID: outcomeAuditID, CompletedAt: completedAt,
	}, started)
}

// refuse writes exactly one refusal audit entry and responds
// rejected with the given code, under the response-write
// deadline. A peer refusal (step 1) is audited the same way
// but the pipeline does not call refuse for it: unauthenticated
// peers get no response, only the audit entry and a close (see
// handle). If the audit write fails the helper marks itself
// broken (stops accepting) after answering as well as it still
// can.
func (s *Server) refuse(conn net.Conn, base AuditEntry, actx auditContext, started time.Time, code, echoRequestID string, _ time.Time) {
	entry := actx.entry(base, EventRefusal, helperipc.StatusRejected, code, started)
	if err := s.audit.Write(entry); err != nil {
		s.markBroken(err)
	}
	s.respond(conn, &helperipc.Response{
		Version:     helperipc.Version,
		RequestID:   echoRequestID,
		Status:      helperipc.StatusRejected,
		ReasonCode:  code,
		AuditID:     entry.AuditID,
		CompletedAt: s.nowFn(),
	}, started)
}

// deadlineInBounds enforces the pinned deadline rule: in the
// future at acceptance and at most 30 seconds after it.
func deadlineInBounds(deadline, acceptAt time.Time) bool {
	if !deadline.After(acceptAt) {
		return false
	}
	if deadline.After(acceptAt.Add(maxOperationWindow)) {
		return false
	}
	return true
}

func mustParseUTC(s string) time.Time {
	t, _ := parseStrictUTC(s)
	return t
}
