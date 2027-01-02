// The poller-level operate stage for system.reboot_cancel
// (issue #70 iteration 2): the jobs poller hands a verified
// cancel job to this hook instead of the registry runner, so
// lookup refusals persist as rejected job results (exit 3,
// started_at null on the record) rather than failed execution
// outcomes. The hook owns jobstate persistence exactly like
// ReceiveOperation: the received record is persisted before
// any helper contact, terminal results persist before
// enqueue, and a redelivery of a terminal job re-enqueues
// the stored result with no second helper call. Audit
// composition: the poller audits rejected outcomes exactly
// once; the executor's existing operation_terminal /
// operation_cancelled entries audit failed/succeeded outcomes
// exactly once. No other audit is written here.
package operations

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// OperateCancelInput is the verified cancel job handed from
// the jobs poller to the operate stage. It mirrors the facts
// jobstate persistence and the cancel mapping need; the
// pipeline has already verified every gate behind it.
type OperateCancelInput struct {
	JobID            string
	MachineID        string
	CommandID        string
	Parameters       json.RawMessage
	CatalogueVersion uint64
	Nonce            string
	PayloadSHA256    string
	SignerKeyID      string
	IssuedAt         time.Time
	ExpiresAt        time.Time
	ReceivedAt       time.Time
}

// CancelOutcomeKind classifies one operate-cancel execution.
type CancelOutcomeKind string

const (
	// CancelOutcomeCancelled: helper confirmed withdrawal;
	// the job succeeded with the exact cancel data.
	CancelOutcomeCancelled CancelOutcomeKind = "cancelled"
	// CancelOutcomeRejected: lookup refusal or helper race
	// refusal; the job result is rejected (exit 3) with Code.
	CancelOutcomeRejected CancelOutcomeKind = "rejected"
	// CancelOutcomeFailed: ambiguous helper outcome; the job
	// result is failed (exit 1) with Code execution_failed.
	CancelOutcomeFailed CancelOutcomeKind = "failed"
	// CancelOutcomeRedelivered: the stored terminal result
	// was re-enqueued; no helper contact, no new audit.
	CancelOutcomeRedelivered CancelOutcomeKind = "redelivered"
)

// CancelOutcome is the operate stage's typed result for the
// poller. Code is set for Rejected/Failed kinds. Record is
// the terminal operation record on success.
type CancelOutcome struct {
	Kind   CancelOutcomeKind
	Code   string
	Record Record
}

// OperateNext is the poller-level operate stage seam
// (analogous to operatorauth.NextStage for sensitive jobs).
// *Executor implements it.
type OperateNext interface {
	ReceiveOperateCancel(ctx context.Context, in OperateCancelInput) (CancelOutcome, error)
}

// cancelSuccessData is the exact success result object.
type cancelSuccessData struct {
	SchemaVersion int    `json:"schema_version"`
	OperationID   string `json:"operation_id"`
	State         string `json:"state"`
	CancelledAt   string `json:"cancelled_at"`
}

// ReceiveOperateCancel executes one verified
// system.reboot_cancel job end to end. A non-nil error means
// persistence failed before a terminal result existed and
// the poller defers the job; every other path returns a
// terminal outcome with its job result already persisted
// (and enqueued where the results transmitter is wired).
func (e *Executor) ReceiveOperateCancel(ctx context.Context, in OperateCancelInput) (CancelOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Redelivery first (step-20c precedent): a terminal
	// stored record re-enqueues its result idempotently and
	// never contacts the helper again — but only for the
	// proven-identical delivery. A same-job_id delivery whose
	// payload differs from the stored binding is rejected
	// job_replay (stored record untouched, nothing enqueued),
	// mirroring the sensitive differing-binding path.
	if rec, ok := e.cfg.Store.Get(in.JobID); ok {
		if jobstate.Terminal(rec.State) {
			if payloadMismatch(rec.JobPayloadSHA256, in.PayloadSHA256) {
				return CancelOutcome{Kind: CancelOutcomeRejected, Code: rejection.CodeJobReplay}, nil
			}
			_ = e.EnsureAdmissionResultQueued(ctx, in.JobID)
			return CancelOutcome{Kind: CancelOutcomeRedelivered}, nil
		}
		return CancelOutcome{}, fmt.Errorf("operations: cancel job %s already in flight (%s)", in.JobID, rec.State)
	}
	// Received record before any helper contact.
	decision, err := e.cfg.Store.DecideAndPersist(jobstate.Input{
		JobID:            in.JobID,
		MachineID:        in.MachineID,
		CommandID:        in.CommandID,
		Nonce:            in.Nonce,
		PayloadSHA256:    in.PayloadSHA256,
		SignerKeyID:      in.SignerKeyID,
		CatalogueVersion: in.CatalogueVersion,
		IssuedAt:         in.IssuedAt,
		ExpiresAt:        in.ExpiresAt,
		AuthorisationID:  "",
	}, 0)
	if err != nil {
		return CancelOutcome{}, err
	}
	if decision.Kind != jobstate.DecisionAccept {
		if rec, ok := e.cfg.Store.Get(in.JobID); ok && jobstate.Terminal(rec.State) {
			if payloadMismatch(rec.JobPayloadSHA256, in.PayloadSHA256) {
				return CancelOutcome{Kind: CancelOutcomeRejected, Code: rejection.CodeJobReplay}, nil
			}
			_ = e.EnsureAdmissionResultQueued(ctx, in.JobID)
			return CancelOutcome{Kind: CancelOutcomeRedelivered}, nil
		}
		return CancelOutcome{}, fmt.Errorf("operations: cancel job %s could not be admitted (decision %v)", in.JobID, decision.Kind)
	}
	started := in.ReceivedAt
	if started.IsZero() {
		started = e.now()
	}

	rejectWith := func(code string) (CancelOutcome, error) {
		if err := e.persistCancelResult(ctx, in, started, false, jobstate.Result{
			JobID:        in.JobID,
			Status:       "rejected",
			ExitCode:     3,
			StartedAt:    formatTime(started),
			FinishedAt:   e.cancelFinishedAt(started),
			Data:         nil,
			AgentVersion: e.cfg.AgentVersion,
			Error:        &jobstate.ResultError{Code: code, Message: resultMessage(code)},
		}); err != nil {
			return CancelOutcome{}, err
		}
		return CancelOutcome{Kind: CancelOutcomeRejected, Code: code}, nil
	}
	failWith := func(code string) (CancelOutcome, error) {
		if err := e.persistCancelResult(ctx, in, started, true, jobstate.Result{
			JobID:        in.JobID,
			Status:       "failed",
			ExitCode:     1,
			StartedAt:    formatTime(started),
			FinishedAt:   e.cancelFinishedAt(started),
			Data:         nil,
			AgentVersion: e.cfg.AgentVersion,
			Error:        &jobstate.ResultError{Code: code, Message: resultMessage(code)},
		}); err != nil {
			return CancelOutcome{}, err
		}
		return CancelOutcome{Kind: CancelOutcomeFailed, Code: code}, nil
	}

	operationID, ok := helperipc.OperationIDParam(in.Parameters)
	if !ok || !helperipc.IsUUIDv4(operationID) {
		return rejectWith(rejection.CodeParametersInvalid)
	}
	digest, _, derr := operatorauth.ParametersDigest(in.Parameters)
	if derr != nil {
		return rejectWith(rejection.CodeParametersInvalid)
	}
	recOp, cerr := e.CancelScheduledReboot(ctx, operationID, CancelJob{
		JobID:            in.JobID,
		MachineID:        in.MachineID,
		CommandID:        in.CommandID,
		CatalogueVersion: in.CatalogueVersion,
		Parameters:       append(json.RawMessage(nil), in.Parameters...),
		ParametersSHA256: digest,
	})
	if cerr != nil {
		switch rejection.CodeOf(cerr) {
		case rejection.CodeOperationNotFound, rejection.CodeOperationNotCancellable, rejection.CodeParametersInvalid:
			return rejectWith(rejection.CodeOf(cerr))
		default:
			// Ambiguity (execution_failed from the mapping
			// layer, which already ended the operation
			// outcome_unknown) and any other mapping failure:
			// the job fails execution_failed once its terminal
			// result persists.
			return failWith(rejection.CodeExecutionFailed)
		}
	}
	// Success: exact data, cancelled_at from the terminal
	// record's TerminalAt after the transition.
	if recOp.TerminalAt == nil {
		return failWith(rejection.CodeExecutionFailed)
	}
	cancelledAt, perr := time.Parse(time.RFC3339, *recOp.TerminalAt)
	if perr != nil {
		return failWith(rejection.CodeExecutionFailed)
	}
	data, merr := json.Marshal(cancelSuccessData{
		SchemaVersion: 1,
		OperationID:   operationID,
		State:         "cancelled",
		CancelledAt:   cancelledAt.UTC().Truncate(time.Second).Format(time.RFC3339),
	})
	if merr != nil {
		return failWith(rejection.CodeExecutionFailed)
	}
	if err := e.persistCancelResult(ctx, in, started, true, jobstate.Result{
		JobID:        in.JobID,
		Status:       "success",
		ExitCode:     0,
		StartedAt:    formatTime(started),
		FinishedAt:   e.cancelFinishedAt(started),
		Data:         data,
		AgentVersion: e.cfg.AgentVersion,
	}); err != nil {
		return CancelOutcome{}, err
	}
	return CancelOutcome{Kind: CancelOutcomeCancelled, Record: recOp}, nil
}

// payloadMismatch reports a proven-different payload binding
// when both hashes are present.
func payloadMismatch(stored, presented string) bool {
	return stored != "" && presented != "" && stored != presented
}

func (e *Executor) cancelFinishedAt(started time.Time) string {
	finished := e.now()
	if finished.Before(started) {
		finished = started
	}
	return formatTime(finished)
}

// persistCancelResult persists one terminal cancel result
// (retrying on ctx like persistAdmissionResult) and enqueues
// it for transmission. markRunning is set only for
// completed (success/failed) outcomes: a rejected record
// must keep started_at null, so it never marks running.
func (e *Executor) persistCancelResult(ctx context.Context, in OperateCancelInput, started time.Time, markRunning bool, result jobstate.Result) error {
	_ = started
	if markRunning {
		if rec, ok := e.cfg.Store.Get(in.JobID); ok && rec.State == jobstate.StateReceived {
			_ = e.cfg.Store.MarkRunning(in.JobID)
		}
	}
	for {
		err := e.cfg.Store.PersistTerminal(in.JobID, result, in.CatalogueVersion)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return err
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
	if e.cfg.Enqueue != nil {
		if rec, ok := e.cfg.Store.Get(in.JobID); ok {
			if err := e.cfg.Enqueue(rec); err != nil {
				e.logLine(fmt.Sprintf("cancel result for job %s could not be queued yet; it remains pending in its job record", in.JobID))
			}
		}
	}
	return nil
}

var _ OperateNext = (*Executor)(nil)
