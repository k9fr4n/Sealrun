// The step-21 long-operation executor (issue #69): admission
// creates the operation record (persisted and audited) before
// any helper contact, the dispatch intention is fsynced before
// registration, registration refusal ends the operation failed
// (never a live envelope), ambiguity ends it outcome_unknown,
// and the admission job result carries the six-field operation
// envelope. Polling re-presents the identical registration by
// operation_id; presentations live only in memory, so after a
// restart recovery follows the honest presentation-less rules
// (see Manager.Reconcile): registration cannot be resumed
// without the parameters/envelope, which are deliberately
// never stored agent-side.
package operations

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// HelperClient is the registration seam to the privileged
// helper. Production wiring uses helperclient.NewClient.
type HelperClient interface {
	RegisterOperation(ctx context.Context, req helperipc.OperationRequest) (helperipc.OperationResult, error)
}

// Config carries every executor dependency.
type Config struct {
	// Manager owns operation state and the update queue
	// (required).
	Manager *Manager
	// Store is the persistent job store (required).
	Store *jobstate.Store
	// HelperClient is the helper registration client
	// (required).
	HelperClient HelperClient
	// AuditWrite appends operation audit entries (required).
	AuditWrite func(ev audit.Event) error
	// AuditCheck, when set, is consulted before operation
	// creation: an audit failure means no operation is
	// admitted (an agent that cannot audit a sensitive
	// operation must not perform one).
	AuditCheck func() error
	// Enqueue queues a terminal job record for signed result
	// transmission (the servicerestart adapter shape).
	Enqueue func(rec *jobstate.Record) error
	// PolicyLoader, when set, loads fresh local policy for
	// the scheduled-reboot window re-check in PollAll.
	PolicyLoader func() (*policy.Policy, error)
	// BootIDHash, when set, returns the lowercase hex SHA-256
	// of the current boot identity ("" when unavailable).
	BootIDHash func() (string, error)
	// UpdatesVerify, when set, performs the agent-side
	// terminal verification re-collection for
	// updates_install (issue #72): it merges one helper
	// terminal result (or derives the recovery record when
	// helperResult is nil) against a fresh pending-set
	// collection and returns the terminal result object,
	// state, reason code and detail. Nil leaves the
	// executor on its context-only fallback records.
	UpdatesVerify func(ctx context.Context, params helperipc.UpdatesParams, admissionContext json.RawMessage, helperResult json.RawMessage) (result json.RawMessage, state string, reasonCode string, detail string, ok bool)
	// Contracts overrides the registry consulted for the
	// operation family; nil uses the production set.
	Contracts    *catalogue.Contracts
	Now          func() time.Time
	NewUUID      func() (string, error)
	Stderr       io.Writer
	AgentVersion string
}

// Executor is the sensitive next stage for operation-family
// commands. It serialises admissions on one mutex, like the
// servicerestart executor.
type Executor struct {
	cfg Config
	// mu serialises admissions (ReceiveOperation): the jobs
	// poller hands verified jobs over sequentially on its own
	// goroutine, and one registration at a time keeps the
	// intent-before-contact ordering trivially auditable. The
	// helper registration inside is bounded by its 30s
	// deadline. PollAll/Recover/Cancel do NOT hold mu across
	// helper calls (iteration 2, minor 8): they snapshot under
	// pollMu and apply through the locking Manager methods.
	mu            sync.Mutex
	pollMu        sync.Mutex
	presentations map[string]helperipc.OperationRequest
	lastPoll      map[string]time.Time

	// Test-only fault-injection hooks (same-package tests);
	// nil in production. A panic abandons the sequence at
	// its durable state, simulating a crash.
	afterCreateHook func()
	afterIntentHook func()
	afterHelperHook func()
}

// NewExecutor validates cfg and returns the executor.
func NewExecutor(cfg Config) (*Executor, error) {
	if cfg.Manager == nil {
		return nil, fmt.Errorf("operations: manager is nil")
	}
	if cfg.Store == nil {
		return nil, fmt.Errorf("operations: store is nil")
	}
	if cfg.HelperClient == nil {
		return nil, fmt.Errorf("operations: helper client is nil")
	}
	if cfg.AuditWrite == nil {
		return nil, fmt.Errorf("operations: audit writer is nil")
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.AgentVersion == "" {
		cfg.AgentVersion = buildinfo.Version
	}
	if cfg.NewUUID == nil {
		cfg.NewUUID = helperipc.NewUUIDv4
	}
	if cfg.Contracts == nil {
		cfg.Contracts = catalogue.ProductionContracts()
	}
	return &Executor{
		cfg:           cfg,
		presentations: map[string]helperipc.OperationRequest{},
		lastPoll:      map[string]time.Time{},
	}, nil
}

func (e *Executor) now() time.Time { return e.cfg.Now() }

func (e *Executor) logLine(message string) {
	fmt.Fprintf(e.cfg.Stderr, "sealrun serve: %s\n", message)
}

func (e *Executor) bootIDHash() string {
	if e.cfg.BootIDHash == nil {
		return ""
	}
	hash, err := e.cfg.BootIDHash()
	if err != nil {
		return ""
	}
	return hash
}

// envelope is the six-field admission result data.
type envelope struct {
	SchemaVersion int    `json:"schema_version"`
	OperationID   string `json:"operation_id"`
	Family        string `json:"family"`
	State         string `json:"state"`
	ExecuteAt     string `json:"execute_at"`
	Cancellable   bool   `json:"cancellable"`
}

func envelopeFor(rec Record) envelope {
	return envelope{
		SchemaVersion: 1,
		OperationID:   rec.OperationID,
		Family:        rec.Family,
		State:         rec.State,
		ExecuteAt:     rec.ExecuteAt,
		Cancellable:   rec.Family == FamilySystemReboot && rec.State == StateScheduled,
	}
}

// ReceiveSensitive implements operatorauth.NextStage by
// delegating to ReceiveOperation.
func (e *Executor) ReceiveSensitive(ctx context.Context, job operatorauth.VerifiedSensitive) error {
	return e.ReceiveOperation(ctx, job)
}

// ReceiveOperation is step 21 for one long-operation job:
// create + audit + intent + register + running/scheduled +
// admission result. A nil return means the job reached its
// admission outcome (live envelope, failed refusal, or
// outcome_unknown envelope); a non-nil return means admission
// could not be persisted and the job is deferred (its
// authorisation is already burned by the step-21 reservation).
func (e *Executor) ReceiveOperation(ctx context.Context, job operatorauth.VerifiedSensitive) error {
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	contract, ok := e.cfg.Contracts.Lookup(job.CommandID)
	if !ok || contract.OperationFamily == "" {
		return fmt.Errorf("operations: verified job command %s is not a long-operation command", job.CommandID)
	}
	family := contract.OperationFamily
	started := e.now()
	executeAt := job.OperationExecuteAt
	if executeAt.IsZero() {
		executeAt = started
	}
	executeAt = executeAt.UTC().Truncate(time.Second)
	scheduled := executeAt.After(started.UTC().Truncate(time.Second))

	if e.cfg.AuditCheck != nil {
		if err := e.cfg.AuditCheck(); err != nil {
			return err
		}
	}

	operationID, err := e.cfg.NewUUID()
	if err != nil {
		return err
	}
	state := StateAdmitted
	phase := InitialRunningPhase(family)
	if scheduled {
		state = StateScheduled
		phase = "scheduled"
	}
	var bootHash *string
	if family == FamilySystemReboot {
		if h := e.bootIDHash(); h != "" {
			bootHash = &h
		}
	}
	names := canonicalParameterNames(job.CanonicalParameters)
	rec, err := e.cfg.Manager.CreateRecord(CreateInput{
		OperationID:      operationID,
		Family:           family,
		CommandID:        job.CommandID,
		JobID:            job.JobID,
		CatalogueVersion: job.CatalogueVersion,
		ParametersSHA256: job.ParametersSHA256,
		AuthorisationID:  job.AuthorisationID,
		State:            state,
		Phase:            phase,
		ExecuteAt:        executeAt,
		AdmittedAt:       started,
		LockKeySHA256:    LockKeySHA256(LockKeyFor(family, job.Parameters)),
		BootIDSHA256:     bootHash,
	})
	if err != nil {
		return err
	}

	jobInput := jobstate.Input{
		JobID:            job.JobID,
		MachineID:        job.MachineID,
		CommandID:        job.CommandID,
		Nonce:            job.JobNonce,
		PayloadSHA256:    job.PayloadSHA256,
		SignerKeyID:      job.SignerKeyID,
		CatalogueVersion: job.CatalogueVersion,
		IssuedAt:         job.JobIssuedAt,
		ExpiresAt:        job.JobExpiresAt,
		AuthorisationID:  job.AuthorisationID,
	}
	// Updates retention (issue #72): only this family,
	// only from the verified job's admission facts.
	if family == FamilyUpdatesInstall && len(job.UpdatesContext) > 0 && job.UpdatesWindowEndsAt != "" {
		jobInput.EffectiveParameters = append(json.RawMessage(nil), job.Parameters...)
		jobInput.OperatorAuthorisation = append(json.RawMessage(nil), job.OperatorAuthorisation...)
		jobInput.UpdatesAdmissionContext = append(json.RawMessage(nil), job.UpdatesContext...)
	}
	// Job-store admission record (received), before any
	// dispatch: the admission result persists terminal into it.
	if _, derr := e.cfg.Store.DecideAndPersist(jobInput, 0); derr != nil {
		// The operation record exists but no job record does:
		// fail the operation closed rather than dispatch into
		// a state that cannot be reported.
		_, _ = e.terminateDetail(rec.OperationID, StateFailed, "terminal", nil, rejection.CodeJobStateInvalid, "", names)
		return derr
	}
	if e.afterCreateHook != nil {
		e.afterCreateHook()
	}

	// Audit the admission. An audit-write failure after
	// creation ends the operation failed/audit_unavailable
	// and the admission result reports that failure.
	if err := e.cfg.AuditWrite(e.admittedEvent(job, names, e.now())); err != nil {
		e.logLine(fmt.Sprintf("operation %s audit_unavailable (admission could not be recorded)", rec.OperationID))
		out, terr := e.terminateDetail(rec.OperationID, StateFailed, "terminal", nil, rejection.CodeAuditUnavailable, "", names)
		if terr == nil {
			rec = out
		}
		return e.finishAdmission(ctx, job, started, rec, rejection.CodeAuditUnavailable)
	}

	// Persist the dispatch intention (fsync) before any
	// helper contact.
	if _, err := e.cfg.Manager.MarkDispatchIntent(rec.OperationID, e.now()); err != nil {
		return err
	}
	if e.afterIntentHook != nil {
		e.afterIntentHook()
	}

	// Admission-only updates (issue #72): no item is
	// installable, so no helper dispatch happens. The
	// operation still reports its live admission envelope
	// (running) and terminalises on the next family poll
	// from the retained context.
	if family == FamilyUpdatesInstall && admissionOnlyContext(job.UpdatesContext) {
		out, terr := e.cfg.Manager.Transition(rec.OperationID, StateRunning, "queued", nil, nil, e.now())
		if terr != nil {
			return terr
		}
		return e.finishAdmissionEnvelope(ctx, job, started, out)
	}

	req, err := e.buildRequest(job, contract, rec, executeAt, nil)
	if err != nil {
		// Defence in depth: the pipeline already verified the
		// same facts; no helper contact happened.
		e.finishFailed(ctx, job, started, rec, names, rejection.CodeExecutionFailed, nil)
		return nil
	}
	result, callErr := e.cfg.HelperClient.RegisterOperation(ctx, req)
	if e.afterHelperHook != nil {
		e.afterHelperHook()
	}
	if callErr != nil {
		// Ambiguous: the helper may have registered the
		// intention. Never re-emit; outcome_unknown is the
		// honest terminal state, reported both as the
		// operation outcome and in the admission envelope.
		out, terr := e.terminate(rec.OperationID, StateOutcomeUnknown, "terminal", nil, rejection.CodeExecutionFailed, names)
		if terr == nil {
			rec = out
		}
		return e.finishAdmissionEnvelope(ctx, job, started, rec)
	}
	if result.Status != helperipc.StatusOK {
		// N2 (iteration 3): a failed status carrying a
		// non-failed operation_state means the helper may have
		// effected the operation before failing to report it
		// honestly (e.g. its record update failed after the
		// backend ran). That is ambiguity, not failure: treat
		// it exactly like a transport error -- outcome_unknown
		// with the outcome_unknown admission envelope. Only an
		// empty or "failed" operation_state is an honest
		// pre-effect refusal and keeps the failed handling.
		if result.OperationState != "" && result.OperationState != StateFailed {
			out, terr := e.terminate(rec.OperationID, StateOutcomeUnknown, "terminal", nil, rejection.CodeExecutionFailed, names)
			if terr == nil {
				rec = out
			}
			return e.finishAdmissionEnvelope(ctx, job, started, rec)
		}
		code := result.ReasonCode
		if !IsReasonCode(code) {
			code = rejection.CodeHelperRejected
		}
		detail := ""
		if result.Detail != nil {
			detail = *result.Detail
		}
		e.finishFailedDetail(ctx, job, started, rec, names, code, detail, nil)
		return nil
	}
	// Registration accepted.
	if _, err := e.cfg.Manager.MarkHelperRegistered(rec.OperationID, e.now()); err != nil {
		return err
	}
	// N1 (iteration 3): the presentation is published only
	// AFTER the running/scheduled transition is durable.
	// PollAll snapshots presentations lock-free, so publishing
	// earlier let a concurrent PollAll adopt helper state
	// (admitted->running) first and make this transition fail
	// illegal, losing the admission envelope. With this
	// ordering PollAll cannot see the presentation until the
	// transition has completed. Failure paths above never set
	// a presentation, so no stale presentation can survive a
	// terminal-failed admission.
	if scheduled {
		// Deferred reboot: emit the admission (scheduled)
		// update and report the scheduled envelope. The
		// agent never dispatches it again; polling drives
		// the window re-check at execute_at.
		if _, err := e.cfg.Manager.EmitTransition(rec.OperationID, e.now()); err != nil {
			return err
		}
		e.setPresentation(rec.OperationID, req)
		if current, ok := e.cfg.Manager.Lookup(rec.OperationID); ok {
			rec = current
		}
		return e.finishAdmissionEnvelope(ctx, job, started, rec)
	}
	phase = result.Phase
	if !validPhaseFor(family, phase) || phase == "terminal" {
		phase = InitialRunningPhase(family)
	}
	out, err := e.cfg.Manager.Transition(rec.OperationID, StateRunning, phase, result.Percent, nil, e.now())
	if err != nil {
		return err
	}
	e.setPresentation(rec.OperationID, req)
	rec = out
	return e.finishAdmissionEnvelope(ctx, job, started, rec)
}

// buildRequest builds the typed helper registration request.
// windowConfirmed is set only for schedule_reboot
// re-presentations from PollAll.
func (e *Executor) buildRequest(job operatorauth.VerifiedSensitive, contract catalogue.Contract, rec Record, executeAt time.Time, windowConfirmed *bool) (helperipc.OperationRequest, error) {
	requestID, err := e.cfg.NewUUID()
	if err != nil {
		return helperipc.OperationRequest{}, err
	}
	deadline := e.now().Add(30 * time.Second)
	if job.EffectiveTimeout > 0 {
		if capAt := e.now().Add(job.EffectiveTimeout); capAt.Before(deadline) {
			deadline = capAt
		}
	}
	req := helperipc.OperationRequest{
		Version:               helperipc.Version,
		RequestID:             requestID,
		Operation:             contract.HelperOperation,
		Parameters:            append(json.RawMessage(nil), job.Parameters...),
		JobID:                 job.JobID,
		MachineID:             job.MachineID,
		CommandID:             job.CommandID,
		CatalogueVersion:      job.CatalogueVersion,
		ParametersSHA256:      job.ParametersSHA256,
		OperatorAuthorisation: append(json.RawMessage(nil), job.OperatorAuthorisation...),
		DeadlineAt:            deadline.UTC().Truncate(time.Second),
		OperationID:           rec.OperationID,
		ExecuteAt:             executeAt,
		WindowConfirmed:       windowConfirmed,
	}
	if contract.OperationFamily == FamilyUpdatesInstall {
		if job.UpdatesWindowEndsAt == "" {
			return helperipc.OperationRequest{}, fmt.Errorf("operations: updates window end is missing")
		}
		windowEnd, perr := time.Parse(time.RFC3339, job.UpdatesWindowEndsAt)
		if perr != nil {
			return helperipc.OperationRequest{}, fmt.Errorf("operations: updates window end is invalid")
		}
		req.WindowEndsAt = windowEnd
		req.WindowEndsAtText = job.UpdatesWindowEndsAt
	}
	return req, nil
}

// terminate moves an operation to a terminal outcome and
// audits it. It returns the updated record.
func (e *Executor) terminate(operationID, toState, phase string, percent *int, reason string, names []string) (Record, error) {
	return e.terminateDetail(operationID, toState, phase, percent, reason, "", names)
}

// terminateDetail is terminate with a per-command detail
// token. An invalid token is dropped (null detail), matching
// the helper-adoption rule.
func (e *Executor) terminateDetail(operationID, toState, phase string, percent *int, reason string, detail string, names []string) (Record, error) {
	var outcome *Outcome
	if IsTerminalState(toState) {
		outcome = &Outcome{Result: outcomeResultForState(toState)}
		if toState == StateFailed || toState == StateOutcomeUnknown {
			code := reason
			if !IsReasonCode(code) {
				code = rejection.CodeExecutionFailed
			}
			outcome.ReasonCode = &code
		}
		if isDetailToken(detail) {
			outcome.Detail = &detail
		}
	}
	// Issue #72 iteration 3: terminal updates_install
	// transitions always carry their five-field result —
	// the Manager refuses the outcome-only shape. The
	// fallback result is synthesised from the retained
	// admitting job context (empty items only when no
	// retention exists at all).
	var out Record
	var err error
	if IsTerminalState(toState) {
		if current, found := e.cfg.Manager.Lookup(operationID); found && current.Family == FamilyUpdatesInstall {
			raw := e.updatesFallbackResult(current)
			out, err = e.cfg.Manager.TransitionWithResult(operationID, toState, phase, percent, outcome, raw, e.now())
		}
	}
	if err == nil && out.OperationID == "" {
		out, err = e.cfg.Manager.Transition(operationID, toState, phase, percent, outcome, e.now())
	}
	if err != nil {
		return Record{}, err
	}
	e.auditTerminal(out, names, e.now())
	e.cleanupPresentation(out.OperationID)
	return out, nil
}

func (e *Executor) finishFailed(ctx context.Context, job operatorauth.VerifiedSensitive, started time.Time, rec Record, names []string, code string, percent *int) {
	e.finishFailedDetail(ctx, job, started, rec, names, code, "", percent)
}

func (e *Executor) finishFailedDetail(ctx context.Context, job operatorauth.VerifiedSensitive, started time.Time, rec Record, names []string, code string, detail string, percent *int) {
	out, terr := e.terminateDetail(rec.OperationID, StateFailed, "terminal", percent, code, detail, names)
	if terr != nil {
		base, ok := e.cfg.Manager.Lookup(rec.OperationID)
		if ok {
			out = base
		}
	}
	_ = e.finishAdmission(ctx, job, started, out, code)
}

// finishAdmissionEnvelope persists the success admission
// result carrying the operation envelope for rec's current
// state and enqueues it for transmission.
func (e *Executor) finishAdmissionEnvelope(ctx context.Context, job operatorauth.VerifiedSensitive, started time.Time, rec Record) error {
	data, err := json.Marshal(envelopeFor(rec))
	if err != nil {
		return err
	}
	return e.persistAdmissionResult(ctx, job, started, jobstate.Result{
		JobID:        job.JobID,
		Status:       "success",
		ExitCode:     0,
		StartedAt:    formatTime(started),
		FinishedAt:   formatTime(e.now()),
		Data:         data,
		AgentVersion: e.cfg.AgentVersion,
	})
}

// finishAdmission persists a failed admission result.
func (e *Executor) finishAdmission(ctx context.Context, job operatorauth.VerifiedSensitive, started time.Time, rec Record, code string) error {
	if rec.OperationID == "" {
		if current, ok := e.cfg.Manager.LookupByJob(job.JobID); ok {
			rec = current
		}
	}
	return e.persistAdmissionResult(ctx, job, started, jobstate.Result{
		JobID:        job.JobID,
		Status:       "failed",
		ExitCode:     1,
		StartedAt:    formatTime(started),
		FinishedAt:   formatTime(e.now()),
		Data:         nil,
		AgentVersion: e.cfg.AgentVersion,
		Error:        &jobstate.ResultError{Code: code, Message: resultMessage(code)},
	})
}

func (e *Executor) persistAdmissionResult(ctx context.Context, job operatorauth.VerifiedSensitive, started time.Time, result jobstate.Result) error {
	// The completed-record validation requires started_at:
	// admission execution starts the job record (received ->
	// running) before its terminal admission result persists.
	if rec, ok := e.cfg.Store.Get(job.JobID); ok && rec.State == jobstate.StateReceived {
		_ = e.cfg.Store.MarkRunning(job.JobID)
	}
	for {
		err := e.cfg.Store.PersistTerminal(job.JobID, result, job.CatalogueVersion)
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
		if rec, ok := e.cfg.Store.Get(job.JobID); ok {
			if err := e.cfg.Enqueue(rec); err != nil {
				e.logLine(fmt.Sprintf("admission result for job %s could not be queued yet; it remains pending in its job record", job.JobID))
			}
		}
	}
	return nil
}

var admissionMessages = map[string]string{
	rejection.CodeAuditUnavailable:             "audit log is unavailable",
	rejection.CodeHelperRejected:               "helper rejected the request",
	rejection.CodeHelperUnavailable:            "helper is unavailable",
	rejection.CodeExecutionFailed:              "command execution failed",
	rejection.CodeExecutionTimeout:             "command execution timed out",
	rejection.CodeMaintenanceWindowClosed:      "maintenance window is closed",
	rejection.CodeOperationConflict:            "operation conflicts with an active operation",
	rejection.CodeOperationChannelUnavailable:  "operation updates channel is unavailable",
	rejection.CodeJobStateInvalid:              "job state is invalid",
	rejection.CodeOperatorAuthorisationExpired: "operator authorisation has expired",
	rejection.CodeOperationNotFound:            "operation not found",
	rejection.CodeOperationNotCancellable:      "operation is not cancellable",
	rejection.CodeParametersInvalid:            "parameters do not match the declared schema",
}

func resultMessage(code string) string {
	if msg, known := admissionMessages[code]; known {
		return msg
	}
	return "command execution failed"
}

// --- audit events ---

func (e *Executor) baseEvent(jobID, commandID string, catVer uint64, names []string, digest string, at time.Time) audit.Event {
	if names == nil {
		names = []string{}
	}
	return audit.Event{
		SchemaVersion:    2,
		TS:               at.UTC().Format(time.RFC3339Nano),
		JobID:            jobID,
		Event:            audit.EventOperationAdmitted,
		CommandID:        commandID,
		CatalogueVersion: catVer,
		SignerKeyID:      "",
		ParameterNames:   append([]string{}, names...),
		ParametersSHA256: digest,
		ExitCode:         0,
		DurationMs:       0,
		AgentVersion:     e.cfg.AgentVersion,
	}
}

func (e *Executor) admittedEvent(job operatorauth.VerifiedSensitive, names []string, at time.Time) audit.Event {
	ev := e.baseEvent(job.JobID, job.CommandID, job.CatalogueVersion, names, job.ParametersSHA256, at)
	ev.Status = "success"
	ev.ReasonCode = ""
	return ev
}

// auditTerminal writes the operation_terminal (or, for a
// cancelled outcome adopted without a cancelling job, the
// operation_cancelled) entry for a terminal record. names are
// the admitting job's parameter names when known (empty after
// a restart, which the validator allows).
func (e *Executor) auditTerminal(rec Record, names []string, at time.Time) {
	if rec.Outcome == nil {
		return
	}
	ev := e.baseEvent(rec.JobID, rec.CommandID, rec.CatalogueVersion, names, rec.ParametersSHA256, at)
	switch rec.State {
	case StateSucceeded:
		ev.Event = audit.EventOperationTerminal
		ev.Status = "success"
		ev.ReasonCode = ""
	case StateFailed, StateOutcomeUnknown:
		ev.Event = audit.EventOperationTerminal
		ev.Status = "failed"
		if rec.Outcome.ReasonCode != nil {
			ev.ReasonCode = *rec.Outcome.ReasonCode
		} else {
			ev.ReasonCode = rejection.CodeExecutionFailed
		}
	case StateCancelled:
		ev.Event = audit.EventOperationCancelled
		ev.Status = "success"
		ev.ReasonCode = ""
	default:
		return
	}
	if err := e.cfg.AuditWrite(ev); err != nil {
		e.logLine(fmt.Sprintf("audit_unavailable (operation terminal entry for job %s could not be recorded)", rec.JobID))
	}
}

func canonicalParameterNames(canonical []byte) []string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(canonical, &obj); err != nil || obj == nil {
		return []string{}
	}
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func parameterNamesOf(raw json.RawMessage) []string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return []string{}
	}
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (e *Executor) cleanupPresentation(operationID string) {
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	delete(e.presentations, operationID)
	delete(e.lastPoll, operationID)
}

func (e *Executor) setPresentation(operationID string, req helperipc.OperationRequest) {
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	e.presentations[operationID] = req
}

func (e *Executor) snapshotPresentations() map[string]helperipc.OperationRequest {
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	out := make(map[string]helperipc.OperationRequest, len(e.presentations))
	for id, req := range e.presentations {
		out[id] = req
	}
	return out
}

func (e *Executor) markPollDue(operationID string, interval time.Duration, now time.Time) bool {
	e.pollMu.Lock()
	defer e.pollMu.Unlock()
	if last, ok := e.lastPoll[operationID]; ok && now.Sub(last) < interval {
		return false
	}
	e.lastPoll[operationID] = now
	return true
}

// --- polling ---

// PollAll re-presents every in-memory scheduled/running
// operation to the helper (scheduled at most once per 30s,
// running at most once per 5s), re-checks the reboot
// maintenance window against fresh policy at execute_at, and
// adopts helper state. Records without an in-memory
// presentation (after a restart) get the scheduled-reboot
// boot-identity proof treatment here; full recovery runs in
// Recover. Past-ceiling operations are swept to an honest
// terminal outcome (helper terminal proof adopted, otherwise
// outcome_unknown) so nothing sticks forever in-process.
// Undelivered terminal updates are retried whenever queue
// space frees.
//
// Locking (iteration 2, minor 8): presentations and records
// are snapshotted first; helper calls then happen without
// holding the executor or manager mutexes, and adoptions
// re-check legality inside the locking Manager methods.
func (e *Executor) PollAll(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	e.cfg.Manager.RetryUndeliveredTerminals(e.now())
	now := e.now()
	presentations := e.snapshotPresentations()
	for _, rec := range e.cfg.Manager.List() {
		if rec.IsTerminal() {
			e.cleanupPresentation(rec.OperationID)
			continue
		}
		presentation, has := presentations[rec.OperationID]
		e.pollRecord(ctx, rec, presentation, has, now)
	}
}

func (e *Executor) pollRecord(ctx context.Context, rec Record, presentation helperipc.OperationRequest, hasPresentation bool, now time.Time) {
	// Boot-identity proof for reboot operations without a
	// presentation (post-restart), and for awaiting_return
	// operations whose helper-side execution was already
	// triggered by an earlier confirmed presentation. A
	// scheduled operation WITH a presentation keeps the
	// presentation path below so window_confirmed reaches the
	// helper at execute_at.
	if bootProofApplicable(rec, hasPresentation) {
		if out, handled, err := e.cfg.Manager.BootProof(rec.OperationID, now, e.bootIDHash()); handled {
			if err == nil && out.IsTerminal() {
				e.auditTerminal(out, nil, now)
				e.cleanupPresentation(out.OperationID)
			}
			return
		}
	}
	if current, ok := e.cfg.Manager.Lookup(rec.OperationID); ok {
		rec = current
		if rec.IsTerminal() {
			e.cleanupPresentation(rec.OperationID)
			return
		}
	}
	if pastCeiling(rec, now) {
		e.sweepCeiling(ctx, rec, presentation, hasPresentation, now)
		return
	}
	if !hasPresentation {
		if rec.Family == FamilyUpdatesInstall {
			e.pollUpdatesWithoutPresentation(ctx, rec, now)
		}
		return
	}
	interval := 5 * time.Second
	if rec.State == StateScheduled || rec.Family == FamilyUpdatesInstall {
		interval = 30 * time.Second
	}
	if !e.markPollDue(rec.OperationID, interval, now) {
		return
	}
	e.pollPresentation(ctx, rec, presentation, now)
}

func bootProofApplicable(rec Record, hasPresentation bool) bool {
	if rec.Family != FamilySystemReboot {
		return false
	}
	if !hasPresentation {
		return rec.State == StateScheduled || (rec.State == StateRunning && rec.Phase == "awaiting_return")
	}
	return rec.State == StateRunning && rec.Phase == "awaiting_return"
}

// pastCeiling reports whether now is past the family duration
// ceiling measured from execute_at for deferred operations
// (execute_at after admitted_at) and from admitted_at
// otherwise.
func pastCeiling(rec Record, now time.Time) bool {
	admittedAt, ok1 := parseStrictSeconds(rec.AdmittedAt)
	executeAt, ok2 := parseStrictSeconds(rec.ExecuteAt)
	if !ok1 {
		return false
	}
	start := admittedAt
	if ok2 && executeAt.After(admittedAt) {
		start = executeAt
	}
	ceiling := CeilingFor(rec.Family)
	if ceiling <= 0 {
		return false
	}
	return now.After(start.Add(ceiling))
}

// sweepCeiling resolves one past-ceiling operation: query the
// helper once where a presentation exists and adopt a terminal
// proof; anything else (still running, unreachable, refused
// adoption without proof) is outcome_unknown -- a still-running
// helper record is not proof of non-effect, so failed is never
// chosen here.
func (e *Executor) sweepCeiling(ctx context.Context, rec Record, presentation helperipc.OperationRequest, hasPresentation bool, now time.Time) {
	if rec.Family == FamilyUpdatesInstall {
		e.sweepUpdatesCeiling(ctx, rec, presentation, hasPresentation, now)
		return
	}
	names := []string{}
	if hasPresentation {
		names = parameterNamesOf(presentation.Parameters)
		if result, callErr := e.queryPresentation(ctx, rec, presentation, now); callErr == nil && result.OperationState != "" {
			phase := result.Phase
			if phase == "" {
				phase = rec.Phase
			}
			out, err := e.cfg.Manager.ApplyHelperState(rec.OperationID, result.OperationState, phase, result.Percent, result.ReasonCode, detailOf(result), now)
			if err != nil && IsTerminalState(result.OperationState) {
				// e.g. percent regression on a terminal
				// adoption: retry with the prior percent so
				// terminal proof is not lost to progress shape.
				out, err = e.cfg.Manager.ApplyHelperState(rec.OperationID, result.OperationState, phase, rec.Percent, result.ReasonCode, detailOf(result), now)
			}
			if err == nil && out.IsTerminal() {
				e.auditTerminal(out, names, now)
				e.cleanupPresentation(out.OperationID)
				return
			}
		}
	}
	if rec.Family == FamilySystemReboot {
		_, _ = e.terminateDetail(rec.OperationID, StateOutcomeUnknown, "terminal", rec.Percent, rejection.CodeExecutionTimeout, "reboot_not_proven", names)
		return
	}
	_, _ = e.terminate(rec.OperationID, StateOutcomeUnknown, "terminal", rec.Percent, rejection.CodeExecutionFailed, names)
}

func detailOf(result helperipc.OperationResult) string {
	if result.Detail == nil {
		return ""
	}
	return *result.Detail
}

// queryPresentation builds and sends one fresh re-presentation
// request (fresh request_id/deadline, no window confirmation:
// ceiling queries happen outside any confirmation window).
func (e *Executor) queryPresentation(ctx context.Context, rec Record, presentation helperipc.OperationRequest, now time.Time) (helperipc.OperationResult, error) {
	req := presentation
	requestID, err := e.cfg.NewUUID()
	if err != nil {
		return helperipc.OperationResult{}, err
	}
	req.RequestID = requestID
	req.DeadlineAt = now.Add(30 * time.Second).UTC().Truncate(time.Second)
	req.WindowConfirmed = nil
	return e.cfg.HelperClient.RegisterOperation(ctx, req)
}

func (e *Executor) pollPresentation(ctx context.Context, rec Record, presentation helperipc.OperationRequest, now time.Time) {
	var windowConfirmed *bool
	if rec.State == StateScheduled && rec.Family == FamilySystemReboot {
		executeAt, ok := parseStrictSeconds(rec.ExecuteAt)
		if ok && !now.Before(executeAt.Add(-300*time.Second)) {
			// Window re-check against fresh policy before
			// any helper contact at/after execute_at-300s.
			if e.cfg.PolicyLoader != nil {
				pol, err := e.cfg.PolicyLoader()
				if err == nil && pol != nil && !pol.MaintenanceWindowContains(executeAt) {
					_, _ = e.terminateDetail(rec.OperationID, StateFailed, "terminal", rec.Percent, rejection.CodeMaintenanceWindowClosed, "window_closed", parameterNamesOf(presentation.Parameters))
					return
				}
				if err == nil && pol != nil && pol.MaintenanceWindowContains(executeAt) && !now.After(executeAt.Add(300*time.Second)) {
					v := true
					windowConfirmed = &v
				}
			}
		}
	}
	req := presentation
	requestID, err := e.cfg.NewUUID()
	if err != nil {
		return
	}
	req.RequestID = requestID
	req.DeadlineAt = now.Add(30 * time.Second).UTC().Truncate(time.Second)
	req.WindowConfirmed = windowConfirmed
	result, callErr := e.cfg.HelperClient.RegisterOperation(ctx, req)
	if callErr != nil {
		return // keep prior state; polling retries later
	}
	if result.OperationState == "" {
		return
	}
	if rec.Family == FamilyUpdatesInstall {
		e.adoptUpdatesResult(ctx, rec, presentation, result, now)
		return
	}
	phase := result.Phase
	if phase == "" {
		phase = rec.Phase
	}
	out, err := e.cfg.Manager.ApplyHelperState(rec.OperationID, result.OperationState, phase, result.Percent, result.ReasonCode, detailOf(result), now)
	if err != nil {
		// Fail-closed adoption: a refused adoption (illegal
		// transition, percent regression) keeps prior state.
		e.logLine(fmt.Sprintf("operation %s helper state refused; prior state kept", rec.OperationID))
		return
	}
	if out.IsTerminal() {
		e.auditTerminal(out, parameterNamesOf(presentation.Parameters), now)
		e.cleanupPresentation(out.OperationID)
	}
}

// Run drives PollAll and queue delivery until ctx ends. It is
// the operations goroutine beside the checks engine: opt-in
// gating lives in the Manager, backoff in DeliverOnce.
func (e *Executor) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.PollAll(ctx)
			_ = e.cfg.Manager.DeliverOnce(ctx)
		}
	}
}

// EnsureAdmissionResultQueued is the step-20c redelivery hook:
// when the admitting job's terminal record exists, its result
// is (re-)enqueued idempotently; an acknowledged result is a
// no-op.
func (e *Executor) EnsureAdmissionResultQueued(_ context.Context, jobID string) error {
	rec, ok := e.cfg.Store.Get(jobID)
	if !ok {
		return nil
	}
	if rec.ResultAckedAt != nil || rec.Result == nil || !jobstate.Terminal(rec.State) {
		return nil
	}
	if e.cfg.Enqueue == nil {
		return nil
	}
	if err := e.cfg.Enqueue(rec); err != nil {
		e.logLine(fmt.Sprintf("admission result for job %s could not be queued yet; it remains pending in its job record", jobID))
	}
	return nil
}

// --- recovery ---

// Recover reconciles every non-terminal operation at startup
// (before the poller starts). Presentations exist only for
// operations admitted by this process; after a restart the
// query always misses and the honest presentation-less rules
// apply.
func (e *Executor) Recover() {
	// Snapshot presentations first (pollMu only): Reconcile
	// itself never holds the manager mutex across queries or
	// audit callbacks, and Recover holds no executor mutex
	// across helper contact (iteration 2, minor 8).
	presentations := e.snapshotPresentations()
	// updates_install recovery is executor-owned and runs
	// first (issue #72): it reconstructs presentations
	// from retained job records; Manager.Reconcile skips
	// the family. Derived terminal results are rebuilt
	// before undelivered terminals are retried.
	e.recoverUpdatesFamily()
	e.cfg.Manager.Reconcile(e.now(), ReconcileDeps{
		BootIDHash: e.cfg.BootIDHash,
		Query: func(rec Record) (*HelperPresentation, bool) {
			presentation, ok := presentations[rec.OperationID]
			if !ok {
				return nil, false
			}
			req := presentation
			requestID, err := e.cfg.NewUUID()
			if err != nil {
				return nil, false
			}
			req.RequestID = requestID
			req.DeadlineAt = e.now().Add(30 * time.Second).UTC().Truncate(time.Second)
			req.WindowConfirmed = nil
			result, callErr := e.cfg.HelperClient.RegisterOperation(context.Background(), req)
			if callErr != nil || result.OperationState == "" {
				return nil, false
			}
			return &HelperPresentation{
				State:      result.OperationState,
				Phase:      result.Phase,
				Percent:    result.Percent,
				ReasonCode: result.ReasonCode,
				Detail:     detailOf(result),
			}, true
		},
		Audit: func(rec Record) {
			e.auditTerminal(rec, nil, e.now())
			e.cleanupPresentation(rec.OperationID)
		},
	})
	e.rebuildDerivedUpdatesTerminals()
}

// --- scheduled-reboot cancellation (agent-side mapping layer) ---

// CancelJob is the minimal cancelling-job fact set the
// cancel mapping needs (issue #70): the operate job carries
// no operator authorisation, so nothing sensitive-shaped is
// required beyond these fields.
type CancelJob struct {
	JobID            string
	MachineID        string
	CommandID        string
	CatalogueVersion uint64
	Parameters       json.RawMessage
	ParametersSHA256 string
}

// CancelScheduledReboot maps a system.reboot_cancel job onto
// the helper cancel_reboot presentation. It is the agent-side
// layer the reboot command issue (4B.2) consumes; no generic
// operation.cancel command exists. Unknown operations refuse
// operation_not_found and non-scheduled operations
// operation_not_cancellable (closed codes, mapped here — the
// helper never emits them in 4B.1). A helper refusal (the
// initiation race) maps to operation_not_cancellable; an
// ambiguous transport outcome ends the operation
// outcome_unknown/execution_failed and refuses
// execution_failed. On success it returns the terminal
// (cancelled) record, whose TerminalAt carries cancelled_at.
func (e *Executor) CancelScheduledReboot(ctx context.Context, operationID string, cancellingJob CancelJob) (Record, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// No executor mutex is held across the helper call
	// (iteration 2, minor 8): the record is looked up through
	// the locking Manager, the helper is queried unlocked, and
	// each transition re-checks legality inside the Manager,
	// so a concurrent PollAll adoption cannot be clobbered.
	rec, ok := e.cfg.Manager.Lookup(operationID)
	if !ok {
		return Record{}, rejection.New(rejection.CodeOperationNotFound, "operation not found")
	}
	if rec.State != StateScheduled || rec.Family != FamilySystemReboot {
		return Record{}, rejection.New(rejection.CodeOperationNotCancellable, "operation is not cancellable")
	}
	params, err := json.Marshal(map[string]string{"operation_id": operationID})
	if err != nil {
		return Record{}, err
	}
	digest, _, err := operatorauth.ParametersDigest(params)
	if err != nil {
		return Record{}, err
	}
	// Honest mapping (iteration 2, minor 4): a cancelling job
	// whose parameters name a different operation (or none)
	// addresses an operation this call does not cancel ->
	// operation_not_found; a digest that does not bind the
	// matching parameters is parameters_invalid. The jobs
	// pipeline already verified the job's own binding; this is
	// defence in depth at the mapping layer.
	targetParam, ok := helperipc.OperationIDParam(cancellingJob.Parameters)
	if !ok || targetParam != operationID {
		return Record{}, rejection.New(rejection.CodeOperationNotFound, "operation not found")
	}
	if cancellingJob.ParametersSHA256 != "" && cancellingJob.ParametersSHA256 != digest {
		return Record{}, rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
	}
	executeAt, _ := parseStrictSeconds(rec.ExecuteAt)
	requestID, err := e.cfg.NewUUID()
	if err != nil {
		return Record{}, err
	}
	req := helperipc.OperationRequest{
		Version:               helperipc.Version,
		RequestID:             requestID,
		Operation:             helperipc.OperationCancelReboot,
		Parameters:            params,
		JobID:                 cancellingJob.JobID,
		MachineID:             cancellingJob.MachineID,
		CommandID:             cancellingJob.CommandID,
		CatalogueVersion:      cancellingJob.CatalogueVersion,
		ParametersSHA256:      digest,
		OperatorAuthorisation: nil,
		DeadlineAt:            e.now().Add(30 * time.Second).UTC().Truncate(time.Second),
		OperationID:           operationID,
		ExecuteAt:             executeAt,
	}
	result, callErr := e.cfg.HelperClient.RegisterOperation(ctx, req)
	if callErr != nil {
		// Ambiguous: cancellation and execution can no longer
		// be distinguished agent-side.
		out, terr := e.cfg.Manager.Transition(operationID, StateOutcomeUnknown, "terminal", rec.Percent,
			&Outcome{Result: "outcome_unknown", ReasonCode: strPtr(rejection.CodeExecutionFailed)}, e.now())
		if terr == nil {
			e.auditTerminal(out, nil, e.now())
			e.cleanupPresentation(operationID)
		}
		return Record{}, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	}
	if result.Status != helperipc.StatusOK {
		// The helper refused (the initiation race): the
		// scheduled intention stands agent-side (no transition
		// was taken) and the job is refused
		// operation_not_cancellable.
		return Record{}, rejection.New(rejection.CodeOperationNotCancellable, "operation is not cancellable")
	}
	// Helper confirmed withdrawal before any effect:
	// scheduled -> cancelling -> cancelled, audited as a
	// cancellation carrying the cancelling job's facts.
	if _, err := e.cfg.Manager.Transition(operationID, StateCancelling, "scheduled", rec.Percent, nil, e.now()); err != nil {
		return Record{}, err
	}
	// cancelling keeps the scheduled phase of the reboot
	// family until terminal (the model has no cancelling
	// phase; terminal carries phase terminal).
	cancelledRec, err := e.cfg.Manager.Transition(operationID, StateCancelled, "terminal", rec.Percent,
		&Outcome{Result: "cancelled", Detail: strPtr("cancelled")}, e.now())
	if err != nil {
		return Record{}, err
	}
	ev := e.baseEvent(cancellingJob.JobID, cancellingJob.CommandID, cancellingJob.CatalogueVersion,
		parameterNamesOf(params), digest, e.now())
	ev.Event = audit.EventOperationCancelled
	ev.Status = "success"
	ev.ReasonCode = ""
	if err := e.cfg.AuditWrite(ev); err != nil {
		e.logLine("audit_unavailable (operation cancellation could not be recorded)")
	}
	e.cleanupPresentation(operationID)
	return cancelledRec, nil
}

// Dispatcher routes verified sensitive jobs by operation
// family: long-operation commands to the operations Executor,
// everything else (service.restart) to the servicerestart
// executor. It implements operatorauth.NextStage.
type Dispatcher struct {
	Service    operatorauth.NextStage
	Operations operatorauth.NextStage
	Contracts  *catalogue.Contracts
}

// ReceiveSensitive routes one verified sensitive job.
func (d *Dispatcher) ReceiveSensitive(ctx context.Context, job operatorauth.VerifiedSensitive) error {
	contracts := d.Contracts
	if contracts == nil {
		contracts = catalogue.ProductionContracts()
	}
	if contract, ok := contracts.Lookup(job.CommandID); ok && contract.OperationFamily != "" {
		if d.Operations == nil {
			return fmt.Errorf("operations: no long-operation executor wired")
		}
		return d.Operations.ReceiveSensitive(ctx, job)
	}
	if d.Service == nil {
		return fmt.Errorf("operations: no sensitive executor wired")
	}
	return d.Service.ReceiveSensitive(ctx, job)
}
