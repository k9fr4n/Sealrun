// Package servicerestart is the agent-side sensitive executor
// for service.restart (issue #41): the step-21 next stage the
// jobs poller hands verified, reserved sensitive jobs to.
//
// The executor is a dispatcher, not an implementation. It
// admits the job to the persistent job store (with its
// authorisation_id), re-checks authorisation and job expiry at
// execution start, verifies the audit log is available,
// persists a fsynced dispatch intent, and only then sends
// exactly one typed restart_service request to the privileged
// helper through helperclient. The agent process never
// restarts a service itself: this package contains no D-Bus
// client, no SCM binding and no os/exec (proven by the agent
// purity test in the cli package).
//
// Crash semantics are exactly-once dispatch, built from three
// persistent records: the agent admission record, the dispatch
// intent (fsynced before IPC), and the terminal outcome
// (persisted before result transmission). A crash after the
// intent leaves a running record that startup recovery closes
// as outcome_unknown (terminal execution_failed, never
// re-dispatched); a crash after the terminal record leaves the
// stored result for the transmitter. At most one
// service.restart executes at a time per machine, enforced by
// the dispatch mutex regardless of max_parallel_jobs.
//
// The service name is a parameter value: it is never written
// to the agent audit log or stderr. The audit entry carries
// parameter_names ["service_name"] and the canonical effective
// digest only. The one place the name is returned is the
// signed result payload, to the server that asked for it.
package servicerestart

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/helperclient"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// MaxDispatchTimeout caps the effective dispatch timeout
// (issue #40 IPC deadline: at most 30 seconds after
// acceptance). Catalogue or policy timeouts above it never
// extend dispatch.
const MaxDispatchTimeout = 30 * time.Second

// HelperClient is the dispatch seam to the privileged helper.
// The production client is helperclient.NewClient (pinned
// endpoint only); tests inject a recording fake.
type HelperClient interface {
	RestartService(ctx context.Context, req helperipc.Request) (helperclient.Result, error)
}

// Config carries every executor dependency. Production wiring
// (cli) supplies the recovered job store, the production
// helper client, the serve audit log and the result
// transmitter enqueue callback.
type Config struct {
	// Store is the persistent job store (required).
	Store *jobstate.Store
	// Client is the helper dispatch client (required).
	Client HelperClient
	// AuditWrite appends the single terminal audit entry
	// (required).
	AuditWrite func(ev audit.Event) error
	// AuditCheck, when set, is consulted before dispatch: an
	// audit failure means no dispatch, ever (an agent that
	// cannot audit a sensitive operation must not perform
	// one).
	AuditCheck func() error
	// OnChainInvalid, when set, is called when the audit
	// chain is detected invalid at the pre-dispatch gate, at
	// result audit time, or on a refusal append (phase 3):
	// the caller stops admission and exits serve fail-closed.
	// The job is never dispatched on a chain-invalid gate and
	// its result is held, never transmitted, on a
	// chain-invalid outcome append.
	OnChainInvalid func()
	// Enqueue, when set, queues the terminal record for signed
	// result transmission after its audit entry. A nil Enqueue
	// leaves the result pending in its record for startup
	// reconciliation.
	Enqueue func(rec *jobstate.Record) error
	// Now supplies the clock; nil means time.Now.
	Now func() time.Time
	// Stderr receives diagnostics (never parameter values).
	Stderr io.Writer
	// AgentVersion is stamped into results; "" means
	// buildinfo.Version.
	AgentVersion string
	// NewRequestID supplies IPC request identifiers; nil means
	// helperipc.NewUUIDv4.
	NewRequestID func() (string, error)
}

// Executor is the sensitive next stage for service.restart.
// It is safe for concurrent ReceiveSensitive calls; the
// dispatch mutex serialises them so at most one restart is in
// flight per machine.
type Executor struct {
	cfg        Config
	mu         sync.Mutex
	retryEvery time.Duration

	// Test-only fault-injection hooks (same-package tests);
	// nil in production. A panic abandons the sequence at its
	// durable state, simulating a crash; the test recovers it
	// and reopens the store into the real recovery path.
	afterAdmissionHook func()
	afterIntentHook    func()
	afterHelperHook    func()
}

// New validates cfg and returns the executor.
func New(cfg Config) (*Executor, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("servicerestart: store is nil")
	}
	if cfg.Client == nil {
		return nil, fmt.Errorf("servicerestart: helper client is nil")
	}
	if cfg.AuditWrite == nil {
		return nil, fmt.Errorf("servicerestart: audit writer is nil")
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
	if cfg.NewRequestID == nil {
		cfg.NewRequestID = helperipc.NewUUIDv4
	}
	return &Executor{cfg: cfg, retryEvery: 250 * time.Millisecond}, nil
}

func (e *Executor) now() time.Time { return e.cfg.Now() }

func (e *Executor) chainBroken() {
	if e.cfg.OnChainInvalid != nil {
		e.cfg.OnChainInvalid()
	}
}

func (e *Executor) logLine(message string) {
	fmt.Fprintf(e.cfg.Stderr, "sealrun serve: %s\n", message)
}

// ReceiveSensitive implements operatorauth.NextStage. It runs
// synchronously on the poller's goroutine: admission, intent,
// one helper dispatch, terminal persistence, one audit entry,
// result enqueue. A nil return means the job reached a
// terminal outcome (or was already known); a non-nil return
// means the job could not be admitted or its intent could not
// be persisted, so nothing was dispatched and the poller
// counts it deferred (its authorisation is already burned by
// the replay reservation, so it can never be re-dispatched).
func (e *Executor) ReceiveSensitive(ctx context.Context, job operatorauth.VerifiedSensitive) error {
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if job.CommandID != helperipc.CommandServiceRestart {
		return fmt.Errorf("servicerestart: verified job command is not service.restart")
	}
	serviceName, ok := serviceNameFromParameters(job.Parameters)
	if !ok || !helperipc.ServiceNameValid(serviceName) {
		// Unreachable through the jobs pipeline (step 12
		// already refused parameters_invalid); fail closed
		// with no record, no audit entry and no dispatch.
		return fmt.Errorf("servicerestart: verified parameters do not carry a grammar-valid service_name")
	}
	started := e.now()

	// Admission: the phase-2 job record extended with
	// authorisation_id, persisted before anything else. A
	// redelivery of a known job_id is never re-dispatched.
	decision, err := e.cfg.Store.DecideAndPersist(jobstate.Input{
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
	}, 0)
	if err != nil {
		e.auditRefusal(job, started, rejection.CodeJobStateInvalid)
		e.logLine(fmt.Sprintf("sensitive job %s deferred (job_state_invalid)", job.JobID))
		return err
	}
	switch decision.Kind {
	case jobstate.DecisionAccept:
		// Proceed to dispatch below.
	case jobstate.DecisionDuplicateTerminal, jobstate.DecisionDuplicateInFlight:
		e.logLine(fmt.Sprintf("sensitive job %s already known; not re-dispatched", job.JobID))
		return nil
	case jobstate.DecisionDuplicateConflict, jobstate.DecisionNonceReuse:
		e.auditRefusal(job, started, rejection.CodeJobReplay)
		e.logLine(fmt.Sprintf("sensitive job %s refused (job_replay)", job.JobID))
		return fmt.Errorf("servicerestart: duplicate sensitive job")
	default:
		e.auditRefusal(job, started, rejection.CodeJobStateInvalid)
		e.logLine(fmt.Sprintf("sensitive job %s deferred (job_state_invalid)", job.JobID))
		return fmt.Errorf("servicerestart: admission refused")
	}
	if e.afterAdmissionHook != nil {
		e.afterAdmissionHook()
	}

	// Expiry re-checked at execution start: a job that waited
	// in the store past its authorisation (or job) expiry
	// refuses here rather than executing on a stale
	// authorisation. No intent has been recorded and the
	// helper is never contacted.
	if code, expired := executionExpiry(job, e.now()); expired {
		return e.finish(ctx, job, started, "rejected", 3, code, nil)
	}

	// Audit failure agent-side means no dispatch. The intent
	// is recorded first so the terminal record has a started
	// state; the helper is never contacted.
	if e.cfg.AuditCheck != nil {
		if aerr := e.cfg.AuditCheck(); aerr != nil {
			if audit.IsChainInvalid(aerr) {
				// Phase 3: admitted while valid, not yet
				// dispatched, chain now invalid: never
				// dispatch, never mark an intent, never
				// fabricate a result. The record stays
				// non-terminal for startup recovery after
				// the administrator procedure.
				e.logLine(fmt.Sprintf("sensitive job %s refused before dispatch (audit_chain_invalid)", job.JobID))
				e.chainBroken()
				return rejection.New(rejection.CodeAuditChainInvalid, "audit log chain is invalid: sensitive dispatch refused")
			}
			if ierr := e.cfg.Store.MarkDispatchIntent(job.JobID); ierr != nil {
				e.logLine(fmt.Sprintf("sensitive job %s deferred (job_state_invalid)", job.JobID))
				return ierr
			}
			e.logLine(fmt.Sprintf("sensitive job %s refused before dispatch (audit_unavailable)", job.JobID))
			return e.finish(ctx, job, started, "failed", 1, rejection.CodeAuditUnavailable, nil)
		}
	}

	// Dispatch intent, persisted (fsync) before IPC. After
	// this record exists, a crash is outcome_unknown and the
	// job is never re-dispatched automatically.
	if err := e.cfg.Store.MarkDispatchIntent(job.JobID); err != nil {
		e.logLine(fmt.Sprintf("sensitive job %s deferred (job_state_invalid)", job.JobID))
		return err
	}
	if e.afterIntentHook != nil {
		e.afterIntentHook()
	}

	// Effective dispatch timeout: the phase-2 effective
	// timeout additionally capped at 30s by the IPC deadline.
	effective := job.EffectiveTimeout
	if effective <= 0 {
		return e.finish(ctx, job, started, "failed", 1, rejection.CodeExecutionFailed, nil)
	}
	if effective > MaxDispatchTimeout {
		effective = MaxDispatchTimeout
	}
	requestID, err := e.cfg.NewRequestID()
	if err != nil {
		return e.finish(ctx, job, started, "failed", 1, rejection.CodeExecutionFailed, nil)
	}
	req, err := helperclient.NewRequestFromVerified(job, requestID, e.now().Add(effective))
	if err != nil {
		// Defence in depth (the pipeline recomputed the same
		// digest); no request was sent.
		e.logLine(fmt.Sprintf("sensitive job %s could not build a helper request (execution_failed)", job.JobID))
		return e.finish(ctx, job, started, "failed", 1, rejection.CodeExecutionFailed, nil)
	}
	result, callErr := e.cfg.Client.RestartService(ctx, req)
	if e.afterHelperHook != nil {
		e.afterHelperHook()
	}
	status, exit, code, data := mapHelperOutcome(serviceName, result, callErr)
	return e.finish(ctx, job, started, status, exit, code, data)
}

// executionExpiry re-checks the authorisation and job windows
// at execution start under the pinned 120-second skew,
// mirroring verification-time temporal validity.
func executionExpiry(job operatorauth.VerifiedSensitive, now time.Time) (string, bool) {
	if now.After(job.AuthorisationExpiresAt.Add(operatorauth.ClockSkew)) ||
		job.AuthorisationIssuedAt.After(now.Add(operatorauth.ClockSkew)) {
		return rejection.CodeOperatorAuthorisationExpired, true
	}
	if now.After(job.JobExpiresAt.Add(operatorauth.ClockSkew)) ||
		job.JobIssuedAt.After(now.Add(operatorauth.ClockSkew)) {
		return rejection.CodeJobExpired, true
	}
	return "", false
}

// mapHelperOutcome translates one helper dispatch into the
// terminal result shape. Transport-class client failures are
// helper_unavailable; an explicit helper response preserves
// its closed reason code; success carries exactly
// {service_name, action: "restart"}. No operating-system text
// crosses back. The service name appears only inside the
// success result data, never in codes, messages or audit.
func mapHelperOutcome(serviceName string, result helperclient.Result, callErr error) (status string, exit int, code string, data []byte) {
	if callErr != nil {
		return "failed", 1, rejection.CodeHelperUnavailable, nil
	}
	if result.Status == helperipc.StatusOK {
		raw, err := json.Marshal(struct {
			ServiceName string `json:"service_name"`
			Action      string `json:"action"`
		}{ServiceName: serviceName, Action: "restart"})
		if err != nil {
			return "failed", 1, rejection.CodeExecutionFailed, nil
		}
		return "success", 0, "", raw
	}
	code = result.ReasonCode
	if !terminalResultCode(code) {
		code = rejection.CodeExecutionFailed
	}
	status = "failed"
	if code == rejection.CodeExecutionTimeout {
		status = "timeout"
	}
	return status, 1, code, nil
}

// terminalResultCode reports whether code may be carried into
// a sensitive terminal result: the helper-emittable codes plus
// the agent-side helper_unavailable. Anything else is mapped
// to execution_failed by the caller.
func terminalResultCode(code string) bool {
	return helperipc.EmittableReasonCode(code) || code == rejection.CodeHelperUnavailable
}

// fixedMessages are the pinned terminal-result messages: exact
// English, no parameter values, no operating-system text.
var fixedMessages = map[string]string{
	rejection.CodeOperatorAuthorisationMissing:    "operator authorisation is missing",
	rejection.CodeOperatorAuthorisationInvalid:    "operator authorisation is invalid",
	rejection.CodeOperatorAuthorisationUnknownKey: "operator authorisation key is not trusted",
	rejection.CodeOperatorAuthorisationExpired:    "operator authorisation has expired",
	rejection.CodeOperatorAuthorisationMismatch:   "operator authorisation does not match the job",
	rejection.CodeOperatorAuthorisationReplayed:   "operator authorisation has already been used",
	rejection.CodeTrustAnchorRevoked:              "operator authorisation key is revoked",
	rejection.CodeHelperUnavailable:               "helper is unavailable",
	rejection.CodeHelperRejected:                  "helper rejected the request",
	rejection.CodeExecutionFailed:                 "command execution failed",
	rejection.CodeExecutionTimeout:                "command execution timed out",
	rejection.CodeAuditUnavailable:                "audit log is unavailable",
	rejection.CodeJobStateInvalid:                 "job state is invalid",
	rejection.CodeJobExpired:                      "job has expired",
	rejection.CodeJobReplay:                       "job has already been handled",
}

func resultMessage(code string) string {
	if msg, known := fixedMessages[code]; known {
		return msg
	}
	return fixedMessages[rejection.CodeExecutionFailed]
}

// finish persists the terminal record, appends the single
// agent audit entry, enqueues the result for transmission and
// flags the audit — the pinned ordering shared with read-only
// completion. Persistence of the terminal record is retried
// until the context ends; the job is never re-executed.
func (e *Executor) finish(ctx context.Context, job operatorauth.VerifiedSensitive, started time.Time, status string, exit int, code string, data []byte) error {
	finished := e.now()
	result := jobstate.Result{
		JobID:        job.JobID,
		Status:       status,
		ExitCode:     exit,
		StartedAt:    formatTime(started),
		FinishedAt:   formatTime(finished),
		Data:         append([]byte(nil), data...),
		AgentVersion: e.cfg.AgentVersion,
	}
	if status != "success" {
		result.Error = &jobstate.ResultError{Code: code, Message: resultMessage(code)}
	}
	if err := e.persistTerminal(ctx, job.JobID, result, job.CatalogueVersion); err != nil {
		return err
	}
	event := audit.EventExecution
	if status == "rejected" {
		event = audit.EventRejection
	}
	durationMs := finished.Sub(started).Milliseconds()
	if durationMs < 0 {
		durationMs = 0
	}
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               finished.UTC().Format(time.RFC3339Nano),
		JobID:            job.JobID,
		Event:            event,
		CommandID:        job.CommandID,
		CatalogueVersion: job.CatalogueVersion,
		SignerKeyID:      job.SignerKeyID,
		ParameterNames:   []string{"service_name"},
		ParametersSHA256: job.ParametersSHA256,
		Status:           status,
		ReasonCode:       code,
		ExitCode:         exit,
		DurationMs:       durationMs,
		AgentVersion:     e.cfg.AgentVersion,
	}
	auditOK := true
	if err := e.cfg.AuditWrite(ev); err != nil {
		if audit.IsChainInvalid(err) {
			// Phase 3 held result: the chain is invalid, so
			// the result is held in job state — not
			// transmitted, not discarded, not marked
			// transmitted — and admission stops. After the
			// administrator recovery and a verifying
			// startup, existing job-state rules handle it
			// before any new sensitive admission; an
			// in-flight restart may already have completed
			// (detection after dispatch cannot retroactively
			// cancel it).
			e.logLine(fmt.Sprintf("audit_chain_invalid for job %s; sensitive result held", job.JobID))
			e.chainBroken()
			return nil
		}
		// The terminal record is durable; startup recovery
		// reconstructs the missing entry exactly once. The
		// result is still enqueued below (pending in its
		// record if enqueue also fails).
		auditOK = false
		e.logLine(fmt.Sprintf("audit append failed for job %s; recovery will record it", job.JobID))
	}
	if e.cfg.Enqueue != nil {
		if rec, known := e.cfg.Store.Get(job.JobID); known {
			if err := e.cfg.Enqueue(rec); err != nil {
				e.logLine(fmt.Sprintf("result for job %s could not be queued yet; it remains pending in its job record", job.JobID))
			}
		}
	}
	if auditOK {
		if err := e.cfg.Store.MarkAuditRecorded(job.JobID); err != nil {
			e.logLine(fmt.Sprintf("audit flag for job %s could not be persisted; recovery will converge it", job.JobID))
		}
	}
	return nil
}

func (e *Executor) persistTerminal(ctx context.Context, jobID string, result jobstate.Result, catalogueVersion uint64) error {
	for {
		err := e.cfg.Store.PersistTerminal(jobID, result, catalogueVersion)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		timer := time.NewTimer(e.retryEvery)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
	}
}

// auditRefusal appends the single rejection entry for an
// admission refusal (no terminal record exists). It carries
// the authenticated job fields and the canonical digest, never
// parameter values; a write failure is logged only.
func (e *Executor) auditRefusal(job operatorauth.VerifiedSensitive, started time.Time, code string) {
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               e.now().UTC().Format(time.RFC3339Nano),
		JobID:            job.JobID,
		Event:            audit.EventRejection,
		CommandID:        job.CommandID,
		CatalogueVersion: job.CatalogueVersion,
		SignerKeyID:      job.SignerKeyID,
		ParameterNames:   []string{"service_name"},
		ParametersSHA256: job.ParametersSHA256,
		Status:           "rejected",
		ReasonCode:       code,
		ExitCode:         3,
		DurationMs:       max64(0, e.now().Sub(started).Milliseconds()),
		AgentVersion:     e.cfg.AgentVersion,
	}
	if err := e.cfg.AuditWrite(ev); err != nil {
		if audit.IsChainInvalid(err) {
			e.logLine("audit_chain_invalid (sensitive admission refusal could not be recorded)")
			e.chainBroken()
			return
		}
		e.logLine("audit_unavailable (sensitive admission refusal could not be recorded)")
	}
}

func serviceNameFromParameters(raw json.RawMessage) (string, bool) {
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

func formatTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
