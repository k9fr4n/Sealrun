// The terminate_process backend orchestration (issue #71):
// invoked once per presentation and never blocking beyond one
// short platform action. Registration verifies identity,
// criticality and both ancestry chains, re-verifies identity
// immediately before the graceful mechanism, sends it and
// returns running/signalling (the next presentation polls
// into waiting_exit); each refresh re-reads identity, polls
// exit, and escalates once in the normal sequence after the
// pinned graceful wait (5s forced wait after
// escalation). Dispatch state lives only in memory by
// operation_id: losing it after a persisted dispatch
// intention ends the operation outcome_unknown without
// re-signalling. The one bounded residual is a crash after
// the graceful call but before the running/signalling
// result is persisted (record still admitted/queued, empty
// map): a re-presentation inside the bounded registration
// window may send one further graceful signal to the same
// verified instance, while one past the window ends
// outcome_unknown without signalling. Persisted dispatch
// intentions never re-fire after map loss (they end
// outcome_unknown); the admitted-record 30s registration
// window carries the same bounded residual as the graceful
// path, now including the immediate
// unavailable-to-force path: one further forced invocation
// against the same re-verified instance is possible only
// in that narrow crash-before-persist window.
//
// Outcome mapping (merged terminal object): identity_mismatch
// -> process_identity_mismatch, refused_critical ->
// helper_rejected, graceful_unavailable -> execution_failed,
// timeout_still_running -> execution_timeout, and
// outcome_unknown (helper-terminalised) -> execution_failed.
// Signal-permission failure proven still-running maps to
// execution_failed with detail timeout_still_running.
package helper

import (
	"context"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Pinned backend waits, measured from the dispatch timestamps
// kept in memory.
const (
	terminateGracefulWait = 20 * time.Second
	terminateForcedWait   = 5 * time.Second
)

// terminateRegistrationWindow bounds the crash-before-persist
// residual (first-sight re-presentation with an empty dispatch
// map): inside it one further graceful call to the same
// verified instance is acceptable — as is, on the immediate
// unavailable-to-force path, one further forced invocation
// against the same re-verified instance — past it the record
// ends outcome_unknown without signalling. It reuses
// maxOperationWindow (30s, the helper's pinned operation
// window): a genuine first presentation reaches the backend
// in the same request, and a crash recovery re-presentation
// arrives at the agent's >=5s cadence, so 30s covers the
// honest case without leaving the residual open indefinitely.
const terminateRegistrationWindow = maxOperationWindow

// terminateIdentity is one native re-read used by the shared
// orchestration. Known flags gate every comparison: an
// unknown field never matches.
type terminateIdentity struct {
	Present      bool
	Err          bool
	Zombie       bool
	Name         string
	StartedAt    time.Time
	StartedKnown bool
	SessionID    uint64
	SessionKnown bool
	ParentPID    int64
	KernelThread bool
}

// terminateDriver is the platform seam.
type terminateDriver interface {
	ReadIdentity(pid int64, needSession bool) terminateIdentity
	ParentOf(pid int64) (int64, bool)
	// Graceful sends the graceful mechanism to pid. It
	// returns "ok", "unavailable" (no graceful mechanism
	// exists), "denied" or "failed".
	Graceful(pid int64) string
	// Force performs one forced invocation on pid per call.
	// It returns "ok", "denied" or "failed".
	Force(pid int64) string
}

// terminateDispatch is the in-memory per-operation state.
type terminateDispatch struct {
	gracefulAt time.Time
	graceful   bool
	forcedAt   time.Time
	forced     bool
}

// terminateBackend is the stateful terminate backend.
type terminateBackend struct {
	driver     terminateDriver
	nowFn      func() time.Time
	selfPID    int64
	goos       string
	peerPIDFn  func(ctx context.Context) int64
	parentOfFn func(pid int64) (int64, bool)

	mu         sync.Mutex
	dispatched map[string]*terminateDispatch
}

func newTerminateBackend(driver terminateDriver) *terminateBackend {
	return &terminateBackend{
		driver:     driver,
		nowFn:      time.Now,
		selfPID:    int64(os.Getpid()),
		peerPIDFn:  peerPIDFromContext,
		goos:       runtime.GOOS,
		dispatched: map[string]*terminateDispatch{},
	}
}

func (b *terminateBackend) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

func (b *terminateBackend) dispatchOf(operationID string) (*terminateDispatch, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.dispatched[operationID]
	if !ok || d == nil {
		return nil, false
	}
	cp := *d
	return &cp, true
}

func (b *terminateBackend) recordDispatch(operationID string, d *terminateDispatch) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := *d
	b.dispatched[operationID] = &cp
}

func (b *terminateBackend) clearDispatch(operationID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.dispatched, operationID)
}

func termResult(state, phase, reason, detail string) operationBackendResult {
	return operationBackendResult{State: state, Phase: phase, ReasonCode: reason, Detail: detail}
}

func termFailed(reason, detail string) operationBackendResult {
	return termResult("failed", "terminal", reason, detail)
}

// Invoke implements the backend seam for terminate_process
// records, once per presentation.
func (b *terminateBackend) Invoke(ctx context.Context, rec operationRecord) (operationBackendResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	params, ok := helperipc.OperationTerminateParams(rec.Parameters)
	if !ok {
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeExecutionFailed, "identity_mismatch"), nil
	}
	now := b.now()
	firstSight := rec.State == "admitted"
	dispatch, hasDispatch := b.dispatchOf(rec.OperationID)
	goos := b.goos
	if goos == "" {
		goos = runtime.GOOS
	}

	// Map loss after a persisted intention: never re-signal.
	if !firstSight && !hasDispatch && (rec.State == "running" || rec.Phase == "waiting_exit" || rec.Phase == "forcing" || rec.Phase == "signalling") {
		b.clearDispatch(rec.OperationID)
		return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
	}

	// Crash-before-persist window: a graceful call may have
	// been sent before the crash that lost the in-memory
	// dispatch map (and before running/signalling was
	// persisted), leaving this record admitted/queued with no
	// dispatch entry; on the immediate unavailable-to-force
	// path a forced call may likewise have been sent while
	// the record was still admitted/queued. Mirror the
	// service-control backend's RegisteredAt deadline:
	// inside the bounded registration window one further
	// graceful call (or one further forced invocation on
	// that path) to the same verified instance is acceptable
	// (see sendGraceful); past it — or with an unparseable
	// RegisteredAt, failing closed — terminalise
	// outcome_unknown without signalling rather than guessing
	// whether a signal already happened.
	if firstSight && !hasDispatch {
		registeredAt, ok := parseStrictSecondsHelper(rec.RegisteredAt)
		if !ok || now.After(registeredAt.Add(terminateRegistrationWindow)) {
			b.clearDispatch(rec.OperationID)
			return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
		}
	}

	identity := b.driver.ReadIdentity(params.PID, params.HasSession)

	// Critical and protected checks judge the requested and
	// the re-read name alike, kernel threads, and both
	// ancestry chains (helper self, authenticated peer). A
	// proven start-time change (PID reuse after dispatch)
	// proves the authorised instance gone, so the reused
	// entry's name is never judged critical against it.
	changedNow := hasDispatch && identity.Present && !identity.Err && !identity.Zombie &&
		identity.StartedKnown && startedAtDiffers(identity, params)
	critical := params.PID <= 1 ||
		helperipc.ProcessNameDeniedFor(goos, params.ProcessName) ||
		(!changedNow && identity.Present && helperipc.ProcessNameDeniedFor(goos, identity.Name)) ||
		(!changedNow && identity.KernelThread)
	if !critical {
		parentOf := b.parentOfFn
		if parentOf == nil {
			parentOf = b.driver.ParentOf
		}
		for _, start := range []int64{b.selfPID, b.peerPID(ctx)} {
			if start <= 0 {
				critical = true
				break
			}
			if overlaps, failed := helperipc.AncestorOverlaps(parentOf, start, params.PID); failed || overlaps {
				critical = true
				break
			}
		}
	}
	if critical {
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeHelperRejected, "refused_critical"), nil
	}

	match := identityMatches(identity, params)
	// An unreadable identity is neither absent nor zombie: it
	// must reach the Err branches of the polls (and the
	// pre-signal Err refusal), never an earned exit proof.
	absentOrZombie := !identity.Err && (!identity.Present || identity.Zombie)
	changed := identity.Present && !identity.Err && !identity.Zombie && !match && identity.StartedKnown &&
		params.StartedAt != "" && startedAtDiffers(identity, params)

	if hasDispatch && dispatch.forced {
		return b.pollForced(rec, params, dispatch, identity, match, absentOrZombie, changed, now)
	}
	if hasDispatch && dispatch.graceful {
		return b.pollGraceful(rec, params, dispatch, identity, match, absentOrZombie, changed, now)
	}
	// No dispatch yet: first signal decision.
	if identity.Err {
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeProcessIdentityMismatch, "identity_mismatch"), nil
	}
	if absentOrZombie {
		// Already gone before the first signal; nothing is
		// signalled.
		b.clearDispatch(rec.OperationID)
		return termResult("succeeded", "terminal", "", "already_exited"), nil
	}
	if !match {
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeProcessIdentityMismatch, "identity_mismatch"), nil
	}
	return b.sendGraceful(rec, params, now)
}

func (b *terminateBackend) peerPID(ctx context.Context) int64 {
	if b.peerPIDFn != nil {
		return b.peerPIDFn(ctx)
	}
	return peerPIDFromContext(ctx)
}

func identityMatches(identity terminateIdentity, params helperipc.TerminateParams) bool {
	if !identity.Present || identity.Err || identity.Zombie {
		return false
	}
	if identity.Name != params.ProcessName {
		return false
	}
	if !identity.StartedKnown {
		return false
	}
	expected, ok := helperipc.ParseStartedAt(params.StartedAt)
	if !ok {
		return false
	}
	if !identity.StartedAt.UTC().Truncate(time.Second).Equal(expected) {
		return false
	}
	if params.HasSession {
		if !identity.SessionKnown || identity.SessionID != params.SessionID {
			return false
		}
	}
	return true
}

// startedAtDiffers reports whether the re-read start time is
// proven and differs from the authorised second (PID reuse).
// An unknown start time (StartedKnown false, zero time) never
// differs: zero is not proof of reuse, so callers must not
// treat it as an earned exit.
func startedAtDiffers(identity terminateIdentity, params helperipc.TerminateParams) bool {
	if !identity.StartedKnown {
		return false
	}
	expected, ok := helperipc.ParseStartedAt(params.StartedAt)
	if !ok {
		return false
	}
	return !identity.StartedAt.UTC().Truncate(time.Second).Equal(expected)
}

func (b *terminateBackend) sendGraceful(rec operationRecord, params helperipc.TerminateParams, now time.Time) (operationBackendResult, error) {
	// Identity re-read immediately before the graceful
	// mechanism (issue #71 point-2 race): the registration
	// read above and the ancestry work since it must never
	// authorise a signal to a process whose identity drifted
	// in between. Absent/zombie or a proven start-time change
	// proves the authorised instance gone before any signal;
	// any other mismatch refuses with zero signals sent.
	again := b.driver.ReadIdentity(params.PID, params.HasSession)
	if again.Err {
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeProcessIdentityMismatch, "identity_mismatch"), nil
	}
	if !again.Present || again.Zombie {
		b.clearDispatch(rec.OperationID)
		return termResult("succeeded", "terminal", "", "already_exited"), nil
	}
	goos := b.goos
	if goos == "" {
		goos = runtime.GOOS
	}
	if helperipc.ProcessNameDeniedFor(goos, again.Name) || again.KernelThread {
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeHelperRejected, "refused_critical"), nil
	}
	if !identityMatches(again, params) {
		if again.Present && startedAtDiffers(again, params) {
			b.clearDispatch(rec.OperationID)
			return termResult("succeeded", "terminal", "", "already_exited"), nil
		}
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeProcessIdentityMismatch, "identity_mismatch"), nil
	}
	switch kind := b.driver.Graceful(params.PID); kind {
	case "ok":
		b.recordDispatch(rec.OperationID, &terminateDispatch{gracefulAt: now, graceful: true})
		// Signalling: the graceful mechanism has just been
		// sent; the next presentation polls into waiting_exit.
		return termResult("running", "signalling", "", ""), nil
	case "unavailable":
		// No graceful mechanism exists. Forced escalation
		// proceeds only when authorised and allowed; the
		// driver-level force gate was checked at admission
		// and registration, so here it stands. This immediate
		// path goes straight to Force while the record is
		// still admitted/queued, so a crash after Force
		// returns ok but before running/forcing persists
		// leaves the record admitted with an empty dispatch
		// map: inside the 30s registration window a
		// re-presentation can then invoke Force a second
		// time against the same re-verified instance (the
		// bounded residual in the file header). A persisted
		// forcing intention never re-fires after map loss.
		if !params.Force {
			b.clearDispatch(rec.OperationID)
			return termFailed(rejection.CodeExecutionFailed, "graceful_unavailable"), nil
		}
		return b.escalate(rec, params, &terminateDispatch{}, now)
	case "denied":
		// Permission failure on the graceful call: re-read
		// once; proven still running with matching identity
		// is the pinned sub-case, anything else unknown.
		again := b.driver.ReadIdentity(params.PID, params.HasSession)
		if identityMatches(again, params) {
			b.clearDispatch(rec.OperationID)
			return termFailed(rejection.CodeExecutionFailed, "timeout_still_running"), nil
		}
		b.clearDispatch(rec.OperationID)
		return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
	default:
		// Generic driver failure (e.g. Linux ESRCH after the
		// process exited between the re-read and the signal,
		// or a Windows enumeration failure): re-read identity
		// once and classify on proof, not on the failure
		// alone. Gone (absent/zombie) or a proven start-time
		// change earns already_exited; a still-matching
		// instance is outcome_unknown (the signal may or may
		// not have landed); any other mismatch — including an
		// unreadable re-read — is identity_mismatch.
		again := b.driver.ReadIdentity(params.PID, params.HasSession)
		if again.Err {
			b.clearDispatch(rec.OperationID)
			return termFailed(rejection.CodeProcessIdentityMismatch, "identity_mismatch"), nil
		}
		if !again.Present || again.Zombie || startedAtDiffers(again, params) {
			b.clearDispatch(rec.OperationID)
			return termResult("succeeded", "terminal", "", "already_exited"), nil
		}
		if identityMatches(again, params) {
			b.clearDispatch(rec.OperationID)
			return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
		}
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeProcessIdentityMismatch, "identity_mismatch"), nil
	}
}

func (b *terminateBackend) pollGraceful(rec operationRecord, params helperipc.TerminateParams, dispatch *terminateDispatch, identity terminateIdentity, match, absentOrZombie, changed bool, now time.Time) (operationBackendResult, error) {
	if absentOrZombie || changed {
		// The authorised instance is proven gone (absent,
		// zombie, or a changed start time under PID reuse);
		// the reused PID is never signalled.
		b.clearDispatch(rec.OperationID)
		return termResult("succeeded", "terminal", "", "terminated_graceful"), nil
	}
	if identity.Err {
		if now.After(dispatch.gracefulAt.Add(terminateGracefulWait)) {
			b.clearDispatch(rec.OperationID)
			return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
		}
		return termResult("running", "waiting_exit", "", ""), nil
	}
	// A name/session drift without a start change is not
	// proof the authorised instance is gone (only absence,
	// zombie state or a changed start proves it), so the
	// wait below simply continues.
	if now.After(dispatch.gracefulAt.Add(terminateGracefulWait)) {
		if params.Force {
			return b.escalate(rec, params, dispatch, now)
		}
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeExecutionTimeout, "timeout_still_running"), nil
	}
	return termResult("running", "waiting_exit", "", ""), nil
}

func (b *terminateBackend) escalate(rec operationRecord, params helperipc.TerminateParams, dispatch *terminateDispatch, now time.Time) (operationBackendResult, error) {
	// Identity re-read immediately before the forced call.
	// Err is checked first: the canonical unreadable shape
	// {Err:true, Present:false} is neither absent nor zombie
	// proof of exit, so it must never earn a terminal
	// success here (mirroring sendGraceful and the
	// forced-denied re-read below).
	identity := b.driver.ReadIdentity(params.PID, params.HasSession)
	if identity.Err {
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeProcessIdentityMismatch, "identity_mismatch"), nil
	}
	if !identity.Present || identity.Zombie {
		b.clearDispatch(rec.OperationID)
		if dispatch.graceful {
			return termResult("succeeded", "terminal", "", "terminated_graceful"), nil
		}
		return termResult("succeeded", "terminal", "", "already_exited"), nil
	}
	if !identityMatches(identity, params) {
		if identity.Present && !identity.Err && startedAtDiffers(identity, params) {
			// Authorised instance exited and the PID was
			// reused: never signal the reused PID.
			b.clearDispatch(rec.OperationID)
			if dispatch.graceful {
				return termResult("succeeded", "terminal", "", "terminated_graceful"), nil
			}
			return termResult("succeeded", "terminal", "", "already_exited"), nil
		}
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeProcessIdentityMismatch, "identity_mismatch"), nil
	}
	switch kind := b.driver.Force(params.PID); kind {
	case "ok":
		next := *dispatch
		next.forcedAt = now
		next.forced = true
		b.recordDispatch(rec.OperationID, &next)
		return termResult("running", "forcing", "", ""), nil
	case "denied":
		// Permission failure on the forced call: re-read once
		// and only claim still-running on proof. Absent,
		// zombie or a proven start-time change proves the
		// authorised instance gone, so the earned graceful
		// outcome stands (terminated_graceful when a graceful
		// mechanism was sent, already_exited on the immediate
		// unavailable path); an unreadable re-read or any
		// other unproven state is outcome_unknown.
		again := b.driver.ReadIdentity(params.PID, params.HasSession)
		if again.Err {
			b.clearDispatch(rec.OperationID)
			return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
		}
		if !again.Present || again.Zombie || startedAtDiffers(again, params) {
			b.clearDispatch(rec.OperationID)
			if dispatch.graceful {
				return termResult("succeeded", "terminal", "", "terminated_graceful"), nil
			}
			return termResult("succeeded", "terminal", "", "already_exited"), nil
		}
		if identityMatches(again, params) {
			b.clearDispatch(rec.OperationID)
			return termFailed(rejection.CodeExecutionFailed, "timeout_still_running"), nil
		}
		b.clearDispatch(rec.OperationID)
		return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
	default:
		b.clearDispatch(rec.OperationID)
		return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
	}
}

func (b *terminateBackend) pollForced(rec operationRecord, params helperipc.TerminateParams, dispatch *terminateDispatch, identity terminateIdentity, match, absentOrZombie, changed bool, now time.Time) (operationBackendResult, error) {
	if absentOrZombie || changed {
		b.clearDispatch(rec.OperationID)
		return termResult("succeeded", "terminal", "", "terminated_forced"), nil
	}
	if identity.Err {
		// Mirror pollGraceful: unreadable reads wait out the
		// forced wait before ending outcome_unknown, so a
		// transient read failure right after the forced call
		// does not discard the wait the process may need.
		if now.After(dispatch.forcedAt.Add(terminateForcedWait)) {
			b.clearDispatch(rec.OperationID)
			return termResult("outcome_unknown", "terminal", rejection.CodeExecutionFailed, "outcome_unknown"), nil
		}
		return termResult("running", "forcing", "", ""), nil
	}
	if now.After(dispatch.forcedAt.Add(terminateForcedWait)) {
		b.clearDispatch(rec.OperationID)
		return termFailed(rejection.CodeExecutionTimeout, "timeout_still_running"), nil
	}
	return termResult("running", "forcing", "", ""), nil
}
