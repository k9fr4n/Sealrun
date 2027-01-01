// The shared service start/stop backend orchestration
// (issue #70): prior-state handling, one control call
// normally (bounded honesty after a helper restart: a
// waiting_state-phase record settled opposite may receive
// one further call within the deadline, while a
// dispatching-phase record never re-dispatches after map
// loss), settlement polling across agent re-presentations,
// and the pinned detail/ReasonCode mapping
// from the issue's prior-state table. The platform driver is
// a small interface (State / Control / JobStatus) so the
// whole table is testable against fakes on both CI systems;
// Linux drives it over the D-Bus transport
// (backend_systemd_control.go) and Windows over SCM bindings
// (backend_scm_control.go).
//
// The backend seam is invoked at registration (record State
// "admitted", first sight) and at every refresh presentation
// (State "running"). Dispatch state (when the control call
// was made and the platform job reference) is kept only in
// memory by operation_id: a helper restart loses it, and the
// map-loss fallback below then applies without ever blindly
// re-dispatching past the deadline. There is no force-kill
// path: a service that does not settle by the 120-second
// backend deadline ends outcome_unknown, never killed.
package helper

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Backend deadline for service control, measured from the
// control dispatch (or from registration when no dispatch is
// recorded, e.g. a transitional first sight or map loss).
const serviceControlDeadline = 120 * time.Second

// serviceDriverSnapshot is one platform state read in the
// 4A.4 normalised vocabulary (running, stopped, starting,
// stopping, failed, unknown).
type serviceDriverSnapshot struct {
	State    string
	NotFound bool
	Masked   bool // Linux UnitFileState masked
	Disabled bool // Windows SERVICE_DISABLED start type
	Denied   bool // OS authorisation denied while reading
	Err      bool // any other read failure
}

// serviceControlDriver is the platform seam.
type serviceControlDriver interface {
	Snapshot(ctx context.Context, name string) serviceDriverSnapshot
	// Control makes the single start/stop call for action
	// ("start"/"stop"). kind is "", "denied", "notfound" or
	// "failed". jobRef is the platform job handle (Linux
	// job path; empty on Windows).
	Control(ctx context.Context, name, action string) (jobRef string, kind string)
	// JobStatus reports whether a dispatched job still
	// exists. An empty jobRef means no job concept (Windows)
	// and reports done.
	JobStatus(ctx context.Context, jobRef string) (exists bool)
}

type serviceDispatch struct {
	at     time.Time
	jobRef string
}

// serviceControlBackend is the stateful start/stop backend.
type serviceControlBackend struct {
	driver serviceControlDriver
	nowFn  func() time.Time

	mu         sync.Mutex
	dispatched map[string]serviceDispatch
}

func newServiceControlBackend(driver serviceControlDriver) *serviceControlBackend {
	return &serviceControlBackend{driver: driver, nowFn: time.Now, dispatched: map[string]serviceDispatch{}}
}

func (b *serviceControlBackend) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

func (b *serviceControlBackend) dispatchOf(operationID string) (serviceDispatch, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	d, ok := b.dispatched[operationID]
	return d, ok
}

func (b *serviceControlBackend) recordDispatch(operationID string, d serviceDispatch) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dispatched[operationID] = d
}

func (b *serviceControlBackend) clearDispatch(operationID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.dispatched, operationID)
}

func svcResult(state, phase, reason, detail string) operationBackendResult {
	return operationBackendResult{State: state, Phase: phase, ReasonCode: reason, Detail: detail}
}

func svcFailed(reason, detail string) operationBackendResult {
	return svcResult("failed", "terminal", reason, detail)
}

// Invoke implements the backend seam for start_service and
// stop_service records.
func (b *serviceControlBackend) Invoke(ctx context.Context, rec operationRecord) (operationBackendResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var action, target, failDetail, alreadyDetail, doneDetail string
	switch rec.Operation {
	case helperipc.OperationStartService:
		action, target, failDetail, alreadyDetail, doneDetail = "start", "running", "service_start_failed", "already_running", "started"
	case helperipc.OperationStopService:
		action, target, failDetail, alreadyDetail, doneDetail = "stop", "stopped", "service_stop_failed", "already_stopped", "stopped"
	default:
		return svcFailed(rejection.CodeExecutionFailed, "service_start_failed"), fmt.Errorf("service control backend: unexpected operation %q", rec.Operation)
	}
	name, ok := helperipc.OperationServiceName(rec.Parameters)
	if !ok || !helperipc.ServiceNameValid(name) {
		return svcFailed(rejection.CodeExecutionFailed, failDetail), nil
	}
	now := b.now()
	registeredAt, _ := parseStrictSecondsHelper(rec.RegisteredAt)
	firstSight := rec.State == "admitted"
	dispatch, hasDispatch := b.dispatchOf(rec.OperationID)

	snap := b.driver.Snapshot(ctx, name)
	if snap.NotFound {
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeExecutionFailed, "service_not_found"), nil
	}
	if snap.Denied {
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeHelperRejected, "os_authorisation_denied"), nil
	}
	if snap.Err {
		if hasDispatch {
			// Iteration 3 (M4): snapshot errors after dispatch
			// wait only until the dispatch deadline; past it the
			// settlement is unproven and must end honestly
			// outcome_unknown instead of waiting forever.
			if now.After(dispatch.at.Add(serviceControlDeadline)) {
				b.clearDispatch(rec.OperationID)
				return svcResult("outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout"), nil
			}
			return svcResult("running", "waiting_state", "", ""), nil
		}
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeExecutionFailed, failDetail), nil
	}

	// Already at the target: first sight is already_* with
	// no control call; after a dispatch (or map loss past
	// first sight) it is the done detail.
	if snap.State == target {
		b.clearDispatch(rec.OperationID)
		if firstSight && !hasDispatch {
			return svcResult("succeeded", "terminal", "", alreadyDetail), nil
		}
		return svcResult("succeeded", "terminal", "", doneDetail), nil
	}
	// Masked (Linux, both actions) cannot be started/stopped
	// as asked; disabled (Windows start only) likewise. No
	// control call is made.
	if snap.Masked {
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeExecutionFailed, "service_masked"), nil
	}
	if action == "start" && snap.Disabled {
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeExecutionFailed, "service_disabled"), nil
	}

	transitional := snap.State == "starting" || snap.State == "stopping"
	if transitional {
		// Never dispatch while a transition is in flight.
		deadlineBase := registeredAt
		if hasDispatch {
			deadlineBase = dispatch.at
		}
		if !deadlineBase.IsZero() && now.After(deadlineBase.Add(serviceControlDeadline)) {
			b.clearDispatch(rec.OperationID)
			return svcResult("outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout"), nil
		}
		// Map-loss guard interlude (L5 completion): a
		// dispatching-phase record whose service is now
		// transitional is the normal post-dispatch path after
		// a helper restart. Returning "waiting_state" here
		// would be persisted and silently disarm the guard
		// below for the settled refresh that follows, so the
		// phase stays "dispatching" until the deadline.
		if !hasDispatch && rec.State == "running" && rec.Phase == "dispatching" {
			return svcResult("running", "dispatching", "", ""), nil
		}
		return svcResult("running", "waiting_state", "", ""), nil
	}

	// Settled non-target (including the failed state).
	if hasDispatch {
		if dispatch.jobRef != "" {
			if b.driver.JobStatus(ctx, dispatch.jobRef) {
				// Job still in flight; the settled read is
				// the pre-job state, not yet the outcome.
				if now.After(dispatch.at.Add(serviceControlDeadline)) {
					b.clearDispatch(rec.OperationID)
					return svcResult("outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout"), nil
				}
				return svcResult("running", "waiting_state", "", ""), nil
			}
			// Job done and the service is still settled
			// opposite (or failed): the control failed.
			b.clearDispatch(rec.OperationID)
			return svcFailed(rejection.CodeExecutionFailed, failDetail), nil
		}
		// Windows (no job concept): the service returned to
		// its prior settled state after dispatch, which is
		// the reported failure rows.
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeExecutionFailed, failDetail), nil
	}

	// Map-loss guard (iteration 3, L5): a running record
	// persisted in phase "dispatching" with no dispatch entry
	// has likely already had its control call before a helper
	// restart lost the in-memory map. It must never dispatch
	// again: wait until the registration deadline, then end
	// outcome_unknown. (Queued/waiting_state phases below may
	// still dispatch: a transitional entry never dispatched.)
	// The returned phase must stay "dispatching": returning
	// "waiting_state" would be persisted by the transition
	// path and the guard would stop matching on the next
	// refresh, silently allowing the re-dispatch it forbids.
	if !hasDispatch && rec.State == "running" && rec.Phase == "dispatching" {
		if !registeredAt.IsZero() && now.After(registeredAt.Add(serviceControlDeadline)) {
			b.clearDispatch(rec.OperationID)
			return svcResult("outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout"), nil
		}
		return svcResult("running", "dispatching", "", ""), nil
	}

	// No dispatch recorded: first sight, a transitional
	// first sight that has now settled, or map loss after a
	// helper restart in a queued/waiting_state phase. Past
	// the registration deadline a settled-opposite map-loss
	// refresh must not dispatch again blindly; within the
	// deadline one dispatch is justified because the control
	// call either never happened (transitional entry) or its
	// effect is unproven and bounded by this same deadline.
	if !registeredAt.IsZero() && now.After(registeredAt.Add(serviceControlDeadline)) {
		b.clearDispatch(rec.OperationID)
		return svcResult("outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout"), nil
	}
	jobRef, kind := b.driver.Control(ctx, name, action)
	switch kind {
	case "denied":
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeHelperRejected, "os_authorisation_denied"), nil
	case "notfound":
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeExecutionFailed, "service_not_found"), nil
	case "":
		// accepted
	default:
		b.clearDispatch(rec.OperationID)
		return svcFailed(rejection.CodeExecutionFailed, failDetail), nil
	}
	b.recordDispatch(rec.OperationID, serviceDispatch{at: now, jobRef: jobRef})
	return svcResult("running", "dispatching", "", ""), nil
}
