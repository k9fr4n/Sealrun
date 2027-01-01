// The Windows production backend: restart one service
// through the Service Control Manager (issue #41). Standard
// library only: syscall lazy-DLL bindings to advapi32.dll
// (scm_windows.go), no golang.org/x/sys, no sc.exe, no
// PowerShell, no WMI. This file owns the restart sequence so
// it is tested against a fake SCM API on both CI operating
// systems.
//
// Rights are minimal and exact: the SCM is opened with
// SC_MANAGER_CONNECT only, and the service with
// SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP only —
// never SERVICE_CHANGE_CONFIG, DELETE or WRITE_DAC. The
// sequence is query; stop (when running) and wait for
// SERVICE_STOPPED; start with no arguments and wait for
// SERVICE_RUNNING, polling at least every 250ms. A service
// that ignores stop is a typed state-timeout outcome at the
// deadline: there is no force-kill path on either platform.
// ERROR_ACCESS_DENIED is the typed denied outcome. Handles
// are closed on every path.
package helper

import (
	"context"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// Pinned SCM access masks and states.
const (
	scManagerConnect   = 0x0001 // SC_MANAGER_CONNECT
	scServiceQuery     = 0x0004 // SERVICE_QUERY_STATUS
	scServiceStart     = 0x0010 // SERVICE_START
	scServiceStop      = 0x0020 // SERVICE_STOP
	scServiceAccessAll = scServiceQuery | scServiceStart | scServiceStop

	scStateStopped         = 1 // SERVICE_STOPPED
	scStateStartPending    = 2 // SERVICE_START_PENDING
	scStateStopPending     = 3 // SERVICE_STOP_PENDING
	scStateRunning         = 4 // SERVICE_RUNNING
	scStateContinuePending = 5 // SERVICE_CONTINUE_PENDING
	scStatePausePending    = 6 // SERVICE_PAUSE_PENDING
	scStatePaused          = 7 // SERVICE_PAUSED

	// Win32 error codes this backend distinguishes.
	scErrAccessDenied     = 5    // ERROR_ACCESS_DENIED
	scErrServiceNotActive = 1062 // ERROR_SERVICE_NOT_ACTIVE
	scErrServiceExists    = 1056 // ERROR_SERVICE_ALREADY_RUNNING (start race)
	scErrNoService        = 1060 // ERROR_SERVICE_DOES_NOT_EXIST

	// scmPollInterval is the pinned minimum status poll
	// interval.
	scmPollInterval = 250 * time.Millisecond
)

// scmAPI is the SCM seam the restart sequence runs against.
// Error returns are Win32 error codes (0 = success).
type scmAPI interface {
	OpenManager(access uint32) (uintptr, uint32)
	OpenService(manager uintptr, name string, access uint32) (uintptr, uint32)
	QueryStatus(service uintptr) (state uint32, errCode uint32)
	ControlStop(service uintptr) uint32
	StartService(service uintptr) uint32 // always no arguments
	CloseHandle(handle uintptr)
}

// scmController is the production Windows controller. Its API
// is the lazy-DLL binding in production wiring; tests inject
// a fake.
type scmController struct {
	api          scmAPI
	pollInterval time.Duration
}

func (c *scmController) poll() time.Duration {
	if c.pollInterval > 0 {
		return c.pollInterval
	}
	return scmPollInterval
}

// RestartService stops (when running) and starts the named
// service, waiting for each transition or the ctx deadline.
func (c *scmController) RestartService(ctx context.Context, serviceName string) RestartOutcome {
	if ctx == nil {
		ctx = context.Background()
	}
	if !helperipc.ServiceNameValid(serviceName) {
		return OutcomeFailed
	}
	manager, code := c.api.OpenManager(scManagerConnect)
	if code != 0 {
		return scmErrorOutcome(code, KindFailed, "")
	}
	defer c.api.CloseHandle(manager)
	service, code := c.api.OpenService(manager, serviceName, scServiceAccessAll)
	if code != 0 {
		return scmErrorOutcome(code, KindFailed, "")
	}
	defer c.api.CloseHandle(service)

	state, code := c.api.QueryStatus(service)
	if code != 0 {
		return scmErrorOutcome(code, KindFailed, "")
	}
	prior := scmStateName(state)

	// Settle any pending state first.
	if scmIsPending(state) {
		settled, outcome := c.waitSettled(ctx, service, prior)
		if outcome != nil {
			return *outcome
		}
		state = settled
	}

	if state == scStateRunning || state == scStatePaused {
		if code := c.api.ControlStop(service); code != 0 {
			if code == scErrServiceNotActive {
				state = scStateStopped
			} else {
				return scmErrorOutcome(code, KindStopFailed, prior)
			}
		}
		if state != scStateStopped {
			stopped, outcome := c.waitFor(ctx, service, map[uint32]bool{scStateStopped: true}, 0, prior)
			if outcome != nil {
				return *outcome
			}
			state = stopped
		}
	}

	if state == scStateStopped {
		if code := c.api.StartService(service); code != 0 && code != scErrServiceExists {
			return scmErrorOutcome(code, KindStartFailed, prior)
		}
		if _, outcome := c.waitFor(ctx, service, map[uint32]bool{scStateRunning: true}, scStateStopped, prior); outcome != nil {
			return *outcome
		}
		return RestartOutcome{Kind: KindRestarted, PriorState: prior}
	}
	// Any other settled state (should not happen after the
	// settle step): fail closed as a start failure.
	return RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: prior}
}

// waitSettled polls until the service leaves every pending
// state or the deadline passes.
func (c *scmController) waitSettled(ctx context.Context, service uintptr, prior string) (uint32, *RestartOutcome) {
	for {
		state, code := c.api.QueryStatus(service)
		if code != 0 {
			outcome := scmErrorOutcome(code, KindFailed, prior)
			return 0, &outcome
		}
		if !scmIsPending(state) {
			return state, nil
		}
		if !c.sleep(ctx) {
			outcome := RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout, PriorState: prior}
			return 0, &outcome
		}
	}
}

// waitFor polls until the service reaches a target state.
// failState (0 = none) is a settled state that means the
// transition failed (a service that fell back to STOPPED
// while starting) and returns a start-failure outcome.
func (c *scmController) waitFor(ctx context.Context, service uintptr, targets map[uint32]bool, failState uint32, prior string) (uint32, *RestartOutcome) {
	for {
		state, code := c.api.QueryStatus(service)
		if code != 0 {
			outcome := scmErrorOutcome(code, KindFailed, prior)
			return 0, &outcome
		}
		if targets[state] {
			return state, nil
		}
		if failState != 0 && state == failState {
			outcome := RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: prior}
			return 0, &outcome
		}
		if !c.sleep(ctx) {
			outcome := RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout, PriorState: prior}
			return 0, &outcome
		}
	}
}

func (c *scmController) sleep(ctx context.Context) bool {
	timer := time.NewTimer(c.poll())
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func scmIsPending(state uint32) bool {
	switch state {
	case scStateStartPending, scStateStopPending, scStateContinuePending, scStatePausePending:
		return true
	}
	return false
}

func scmStateName(state uint32) string {
	switch state {
	case scStateStopped:
		return "stopped"
	case scStateStartPending:
		return "start_pending"
	case scStateStopPending:
		return "stop_pending"
	case scStateRunning:
		return "running"
	case scStateContinuePending:
		return "continue_pending"
	case scStatePausePending:
		return "pause_pending"
	case scStatePaused:
		return "paused"
	default:
		return ""
	}
}

// scmErrorOutcome maps a Win32 error code to the typed
// outcome: does-not-exist and access-denied are distinguished;
// anything else takes the phase kind.
func scmErrorOutcome(code uint32, phaseKind OutcomeKind, prior string) RestartOutcome {
	switch code {
	case scErrNoService:
		return RestartOutcome{Kind: KindNotFound, Detail: DetailServiceNotFound, PriorState: prior}
	case scErrAccessDenied:
		return RestartOutcome{Kind: KindDenied, Detail: DetailOSAuthorisationDenied, PriorState: prior}
	default:
		outcome := RestartOutcome{Kind: phaseKind, PriorState: prior}
		switch phaseKind {
		case KindStopFailed:
			outcome.Detail = DetailServiceStopFailed
		case KindStartFailed:
			outcome.Detail = DetailServiceStartFailed
		}
		return outcome
	}
}
