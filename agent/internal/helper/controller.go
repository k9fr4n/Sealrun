// The service-controller interface restart_service dispatches
// to. One method, a typed service name, a context deadline,
// and a typed internal outcome: no arguments, no environment,
// no working directory, no user, no path, and no free-text
// operating-system error ever crosses back to the agent.
//
// The outcome carries a kind, a closed detail enum and the
// prior service state observed before the restart (issue #41).
// Detail and prior state are asserted in helper tests and
// mapped here to the closed IPC reason codes; neither crosses
// the IPC wire (the #40 response has no detail field) and
// neither is copied into the agent result.
//
// Production wiring (issue #41) installs the real platform
// controllers: systemd over a stdlib-only D-Bus wire client on
// Linux (backend_systemd.go) and the Windows SCM through
// stdlib syscall lazy-DLL bindings (backend_scm.go). An
// ungranted production helper (no polkit rule / no SCM rights
// installed yet — packaging siblings #42/#43) fails closed
// through the typed denied/failed outcomes below. Tests inject
// fake controllers.
package helper

import (
	"context"
	"fmt"
	"io"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// OutcomeKind is the closed kind of a restart outcome.
type OutcomeKind int

const (
	// KindRestarted: the service was restarted.
	KindRestarted OutcomeKind = iota
	// KindNotFound: no such service exists.
	KindNotFound
	// KindMasked: the service exists but is masked (Linux) and
	// cannot be started.
	KindMasked
	// KindStateTimeout: the service did not reach the required
	// state before the deadline.
	KindStateTimeout
	// KindStopFailed: stopping the service failed.
	KindStopFailed
	// KindStartFailed: starting the service (including a
	// failed/canceled/dependency-blocked systemd job) failed.
	KindStartFailed
	// KindDenied: the operating system refused for lack of the
	// installed grant (polkit denial, ERROR_ACCESS_DENIED).
	KindDenied
	// KindFailed: generic failure with no more specific kind
	// (the legacy fail-closed controller).
	KindFailed
)

// Detail is the closed backend-detail enum (issue #41). It is
// a typed internal helper outcome only: it never crosses IPC.
type Detail string

const (
	DetailNone                  Detail = ""
	DetailServiceNotFound       Detail = "service_not_found"
	DetailServiceMasked         Detail = "service_masked"
	DetailServiceStateTimeout   Detail = "service_state_timeout"
	DetailServiceStopFailed     Detail = "service_stop_failed"
	DetailServiceStartFailed    Detail = "service_start_failed"
	DetailOSAuthorisationDenied Detail = "os_authorisation_denied"
)

// RestartOutcome is the typed controller outcome.
type RestartOutcome struct {
	Kind   OutcomeKind
	Detail Detail
	// PriorState is the service state observed before the
	// restart attempt (platform vocabulary, e.g. "active" or
	// "running"), or "" when it could not be observed. It
	// never crosses IPC.
	PriorState string
}

// Prebuilt outcomes kept from issue #40: fake controllers and
// the fail-closed controller return these directly.
var (
	OutcomeRestarted = RestartOutcome{Kind: KindRestarted}
	OutcomeNotFound  = RestartOutcome{Kind: KindNotFound, Detail: DetailServiceNotFound}
	OutcomeFailed    = RestartOutcome{Kind: KindFailed}
	// OutcomeDenied is a typed operating-system authorisation
	// denial.
	OutcomeDenied = RestartOutcome{Kind: KindDenied, Detail: DetailOSAuthorisationDenied}
)

// StatusReason maps the typed outcome to the closed IPC
// status/reason pair (issue #41 mapping): restarted -> ok;
// operating-system denial -> failed/helper_rejected; deadline
// expiry -> failed/execution_timeout; not-found, masked and
// stop/start failures -> failed/execution_failed; the generic
// legacy failure -> failed/helper_rejected (an installed grant
// or controller problem an administrator must fix, not retry).
func (o RestartOutcome) StatusReason() (string, string) {
	switch o.Kind {
	case KindRestarted:
		return helperipc.StatusOK, ""
	case KindDenied:
		return helperipc.StatusFailed, rejection.CodeHelperRejected
	case KindStateTimeout:
		return helperipc.StatusFailed, rejection.CodeExecutionTimeout
	case KindNotFound, KindMasked, KindStopFailed, KindStartFailed:
		return helperipc.StatusFailed, rejection.CodeExecutionFailed
	default:
		return helperipc.StatusFailed, rejection.CodeHelperRejected
	}
}

// ServiceController is the single dispatch seam of the helper.
type ServiceController interface {
	RestartService(ctx context.Context, serviceName string) RestartOutcome
}

// FailClosedController refuses every dispatch. It is the
// default when no controller is injected (tests, unsupported
// platforms): production Linux/Windows wiring installs the
// real backends instead.
type FailClosedController struct {
	// Stderr, when set, receives one line naming the refusal
	// reason the first time it is consulted (and the helper
	// refuses identically afterwards).
	Stderr io.Writer
	noted  bool
}

// RestartService always refuses: generic failed outcome.
func (c *FailClosedController) RestartService(_ context.Context, _ string) RestartOutcome {
	if c != nil && c.Stderr != nil && !c.noted {
		c.noted = true
		fmt.Fprintln(c.Stderr, "sealrun-helper: no platform controller installed; restart_service refused")
	}
	return OutcomeFailed
}
