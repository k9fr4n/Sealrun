// The service-controller interface restart_service dispatches
// to (issue #40). One method, a typed service name, a context
// deadline, and a typed outcome: no arguments, no environment,
// no working directory, no user, no path, and no free-text
// operating-system error ever crosses back to the agent.
//
// The production controller in this issue is fail-closed: it
// refuses every dispatch (outcome failed, which the helper
// reports as status failed with helper_rejected) and logs that
// no platform controller is installed. Real controllers
// (systemd over D-Bus, Windows Service Control Manager) arrive
// with the packaging siblings. Tests inject fake controllers.
package helper

import (
	"context"
	"fmt"
	"io"
)

// RestartOutcome is the typed controller outcome.
type RestartOutcome int

const (
	// OutcomeRestarted: the service was restarted.
	OutcomeRestarted RestartOutcome = iota
	// OutcomeNotFound: no such service exists.
	OutcomeNotFound
	// OutcomeFailed: the restart did not happen or its result
	// is unknown. The helper never reports success it did not
	// observe.
	OutcomeFailed
)

// ServiceController is the single dispatch seam of the helper.
type ServiceController interface {
	RestartService(ctx context.Context, serviceName string) RestartOutcome
}

// FailClosedController is the production default in this
// issue: it installs no platform controller and refuses every
// dispatch honestly.
type FailClosedController struct {
	// Stderr, when set, receives one line naming the refusal
	// reason the first time it is consulted (and the helper
	// refuses identically afterwards).
	Stderr io.Writer
	noted  bool
}

// RestartService always refuses: outcome failed.
func (c *FailClosedController) RestartService(_ context.Context, _ string) RestartOutcome {
	if c != nil && c.Stderr != nil && !c.noted {
		c.noted = true
		fmt.Fprintln(c.Stderr, "sealrun-helper: no platform controller installed; restart_service refused")
	}
	return OutcomeFailed
}
