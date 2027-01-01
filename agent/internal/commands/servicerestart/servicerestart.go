// Package servicerestart is the compiled-in registry entry for
// the sensitive service.restart command (issue #41).
//
// The entry exists so the jobs pipeline's implementation step
// (step 9) can distinguish "implemented" from "not implemented"
// for this command. Its Execute is deliberately inert: the
// agent process never restarts a service itself and contains no
// platform service-control code. Sensitive dispatch happens
// only through the step-21 sensitive executor
// (agent/internal/servicerestart), which builds a typed helper
// request and sends it over the privileged-helper IPC. The
// standalone runner additionally refuses every sensitive
// command at its policy stage, so this Execute is unreachable
// in production wiring; if it were ever reached it would fail
// closed rather than act.
package servicerestart

import (
	"context"
	"encoding/json"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// CommandID is the catalogue identifier of this command.
const CommandID = "service.restart"

// Command is the inert registry entry.
type Command struct{}

// New returns the registry entry.
func New() *Command { return &Command{} }

// ID returns the command identifier.
func (c *Command) ID() string { return CommandID }

// Execute always fails closed: sensitive execution is never
// performed by the agent process.
func (c *Command) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	return nil, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
}
