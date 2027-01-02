// Package systemrebootcancel is the compiled-in registry
// entry for the operate system.reboot_cancel command
// (issue #70), the single operate command with helper
// access: it withdraws an already-authorised scheduled
// reboot and admits no operation of its own.
//
// The entry exists so the jobs pipeline's implementation
// step can distinguish "implemented" from "not implemented".
// Its Execute is inert and fails closed (issue #70
// iteration 2): managed cancel execution no longer goes
// through the registry at all. The jobs poller hands a
// verified cancel job to the operations executor's
// OperateNext stage, which owns jobstate persistence so
// lookup refusals persist as rejected results. Standalone
// execution is refused operation_channel_unavailable by
// the runner gate before Execute is reached, so this
// Execute is unreachable in production wiring; if it were
// ever reached it would fail closed rather than act.
package systemrebootcancel

import (
	"context"
	"encoding/json"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// CommandID is the catalogue identifier of this command.
const CommandID = "system.reboot_cancel"

// Command is the inert registry entry.
type Command struct{}

// New returns the registry entry.
func New() *Command { return &Command{} }

// ID returns the command identifier.
func (c *Command) ID() string { return CommandID }

// Execute always fails closed: cancel execution happens
// only through the poller-level operate stage.
func (c *Command) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	return nil, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
}
