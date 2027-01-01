// Package systemreboot is the compiled-in registry entry
// for the sensitive system.reboot command (issue #70).
//
// The entry exists so the jobs pipeline's implementation step
// can distinguish "implemented" from "not implemented". Its
// Execute is inert and fails closed: the agent process never
// initiates a reboot itself. Managed dispatch goes only
// through the step-21 long-operation executor, which admits
// the scheduled operation and presents the typed intention
// to the privileged helper. The standalone runner refuses
// operation-family commands before execution, so this Execute
// is unreachable in production wiring.
package systemreboot

import (
	"context"
	"encoding/json"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// CommandID is the catalogue identifier of this command.
const CommandID = "system.reboot"

// Command is the inert registry entry.
type Command struct{}

// New returns the registry entry.
func New() *Command { return &Command{} }

// ID returns the command identifier.
func (c *Command) ID() string { return CommandID }

// Execute always fails closed.
func (c *Command) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	return nil, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
}
