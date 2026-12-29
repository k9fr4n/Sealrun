// Package commands defines the interface implemented by native commands
// compiled into the agent binary and the explicit registry that holds
// them. Registration is explicit wiring in cli; there is no init-time
// self-registration, reflection or plugin loading.
package commands

import (
	"context"
	"encoding/json"
	"fmt"
)

// Command is one native command implementation compiled into the binary.
// Execute receives the raw validated parameter object and returns data
// that marshals to a JSON object. Implementations must respect context
// cancellation, must not write to stdout or stderr, must not read
// configuration, and must have no side effects beyond their documented
// collection.
type Command interface {
	ID() string
	Execute(ctx context.Context, params json.RawMessage) (data any, err error)
}

// Registry holds the command implementations wired into the binary. It is
// built once at wiring time and read-only after that, so it needs no
// mutex.
type Registry struct {
	commands map[string]Command
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{commands: make(map[string]Command)}
}

// Register adds cmd to the registry. It returns an error on a duplicate
// ID, a nil command or an empty ID; it never panics.
func (r *Registry) Register(cmd Command) error {
	if r == nil {
		return fmt.Errorf("cannot register on a nil registry")
	}
	if cmd == nil {
		return fmt.Errorf("cannot register a nil command")
	}
	id := cmd.ID()
	if id == "" {
		return fmt.Errorf("cannot register a command with an empty ID")
	}
	if r.commands == nil {
		r.commands = make(map[string]Command)
	}
	if _, exists := r.commands[id]; exists {
		return fmt.Errorf("duplicate command ID %q", id)
	}
	r.commands[id] = cmd
	return nil
}

// Lookup returns the implementation registered under id, if any.
func (r *Registry) Lookup(id string) (Command, bool) {
	if r == nil {
		return nil, false
	}
	cmd, ok := r.commands[id]
	return cmd, ok
}
