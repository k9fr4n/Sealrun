package systemrebootcancel

// Issue #70 iteration 2: the registry entry is inert. The
// managed cancel path (poller OperateNext stage in
// operations.Executor.ReceiveOperateCancel, exercised
// end-to-end in agent/internal/jobs) never reaches Execute;
// standalone run refuses the command at the runner gate.
// Execute therefore always fails closed.

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func TestSystemRebootCancelExecute(t *testing.T) {
	c := New()
	if c.ID() != CommandID {
		t.Fatalf("ID = %q, want %q", c.ID(), CommandID)
	}
	for _, tc := range []struct {
		name   string
		params string
	}{
		{"valid form", `{"operation_id":"33333333-3333-4333-8333-333333333333"}`},
		{"bad form", `{"operation_id":"nope"}`},
		{"empty", `{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.Execute(context.Background(), json.RawMessage(tc.params)); rejection.CodeOf(err) != rejection.CodeExecutionFailed {
				t.Fatalf("err = %v, want fail-closed execution_failed", err)
			}
		})
	}
}
