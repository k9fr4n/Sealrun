//go:build windows

package helperclient

import (
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// TestPipeDesiredAccessPinned pins amendment D' on the
// client side: the pipe is opened with exactly mask
// 0x00100183 (matching the helper DACL ACE), never
// GENERIC_READ|GENERIC_WRITE, and without the
// FILE_CREATE_PIPE_INSTANCE bit.
func TestPipeDesiredAccessPinned(t *testing.T) {
	if pipeDesiredAccess != 0x00100183 {
		t.Fatalf("pipeDesiredAccess = %#08x, want 0x00100183", pipeDesiredAccess)
	}
	if pipeDesiredAccess != helperipc.WindowsPipeAgentAccessMask {
		t.Fatalf("pipeDesiredAccess %#08x drifts from helperipc mask %#08x",
			pipeDesiredAccess, helperipc.WindowsPipeAgentAccessMask)
	}
	if pipeDesiredAccess&0x0004 != 0 {
		t.Fatalf("pipeDesiredAccess %#08x carries FILE_CREATE_PIPE_INSTANCE", pipeDesiredAccess)
	}
}
