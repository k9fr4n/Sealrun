//go:build windows

package helper

import (
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// TestPipeSDDLAgentMaskPinned pins amendment D' on the
// server side: the pipe security descriptor grants the
// agent SID exactly mask 0x00100183 — never GA — and no
// other principal beyond SYSTEM and Administrators.
func TestPipeSDDLAgentMaskPinned(t *testing.T) {
	if helperipc.WindowsPipeAgentAccessMask != 0x00100183 {
		t.Fatalf("helper-side agent mask = %#08x, want 0x00100183", helperipc.WindowsPipeAgentAccessMask)
	}
	const agentSID = "S-1-5-80-787705517-2111034572-353041054-934407914-43127423"
	sddl := helperipc.WindowsPipeSDDL(agentSID)
	for _, want := range []string{
		"O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100183;;;" + agentSID + ")",
	} {
		if sddl != want {
			t.Fatalf("pipe SDDL = %q, want %q", sddl, want)
		}
	}
	if strings.Count(sddl, "(A;;") != 3 {
		t.Fatalf("pipe SDDL %q must carry exactly three ACEs", sddl)
	}
}
