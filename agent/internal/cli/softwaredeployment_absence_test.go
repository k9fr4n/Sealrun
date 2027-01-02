package cli

import (
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/commands"
)

// TestSoftwareDeploymentCommandsAbsent proves the design-only
// deployment commands are not compiled into the agent (issue
// #73): the production registry built by registerCommands has
// no software.install or software.uninstall entry. A future
// catalogue declaring either identifier is therefore refused
// at pipeline step 9 (implemented in the registry) with
// command_not_implemented, as pinned in
// agent/internal/jobs/verify.go; that pre-existing chain is
// the refused-as-unimplemented behaviour, and needs no new
// harness here.
func TestSoftwareDeploymentCommandsAbsent(t *testing.T) {
	reg := commands.NewRegistry()
	if err := registerCommands(t.TempDir(), reg); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"software.install", "software.uninstall"} {
		if _, ok := reg.Lookup(id); ok {
			t.Errorf("registry contains %q; deployment is design-only (issue #73)", id)
		}
	}
}
