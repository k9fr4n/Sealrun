package transport

import (
	"slices"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
)

// TestSoftwareDeploymentCapabilitiesAbsent proves no deployment
// capability is announced in the heartbeat (issue #73): the
// software inventory capability is present, and no capability
// names a software install/uninstall command or deployment.
func TestSoftwareDeploymentCapabilitiesAbsent(t *testing.T) {
	for _, tc := range []struct{ goos, goarch string }{
		{"linux", "amd64"},
		{"windows", "amd64"},
	} {
		got := commandCapabilities(capabilityBase, tc.goos, tc.goarch, catalogue.ProductionContracts())
		if !slices.Contains(got, "command.software.inventory.v1") {
			t.Errorf("%s/%s: capabilities %v lack command.software.inventory.v1", tc.goos, tc.goarch, got)
		}
		for _, capability := range got {
			if strings.Contains(capability, "software.install") ||
				strings.Contains(capability, "software.uninstall") ||
				strings.Contains(capability, "deployment") {
				t.Errorf("%s/%s: capability %q announces deployment; deployment is design-only (issue #73)", tc.goos, tc.goarch, capability)
			}
		}
	}
}
