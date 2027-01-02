package policy

import (
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// TestSoftwareDeploymentPolicySectionRejected proves a policy
// file carrying a deployment section is refused exactly as
// policy v3 pins unknown fields: policy_invalid, with no
// policy returned (issue #73, design only).
func TestSoftwareDeploymentPolicySectionRejected(t *testing.T) {
	p, err := Parse([]byte("version: 3\nmode: operate\nallowed_commands: [system.info]\ndeployment:\n  allow_uninstall: true\n"))
	if p != nil {
		t.Errorf("policy = %v, want nil on rejection", p)
	}
	if rejection.CodeOf(err) != rejection.CodePolicyInvalid {
		t.Fatalf("err = %v, want policy_invalid", err)
	}
}
