package policy

// Issue #41: sensitive_services parsing and exact matching.
// A malformed list makes the whole policy policy_invalid and
// Parse returns a nil policy — never a partial allowlist.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func sensitivePolicyYAML(entries string) string {
	return "version: 1\nmode: operate\nallowed_commands:\n  - service.restart\n" + entries
}

func TestSensitiveServicesValidAndExact(t *testing.T) {
	p := mustParse(t, sensitivePolicyYAML("sensitive_services:\n  - sshd\n  - Spooler\n  - name@instance\n"))
	got := p.SensitiveServices()
	if len(got) != 3 || got[0] != "sshd" || got[1] != "Spooler" || got[2] != "name@instance" {
		t.Fatalf("SensitiveServices = %v", got)
	}
	for _, tc := range []struct {
		name  string
		allow bool
	}{
		{"sshd", true},
		{"Spooler", true},
		{"name@instance", true},
		{"spooler", false},      // case variant never matches
		{"SSHD", false},         // case variant never matches
		{"ssh", false},          // prefix never matches
		{"sshd.service", false}, // suffix form is a different name
		{"name", false},         // template name does not allow instance
		{"name@", false},        // allowlisting is exact, both ways
		{" sshd", false},        // never trimmed
		{"sshd ", false},        // never trimmed
		{"", false},             // empty never matches
		{"name@instance2", false},
	} {
		if got := p.SensitiveServiceAllowed(tc.name); got != tc.allow {
			t.Errorf("SensitiveServiceAllowed(%q) = %v, want %v", tc.name, got, tc.allow)
		}
	}
	// Mutating the returned slice must not affect the policy.
	got[0] = "evil"
	if !p.SensitiveServiceAllowed("sshd") || p.SensitiveServiceAllowed("evil") {
		t.Error("SensitiveServices leaked internal state")
	}
}

func TestSensitiveServicesAbsentMeansEmpty(t *testing.T) {
	p := mustParse(t, sensitivePolicyYAML(""))
	if got := p.SensitiveServices(); len(got) != 0 {
		t.Errorf("absent sensitive_services = %v, want empty", got)
	}
	if p.SensitiveServiceAllowed("sshd") {
		t.Error("absent sensitive_services allowed a service")
	}
	p2 := mustParse(t, sensitivePolicyYAML("sensitive_services: []\n"))
	if p2.SensitiveServiceAllowed("sshd") {
		t.Error("empty sensitive_services allowed a service")
	}
	var nilPol *Policy
	if nilPol.SensitiveServiceAllowed("sshd") || nilPol.SensitiveServices() != nil {
		t.Error("nil policy must allow nothing")
	}
}

func TestSensitiveServicesMalformedIsPolicyInvalid(t *testing.T) {
	cases := []struct {
		name    string
		entries string
	}{
		{"wildcard star", "sensitive_services:\n  - \"*\"\n"},
		{"wildcard prefix", "sensitive_services:\n  - ssh*\n"},
		{"wildcard suffix", "sensitive_services:\n  - \"*.service\"\n"},
		{"regex-ish", "sensitive_services:\n  - \"sshd|ntpd\"\n"},
		{"empty string", "sensitive_services:\n  - \"\"\n"},
		{"duplicate", "sensitive_services:\n  - sshd\n  - sshd\n"},
		{"leading dash", "sensitive_services:\n  - -sshd\n"},
		{"slash", "sensitive_services:\n  - a/b\n"},
		{"unit suffix form", "sensitive_services:\n  - sshd.service\n"},
		{"space inside", "sensitive_services:\n  - \"Print Spooler\"\n"},
		{"non-string number", "sensitive_services:\n  - 42\n"},
		{"non-string bool", "sensitive_services:\n  - true\n"},
		{"not a list", "sensitive_services: sshd\n"},
		{"null entry", "sensitive_services:\n  - ~\n"},
		{"service suffix only entry", "sensitive_services:\n  - .service\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse([]byte(sensitivePolicyYAML(tc.entries)))
			if p != nil {
				t.Fatalf("Parse returned a policy (%+v), want nil on policy_invalid", p.SensitiveServices())
			}
			if got := rejection.CodeOf(err); got != rejection.CodePolicyInvalid {
				t.Fatalf("code = %q, want policy_invalid (err=%v)", got, err)
			}
		})
	}
	// 65 entries: one past the cap.
	var b strings.Builder
	b.WriteString("sensitive_services:\n")
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&b, "  - svc%d\n", i)
	}
	p, err := Parse([]byte(sensitivePolicyYAML(b.String())))
	if p != nil || rejection.CodeOf(err) != rejection.CodePolicyInvalid {
		t.Errorf("65 entries: policy=%v code=%q, want nil/policy_invalid", p, rejection.CodeOf(err))
	}
	// Exactly 64 well-formed entries parse.
	b.Reset()
	b.WriteString("sensitive_services:\n")
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&b, "  - svc%d\n", i)
	}
	p = mustParse(t, sensitivePolicyYAML(b.String()))
	if got := len(p.SensitiveServices()); got != 64 {
		t.Errorf("64 entries parsed as %d", got)
	}
}

func TestSensitiveServicesUnknownFieldStillRejected(t *testing.T) {
	p, err := Parse([]byte(sensitivePolicyYAML("sensitive_servicez:\n  - sshd\n")))
	if p != nil || rejection.CodeOf(err) != rejection.CodePolicyInvalid {
		t.Errorf("unknown field: policy=%v code=%q, want nil/policy_invalid", p, rejection.CodeOf(err))
	}
}
