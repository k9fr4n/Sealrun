package policy

import (
	"slices"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const v2Head = "version: 2\nmode: read-only\nallowed_commands: []\n"

func TestPolicyV2Defaults(t *testing.T) {
	for _, src := range []string{v2Head, "version: 1\nmode: read-only\nallowed_commands: []\n"} {
		p, err := Parse([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if p.MaxReadOnlyJobsPerHour() != 120 || p.DataOptIns() != (DataOptIns{}) ||
			!p.DataAllowed("operational") || p.DataAllowed("sensitive-data") ||
			!slices.Equal(p.LogSources(), []string{"system"}) || len(p.CheckTypes()) != 0 {
			t.Errorf("defaults for %q differ", src)
		}
	}
}

func TestPolicyV2Full(t *testing.T) {
	p, err := Parse([]byte(v2Head + `limits:
  max_read_only_jobs_per_hour: 1
data:
  max_sensitivity: sensitive-data
  allow_process_owner: true
  allow_process_command_line: true
  allow_session_identity: true
  allow_log_messages: true
  allow_mount_paths: true
  allow_install_paths: true
logs:
  allowed_sources: []
checks:
  allowed_types: [service_state]
`))
	if err != nil {
		t.Fatal(err)
	}
	all := DataOptIns{true, true, true, true, true, true}
	if p.MaxReadOnlyJobsPerHour() != 1 || p.DataOptIns() != all || !p.DataAllowed("sensitive-data") ||
		len(p.LogSources()) != 0 || !slices.Equal(p.CheckTypes(), []string{"service_state"}) {
		t.Error("full version 2 policy not applied")
	}
}

func TestPolicyV2Invalid(t *testing.T) {
	for name, src := range map[string]string{
		"v1 with data":       "version: 1\nmode: read-only\nallowed_commands: []\ndata: {}\n",
		"v1 with logs":       "version: 1\nmode: read-only\nallowed_commands: []\nlogs: {}\n",
		"v1 with checks":     "version: 1\nmode: read-only\nallowed_commands: []\nchecks: {}\n",
		"v1 with rate limit": "version: 1\nmode: read-only\nallowed_commands: []\nlimits:\n  max_read_only_jobs_per_hour: 5\n",
		"rate 0":             v2Head + "limits:\n  max_read_only_jobs_per_hour: 0\n",
		"rate 121":           v2Head + "limits:\n  max_read_only_jobs_per_hour: 121\n",
		"wildcard":           "version: 2\nmode: read-only\nallowed_commands: ['*']\n",
		"unknown level":      v2Head + "data:\n  max_sensitivity: all\n",
		"unknown opt-in":     v2Head + "data:\n  allow_all: true\n",
		"string opt-in":      v2Head + "data:\n  allow_log_messages: \"true\"\n",
		"unknown source":     v2Head + "logs:\n  allowed_sources: [kernel]\n",
		"duplicate source":   v2Head + "logs:\n  allowed_sources: [system, system]\n",
		"unknown check":      v2Head + "checks:\n  allowed_types: ['*']\n",
		"duplicate check":    v2Head + "checks:\n  allowed_types: [service_state, service_state]\n",
		"null data":          v2Head + "data:\n",
		"unknown top-level":  v2Head + "extra: 1\n",
		"multiple documents": v2Head + "---\n" + v2Head,
		"anchor":             v2Head + "logs: &a\n  allowed_sources: []\n",
	} {
		if _, err := Parse([]byte(src)); rejection.CodeOf(err) != rejection.CodePolicyInvalid {
			t.Errorf("%s: err = %v, want policy_invalid", name, err)
		}
	}
}

// The MAC gate of network.interfaces is sensitivity-only: the
// raised ceiling alone allows it, and no boolean opt-in is
// involved. The mount-path gate of storage.volumes keeps its
// opt-in semantics exactly (a raised ceiling does not replace it).
func TestGatedFieldsSensitivityOnlyAndOptIn(t *testing.T) {
	macGate := []catalogue.GatedField{{Parameter: "include_mac_address", Sensitivity: catalogue.SensitivitySensitiveData}}
	mountGate := []catalogue.GatedField{{Parameter: "include_mount_paths", OptIn: "allow_mount_paths"}}
	cases := []struct {
		name   string
		policy string
		gates  []catalogue.GatedField
		params string
		want   bool
	}{
		{"mac, default ceiling", v2Head, macGate, `{"include_mac_address":true}`, false},
		{"mac, sensitive ceiling", v2Head + "data:\n  max_sensitivity: sensitive-data\n", macGate, `{"include_mac_address":true}`, true},
		{"mac, sensitive ceiling, not requested", v2Head + "data:\n  max_sensitivity: sensitive-data\n", macGate, `{"include_mac_address":false}`, true},
		{"mac, default ceiling, not requested", v2Head, macGate, `{}`, true},
		{"mounts, no opt-in", v2Head, mountGate, `{"include_mount_paths":true}`, false},
		{"mounts, opt-in", v2Head + "data:\n  allow_mount_paths: true\n", mountGate, `{"include_mount_paths":true}`, true},
		{"mounts, sensitive ceiling is no substitute", v2Head + "data:\n  max_sensitivity: sensitive-data\n", mountGate, `{"include_mount_paths":true}`, false},
		{"mounts, not requested", v2Head, mountGate, `{"include_mount_paths":false}`, true},
	}
	for _, tc := range cases {
		p, err := Parse([]byte(tc.policy))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := p.GatedFieldsAllowed(tc.gates, []byte(tc.params)); got != tc.want {
			t.Errorf("%s: allowed = %v, want %v", tc.name, got, tc.want)
		}
	}
	// The production contracts keep the mount gate opt-in-only.
	if c, _ := catalogue.ProductionContracts().Lookup(catalogue.StorageVolumesCommandID); len(c.GatedFields) != 1 ||
		c.GatedFields[0].OptIn != "allow_mount_paths" || c.GatedFields[0].Sensitivity != "" {
		t.Errorf("mount gate changed: %+v", c.GatedFields)
	}
}

func FuzzPolicyParse(f *testing.F) {
	f.Add([]byte(v2Head))
	f.Add([]byte(v2Head + "data:\n  max_sensitivity: operational\nlogs:\n  allowed_sources: [system]\n"))
	f.Add([]byte("version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  max_concurrent: 2\n  maintenance_windows:\n    - days: [mon]\n      start: \"02:00\"\n      end: \"04:00\"\n"))
	f.Add([]byte(""))

	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if (err == nil) == (p == nil) {
			t.Fatalf("policy %v with error %v", p, err)
		}
		if p != nil && (p.MaxReadOnlyJobsPerHour() < 1 || p.MaxReadOnlyJobsPerHour() > 120) {
			t.Fatal("rate limit out of bounds")
		}
		if p != nil && (p.OperationsMaxConcurrent() < 1 || p.OperationsMaxConcurrent() > 4 ||
			len(p.MaintenanceWindows()) > 14 || p.UpdatesMaxPerOperation() < 1 || p.UpdatesMaxPerOperation() > 200 ||
			p.RebootMaxDelaySeconds() < 60 || p.RebootMaxDelaySeconds() > 604800) {
			t.Fatal("version 3 bounds violated")
		}
	})
}
