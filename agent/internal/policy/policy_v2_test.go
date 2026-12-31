package policy

import (
	"slices"
	"testing"

	"github.com/k9fr4n/sealrun/agent/internal/rejection"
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
		"version 3":          "version: 3\nmode: read-only\nallowed_commands: []\n",
		"unknown top-level":  v2Head + "extra: 1\n",
		"multiple documents": v2Head + "---\n" + v2Head,
		"anchor":             v2Head + "logs: &a\n  allowed_sources: []\n",
	} {
		if _, err := Parse([]byte(src)); rejection.CodeOf(err) != rejection.CodePolicyInvalid {
			t.Errorf("%s: err = %v, want policy_invalid", name, err)
		}
	}
}

func FuzzPolicyParse(f *testing.F) {
	f.Add([]byte(v2Head))
	f.Add([]byte(v2Head + "data:\n  max_sensitivity: operational\nlogs:\n  allowed_sources: [system]\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if (err == nil) == (p == nil) {
			t.Fatalf("policy %v with error %v", p, err)
		}
		if p != nil && (p.MaxReadOnlyJobsPerHour() < 1 || p.MaxReadOnlyJobsPerHour() > 120) {
			t.Fatal("rate limit out of bounds")
		}
	})
}
