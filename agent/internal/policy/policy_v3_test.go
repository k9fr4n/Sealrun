package policy

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// TestPolicyV3Vectors executes spec/contracts/operations-vectors.json:
// the policy v3 grammar rows (accept/reject as policy_invalid)
// and the maintenance-window evaluation rows (start inclusive,
// end exclusive, weekday union, 120-minute completion grace
// boundary measured from a start inside the window).
func TestPolicyV3Vectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/operations-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Policy []struct {
			Name   string `json:"name"`
			Accept bool   `json:"accept"`
			YAML   string `json:"yaml"`
		} `json:"policy"`
		Windows []struct {
			Name         string   `json:"name"`
			Days         []string `json:"days"`
			Start        string   `json:"start"`
			End          string   `json:"end"`
			GraceMinutes int      `json:"grace_minutes"`
			Instants     []struct {
				T      string `json:"t"`
				Inside bool   `json:"inside"`
			} `json:"instants"`
			Grace []struct {
				WindowEnd               string `json:"window_end"`
				CompletedAt             string `json:"completed_at"`
				AllowedAfterStartInside bool   `json:"allowed_after_start_inside"`
			} `json:"grace"`
		} `json:"windows"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("vectors: %v", err)
	}
	if len(file.Policy) == 0 || len(file.Windows) == 0 {
		t.Fatal("operations vectors missing policy/window rows")
	}
	for _, v := range file.Policy {
		p, err := Parse([]byte(v.YAML))
		if v.Accept && err != nil {
			t.Errorf("%s: err = %v, want accept", v.Name, err)
			continue
		}
		if !v.Accept && rejection.CodeOf(err) != rejection.CodePolicyInvalid {
			t.Errorf("%s: err = %v, want policy_invalid", v.Name, err)
			continue
		}
		if v.Accept && p == nil {
			t.Errorf("%s: nil policy on accept", v.Name)
		}
	}
	for _, w := range file.Windows {
		window := MaintenanceWindow{Days: w.Days, Start: w.Start, End: w.End}
		for _, instant := range w.Instants {
			at, err := time.Parse(time.RFC3339, instant.T)
			if err != nil {
				t.Fatalf("%s: instant %q: %v", w.Name, instant.T, err)
			}
			if got := window.Contains(at); got != instant.Inside {
				t.Errorf("%s: Contains(%s) = %v, want %v", w.Name, instant.T, got, instant.Inside)
			}
		}
		// Grace-boundary rows execute in the operations package
		// against operations.CompletionAllowed (iteration 2, minor 10).
	}
}

func TestPolicyV3DefaultsRefuse(t *testing.T) {
	// Version 1 and 2 files get the same refuse-by-default v3
	// getters; a version 3 file omitting every new field too.
	for name, src := range map[string]string{
		"v1": "version: 1\nmode: operate\nallowed_commands: [system.reboot]\n",
		"v2": "version: 2\nmode: operate\nallowed_commands: [system.reboot]\n",
		"v3": "version: 3\nmode: operate\nallowed_commands: [system.reboot]\n",
	} {
		p, err := Parse([]byte(src))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.OperationsMaxConcurrent() != 1 {
			t.Errorf("%s: max_concurrent = %d, want 1", name, p.OperationsMaxConcurrent())
		}
		if len(p.MaintenanceWindows()) != 0 || p.MaintenanceWindowContains(time.Now()) {
			t.Errorf("%s: windows must be empty (reboot/updates refuse)", name)
		}
		if len(p.SensitiveProcesses()) != 0 || p.SensitiveProcessAllowed("sshd") {
			t.Errorf("%s: sensitive_processes must be empty", name)
		}
		if len(p.UpdatesAllowedCategories()) != 0 || p.UpdatesAllowReboot() || p.UpdatesMaxPerOperation() != 50 {
			t.Errorf("%s: updates defaults wrong (%v %v %d)", name, p.UpdatesAllowedCategories(), p.UpdatesAllowReboot(), p.UpdatesMaxPerOperation())
		}
		if p.RebootMaxDelaySeconds() != 604800 || p.ProcessAllowForce() {
			t.Errorf("%s: reboot/process defaults wrong", name)
		}
	}
}

func TestPolicyV3GettersAndWindows(t *testing.T) {
	p, err := Parse([]byte("version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  max_concurrent: 3\n  maintenance_windows:\n    - days: [mon]\n      start: \"02:00\"\n      end: \"04:00\"\nsensitive_processes: [sshd]\nupdates:\n  allowed_categories: [security, critical]\n  allow_reboot: true\n  max_updates_per_operation: 7\nreboot:\n  max_delay_seconds: 120\nprocess:\n  allow_force: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Version() != 3 || p.OperationsMaxConcurrent() != 3 {
		t.Fatalf("version/concurrent = %d/%d", p.Version(), p.OperationsMaxConcurrent())
	}
	// 2026-12-28 is a Monday.
	if !p.MaintenanceWindowContains(time.Date(2026, 12, 28, 2, 0, 0, 0, time.UTC)) {
		t.Fatal("window start must be inside")
	}
	if p.MaintenanceWindowContains(time.Date(2026, 12, 28, 4, 0, 0, 0, time.UTC)) {
		t.Fatal("window end must be outside")
	}
	if !p.SensitiveProcessAllowed("sshd") || p.SensitiveProcessAllowed("SSHD") {
		t.Fatal("sensitive_processes matching must be exact")
	}
	if len(p.UpdatesAllowedCategories()) != 2 || !p.UpdatesAllowReboot() || p.UpdatesMaxPerOperation() != 7 {
		t.Fatal("updates getters wrong")
	}
	if p.RebootMaxDelaySeconds() != 120 || !p.ProcessAllowForce() {
		t.Fatal("reboot/process getters wrong")
	}
	// Returned slices are copies.
	windows := p.MaintenanceWindows()
	windows[0].Days[0] = "tue"
	if p.MaintenanceWindows()[0].Days[0] != "mon" {
		t.Fatal("MaintenanceWindows must return a copy")
	}
}
