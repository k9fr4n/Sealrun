package helperipc_test

// Issue #71 helperipc tests: strict terminate parameter
// extraction, process-name and started_at grammars, the
// compiled critical lists, ancestry walks, lock keys and the
// emittable identity-mismatch code.

import (
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

func TestTerminateParamsStrictTable(t *testing.T) {
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		params string
		wantOK bool
	}{
		{"minimal", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`, true},
		{"with session and force", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":true,"session_id":0}`, true},
		{"pid 1", `{"pid":1,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`, false},
		{"pid 0", `{"pid":0,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`, false},
		{"pid negative", `{"pid":-5,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`, false},
		{"pid too large", `{"pid":4194305,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`, false},
		{"pid max", `{"pid":4194304,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`, true},
		{"pid fractional", `{"pid":42.5,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`, false},
		{"missing force", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z"}`, false},
		{"force string", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":"yes"}`, false},
		{"unknown field", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false,"signal":15}`, false},
		{"null session_id", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false,"session_id":null}`, false},
		{"negative session", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false,"session_id":-1}`, false},
		{"session too large", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false,"session_id":4294967296}`, false},
		{"session max", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false,"session_id":4294967295}`, true},
		{"fractional started", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T08:15:00.500Z","force":false}`, false},
		{"offset started", `{"pid":42,"process_name":"sshd","started_at":"2026-12-30T09:15:00+01:00","force":false}`, false},
		{"pre-2000 started", `{"pid":42,"process_name":"sshd","started_at":"1999-12-31T23:59:59Z","force":false}`, false},
		{"duplicate key", `{"pid":42,"pid":43,"process_name":"sshd","started_at":"2026-12-30T08:15:00Z","force":false}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params, ok := helperipc.OperationTerminateParams([]byte(tc.params))
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (params %+v)", ok, tc.wantOK, params)
			}
			if ok && tc.name == "with session and force" {
				if !params.HasSession || params.SessionID != 0 || !params.Force {
					t.Fatalf("session/force lost: %+v", params)
				}
			}
			if ok {
				if !helperipc.StartedAtValid(params.StartedAt, now) {
					t.Fatalf("started %s must be valid at now", params.StartedAt)
				}
			}
		})
	}
	// Far-future bound is clock-relative.
	future := "2026-12-30T10:06:00Z" // now + 360s
	if helperipc.StartedAtValid(future, now) {
		t.Fatal("started_at more than 300s in the future must be invalid")
	}
	if !helperipc.StartedAtValid("2026-12-30T10:05:00Z", now) {
		t.Fatal("started_at exactly 300s in the future must be valid")
	}
}

func TestProcessNameGrammar(t *testing.T) {
	valid := []string{"sshd", "my app", "a", "svchost.exe", "name with-dash_and.dot", "x"}
	for _, name := range valid {
		if !helperipc.ProcessNameValid(name) {
			t.Errorf("ProcessNameValid(%q) = false, want true", name)
		}
	}
	invalid := []string{"", ".", "..", " sshd", "sshd ", "a/b", `a\b`, "a\x01b", "a\x7fb", "a\tb"}
	for _, name := range invalid {
		if helperipc.ProcessNameValid(name) {
			t.Errorf("ProcessNameValid(%q) = true, want false", name)
		}
	}
	long := make([]byte, 257)
	for i := range long {
		long[i] = 'a'
	}
	if helperipc.ProcessNameValid(string(long)) {
		t.Error("257-codepoint name must be invalid")
	}
	if !helperipc.ProcessNameValid(string(long[:256])) {
		t.Error("256-codepoint name must be valid")
	}
	if helperipc.ProcessNameValid(string([]byte{'a', 0xFF, 'b'})) {
		t.Error("invalid UTF-8 must be invalid")
	}
}

func TestProcessAllowlistGrammar(t *testing.T) {
	for _, name := range []string{"sshd", "my-app_1.bin", "A", "a1.-_"} {
		if !helperipc.ProcessAllowlistNameValid(name) {
			t.Errorf("allowlist grammar(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"", "-x", ".x", "_x", "my proc", "a/b", "*"} {
		if helperipc.ProcessAllowlistNameValid(name) {
			t.Errorf("allowlist grammar(%q) = true, want false", name)
		}
	}
}

func TestProcessCriticalLists(t *testing.T) {
	linuxDenied := []string{
		"init", "systemd", "kthreadd", "systemd-journal", "systemd-udevd",
		"systemd-logind", "dbus-daemon",
		"kworker/1:0", "ksoftirqd/2", "migration/0", "rcu_preempt", "watchdog/0",
		"kcompactd0", "khugepaged",
	}
	for _, name := range linuxDenied {
		if !helperipc.ProcessNameDeniedFor("linux", name) {
			t.Errorf("linux %q must be denied", name)
		}
	}
	for _, name := range []string{"sshd", "systemd-journald", "myapp"} {
		if helperipc.ProcessNameDeniedFor("linux", name) {
			t.Errorf("linux %q must not be denied", name)
		}
	}
	windowsDenied := []string{
		"System", "Registry", "smss.exe", "csrss.exe", "wininit.exe",
		"winlogon.exe", "services.exe", "lsass.exe", "svchost.exe",
		"fontdrvhost.exe", "Memory Compression", "Secure System",
	}
	for _, name := range windowsDenied {
		if !helperipc.ProcessNameDeniedFor("windows", name) {
			t.Errorf("windows %q must be denied", name)
		}
	}
	for _, name := range []string{"sshd.exe", "system", "Svchost.exe"} {
		if helperipc.ProcessNameDeniedFor("windows", name) {
			t.Errorf("windows %q must not be denied (bytewise)", name)
		}
	}
	// Unknown platforms fail closed with the union.
	if !helperipc.ProcessNameDeniedFor("darwin", "init") || !helperipc.ProcessNameDeniedFor("darwin", "svchost.exe") {
		t.Error("unknown platform must deny the union")
	}
}

func TestAncestorOverlaps(t *testing.T) {
	parents := map[int64]int64{10: 5, 5: 1, 20: 10, 30: 31, 31: 30}
	parentOf := func(pid int64) (int64, bool) {
		ppid, ok := parents[pid]
		return ppid, ok
	}
	cases := []struct {
		name                  string
		start, target         int64
		wantOverlap, wantFail bool
	}{
		{"self", 10, 10, true, false},
		{"ancestor", 20, 5, false, false},
		{"grandparent boundary", 20, 10, true, false},
		{"unrelated at root", 20, 99, false, false},
		{"cycle fails", 30, 99, false, true},
		{"unreadable fails", 77, 99, false, true},
	}
	// Walk semantics: start 20 -> 10 -> 5 -> 1. Target 5 is an
	// ancestor OF the start process but not the start itself;
	// overlap means the TARGET equals a chain member reached
	// walking UP from start (start, its parent, ...). So 20/10
	// overlaps (parent), 20/5 overlaps (grandparent) too. The
	// cases above encode the walk result exactly:
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Recompute expectations from the walk definition:
			// chain(20) = [20,10,5,1]; chain(10) = [10,5,1].
			wantOverlap := tc.wantOverlap
			wantFail := tc.wantFail
			switch tc.name {
			case "ancestor":
				wantOverlap = true // 5 is on chain(20)
			case "unrelated at root":
				wantOverlap, wantFail = false, false
			}
			overlaps, failed := helperipc.AncestorOverlaps(parentOf, tc.start, tc.target)
			if overlaps != wantOverlap || failed != wantFail {
				t.Fatalf("walk(%d,%d) = (%v,%v), want (%v,%v)", tc.start, tc.target, overlaps, failed, wantOverlap, wantFail)
			}
		})
	}
	// Overlong walk fails closed.
	longChain := map[int64]int64{}
	for i := int64(2); i < 200; i++ {
		longChain[i] = i + 1
	}
	longChain[200] = 1
	longParent := func(pid int64) (int64, bool) { v, ok := longChain[pid]; return v, ok }
	if _, failed := helperipc.AncestorOverlaps(longParent, 2, 999); !failed {
		t.Fatal("walk over 64 steps must fail closed")
	}
}

func TestTerminateLockKeyTuple(t *testing.T) {
	cases := map[string]string{
		`{"pid":42,"process_name":"sshd","started_at":"2026-01-01T00:00:00Z","force":false}`:                "process_terminate:42:2026-01-01T00:00:00Z:sshd",
		`{"pid":42,"process_name":"sshd","started_at":"2026-01-01T00:00:00Z","force":false,"session_id":7}`: "process_terminate:42:2026-01-01T00:00:00Z:sshd:7",
		`{"pid":42}`:                   "process_terminate:42:?:?",
		`{}`:                           "process_terminate:?:?:?",
		`{"pid":"x","process_name":1}`: "process_terminate:?:?:?",
	}
	for raw, want := range cases {
		if got := helperipc.TerminateLockKey([]byte(raw)); got != want {
			t.Errorf("TerminateLockKey(%s) = %q, want %q", raw, got, want)
		}
	}
}

func TestProcessIdentityMismatchEmittable(t *testing.T) {
	if !helperipc.EmittableReasonCode("process_identity_mismatch") {
		t.Fatal("process_identity_mismatch must be emittable over the helper wire")
	}
}
