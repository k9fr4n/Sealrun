//go:build linux

package processterminate

// Issue #71 agent identity-checker tests: fake-root Linux
// stat parsing (truncated comm, kernel-thread flag, session,
// parent chains incl. cycles, tick-unknown degradation),
// Windows buffer parsers, and the critical classification
// table. No real process is ever acted on.

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

func statBody(pid int64, comm, state string, ppid, session, flags, startTicks uint64) string {
	// Fields after comm: state(3) ppid(4) pgrp(5) session(6)
	// tty(7) tpgid(8) flags(9) ... starttime(22).
	fields := make([]string, 52)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = state
	fields[1] = strconv.FormatUint(ppid, 10)
	fields[3] = strconv.FormatUint(session, 10)
	fields[6] = strconv.FormatUint(flags, 10)
	fields[19] = strconv.FormatUint(startTicks, 10)
	body := strconv.FormatInt(pid, 10) + " (" + comm + ") "
	for i, f := range fields {
		if i > 0 {
			body += " "
		}
		body += f
	}
	return body + "\n"
}

func writeFakeProc(t *testing.T, root string, pid int64, body string) {
	t.Helper()
	dir := filepath.Join(root, strconv.FormatInt(pid, 10))
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxStatParsingFakeRoot(t *testing.T) {
	root := t.TempDir()
	// boot at 2026-01-01T00:00:00Z = 1767225600; tick rate 100
	// injected by the seam: start tick 360000 -> +3600s.
	writeFakeProc(t, root, 4242, statBody(4242, "sshd", "S", 100, 4242, 0, 360000))
	writeFakeProc(t, root, 100, statBody(100, "agent", "S", 1, 100, 0, 100))
	writeFakeProc(t, root, 1, statBody(1, "init", "S", 0, 1, 0, 0))
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte("cpu 0 0\nbtime 1767225600\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := &linuxSource{root: root, ticks: func() (int64, bool) { return 100, true }}
	id := src.ReadIdentity(4242)
	if !id.Present || id.Name != "sshd" || id.ParentPID != 100 || id.SessionID != 4242 || !id.SessionKnown {
		t.Fatalf("identity = %+v", id)
	}
	if !id.StartedKnown || id.StartedAt.Format(time.RFC3339) != "2026-01-01T01:00:00Z" {
		t.Fatalf("started = %v known=%v, want 2026-01-01T01:00:00Z", id.StartedAt, id.StartedKnown)
	}
	// Unknown tick rate: start stays unknown (the production
	// degradation); everything else still parses.
	srcUnknown := &linuxSource{root: root, ticks: unknownTickRate}
	idUnknown := srcUnknown.ReadIdentity(4242)
	if idUnknown.StartedKnown {
		t.Fatal("unknown tick rate must leave started_at unknown")
	}
	if idUnknown.Name != "sshd" {
		t.Fatalf("identity with unknown ticks = %+v", idUnknown)
	}
	// Absent PID.
	if absent := src.ReadIdentity(9999); absent.Present || absent.Err {
		t.Fatalf("absent = %+v", absent)
	}
}

func TestLinuxCheckerClassification(t *testing.T) {
	root := t.TempDir()
	// Agent chain: 100 (agent) -> 50 -> 1. Target 4242 child
	// of 50 would overlap; target 4243 is unrelated.
	writeFakeProc(t, root, 100, statBody(100, "sealrun", "S", 50, 100, 0, 100))
	writeFakeProc(t, root, 50, statBody(50, "supervisor", "S", 1, 50, 0, 100))
	writeFakeProc(t, root, 1, statBody(1, "init", "S", 0, 1, 0, 0))
	writeFakeProc(t, root, 4242, statBody(4242, "sshd", "S", 900, 4242, 0, 360000))
	writeFakeProc(t, root, 4243, statBody(4243, "sshd", "S", 50, 4243, 0, 360000))
	writeFakeProc(t, root, 4244, statBody(4244, "systemd-journal", "S", 1, 4244, 0, 360000))
	writeFakeProc(t, root, 4245, statBody(4245, "kworker/1:0", "S", 2, 4245, 0, 360000))
	writeFakeProc(t, root, 4246, statBody(4246, "sshd", "S", 2, 4246, pfKThread, 360000))
	writeFakeProc(t, root, 4247, statBody(4247, "sshd", "Z", 2, 4247, 0, 360000))
	writeFakeProc(t, root, 4248, statBody(4248, "sshd", "S", 0, 4248, 0, 360000))
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte("btime 1767225600\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := &linuxSource{root: root, ticks: func() (int64, bool) { return 100, true }}
	checker := &Checker{Source: src, SelfPID: 100, GOOS: "linux"}
	mk := func(pid int64, name, started string) helperipc.TerminateParams {
		return helperipc.TerminateParams{PID: pid, ProcessName: name, StartedAt: started}
	}
	started := "2026-01-01T01:00:00Z"
	cases := []struct {
		name   string
		params helperipc.TerminateParams
		want   Classification
	}{
		{"matching tuple", mk(4242, "sshd", started), ClassificationOK},
		{"wrong name", mk(4242, "bash", started), ClassificationMismatch},
		{"case variant", mk(4242, "SSHD", started), ClassificationMismatch},
		{"wrong start second", mk(4242, "sshd", "2026-01-01T01:00:01Z"), ClassificationMismatch},
		{"absent pid", mk(9999, "sshd", started), ClassificationMismatch},
		{"zombie", mk(4247, "sshd", started), ClassificationMismatch},
		{"ancestor overlap", mk(50, "supervisor", "2026-01-01T00:00:01Z"), ClassificationCritical},
		{"agent itself", mk(100, "sealrun", "2026-01-01T00:00:01Z"), ClassificationCritical},
		{"critical journal name", mk(4244, "systemd-journal", started), ClassificationCritical},
		{"critical kworker", mk(4245, "kworker/1:0", started), ClassificationCritical},
		{"kernel thread flag", mk(4246, "sshd", started), ClassificationCritical},
		{"ppid zero kernel thread", mk(4248, "sshd", started), ClassificationCritical},
		{"pid 1", mk(1, "init", "2026-01-01T00:00:00Z"), ClassificationCritical},
		{"overlong linux name never truncated", mk(4242, "sshd-longer-than-comm", started), ClassificationMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := checker.Check(tc.params); got != tc.want {
				t.Fatalf("Check = %v, want %v", got, tc.want)
			}
		})
	}
	// Session constraint: supplied must match the stat
	// session field (4242 for the matching tuple).
	withSession := mk(4242, "sshd", started)
	withSession.HasSession = true
	withSession.SessionID = 4242
	if got := checker.Check(withSession); got != ClassificationOK {
		t.Fatalf("session match = %v, want ok", got)
	}
	withSession.SessionID = 7
	if got := checker.Check(withSession); got != ClassificationMismatch {
		t.Fatalf("session mismatch = %v, want mismatch", got)
	}
	// Tick-unknown production degradation: mismatch.
	degraded := &Checker{Source: &linuxSource{root: root, ticks: unknownTickRate}, SelfPID: 100, GOOS: "linux"}
	if got := degraded.Check(mk(4242, "sshd", started)); got != ClassificationMismatch {
		t.Fatalf("tick-unknown Linux = %v, want mismatch", got)
	}
	// Nil source fails closed.
	if got := (&Checker{SelfPID: 100, GOOS: "linux"}).Check(mk(4242, "sshd", started)); got != ClassificationMismatch {
		t.Fatalf("nil source = %v, want mismatch", got)
	}
}

func TestLinuxParentCycleFailsClosed(t *testing.T) {
	root := t.TempDir()
	writeFakeProc(t, root, 100, statBody(100, "sealrun", "S", 101, 100, 0, 100))
	writeFakeProc(t, root, 101, statBody(101, "loop", "S", 100, 101, 0, 100))
	writeFakeProc(t, root, 4242, statBody(4242, "sshd", "S", 900, 4242, 0, 360000))
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte("btime 1767225600\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := &linuxSource{root: root, ticks: func() (int64, bool) { return 100, true }}
	checker := &Checker{Source: src, SelfPID: 100, GOOS: "linux"}
	got := checker.Check(helperipc.TerminateParams{PID: 4242, ProcessName: "sshd", StartedAt: "2026-01-01T01:00:00Z"})
	if got != ClassificationCritical {
		t.Fatalf("cycle ancestry = %v, want critical (fail closed)", got)
	}
}
