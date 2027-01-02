package processterminate

// Pure parser tests (untagged, like processlist procfs_test.go):
// they keep the stat parser used on every platform.

import (
	"strconv"
	"testing"
	"time"
)

func statBodyText(pid int64, comm, state string, ppid, session, flags, startTicks uint64) string {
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

func TestProcStatParserPure(t *testing.T) {
	body := []byte(statBodyText(4242, "sshd (nested)", "S", 900, 4242, 0, 360000))
	id := parseProcStatIdentity(body, 4242, 1767225600, true, 100, true)
	if !id.Present || id.Name != "sshd (nested)" || id.ParentPID != 900 || id.SessionID != 4242 {
		t.Fatalf("identity = %+v", id)
	}
	if !id.StartedKnown || id.StartedAt.Format(time.RFC3339) != "2026-01-01T01:00:00Z" {
		t.Fatalf("started = %v known=%v", id.StartedAt, id.StartedKnown)
	}
	// Kernel-thread flag and ppid==0 both promote.
	kt := parseProcStatIdentity([]byte(statBodyText(7, "kthreadd", "S", 0, 0, pfKThread, 0)), 7, 0, false, 0, false)
	if !kt.KernelThread {
		t.Fatalf("kernel thread not promoted: %+v", kt)
	}
	// Malformed bodies are Err, never guesses.
	for _, bad := range []string{"", "garbage", "1 (x)", "1 (x) S"} {
		if got := parseProcStatIdentity([]byte(bad), 1, 0, false, 0, false); !got.Err {
			t.Fatalf("bad body %q = %+v, want Err", bad, got)
		}
	}
	// Wrong pid in body is Err.
	if got := parseProcStatIdentity(body, 9999, 0, false, 0, false); !got.Err {
		t.Fatalf("pid mismatch = %+v, want Err", got)
	}
	if _, ok := parseBtimeBody([]byte("cpu 0\nbtime 1767225600\n")); !ok {
		t.Fatal("btime parse failed")
	}
	if _, ok := parseBtimeBody([]byte("cpu 0\n")); ok {
		t.Fatal("missing btime must not parse")
	}
	// Unknown tick rate: no start time, no assumed rate.
	unknown := parseProcStatIdentity(body, 4242, 1767225600, true, 0, false)
	if unknown.StartedKnown {
		t.Fatal("unknown tick rate must leave started unknown")
	}
}
