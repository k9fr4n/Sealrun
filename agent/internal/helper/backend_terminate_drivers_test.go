//go:build linux

package helper

// Issue #71 Linux terminate driver tests: stat-only identity
// re-reads (truncated comm, PF_KTHREAD, session field), tick
// degradation, and the positive-PID signal seam recording.
// No real process is signalled: the seam is always a fake.

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

type fakeLinuxSource struct {
	stats    map[int64]string
	procStat string
	ticks    int64
	ticksOK  bool
	reads    []string
}

func (f *fakeLinuxSource) readStat(pid int64) ([]byte, error) {
	f.reads = append(f.reads, "stat:"+strconv.FormatInt(pid, 10))
	body, ok := f.stats[pid]
	if !ok {
		return nil, os.ErrNotExist
	}
	return []byte(body), nil
}

func (f *fakeLinuxSource) readProcStat() ([]byte, error) {
	f.reads = append(f.reads, "proc-stat")
	return []byte(f.procStat), nil
}

func (f *fakeLinuxSource) clockTicksPerSecond() (int64, bool) {
	return f.ticks, f.ticksOK
}

func linuxStatBody(pid int64, comm, state string, ppid, session, flags, startTicks uint64) string {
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

func TestLinuxTerminateDriverIdentityUnkTick(t *testing.T) {
	src := &fakeLinuxSource{
		stats: map[int64]string{
			4242: linuxStatBody(4242, "systemd-journal", "S", 900, 4242, 0, 360000),
			4243: linuxStatBody(4243, "sshd (nested)", "S", 900, 4243, 0, 360000),
			4244: linuxStatBody(4244, "kthreadd", "S", 0, 0, 0x200000, 0),
		},
		ticksOK: false,
	}
	driver := &linuxTerminateDriver{source: src, signal: func(int64, syscall.Signal) error { return nil }}
	id := driver.ReadIdentity(4242, true)
	if !id.Present || id.Name != "systemd-journal" || id.ParentPID != 900 || id.SessionID != 4242 {
		t.Fatalf("identity = %+v", id)
	}
	if id.StartedKnown {
		t.Fatal("unknown tick rate must leave started unknown (no assumed 100 Hz)")
	}
	nested := driver.ReadIdentity(4243, false)
	if nested.Name != "sshd (nested)" {
		t.Fatalf("last-paren comm = %q, want %q", nested.Name, "sshd (nested)")
	}
	kernel := driver.ReadIdentity(4244, false)
	if !kernel.KernelThread {
		t.Fatalf("PF_KTHREAD identity = %+v, want KernelThread", kernel)
	}
	if absent := driver.ReadIdentity(9999, false); absent.Present || absent.Err {
		t.Fatalf("absent = %+v", absent)
	}
	// Read set proof: stat files only, never cmdline et al.
	for _, read := range src.reads {
		if read != "stat:4242" && read != "stat:4243" && read != "stat:4244" && read != "stat:9999" {
			t.Fatalf("unexpected read %q in %v (pinned read set is stat only)", read, src.reads)
		}
	}
}

func TestLinuxTerminateDriverTickConversion(t *testing.T) {
	src := &fakeLinuxSource{
		stats:    map[int64]string{4242: linuxStatBody(4242, "sshd", "S", 900, 4242, 0, 360000)},
		procStat: "cpu 0 0\nbtime 1767225600\n",
		ticks:    100,
		ticksOK:  true,
	}
	driver := &linuxTerminateDriver{source: src, signal: func(int64, syscall.Signal) error { return nil }}
	id := driver.ReadIdentity(4242, false)
	if !id.StartedKnown || id.StartedAt.Format("2006-01-02T15:04:05Z") != "2026-01-01T01:00:00Z" {
		t.Fatalf("started = %v known=%v", id.StartedAt, id.StartedKnown)
	}
}

func TestLinuxTerminateSignalSeamPositivePID(t *testing.T) {
	var calls []struct {
		pid int64
		sig syscall.Signal
	}
	src := &fakeLinuxSource{stats: map[int64]string{}}
	driver := &linuxTerminateDriver{source: src, signal: func(pid int64, sig syscall.Signal) error {
		calls = append(calls, struct {
			pid int64
			sig syscall.Signal
		}{pid, sig})
		return nil
	}}
	if kind := driver.Graceful(4242); kind != "ok" {
		t.Fatalf("graceful kind = %q", kind)
	}
	if kind := driver.Force(4242); kind != "ok" {
		t.Fatalf("force kind = %q", kind)
	}
	if kind := driver.Graceful(0); kind != "failed" {
		t.Fatalf("zero pid graceful = %q, want failed (never reaches seam)", kind)
	}
	if kind := driver.Force(-3); kind != "failed" {
		t.Fatalf("negative pid force = %q, want failed", kind)
	}
	if len(calls) != 2 {
		t.Fatalf("seam calls = %d, want 2", len(calls))
	}
	for _, call := range calls {
		if call.pid <= 0 {
			t.Fatalf("non-positive pid %d reached the seam", call.pid)
		}
	}
	// Denied mapping.
	driver.signal = func(int64, syscall.Signal) error { return syscall.EPERM }
	if kind := driver.Graceful(4242); kind != "denied" {
		t.Fatalf("EPERM graceful = %q, want denied", kind)
	}
	driver.signal = func(int64, syscall.Signal) error { return errors.New("boom") }
	if kind := driver.Force(4242); kind != "failed" {
		t.Fatalf("generic force = %q, want failed", kind)
	}
}

func TestLinuxTerminateStatFuzzSeeds(t *testing.T) {
	// Parser robustness spot checks (the fuzz target in the
	// agent package covers the same discipline).
	for _, bad := range []string{"", "garbage", "1 (x)", "1 (x) S"} {
		id := parseTerminateStat([]byte(bad), 1, 0, false, 0, false)
		if !id.Err {
			t.Fatalf("bad body %q parsed as %+v, want Err", bad, id)
		}
	}
	_ = filepath.Join
}
