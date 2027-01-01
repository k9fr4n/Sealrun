package processlist

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// fakeProcSource scripts /proc contents and records every
// read so the purity tests can assert the exact read set.
type fakeProcSource struct {
	mu          sync.Mutex
	pids        []int64
	pidsErr     error
	stat        map[int64][]byte
	statErr     map[int64]error
	status      map[int64][]byte
	statusErr   map[int64]error
	cmdline     map[int64][]byte
	cmdlineCut  map[int64]bool
	cmdlineErr  map[int64]error
	procStat    []byte
	procStatErr error
	passwd      []byte
	passwdErr   error
	ticks       int64
	tickKnown   bool

	reads []string
}

func (f *fakeProcSource) record(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, fmt.Sprintf(format, args...))
}

func (f *fakeProcSource) readSet() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]string(nil), f.reads...)
	return out
}

func (f *fakeProcSource) listPIDs(ctx context.Context) ([]int64, error) {
	f.record("list")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return f.pids, f.pidsErr
}

func (f *fakeProcSource) readStat(pid int64) ([]byte, error) {
	f.record("stat:%d", pid)
	if err, ok := f.statErr[pid]; ok {
		return nil, err
	}
	data, ok := f.stat[pid]
	if !ok {
		return nil, syscall.ENOENT
	}
	return data, nil
}

func (f *fakeProcSource) readStatus(pid int64) ([]byte, error) {
	f.record("status:%d", pid)
	if err, ok := f.statusErr[pid]; ok {
		return nil, err
	}
	data, ok := f.status[pid]
	if !ok {
		return nil, syscall.ENOENT
	}
	return data, nil
}

func (f *fakeProcSource) readCmdline(pid int64) ([]byte, bool, error) {
	f.record("cmdline:%d", pid)
	if err, ok := f.cmdlineErr[pid]; ok {
		return nil, false, err
	}
	data, ok := f.cmdline[pid]
	if !ok {
		return nil, false, syscall.ENOENT
	}
	if len(data) > maxCmdlineBytes {
		return data[:maxCmdlineBytes], true, nil
	}
	return data, f.cmdlineCut[pid], nil
}

func (f *fakeProcSource) readProcStat() ([]byte, error) {
	f.record("procstat")
	return f.procStat, f.procStatErr
}

func (f *fakeProcSource) readPasswd() ([]byte, error) {
	f.record("passwd")
	return f.passwd, f.passwdErr
}

func (f *fakeProcSource) clockTicksPerSecond() (int64, bool) {
	f.record("ticks")
	return f.ticks, f.tickKnown
}

func statBody(pid int64, name, state string, ppid, utime, stime, start uint64) []byte {
	// Fields 5..13 are filler zeros; field 14 utime, 15
	// stime, 22 starttime land at the pinned indices.
	rest := []string{state, fmt.Sprint(ppid)}
	for i := 0; i < 9; i++ {
		rest = append(rest, "0")
	}
	rest = append(rest, fmt.Sprint(utime), fmt.Sprint(stime))
	for i := 0; i < 6; i++ {
		rest = append(rest, "0")
	}
	rest = append(rest, fmt.Sprint(start), "0", "0")
	return []byte(fmt.Sprintf("%d (%s) %s\n", pid, name, strings.Join(rest, " ")))
}

func statusBody(rssKiB, vmKiB *uint64, uid *uint64) []byte {
	var b strings.Builder
	if vmKiB != nil {
		fmt.Fprintf(&b, "VmSize:\t%d kB\n", *vmKiB)
	}
	if uid != nil {
		fmt.Fprintf(&b, "Uid:\t1000\t%d\t1000\t1000\n", *uid)
	}
	if rssKiB != nil {
		fmt.Fprintf(&b, "VmRSS:\t%d kB\n", *rssKiB)
	}
	return []byte(b.String())
}

func u64p(v uint64) *uint64 { return &v }

func baseFakeSource() *fakeProcSource {
	return &fakeProcSource{
		pids:      []int64{1234, 1},
		stat:      map[int64][]byte{},
		status:    map[int64][]byte{},
		cmdline:   map[int64][]byte{},
		procStat:  []byte("cpu  1 2 3\nbtime 1798614900\n"),
		passwd:    []byte("root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n"),
		ticks:     100,
		tickKnown: true,
	}
}

func TestParseProcStatAndLinuxStateExhaustive(t *testing.T) {
	cases := map[byte]string{
		'R': stateRunning,
		'S': stateSleeping, 'I': stateSleeping,
		'T': stateStopped, 't': stateStopped,
		'Z': stateZombie,
		'D': stateUnknown, 'X': stateUnknown, 'x': stateUnknown,
		'K': stateUnknown, 'W': stateUnknown, 'P': stateUnknown,
		'?': stateUnknown, ' ': stateUnknown,
	}
	for ch, want := range cases {
		if got := linuxState(ch); got != want {
			t.Errorf("linuxState(%q) = %q, want %q", ch, got, want)
		}
	}
	// comm with spaces and parentheses: cut at first '('
	// and last ')'.
	body := statBody(42, "my (weird) proc", "S", 1, 10, 20, 300)
	parsed, err := parseProcStat(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.pid != 42 || parsed.name != "my (weird) proc" || parsed.state != 'S' ||
		parsed.parentPID != 1 || parsed.utimeTicks != 10 || parsed.stimeTicks != 20 || parsed.startTicks != 300 {
		t.Errorf("parsed = %+v", parsed)
	}
	// Malformed bodies are errors, never guesses.
	for _, bad := range [][]byte{
		[]byte(""),
		[]byte("nonsense"),
		[]byte("1 (x) S 1"),
		statBody(0, "x", "S", 1, 0, 0, 0),
		[]byte("1 (x) S -1 0 0 0 0 0 0 0 0 0 x 0 0 0 0 0 0 0"),
		[]byte("1 x) S 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"),
	} {
		if _, err := parseProcStat(bad); err == nil {
			t.Errorf("parse(%q) accepted malformed stat", bad)
		}
	}
}

func TestParseProcStatusPasswdBtimeCmdline(t *testing.T) {
	status := parseProcStatus([]byte("Name:\tx\nVmSize:\t  163840 kB\nUid:\t0\t1000\t0\t0\nVmRSS:\t12288 kB\n"))
	if !status.residentKnown || status.residentKiB != 12288 || !status.virtualKnown ||
		status.virtualKiB != 163840 || !status.uidKnown || status.effectiveUID != 1000 {
		t.Errorf("status = %+v", status)
	}
	// Key prefixes are exact: lookalikes do not match.
	lookalike := parseProcStatus([]byte("VmRSSx:\t1 kB\nXVmSize:\t2 kB\n"))
	if lookalike.residentKnown || lookalike.virtualKnown {
		t.Errorf("lookalike keys matched: %+v", lookalike)
	}
	// A UID past the int64 range is invalid (fuzz crash
	// regression, seed 736cc546189bc848); such a UID could
	// never resolve through the passwd parser's own bound.
	hugeUID := parseProcStatus([]byte("Uid:\t0\t10000000000000000000\t0\t0\n"))
	if hugeUID.uidKnown || !hugeUID.uidInvalid {
		t.Errorf("huge uid status = %+v, want invalid", hugeUID)
	}
	// Malformed value flags only its own field.
	bad := parseProcStatus([]byte("VmRSS:\tNaN kB\nVmSize:\t10 kB\n"))
	if !bad.residentInvalid || bad.residentKnown || !bad.virtualKnown {
		t.Errorf("bad status = %+v", bad)
	}
	// Kernel thread: no Vm lines at all is known-none.
	kernel := parseProcStatus([]byte("Name:\tkthreadd\nUid:\t0\t0\t0\t0\n"))
	if kernel.residentKnown || kernel.residentInvalid || kernel.virtualKnown || kernel.virtualInvalid {
		t.Errorf("kernel status = %+v, want plain absence", kernel)
	}

	passwd := parsePasswd([]byte("# comment\nroot:x:0:0:r:/r:/bin/sh\nbadline\nalice:x:1000:1000::/h:/bin/bash\nalice2:x:1000:1000::/h:/bin/sh\nmallory:x:notanumber:1000::/h:/bin/sh\n"))
	if passwd[0] != "root" || passwd[1000] != "alice" || len(passwd) != 2 {
		t.Errorf("passwd = %v, want first entry per uid only", passwd)
	}

	if btime, ok := parseBtime([]byte("cpu 1\nbtime 1798614900\n")); !ok || btime != 1798614900 {
		t.Errorf("btime = %d %v", btime, ok)
	}
	if _, ok := parseBtime([]byte("cpu 1\n")); ok {
		t.Errorf("missing btime accepted")
	}
	// Boundary: the largest representable second is
	// accepted; one past it is malformed (fuzz crash
	// regression, seed btime-out-of-range).
	if value, ok := parseBtime([]byte("btime 253402300799\n")); !ok || value != 253402300799 {
		t.Errorf("max btime = %d %v, want accepted", value, ok)
	}
	if _, ok := parseBtime([]byte("btime 253402300800\n")); ok {
		t.Errorf("btime past 9999-12-31 accepted")
	}

	if got := parseCmdlineBody([]byte("/bin/a\x00arg one\x00")); got != "/bin/a arg one" {
		t.Errorf("cmdline join = %q", got)
	}
	if got := parseCmdlineBody(nil); got != "" {
		t.Errorf("empty cmdline = %q, want empty string", got)
	}
	if got := parseCmdlineBody([]byte("solo")); got != "solo" {
		t.Errorf("unterminated cmdline = %q", got)
	}
}

func TestLinuxBackendConversionsAndReadSet(t *testing.T) {
	src := baseFakeSource()
	src.stat[1] = statBody(1, "init", "S", 0, 0, 0, 50)
	src.stat[1234] = statBody(1234, "sshd", "R", 1, 150, 50, 10000)
	src.status[1] = statusBody(u64p(2048), u64p(4096), u64p(0))
	src.status[1234] = statusBody(u64p(12288), u64p(163840), u64p(1000))
	src.cmdline[1234] = []byte("/usr/sbin/sshd\x00-D\x00")
	src.cmdline[1] = []byte{}

	backend := &linuxBackend{source: src}
	records, aggregated, err := backend.List(context.Background(), requestOptions{includeOwner: true, includeCommandLine: true})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(aggregated) != 0 || len(records) != 2 {
		t.Fatalf("records = %+v aggregated = %+v", records, aggregated)
	}
	// Sorted by pid in the backend loop: pid 1 first.
	init := records[0]
	if init.pid != 1 || init.parentPID != 0 || init.state != stateSleeping {
		t.Errorf("init record = %+v", init)
	}
	// btime 1798614900 + 50 ticks at 100 Hz = +0.5s, second
	// precision truncates to the whole second.
	if !init.startedKnown || init.startedAt.Format(time.RFC3339) != time.Unix(1798614900, 0).UTC().Format(time.RFC3339) {
		t.Errorf("init started = %v known=%v", init.startedAt, init.startedKnown)
	}
	sshd := records[1]
	if sshd.name != "sshd" || sshd.state != stateRunning || sshd.parentPID != 1 {
		t.Errorf("sshd record = %+v", sshd)
	}
	if !sshd.startedKnown || sshd.startedAt.Format(time.RFC3339) != "2026-12-30T10:35:00Z" && sshd.startedAt.Unix() != 1798614900+100 {
		t.Errorf("sshd started = %v, want btime+100s", sshd.startedAt)
	}
	if sshd.residentBytes != 12288*1024 || sshd.virtualBytes != 163840*1024 {
		t.Errorf("sshd sizes = %d/%d, want KiB conversions", sshd.residentBytes, sshd.virtualBytes)
	}
	if !sshd.cpuKnown || sshd.cpuTimeMs != 2000 { // (150+50) ticks at 100 Hz
		t.Errorf("sshd cpu = %d known=%v, want 2000ms", sshd.cpuTimeMs, sshd.cpuKnown)
	}
	if !sshd.ownerKnown || sshd.owner != "alice" {
		t.Errorf("sshd owner = %q known=%v, want alice from effective uid", sshd.owner, sshd.ownerKnown)
	}
	if !sshd.commandLineKnown || sshd.commandLine != "/usr/sbin/sshd -D" {
		t.Errorf("sshd cmdline = %q", sshd.commandLine)
	}
	if !init.commandLineKnown || init.commandLine != "" {
		t.Errorf("init cmdline = %q known=%v, want known empty", init.commandLine, init.commandLineKnown)
	}

	// Exact read set: globals once, per-process stat/status,
	// cmdline only because requested. Nothing else.
	reads := src.readSet()
	counts := map[string]int{}
	for _, read := range reads {
		counts[read]++
	}
	for _, want := range []string{"list", "procstat", "passwd", "ticks", "stat:1", "stat:1234", "status:1", "status:1234", "cmdline:1", "cmdline:1234"} {
		if counts[want] != 1 {
			t.Errorf("read %q x%d, want exactly 1 (reads %v)", want, counts[want], reads)
		}
	}
	if len(reads) != len(counts) || len(reads) != 10 {
		t.Errorf("unexpected reads: %v", reads)
	}
	for _, read := range reads {
		for _, forbidden := range []string{"environ", "cwd", "exe", "fd", "maps", "smaps", "net", "task", "mountinfo"} {
			if strings.Contains(read, forbidden) {
				t.Errorf("forbidden read %q contains %q", read, forbidden)
			}
		}
	}
}

func TestLinuxBackendWithheldReadsNeverHappen(t *testing.T) {
	src := baseFakeSource()
	src.stat[1] = statBody(1, "init", "S", 0, 0, 0, 0)
	src.stat[1234] = statBody(1234, "sshd", "S", 1, 0, 0, 0)
	src.status[1] = statusBody(u64p(1), u64p(1), u64p(0))
	src.status[1234] = statusBody(u64p(1), u64p(1), u64p(1000))
	src.passwdErr = errors.New("passwd must not be read")
	src.cmdlineErr = map[int64]error{1234: errors.New("cmdline must not be read"), 1: errors.New("cmdline must not be read")}

	backend := &linuxBackend{source: src}
	records, _, err := backend.List(context.Background(), requestOptions{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records = %+v", records)
	}
	for _, read := range src.readSet() {
		if read == "passwd" || strings.HasPrefix(read, "cmdline") {
			t.Errorf("withheld data was read: %v", src.readSet())
		}
	}
}

func TestLinuxBackendTickDegradation(t *testing.T) {
	src := baseFakeSource()
	src.tickKnown = false
	src.ticks = 0
	src.stat[1] = statBody(1, "init", "S", 0, 10, 10, 10)
	src.stat[1234] = statBody(1234, "sshd", "S", 1, 10, 10, 10)
	src.status[1] = statusBody(u64p(1), u64p(1), u64p(0))
	src.status[1234] = statusBody(u64p(1), u64p(1), u64p(0))

	backend := &linuxBackend{source: src}
	records, _, err := backend.List(context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range records {
		if rec.startedKnown || rec.cpuKnown {
			t.Errorf("tick-derived field known without a rate: %+v", rec)
		}
		if rec.startedReason != datacontract.ReasonNotSupported || rec.cpuReason != datacontract.ReasonNotSupported {
			t.Errorf("reasons = %q/%q, want not_supported", rec.startedReason, rec.cpuReason)
		}
	}
}

func TestLinuxBackendKernelThreadAndUnknownOwner(t *testing.T) {
	src := baseFakeSource()
	src.stat[1] = statBody(1, "kthreadd", "S", 0, 0, 0, 0)
	src.stat[1234] = statBody(1234, "ghost", "S", 1, 0, 0, 0)
	src.status[1] = statusBody(nil, nil, u64p(0))
	src.status[1234] = statusBody(u64p(1), u64p(1), u64p(9999)) // uid absent from passwd

	backend := &linuxBackend{source: src}
	records, _, err := backend.List(context.Background(), requestOptions{includeOwner: true})
	if err != nil {
		t.Fatal(err)
	}
	kernel := records[0]
	if kernel.residentKnown || kernel.virtualKnown || kernel.residentReason != "" || kernel.virtualReason != "" {
		t.Errorf("kernel record = %+v, want known-none memory nulls", kernel)
	}
	ghost := records[1]
	if ghost.ownerKnown || ghost.owner != "" || ghost.ownerReason != datacontract.ReasonSourceUnavailable {
		t.Errorf("ghost owner = %q known=%v reason=%q, want null+source_unavailable (never the numeric uid)",
			ghost.owner, ghost.ownerKnown, ghost.ownerReason)
	}
}

func TestLinuxBackendRacesPermissionsAndMalformed(t *testing.T) {
	src := baseFakeSource()
	src.pids = []int64{1, 2, 3, 4, 5}
	src.stat[1] = statBody(1, "ok", "S", 0, 0, 0, 0)
	src.statErr = map[int64]error{2: syscall.ENOENT} // exits mid-read
	src.stat[3] = []byte("garbage")
	src.stat[4] = statBody(4, "noperm", "S", 1, 0, 0, 0)
	src.statErr[4] = syscall.EACCES
	src.stat[5] = statBody(5, "statusgone", "S", 1, 0, 0, 0)
	src.status[1] = statusBody(u64p(1), u64p(1), u64p(0))
	src.status[5] = nil
	src.statusErr = map[int64]error{5: syscall.EACCES}

	backend := &linuxBackend{source: src}
	records, aggregated, err := backend.List(context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].pid != 1 || records[1].pid != 5 {
		t.Fatalf("records = %+v, want race/malformed/permission rows omitted", records)
	}
	wantAgg := map[datacontract.Reason]int{}
	for _, entry := range aggregated {
		wantAgg[entry.Reason]++
	}
	if wantAgg[datacontract.ReasonSourceUnavailable] != 1 || wantAgg[datacontract.ReasonInvalidSourceData] != 1 || wantAgg[datacontract.ReasonPermissionDenied] != 1 {
		t.Errorf("aggregated = %+v, want one race + one malformed + one permission entry", aggregated)
	}
	degraded := records[1]
	if degraded.residentKnown || degraded.residentReason != datacontract.ReasonPermissionDenied {
		t.Errorf("status permission record = %+v, want null fields with permission_denied", degraded)
	}
}

func TestLinuxBackendWholesaleFailure(t *testing.T) {
	src := baseFakeSource()
	src.pidsErr = errors.New("proc unreadable")
	backend := &linuxBackend{source: src}
	if _, _, err := backend.List(context.Background(), requestOptions{}); err == nil {
		t.Fatal("List succeeded on wholesale source failure")
	}
}

func TestLinuxBackendDeadlineAndEntryCap(t *testing.T) {
	src := baseFakeSource()
	src.pids = make([]int64, 0, maxProcesses+3)
	for pid := int64(1); pid <= maxProcesses+3; pid++ {
		src.pids = append(src.pids, pid)
		src.stat[pid] = statBody(pid, "p", "S", 1, 0, 0, 0)
		src.status[pid] = statusBody(u64p(1), u64p(1), u64p(0))
	}
	backend := &linuxBackend{source: src}
	records, aggregated, err := backend.List(context.Background(), requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != maxProcesses {
		t.Errorf("records = %d, want the 32768 cap", len(records))
	}
	found := false
	for _, entry := range aggregated {
		if entry.Field == "items" && entry.Reason == datacontract.ReasonTruncated {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want items truncated", aggregated)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := backend.List(ctx, requestOptions{}); err == nil {
		t.Errorf("cancelled List succeeded")
	}
}

func TestConversionKnownAnswers(t *testing.T) {
	if ms, ok := ticksToMilliseconds(250, 100); !ok || ms != 2500 {
		t.Errorf("ticksToMilliseconds(250,100) = %d %v", ms, ok)
	}
	if ms, ok := ticksToMilliseconds(1, 3); !ok || ms != 333 {
		t.Errorf("ticksToMilliseconds(1,3) = %d %v, want truncation toward zero", ms, ok)
	}
	if _, ok := ticksToMilliseconds(10, 0); ok {
		t.Errorf("zero tick rate accepted")
	}
	if _, ok := ticksToMilliseconds(^uint64(0), 100); ok {
		t.Errorf("overflowing tick count accepted")
	}
	at, ok := ticksToStartTime(1000, 250, 100)
	if !ok || at.Unix() != 1002 {
		t.Errorf("ticksToStartTime = %v %v, want 1002 (2.5s truncated to seconds at render)", at, ok)
	}
	if _, ok := ticksToStartTime(1000, 250, 0); ok {
		t.Errorf("zero rate start accepted")
	}
	if bytes, ok := kibToBytes(12288); !ok || bytes != 12582912 {
		t.Errorf("kibToBytes = %d %v", bytes, ok)
	}
	if _, ok := kibToBytes(^uint64(0)); ok {
		t.Errorf("overflowing KiB accepted")
	}
	if ms, ok := hundredNsToMilliseconds(452300000); !ok || ms != 45230 {
		t.Errorf("hundredNsToMilliseconds = %d %v, want 45230", ms, ok)
	}
	if ms, ok := hundredNsToMilliseconds(19999); !ok || ms != 1 {
		t.Errorf("hundredNsToMilliseconds(19999) = %d, want 1 (truncated)", ms)
	}
	// FILETIME for 2026-12-30T08:15:00Z (unix 1798618500).
	const ft = (1798618500 + 11644473600) * 10000000
	at, ok = filetimeToTime(ft)
	if !ok || at.Format(time.RFC3339) != "2026-12-30T08:15:00Z" {
		t.Errorf("filetimeToTime = %v %v", at, ok)
	}
	if _, ok := filetimeToTime(1000); ok {
		t.Errorf("pre-1970 filetime accepted")
	}
}
