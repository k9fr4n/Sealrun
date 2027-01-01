package processlist

import (
	"context"
	"encoding/binary"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// fakeWindowsAPI scripts the native seam and records the
// access masks and per-process calls it receives.
type fakeWindowsAPI struct {
	mu sync.Mutex

	entries    []snapshotEntry
	snapErrno  uint32
	openErrno  map[uint32]uint32
	timesErrno map[uint32]uint32
	memErrno   map[uint32]uint32
	vmErrno    map[uint32]uint32
	tokenErrno map[uint32]uint32
	lookupErr  uint32
	cmdlineVal map[uint32]string
	cmdlineCut map[uint32]bool
	cmdlineErr map[uint32]uint32

	accessMasks  []uint32
	opened       []uint32
	timesCalls   int
	tokenCalls   int
	cmdlineCalls int
	closed       int

	// handle encodes pid in the low bits for scripting.
}

func handleFor(pid uint32) uintptr { return uintptr(pid) + 1000 }
func pidOf(handle uintptr) uint32  { return uint32(handle - 1000) }

func (f *fakeWindowsAPI) snapshot() ([]snapshotEntry, uint32) {
	return f.entries, f.snapErrno
}

func (f *fakeWindowsAPI) openProcess(pid uint32, access uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.accessMasks = append(f.accessMasks, access)
	f.opened = append(f.opened, pid)
	if errno, ok := f.openErrno[pid]; ok && errno != 0 {
		return 0, errno
	}
	return handleFor(pid), 0
}

func (f *fakeWindowsAPI) processTimes(handle uintptr) (uint64, uint64, uint64, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.timesCalls++
	if errno, ok := f.timesErrno[pidOf(handle)]; ok && errno != 0 {
		return 0, 0, 0, errno
	}
	const creation = (1798614900 + 11644473600) * 10000000
	return creation, 200000000, 252300000, 0 // kernel 20s + user 25.23s in 100ns
}

func (f *fakeWindowsAPI) workingSetSize(handle uintptr) (uint64, uint32) {
	if errno, ok := f.memErrno[pidOf(handle)]; ok && errno != 0 {
		return 0, errno
	}
	return 12582912, 0
}

func (f *fakeWindowsAPI) virtualSize(handle uintptr) (uint64, uint32) {
	if errno, ok := f.vmErrno[pidOf(handle)]; ok && errno != 0 {
		return 0, errno
	}
	return 167772160, 0
}

func (f *fakeWindowsAPI) tokenUserSID(handle uintptr) ([]byte, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenCalls++
	if errno, ok := f.tokenErrno[pidOf(handle)]; ok && errno != 0 {
		return nil, errno
	}
	// SID: revision 1, one sub-authority.
	return []byte{1, 1, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0}, 0
}

func (f *fakeWindowsAPI) lookupAccount(sid []byte) (string, string, uint32) {
	if f.lookupErr != 0 {
		return "", "", f.lookupErr
	}
	return "alice", "WORKSTATION", 0
}

func (f *fakeWindowsAPI) commandLine(handle uintptr) (string, bool, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cmdlineCalls++
	pid := pidOf(handle)
	if errno, ok := f.cmdlineErr[pid]; ok && errno != 0 {
		return "", false, errno
	}
	line, ok := f.cmdlineVal[pid]
	if !ok {
		line = `C:\Windows\System32\sshd.exe -D`
	}
	return line, f.cmdlineCut[pid], 0
}

func (f *fakeWindowsAPI) closeHandle(handle uintptr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if handle != 0 {
		f.closed++
	}
}

func baseFakeWindows() *fakeWindowsAPI {
	return &fakeWindowsAPI{
		entries: []snapshotEntry{
			{pid: 0, parentPID: 0, name: "System Idle Process"},
			{pid: 4242, parentPID: 800, name: "sshd.exe"},
			{pid: 900, parentPID: 4, name: "services.exe"},
		},
		openErrno:  map[uint32]uint32{},
		timesErrno: map[uint32]uint32{},
		memErrno:   map[uint32]uint32{},
		vmErrno:    map[uint32]uint32{},
		tokenErrno: map[uint32]uint32{},
		cmdlineVal: map[uint32]string{},
		cmdlineCut: map[uint32]bool{},
		cmdlineErr: map[uint32]uint32{},
	}
}

func TestWindowsBackendHappyPathAndMasks(t *testing.T) {
	api := baseFakeWindows()
	backend := &windowsBackend{api: api}
	records, aggregated, err := backend.List(context.Background(), requestOptions{includeOwner: true, includeCommandLine: true})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(aggregated) != 0 {
		t.Fatalf("aggregated = %+v", aggregated)
	}
	if len(records) != 2 {
		t.Fatalf("records = %+v, want pid 0 excluded", records)
	}
	// Sorted by pid in the backend loop: 900 before 4242.
	svc := records[1]
	if svc.pid != 4242 || svc.parentPID != 800 || svc.name != "sshd.exe" || svc.state != stateRunning {
		t.Errorf("record = %+v", svc)
	}
	if !svc.startedKnown || svc.startedAt.Unix() != 1798614900 {
		t.Errorf("started = %v known=%v, want FILETIME creation", svc.startedAt, svc.startedKnown)
	}
	// (200000000 + 252300000) 100ns units = 45230 ms.
	if !svc.cpuKnown || svc.cpuTimeMs != 45230 {
		t.Errorf("cpu = %d known=%v, want 45230", svc.cpuTimeMs, svc.cpuKnown)
	}
	if svc.residentBytes != 12582912 || svc.virtualBytes != 167772160 {
		t.Errorf("sizes = %d/%d", svc.residentBytes, svc.virtualBytes)
	}
	if !svc.ownerKnown || svc.owner != `WORKSTATION\alice` {
		t.Errorf("owner = %q known=%v", svc.owner, svc.ownerKnown)
	}
	if !svc.commandLineKnown || svc.commandLine != `C:\Windows\System32\sshd.exe -D` {
		t.Errorf("cmdline = %q", svc.commandLine)
	}
	// Only the pinned mask was ever requested, and every
	// opened handle was closed.
	for _, mask := range api.accessMasks {
		if mask != processQueryLimitedInformation {
			t.Errorf("access mask = %#x, want PROCESS_QUERY_LIMITED_INFORMATION only", mask)
		}
	}
	if api.closed != len(api.opened) {
		t.Errorf("closed %d handles, opened %d", api.closed, len(api.opened))
	}
	for _, pid := range api.opened {
		if pid == 0 {
			t.Errorf("pid 0 was opened")
		}
	}
}

func TestWindowsBackendWithheldDataNeverQueried(t *testing.T) {
	api := baseFakeWindows()
	backend := &windowsBackend{api: api}
	if _, _, err := backend.List(context.Background(), requestOptions{}); err != nil {
		t.Fatal(err)
	}
	if api.tokenCalls != 0 || api.cmdlineCalls != 0 {
		t.Fatalf("token calls %d cmdline calls %d, want 0 when not requested", api.tokenCalls, api.cmdlineCalls)
	}
}

func TestWindowsBackendDegradations(t *testing.T) {
	api := baseFakeWindows()
	api.openErrno[900] = winErrorAccessDenied
	api.timesErrno[4242] = winErrorAccessDenied
	api.memErrno[4242] = 87
	api.vmErrno[4242] = winErrorNotSupported
	api.tokenErrno[4242] = winErrorAccessDenied
	api.cmdlineErr[4242] = winErrorNotSupported

	backend := &windowsBackend{api: api}
	records, _, err := backend.List(context.Background(), requestOptions{includeOwner: true, includeCommandLine: true})
	if err != nil {
		t.Fatal(err)
	}
	protected := records[0] // pid 900, open denied
	if protected.pid != 900 || protected.startedKnown || protected.cpuKnown ||
		protected.residentKnown || protected.virtualKnown || protected.ownerKnown || protected.commandLineKnown {
		t.Errorf("protected record = %+v, want all query fields null", protected)
	}
	if protected.startedReason != datacontract.ReasonPermissionDenied ||
		protected.residentReason != datacontract.ReasonPermissionDenied ||
		protected.ownerReason != datacontract.ReasonPermissionDenied ||
		protected.commandLineReason != datacontract.ReasonPermissionDenied {
		t.Errorf("protected reasons = %q/%q/%q/%q, want permission_denied",
			protected.startedReason, protected.residentReason, protected.ownerReason, protected.commandLineReason)
	}
	if protected.name != "services.exe" || protected.state != stateRunning {
		t.Errorf("snapshot fields lost on open failure: %+v", protected)
	}

	partial := records[1] // pid 4242
	if partial.startedKnown || partial.startedReason != datacontract.ReasonPermissionDenied {
		t.Errorf("times degradation = %+v", partial)
	}
	if partial.residentKnown || partial.residentReason != datacontract.ReasonSourceUnavailable {
		t.Errorf("memory degradation = %+v", partial)
	}
	if partial.virtualKnown || partial.virtualReason != datacontract.ReasonNotSupported {
		t.Errorf("vm degradation = %+v", partial)
	}
	if partial.ownerKnown || partial.ownerReason != datacontract.ReasonPermissionDenied {
		t.Errorf("owner degradation = %+v", partial)
	}
	if partial.commandLineKnown || partial.commandLineReason != datacontract.ReasonNotSupported {
		t.Errorf("cmdline degradation = %+v, want not_supported (never a memory scrape)", partial)
	}
	if api.closed != 1 {
		t.Errorf("closed = %d, want only the successfully opened handle", api.closed)
	}
}

func TestWindowsBackendLookupFailureNeverEmitsSID(t *testing.T) {
	api := baseFakeWindows()
	api.lookupErr = 87
	backend := &windowsBackend{api: api}
	records, _, err := backend.List(context.Background(), requestOptions{includeOwner: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range records {
		if rec.ownerKnown || rec.owner != "" || rec.ownerReason != datacontract.ReasonSourceUnavailable {
			t.Errorf("record = %+v, want null owner + source_unavailable", rec)
		}
	}
}

func TestWindowsBackendWholesaleAndDeadline(t *testing.T) {
	api := baseFakeWindows()
	api.snapErrno = 5
	backend := &windowsBackend{api: api}
	if _, _, err := backend.List(context.Background(), requestOptions{}); err == nil {
		t.Fatal("List succeeded on snapshot failure")
	}

	api = baseFakeWindows()
	backend = &windowsBackend{api: api}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := backend.List(ctx, requestOptions{}); err == nil {
		t.Fatal("cancelled List succeeded")
	}
}

func TestWindowsPureParsers(t *testing.T) {
	// SID validation.
	if !validSID([]byte{1, 1, 0, 0, 0, 0, 0, 5, 1, 2, 3, 4}) {
		t.Errorf("well-formed SID rejected")
	}
	for _, bad := range [][]byte{
		nil, {1}, {2, 1, 0, 0, 0, 0, 0, 5},
		{1, 5, 0, 0, 0, 0, 0, 5}, // claims 5 sub-authorities, buffer too short
	} {
		if validSID(bad) {
			t.Errorf("validSID(%v) accepted malformed SID", bad)
		}
	}
	// Account formatting.
	if got, ok := formatAccountName("alice", ""); !ok || got != "alice" {
		t.Errorf("bare account = %q %v", got, ok)
	}
	if got, ok := formatAccountName("alice", "DOMAIN"); !ok || got != `DOMAIN\alice` {
		t.Errorf("domain account = %q %v", got, ok)
	}
	if _, ok := formatAccountName("", "DOMAIN"); ok {
		t.Errorf("empty account accepted")
	}
	// VM counters: VirtualSize is the second SIZE_T.
	vm := make([]byte, 256)
	binary.LittleEndian.PutUint64(vm[0:], 111)
	binary.LittleEndian.PutUint64(vm[8:], 167772160)
	if value, ok := parseVirtualSize(vm, 136); !ok || value != 167772160 {
		t.Errorf("parseVirtualSize = %d %v", value, ok)
	}
	if _, ok := parseVirtualSize(vm, 8); ok {
		t.Errorf("short returned length accepted")
	}
	if _, ok := parseVirtualSize(vm, 4096); ok {
		t.Errorf("returned length beyond buffer accepted")
	}
	// UNICODE_STRING header bounds.
	hdr := make([]byte, 32)
	binary.LittleEndian.PutUint16(hdr[0:], 20)
	binary.LittleEndian.PutUint16(hdr[2:], 20)
	binary.LittleEndian.PutUint64(hdr[8:], 0x10000)
	length, maxLen, ptr, ok := parseUnicodeStringHeader(hdr, 32)
	if !ok || length != 20 || maxLen != 20 || ptr != 0x10000 {
		t.Errorf("header = %d/%d/%#x %v", length, maxLen, ptr, ok)
	}
	binary.LittleEndian.PutUint16(hdr[0:], 21) // odd length
	if _, _, _, ok := parseUnicodeStringHeader(hdr, 32); ok {
		t.Errorf("odd UNICODE_STRING length accepted")
	}
	binary.LittleEndian.PutUint16(hdr[0:], 20)
	binary.LittleEndian.PutUint16(hdr[2:], 10) // max < length
	if _, _, _, ok := parseUnicodeStringHeader(hdr, 32); ok {
		t.Errorf("max below length accepted")
	}
	// UTF-16 body decoding, including a lone surrogate.
	body := make([]byte, 0)
	for _, unit := range []uint16{'a', 0xD800, 'b'} {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], unit)
		body = append(body, b[:]...)
	}
	text, ok := utf16BytesToString(body)
	if !ok || !strings.HasPrefix(text, "a") || !strings.HasSuffix(text, "b") {
		t.Errorf("utf16 decode = %q %v", text, ok)
	}
	if _, ok := utf16BytesToString(body[:3]); ok {
		t.Errorf("odd UTF-16 body accepted")
	}
}
