package processterminate

// Issue #71 agent identity-checker tests (Windows): buffer
// parsers and the critical classification table over a fake
// native seam. No real process is ever acted on.

import (
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

type fakeWindowsAPI struct {
	entries   []snapshotEntry
	times     map[uint32]uint64
	sessions  map[uint32]uint32
	openErr   bool
	snapErr   bool
	closed    []uintptr
	openMasks []uint32
	next      uintptr
}

func (f *fakeWindowsAPI) snapshot() ([]snapshotEntry, bool) {
	if f.snapErr {
		return nil, false
	}
	return f.entries, true
}

func (f *fakeWindowsAPI) openProcess(pid uint32, access uint32) (uintptr, bool) {
	f.openMasks = append(f.openMasks, access)
	if f.openErr {
		return 0, false
	}
	f.next++
	return uintptr(f.next), true
}

func (f *fakeWindowsAPI) processTimes(handle uintptr) (uint64, bool) {
	return f.times[uint32(handle)], true
}

func (f *fakeWindowsAPI) processIDToSessionID(pid uint32) (uint32, bool) {
	session, ok := f.sessions[pid]
	return session, ok
}

func (f *fakeWindowsAPI) closeHandle(handle uintptr) {
	f.closed = append(f.closed, handle)
}

func filetimeOf(t time.Time) uint64 {
	const offset = 11644473600 * 10000000
	return uint64(t.Unix())*10000000 + offset
}

func TestWindowsReaderAndBuffers(t *testing.T) {
	creation := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	fake := &fakeWindowsAPI{
		entries: []snapshotEntry{
			{pid: 4242, parentPID: 900, name: "sshd.exe"},
			{pid: 100, parentPID: 1, name: "sealrun.exe"},
			{pid: 1, parentPID: 0, name: "System"},
		},
		times:    map[uint32]uint64{1: filetimeOf(creation)},
		sessions: map[uint32]uint32{4242: 3},
	}
	src := &windowsSource{api: fake}
	id := src.ReadIdentity(4242)
	if !id.Present || id.Name != "sshd.exe" || id.ParentPID != 900 {
		t.Fatalf("identity = %+v", id)
	}
	if !id.StartedKnown || !id.StartedAt.Equal(creation) {
		t.Fatalf("started = %v known=%v", id.StartedAt, id.StartedKnown)
	}
	if !id.SessionKnown || id.SessionID != 3 {
		t.Fatalf("session = %d known=%v", id.SessionID, id.SessionKnown)
	}
	for _, mask := range fake.openMasks {
		if mask != processQueryLimitedInformation {
			t.Fatalf("open mask = %#x, want query-limited only", mask)
		}
	}
	if len(fake.closed) != 1 {
		t.Fatalf("closed handles = %d, want 1", len(fake.closed))
	}
	if absent := src.ReadIdentity(9999); absent.Present {
		t.Fatalf("absent = %+v", absent)
	}
	fake.snapErr = true
	if failed := src.ReadIdentity(4242); !failed.Err {
		t.Fatalf("snapshot failure = %+v, want Err", failed)
	}
}

func TestWindowsCheckerCriticalTable(t *testing.T) {
	creation := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	fake := &fakeWindowsAPI{
		entries: []snapshotEntry{
			{pid: 4242, parentPID: 900, name: "sshd.exe"},
			{pid: 100, parentPID: 50, name: "sealrun.exe"},
			{pid: 50, parentPID: 1, name: "supervisor.exe"},
			{pid: 4244, parentPID: 900, name: "svchost.exe"},
		},
		times: map[uint32]uint64{},
	}
	for handle := uint32(1); handle <= 64; handle++ {
		fake.times[handle] = filetimeOf(creation)
	}
	src := &windowsSource{api: fake}
	checker := &Checker{Source: src, SelfPID: 100, GOOS: "windows"}
	started := "2026-01-01T01:00:00Z"
	if got := checker.Check(helperipc.TerminateParams{PID: 4242, ProcessName: "sshd.exe", StartedAt: started}); got != ClassificationOK {
		t.Fatalf("matching windows tuple = %v, want ok", got)
	}
	if got := checker.Check(helperipc.TerminateParams{PID: 4242, ProcessName: "SSHD.EXE", StartedAt: started}); got != ClassificationMismatch {
		t.Fatalf("case variant = %v, want mismatch", got)
	}
	if got := checker.Check(helperipc.TerminateParams{PID: 50, ProcessName: "supervisor.exe", StartedAt: started}); got != ClassificationCritical {
		t.Fatalf("ancestor overlap = %v, want critical", got)
	}
	if got := checker.Check(helperipc.TerminateParams{PID: 4244, ProcessName: "svchost.exe", StartedAt: started}); got != ClassificationCritical {
		t.Fatalf("svchost = %v, want critical", got)
	}
}

func TestWindowsBufferParsers(t *testing.T) {
	units := []uint16{'s', 's', 'h', 'd', 0, 'x'}
	if got := decodeWideName(units); got != "sshd" {
		t.Fatalf("decode = %q", got)
	}
	if _, ok := filetimeToTime(0); ok {
		t.Fatal("zero filetime must not convert")
	}
	at, ok := filetimeToTime(116444736000000000)
	if !ok || at.Format(time.RFC3339) != "1970-01-01T00:00:00Z" {
		t.Fatalf("epoch filetime = %v ok=%v", at, ok)
	}
}
