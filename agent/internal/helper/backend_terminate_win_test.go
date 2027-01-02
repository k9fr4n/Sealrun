//go:build windows

package helper

// Issue #71 Windows terminate driver tests: snapshot identity,
// window enumeration cap and close posting, no-window
// graceful unavailability, and the pinned forced access mask
// with exactly one call. All native calls go through a fake.

import (
	"testing"
	"time"
)

type fakeTerminateWindowsAPI struct {
	entries    []terminateSnapshotEntry
	times      map[uintptr]uint64
	sessions   map[uint32]uint32
	handles    map[uint32][]uintptr
	postCount  int
	posted     []uintptr
	forceMasks []uint32
	forceCodes []uint32
	forceErr   uint32
	next       uintptr
	closed     []uintptr
	openErrFor map[uint32]uint32
}

func (f *fakeTerminateWindowsAPI) snapshot() ([]terminateSnapshotEntry, bool) {
	return f.entries, true
}

func (f *fakeTerminateWindowsAPI) openProcess(pid uint32, access uint32) (uintptr, uint32) {
	f.forceMasks = append(f.forceMasks, access)
	if err, bad := f.openErrFor[pid]; bad {
		return 0, err
	}
	f.next++
	return f.next, 0
}

func (f *fakeTerminateWindowsAPI) processTimes(handle uintptr) (uint64, bool) {
	value, ok := f.times[handle]
	return value, ok
}

func (f *fakeTerminateWindowsAPI) processIDToSessionID(pid uint32) (uint32, bool) {
	session, ok := f.sessions[pid]
	return session, ok
}

func (f *fakeTerminateWindowsAPI) windowHandlesForPID(pid uint32) ([]uintptr, bool) {
	return f.handles[pid], true
}

func (f *fakeTerminateWindowsAPI) postClose(hwnd uintptr) bool {
	f.postCount++
	f.posted = append(f.posted, hwnd)
	return true
}

func (f *fakeTerminateWindowsAPI) terminateProcessCall(handle uintptr, exitCode uint32) uint32 {
	f.forceCodes = append(f.forceCodes, exitCode)
	return f.forceErr
}

func (f *fakeTerminateWindowsAPI) closeHandle(handle uintptr) {
	f.closed = append(f.closed, handle)
}

func terminateFiletime(t time.Time) uint64 {
	const offset = 11644473600 * 10000000
	return uint64(t.Unix())*10000000 + offset
}

func TestWindowsTerminateDriverIdentityAndForce(t *testing.T) {
	creation := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	fake := &fakeTerminateWindowsAPI{
		entries: []terminateSnapshotEntry{
			{pid: 4242, parentPID: 900, name: "app.exe"},
		},
		times:      map[uintptr]uint64{1: terminateFiletime(creation)},
		sessions:   map[uint32]uint32{4242: 2},
		handles:    map[uint32][]uintptr{4242: {101, 102}},
		openErrFor: map[uint32]uint32{},
	}
	driver := &windowsTerminateDriver{api: fake}
	id := driver.ReadIdentity(4242, true)
	if !id.Present || id.Name != "app.exe" || !id.StartedKnown || !id.StartedAt.Equal(creation) {
		t.Fatalf("identity = %+v", id)
	}
	if !id.SessionKnown || id.SessionID != 2 {
		t.Fatalf("session = %+v", id)
	}
	// Graceful: posts the close message to both windows.
	if kind := driver.Graceful(4242); kind != "ok" {
		t.Fatalf("graceful = %q, want ok", kind)
	}
	if fake.postCount != 2 {
		t.Fatalf("posted = %d, want 2", fake.postCount)
	}
	// Forced: exactly the pinned mask, exit code 1, once.
	fake.forceMasks = nil
	if kind := driver.Force(4242); kind != "ok" {
		t.Fatalf("force = %q, want ok", kind)
	}
	if len(fake.forceMasks) != 1 || fake.forceMasks[0] != terminateForceAccessMask {
		t.Fatalf("force masks = %v, want [%#x]", fake.forceMasks, terminateForceAccessMask)
	}
	if terminateForceAccessMask != 0x00101001 {
		t.Fatalf("pinned mask = %#x, want 0x00101001", terminateForceAccessMask)
	}
	if len(fake.forceCodes) != 1 || fake.forceCodes[0] != 1 {
		t.Fatalf("force codes = %v, want [1]", fake.forceCodes)
	}
}

func TestWindowsTerminateDriverNoWindowAndCap(t *testing.T) {
	fake := &fakeTerminateWindowsAPI{
		entries:    []terminateSnapshotEntry{{pid: 4242, parentPID: 900, name: "svc.exe"}},
		times:      map[uintptr]uint64{},
		sessions:   map[uint32]uint32{},
		handles:    map[uint32][]uintptr{4242: {}},
		openErrFor: map[uint32]uint32{},
	}
	driver := &windowsTerminateDriver{api: fake}
	if kind := driver.Graceful(4242); kind != "unavailable" {
		t.Fatalf("no-window graceful = %q, want unavailable", kind)
	}
	if fake.postCount != 0 {
		t.Fatalf("posted on no-window = %d, want 0", fake.postCount)
	}
	// Window cap: 100 windows enumerated, at most 64 posted.
	many := make([]uintptr, 100)
	for i := range many {
		many[i] = uintptr(200 + i)
	}
	fake.handles[4242] = many
	if kind := driver.Graceful(4242); kind != "ok" {
		t.Fatalf("many-window graceful = %q", kind)
	}
	if fake.postCount != 64 {
		t.Fatalf("posted = %d, want exactly the 64-window cap", fake.postCount)
	}
	if maxTerminateWindows != 64 {
		t.Fatalf("window cap = %d, want 64", maxTerminateWindows)
	}
}

func TestWindowsTerminateDriverForceDenied(t *testing.T) {
	fake := &fakeTerminateWindowsAPI{
		entries:    []terminateSnapshotEntry{{pid: 4242, parentPID: 900, name: "app.exe"}},
		times:      map[uintptr]uint64{},
		sessions:   map[uint32]uint32{},
		handles:    map[uint32][]uintptr{},
		openErrFor: map[uint32]uint32{4242: 5},
	}
	driver := &windowsTerminateDriver{api: fake}
	if kind := driver.Force(4242); kind != "denied" {
		t.Fatalf("access-denied force = %q, want denied", kind)
	}
	if len(fake.forceCodes) != 0 {
		t.Fatalf("terminate called despite denied open: %v", fake.forceCodes)
	}
}
