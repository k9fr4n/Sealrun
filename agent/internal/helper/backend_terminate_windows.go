//go:build windows

package helper

import (
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

// The production Windows terminate driver: Toolhelp32
// snapshot identity, query-limited creation-time reads,
// session lookup, top-level window enumeration with a pinned
// close message, and the single forced call on the pinned
// minimal access mask. Handles are closed on every path and
// never inherited; no privilege beyond the installed helper
// identity is ever enabled.

const (
	processQueryLimitedForTerminate = 0x1000
	processTerminateAccess          = 0x0001
	processSynchronizeAccess        = 0x100000
	th32csSnapProcessTerminate      = 0x00000002
	snapshotInvalidHandleTerminate  = ^uintptr(0)
	errorNoMoreFilesTerminate       = 18
	// terminateForceAccessMask is the exhaustive forced-call
	// mask: TERMINATE | QUERY_LIMITED | SYNCHRONIZE.
	terminateForceAccessMask = processTerminateAccess |
		processQueryLimitedForTerminate | processSynchronizeAccess
	wmClose                  = 0x0010
	maxTerminateWindows      = 64
	errAccessDeniedTerminate = 5
)

var kernel32Terminate = syscall.NewLazyDLL("kernel32.dll")
var user32Terminate = syscall.NewLazyDLL("user32.dll")

var (
	procCreateSnapshotTerminate = kernel32Terminate.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstTerminate = kernel32Terminate.NewProc("Process32FirstW")
	procProcess32NextTerminate  = kernel32Terminate.NewProc("Process32NextW")
	procOpenProcessTerminate    = kernel32Terminate.NewProc("OpenProcess")
	procGetProcessTimesTerm     = kernel32Terminate.NewProc("GetProcessTimes")
	procSessionIDTerminate      = kernel32Terminate.NewProc("ProcessIdToSessionId")
	procTerminateProcessCall    = kernel32Terminate.NewProc("TerminateProcess")
	procCloseHandleTerminate    = kernel32Terminate.NewProc("CloseHandle")
	procEnumWindowsTerminate    = user32Terminate.NewProc("EnumWindows")
	procWindowThreadProcessID   = user32Terminate.NewProc("GetWindowThreadProcessId")
	procPostMessageTerminate    = user32Terminate.NewProc("PostMessageW")
)

// processEntry32WTerminate mirrors PROCESSENTRY32W.
type processEntry32WTerminate struct {
	DwSize              uint32
	CntUsage            uint32
	Th32ProcessID       uint32
	Th32DefaultHeapID   uintptr
	Th32ModuleID        uint32
	CntThreads          uint32
	Th32ParentProcessID uint32
	PcPriClassBase      int32
	DwFlags             uint32
	SzExeFile           [260]uint16
}

type terminateWindowsAPI interface {
	snapshot() ([]terminateSnapshotEntry, bool)
	openProcess(pid uint32, access uint32) (uintptr, uint32)
	processTimes(handle uintptr) (uint64, bool)
	processIDToSessionID(pid uint32) (uint32, bool)
	postClose(hwnd uintptr) bool
	terminateProcessCall(handle uintptr, exitCode uint32) uint32
	closeHandle(handle uintptr)
}

type terminateSnapshotEntry struct {
	pid       uint32
	parentPID uint32
	name      string
}

type windowsTerminateDriver struct {
	api terminateWindowsAPI
}

func newTerminateDriver() terminateDriver {
	return &windowsTerminateDriver{api: windowsTerminateNativeAPI{}}
}

func decodeTerminateWideName(units []uint16) string {
	end := len(units)
	for i, unit := range units {
		if unit == 0 {
			end = i
			break
		}
	}
	return string(utf16.Decode(units[:end]))
}

func filetimeToTimeTerminate(filetime uint64) (time.Time, bool) {
	const unixEpochOffset100ns = 11644473600 * 10000000
	if filetime < unixEpochOffset100ns {
		return time.Time{}, false
	}
	sec := (filetime - unixEpochOffset100ns) / 10000000
	if sec > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0).UTC(), true
}

func (d *windowsTerminateDriver) findEntry(pid int64) (terminateSnapshotEntry, bool, bool) {
	if d.api == nil || pid < 0 || pid > 4294967295 {
		return terminateSnapshotEntry{}, false, false
	}
	entries, ok := d.api.snapshot()
	if !ok {
		return terminateSnapshotEntry{}, false, false
	}
	for _, entry := range entries {
		if int64(entry.pid) == pid {
			return entry, true, true
		}
	}
	return terminateSnapshotEntry{}, true, false
}

func (d *windowsTerminateDriver) ReadIdentity(pid int64, needSession bool) terminateIdentity {
	entry, snapshotOK, found := d.findEntry(pid)
	if !snapshotOK {
		return terminateIdentity{Err: true}
	}
	if !found {
		return terminateIdentity{Present: false}
	}
	out := terminateIdentity{
		Present:   true,
		Name:      entry.name,
		ParentPID: int64(entry.parentPID),
	}
	if d.api == nil || pid < 0 || pid > 4294967295 {
		out.Err = true
		return out
	}
	handle, _ := d.api.openProcess(uint32(pid), processQueryLimitedForTerminate)
	if handle == 0 {
		out.Err = true
		return out
	}
	defer d.api.closeHandle(handle)
	creation, ok := d.api.processTimes(handle)
	if !ok {
		out.Err = true
		return out
	}
	at, convertible := filetimeToTimeTerminate(creation)
	if !convertible {
		out.Err = true
		return out
	}
	out.StartedAt = at
	out.StartedKnown = true
	// Session is read only when asked, but recording it when
	// available is harmless; a failed read leaves it unknown
	// and the orchestration fails closed when required.
	if session, ok := d.api.processIDToSessionID(uint32(pid)); ok {
		out.SessionID = uint64(session)
		out.SessionKnown = true
	} else if needSession {
		out.Err = true
	}
	return out
}

func (d *windowsTerminateDriver) ParentOf(pid int64) (int64, bool) {
	entry, snapshotOK, found := d.findEntry(pid)
	if !snapshotOK || !found {
		return 0, false
	}
	return int64(entry.parentPID), true
}

func (d *windowsTerminateDriver) Graceful(pid int64) string {
	if d.api == nil || pid < 0 || pid > 4294967295 {
		return "failed"
	}
	// Enumerate with handles through the native seam: count
	// windows of this PID (capped), then post the pinned
	// close message to each.
	hwnds, collected := d.collectedWindowHandles(uint32(pid))
	if !collected {
		return "failed"
	}
	if len(hwnds) == 0 {
		return "unavailable"
	}
	if len(hwnds) > maxTerminateWindows {
		hwnds = hwnds[:maxTerminateWindows]
	}
	posted := 0
	for _, hwnd := range hwnds {
		if d.api.postClose(hwnd) {
			posted++
		}
	}
	if posted == 0 {
		return "unavailable"
	}
	return "ok"
}

// collectedWindowHandles returns the top-level window handles
// of pid (at most the pinned cap) via the native seam.
func (d *windowsTerminateDriver) collectedWindowHandles(pid uint32) ([]uintptr, bool) {
	if collector, ok := d.api.(interface {
		windowHandlesForPID(pid uint32) ([]uintptr, bool)
	}); ok {
		return collector.windowHandlesForPID(pid)
	}
	return nil, false
}

func (d *windowsTerminateDriver) Force(pid int64) string {
	if d.api == nil || pid < 0 || pid > 4294967295 {
		return "failed"
	}
	handle, errno := d.api.openProcess(uint32(pid), terminateForceAccessMask)
	if handle == 0 {
		if errno == errAccessDeniedTerminate {
			return "denied"
		}
		return "failed"
	}
	defer d.api.closeHandle(handle)
	code := d.api.terminateProcessCall(handle, 1)
	if code == 0 {
		return "ok"
	}
	if code == errAccessDeniedTerminate {
		return "denied"
	}
	return "failed"
}

// --- native seam ---

type windowsTerminateNativeAPI struct{}

func winErrnoTerminate(err error) uint32 {
	if errno, ok := err.(syscall.Errno); ok {
		return uint32(errno)
	}
	return 1
}

func (windowsTerminateNativeAPI) snapshot() ([]terminateSnapshotEntry, bool) {
	if procCreateSnapshotTerminate.Find() != nil ||
		procProcess32FirstTerminate.Find() != nil ||
		procProcess32NextTerminate.Find() != nil ||
		procCloseHandleTerminate.Find() != nil {
		return nil, false
	}
	ret, _, _ := procCreateSnapshotTerminate.Call(th32csSnapProcessTerminate, 0)
	if ret == snapshotInvalidHandleTerminate {
		return nil, false
	}
	defer func() { _, _, _ = procCloseHandleTerminate.Call(ret) }()
	var entry processEntry32WTerminate
	entry.DwSize = uint32(unsafe.Sizeof(entry))
	first, _, _ := procProcess32FirstTerminate.Call(ret, uintptr(unsafe.Pointer(&entry)))
	if first == 0 {
		return nil, false
	}
	entries := make([]terminateSnapshotEntry, 0, 64)
	for {
		entries = append(entries, terminateSnapshotEntry{
			pid:       entry.Th32ProcessID,
			parentPID: entry.Th32ParentProcessID,
			name:      decodeTerminateWideName(entry.SzExeFile[:]),
		})
		if len(entries) > 32768 {
			break
		}
		next, _, nextErr := procProcess32NextTerminate.Call(ret, uintptr(unsafe.Pointer(&entry)))
		if next == 0 {
			if winErrnoTerminate(nextErr) == errorNoMoreFilesTerminate {
				break
			}
			return nil, false
		}
	}
	return entries, true
}

func (windowsTerminateNativeAPI) openProcess(pid uint32, access uint32) (uintptr, uint32) {
	if procOpenProcessTerminate.Find() != nil {
		return 0, 1
	}
	ret, _, callErr := procOpenProcessTerminate.Call(uintptr(access), 0, uintptr(pid))
	if ret == 0 {
		return 0, winErrnoTerminate(callErr)
	}
	return ret, 0
}

func (windowsTerminateNativeAPI) processTimes(handle uintptr) (uint64, bool) {
	if procGetProcessTimesTerm.Find() != nil {
		return 0, false
	}
	var creation, exit, kernel, user uint64
	ret, _, _ := procGetProcessTimesTerm.Call(
		handle,
		uintptr(unsafe.Pointer(&creation)),
		uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if ret == 0 {
		return 0, false
	}
	return creation, true
}

func (windowsTerminateNativeAPI) processIDToSessionID(pid uint32) (uint32, bool) {
	if procSessionIDTerminate.Find() != nil {
		return 0, false
	}
	var session uint32
	ret, _, _ := procSessionIDTerminate.Call(uintptr(pid), uintptr(unsafe.Pointer(&session)))
	if ret == 0 {
		return 0, false
	}
	return session, true
}

// windowHandlesForPID enumerates top-level windows and keeps
// those owned by pid, at most the pinned cap.
func (windowsTerminateNativeAPI) windowHandlesForPID(pid uint32) ([]uintptr, bool) {
	if procEnumWindowsTerminate.Find() != nil || procWindowThreadProcessID.Find() != nil {
		return nil, false
	}
	var handles []uintptr
	cb := syscall.NewCallback(func(hwnd uintptr, _ uintptr) int {
		var owner uint32
		procWindowThreadProcessID.Call(hwnd, uintptr(unsafe.Pointer(&owner)))
		if owner == pid {
			handles = append(handles, hwnd)
		}
		return 1
	})
	ret, _, _ := procEnumWindowsTerminate.Call(cb, 0)
	if ret == 0 {
		return nil, false
	}
	if len(handles) > maxTerminateWindows {
		handles = handles[:maxTerminateWindows]
	}
	return handles, true
}

func (windowsTerminateNativeAPI) postClose(hwnd uintptr) bool {
	if procPostMessageTerminate.Find() != nil || hwnd == 0 {
		return false
	}
	ret, _, _ := procPostMessageTerminate.Call(hwnd, wmClose, 0, 0)
	return ret != 0
}

func (windowsTerminateNativeAPI) terminateProcessCall(handle uintptr, exitCode uint32) uint32 {
	if procTerminateProcessCall.Find() != nil {
		return 1
	}
	ret, _, callErr := procTerminateProcessCall.Call(handle, uintptr(exitCode))
	if ret == 0 {
		return winErrnoTerminate(callErr)
	}
	return 0
}

func (windowsTerminateNativeAPI) closeHandle(handle uintptr) {
	if handle != 0 && procCloseHandleTerminate.Find() == nil {
		_, _, _ = procCloseHandleTerminate.Call(handle)
	}
}
