package processterminate

import (
	"syscall"
	"unsafe"
)

// The production Windows wiring: standard-library lazy-DLL
// calls to kernel32 only. Processes are opened with the
// query-limited mask only; handles are closed on every path.

var kernel32dll = syscall.NewLazyDLL("kernel32.dll")

var (
	procCreateToolhelp32Snapshot = kernel32dll.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW          = kernel32dll.NewProc("Process32FirstW")
	procProcess32NextW           = kernel32dll.NewProc("Process32NextW")
	procOpenProcess              = kernel32dll.NewProc("OpenProcess")
	procGetProcessTimes          = kernel32dll.NewProc("GetProcessTimes")
	procProcessIDToSessionID     = kernel32dll.NewProc("ProcessIdToSessionId")
	procCloseHandle              = kernel32dll.NewProc("CloseHandle")
)

const (
	th32csSnapProcess     = 0x00000002
	snapshotInvalidHandle = ^uintptr(0)
	errorNoMoreFiles      = 18
	maxSnapshotEntries    = 32768
)

// processEntry32W mirrors PROCESSENTRY32W on 64-bit Windows.
type processEntry32W struct {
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

func newHostSource() Source {
	return &windowsSource{api: windowsNativeAPI{}}
}

type windowsNativeAPI struct{}

func (windowsNativeAPI) snapshot() ([]snapshotEntry, bool) {
	if procCreateToolhelp32Snapshot.Find() != nil ||
		procProcess32FirstW.Find() != nil ||
		procProcess32NextW.Find() != nil ||
		procCloseHandle.Find() != nil {
		return nil, false
	}
	ret, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if ret == snapshotInvalidHandle {
		return nil, false
	}
	defer func() { _, _, _ = procCloseHandle.Call(ret) }()

	var entry processEntry32W
	entry.DwSize = uint32(unsafe.Sizeof(entry))
	first, _, _ := procProcess32FirstW.Call(ret, uintptr(unsafe.Pointer(&entry)))
	if first == 0 {
		return nil, false
	}
	entries := make([]snapshotEntry, 0, 64)
	for {
		entries = append(entries, snapshotEntry{
			pid:       entry.Th32ProcessID,
			parentPID: entry.Th32ParentProcessID,
			name:      decodeWideName(entry.SzExeFile[:]),
		})
		if len(entries) > maxSnapshotEntries {
			break
		}
		next, _, nextErr := procProcess32NextW.Call(ret, uintptr(unsafe.Pointer(&entry)))
		if next == 0 {
			if errno, ok := nextErr.(syscall.Errno); ok && uint32(errno) == errorNoMoreFiles {
				break
			}
			// End of the snapshot may also surface as a
			// generic failure after the first entry; the
			// entries gathered so far remain usable only
			// on a clean end, so fail closed otherwise.
			return nil, false
		}
	}
	return entries, true
}

func (windowsNativeAPI) openProcess(pid uint32, access uint32) (uintptr, bool) {
	if procOpenProcess.Find() != nil {
		return 0, false
	}
	ret, _, _ := procOpenProcess.Call(uintptr(access), 0, uintptr(pid))
	if ret == 0 {
		return 0, false
	}
	return ret, true
}

func (windowsNativeAPI) processTimes(handle uintptr) (uint64, bool) {
	if procGetProcessTimes.Find() != nil {
		return 0, false
	}
	var creation, exit, kernel, user uint64
	ret, _, _ := procGetProcessTimes.Call(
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

func (windowsNativeAPI) processIDToSessionID(pid uint32) (uint32, bool) {
	if procProcessIDToSessionID.Find() != nil {
		return 0, false
	}
	var session uint32
	ret, _, _ := procProcessIDToSessionID.Call(uintptr(pid), uintptr(unsafe.Pointer(&session)))
	if ret == 0 {
		return 0, false
	}
	return session, true
}

func (windowsNativeAPI) closeHandle(handle uintptr) {
	if handle != 0 && procCloseHandle.Find() == nil {
		_, _, _ = procCloseHandle.Call(handle)
	}
}
