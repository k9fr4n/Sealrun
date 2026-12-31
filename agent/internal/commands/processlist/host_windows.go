package processlist

import (
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// The production Windows wiring: standard-library lazy-DLL
// calls to kernel32.dll, advapi32.dll and ntdll.dll only.
// Processes are opened with PROCESS_QUERY_LIMITED_INFORMATION
// only; handles are closed by the backend logic on every
// path and never inherited.

var kernel32dll = syscall.NewLazyDLL("kernel32.dll")
var advapi32dll = syscall.NewLazyDLL("advapi32.dll")
var ntdlldll = syscall.NewLazyDLL("ntdll.dll")

var (
	procCreateToolhelp32Snapshot  = kernel32dll.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW           = kernel32dll.NewProc("Process32FirstW")
	procProcess32NextW            = kernel32dll.NewProc("Process32NextW")
	procOpenProcess               = kernel32dll.NewProc("OpenProcess")
	procGetProcessTimes           = kernel32dll.NewProc("GetProcessTimes")
	procCloseHandle               = kernel32dll.NewProc("CloseHandle")
	procGetProcessMemoryInfo      = kernel32dll.NewProc("K32GetProcessMemoryInfo")
	procOpenProcessToken          = advapi32dll.NewProc("OpenProcessToken")
	procGetTokenInformation       = advapi32dll.NewProc("GetTokenInformation")
	procLookupAccountSidW         = advapi32dll.NewProc("LookupAccountSidW")
	procNtQueryInformationProcess = ntdlldll.NewProc("NtQueryInformationProcess")
)

func hostBackend() Backend {
	return &windowsBackend{api: windowsNativeAPI{}}
}

func winErrno(err error) uint32 {
	if errno, ok := err.(syscall.Errno); ok {
		return uint32(errno)
	}
	return 1
}

// ntStatusToErrno maps the NTSTATUS values the queries
// here can return onto the Win32 codes winReason knows.
func ntStatusToErrno(status uint32) uint32 {
	switch status {
	case 0xC0000022: // STATUS_ACCESS_DENIED
		return winErrorAccessDenied
	case 0xC00000BB, 0xC0000003: // STATUS_NOT_SUPPORTED, STATUS_INVALID_INFO_CLASS
		return winErrorNotSupported
	case 0xC0000004: // STATUS_INFO_LENGTH_MISMATCH
		return errorMoreDataForQuery
	}
	return 1
}

const (
	errorMoreDataForQuery = 234
	// NTSTATUS values for the two native queries.
	statusInfoLengthMismatch = 0xC0000004
	// PROCESSINFOCLASS values.
	processVMCountersInformation  = 3
	processCommandLineInformation = 60
	tokenUserClass                = 1 // TokenUser
	maxQueryBufferBytes           = 16 + 131072
	vmCountersBufferBytes         = 512
	maxTokenBufferBytes           = 4096
	maxAccountNameChars           = 4096
	th32csSnapProcess             = 0x00000002 // TH32CS_SNAPPROCESS
	snapshotInvalidHandle         = ^uintptr(0)
	errorNoMoreFiles              = 18
)

// processEntry32W mirrors PROCESSENTRY32W on 64-bit
// Windows. Its size is asserted in the windows tests.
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

// processMemoryCountersEx mirrors
// PROCESS_MEMORY_COUNTERS_EX.
type processMemoryCountersEx struct {
	Cb                         uint32
	PageFaultCount             uint32
	PeakWorkingSetSize         uintptr
	WorkingSetSize             uintptr
	QuotaPeakPagedPoolUsage    uintptr
	QuotaPagedPoolUsage        uintptr
	QuotaPeakNonPagedPoolUsage uintptr
	QuotaNonPagedPoolUsage     uintptr
	PageFileUsage              uintptr
	PeakPageFileUsage          uintptr
	PrivateUsage               uintptr
}

type windowsNativeAPI struct{}

func (windowsNativeAPI) snapshot() ([]snapshotEntry, uint32) {
	if procCreateToolhelp32Snapshot.Find() != nil ||
		procProcess32FirstW.Find() != nil ||
		procProcess32NextW.Find() != nil ||
		procCloseHandle.Find() != nil {
		return nil, 1
	}
	ret, _, callErr := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if ret == snapshotInvalidHandle {
		return nil, winErrno(callErr)
	}
	defer func() { _, _, _ = procCloseHandle.Call(ret) }()

	var entry processEntry32W
	entry.DwSize = uint32(unsafe.Sizeof(entry))
	first, _, firstErr := procProcess32FirstW.Call(ret, uintptr(unsafe.Pointer(&entry)))
	if first == 0 {
		return nil, winErrno(firstErr)
	}
	entries := make([]snapshotEntry, 0, 64)
	for {
		entries = append(entries, snapshotEntry{
			pid:       entry.Th32ProcessID,
			parentPID: entry.Th32ParentProcessID,
			name:      decodeWideUnits(entry.SzExeFile[:]),
		})
		if len(entries) > maxProcesses {
			// One past the backend cap is enough to prove
			// truncation; the walk stops here.
			break
		}
		next, _, nextErr := procProcess32NextW.Call(ret, uintptr(unsafe.Pointer(&entry)))
		if next == 0 {
			if winErrno(nextErr) == errorNoMoreFiles {
				break
			}
			return nil, winErrno(nextErr)
		}
	}
	return entries, winErrorSuccess
}

func (windowsNativeAPI) openProcess(pid uint32, access uint32) (uintptr, uint32) {
	if procOpenProcess.Find() != nil {
		return 0, 1
	}
	ret, _, callErr := procOpenProcess.Call(uintptr(access), 0, uintptr(pid))
	if ret == 0 {
		return 0, winErrno(callErr)
	}
	return ret, winErrorSuccess
}

func (windowsNativeAPI) processTimes(handle uintptr) (uint64, uint64, uint64, uint32) {
	if procGetProcessTimes.Find() != nil {
		return 0, 0, 0, 1
	}
	var creation, exit, kernel, user uint64
	ret, _, callErr := procGetProcessTimes.Call(
		handle,
		uintptr(unsafe.Pointer(&creation)),
		uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if ret == 0 {
		return 0, 0, 0, winErrno(callErr)
	}
	return creation, kernel, user, winErrorSuccess
}

func (windowsNativeAPI) workingSetSize(handle uintptr) (uint64, uint32) {
	if procGetProcessMemoryInfo.Find() != nil {
		return 0, 1
	}
	var counters processMemoryCountersEx
	counters.Cb = uint32(unsafe.Sizeof(counters))
	ret, _, callErr := procGetProcessMemoryInfo.Call(
		handle, uintptr(unsafe.Pointer(&counters)), uintptr(unsafe.Sizeof(counters)))
	if ret == 0 {
		return 0, winErrno(callErr)
	}
	return uint64(counters.WorkingSetSize), winErrorSuccess
}

func (windowsNativeAPI) virtualSize(handle uintptr) (uint64, uint32) {
	if procNtQueryInformationProcess.Find() != nil {
		return 0, 1
	}
	buffer := make([]byte, vmCountersBufferBytes)
	var returned uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		handle, processVMCountersInformation,
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&returned)))
	if status != 0 {
		return 0, ntStatusToErrno(uint32(status))
	}
	value, ok := parseVirtualSize(buffer, returned)
	if !ok {
		return 0, winErrorInvalidParameter
	}
	return value, winErrorSuccess
}

func (windowsNativeAPI) tokenUserSID(handle uintptr) ([]byte, uint32) {
	if procOpenProcessToken.Find() != nil ||
		procGetTokenInformation.Find() != nil ||
		procCloseHandle.Find() != nil {
		return nil, 1
	}
	var token uintptr
	ret, _, callErr := procOpenProcessToken.Call(
		handle, tokenQuery, uintptr(unsafe.Pointer(&token)))
	if ret == 0 || token == 0 {
		return nil, winErrno(callErr)
	}
	defer func() { _, _, _ = procCloseHandle.Call(token) }()

	var needed uint32
	ret, _, _ = procGetTokenInformation.Call(
		token, tokenUserClass, 0, 0, uintptr(unsafe.Pointer(&needed)))
	if ret != 0 || needed == 0 || needed > maxTokenBufferBytes {
		return nil, winErrorInvalidParameter
	}
	buffer := make([]byte, needed)
	ret, _, callErr = procGetTokenInformation.Call(
		token, tokenUserClass,
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&needed)))
	if ret == 0 {
		return nil, winErrno(callErr)
	}
	if uint64(needed) > uint64(len(buffer)) || len(buffer) < int(unsafe.Sizeof(uintptr(0))) {
		return nil, winErrorInvalidParameter
	}
	// TOKEN_USER leads with a pointer to the SID inside
	// this very buffer; validate it points inside the
	// allocation before copying the SID bytes out.
	base := uintptr(unsafe.Pointer(&buffer[0]))
	sidPtr := *(*uintptr)(unsafe.Pointer(&buffer[0]))
	if sidPtr < base || sidPtr >= base+uintptr(len(buffer)) {
		return nil, winErrorInvalidParameter
	}
	sidStart := int(sidPtr - base)
	header := buffer[sidStart:]
	if len(header) < 2 {
		return nil, winErrorInvalidParameter
	}
	sidLength := 8 + 4*int(header[1])
	if sidLength < 8 || sidStart+sidLength > len(buffer) {
		return nil, winErrorInvalidParameter
	}
	sid := make([]byte, sidLength)
	copy(sid, header[:sidLength])
	return sid, winErrorSuccess
}

func (windowsNativeAPI) lookupAccount(sid []byte) (string, string, uint32) {
	if procLookupAccountSidW.Find() != nil || len(sid) == 0 {
		return "", "", 1
	}
	sidPtr := uintptr(unsafe.Pointer(&sid[0]))
	var nameLen, domainLen, sidType uint32
	// Sizing call: null buffers report the required
	// lengths (in wide characters, including the NUL).
	procLookupAccountSidW.Call(0, sidPtr, 0, uintptr(unsafe.Pointer(&nameLen)), 0, uintptr(unsafe.Pointer(&domainLen)), uintptr(unsafe.Pointer(&sidType)))
	if nameLen == 0 || nameLen > maxAccountNameChars || domainLen > maxAccountNameChars {
		return "", "", winErrorInvalidParameter
	}
	nameBuffer := make([]uint16, nameLen)
	var domainBuffer []uint16
	if domainLen > 0 {
		domainBuffer = make([]uint16, domainLen)
	}
	var nameArg, domainArg uintptr
	if len(nameBuffer) > 0 {
		nameArg = uintptr(unsafe.Pointer(&nameBuffer[0]))
	}
	if len(domainBuffer) > 0 {
		domainArg = uintptr(unsafe.Pointer(&domainBuffer[0]))
	}
	ret, _, callErr := procLookupAccountSidW.Call(
		0, sidPtr,
		nameArg, uintptr(unsafe.Pointer(&nameLen)),
		domainArg, uintptr(unsafe.Pointer(&domainLen)),
		uintptr(unsafe.Pointer(&sidType)))
	if ret == 0 {
		return "", "", winErrno(callErr)
	}
	return decodeWideUnits(nameBuffer), decodeWideUnits(domainBuffer), winErrorSuccess
}

func (windowsNativeAPI) commandLine(handle uintptr) (string, bool, uint32) {
	if procNtQueryInformationProcess.Find() != nil {
		return "", false, 1
	}
	buffer := make([]byte, 16+maxCmdlineBytes+2)
	var returned uint32
	status, _, _ := procNtQueryInformationProcess.Call(
		handle, processCommandLineInformation,
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)),
		uintptr(unsafe.Pointer(&returned)))
	if uint32(status) == statusInfoLengthMismatch {
		// The full command line exceeds the source byte
		// cap. Re-query with a bounded buffer sized to
		// the reported requirement (a Windows command
		// line cannot approach this ceiling), then cut
		// the string to the retained prefix below.
		if returned == 0 || returned > maxQueryBufferBytes {
			return "", false, winErrorNotSupported
		}
		buffer = make([]byte, returned)
		status, _, _ = procNtQueryInformationProcess.Call(
			handle, processCommandLineInformation,
			uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&returned)))
	}
	if status != 0 {
		return "", false, ntStatusToErrno(uint32(status))
	}
	lengthBytes, _, bufferPtr, ok := parseUnicodeStringHeader(buffer, returned)
	if !ok {
		return "", false, winErrorInvalidParameter
	}
	base := uintptr(unsafe.Pointer(&buffer[0]))
	if bufferPtr != uint64(base+16) || lengthBytes > len(buffer)-16 {
		return "", false, winErrorInvalidParameter
	}
	take := lengthBytes
	sourceCut := false
	if take > maxCmdlineBytes {
		take = maxCmdlineBytes
		sourceCut = true
	}
	text, decoded := utf16BytesToString(buffer[16 : 16+take])
	if !decoded {
		return "", false, winErrorInvalidParameter
	}
	return text, sourceCut, winErrorSuccess
}

func (windowsNativeAPI) closeHandle(handle uintptr) {
	if handle != 0 && procCloseHandle.Find() == nil {
		_, _, _ = procCloseHandle.Call(handle)
	}
}

// decodeWideUnits decodes wide characters up to the first
// NUL (or the slice end).
func decodeWideUnits(units []uint16) string {
	end := len(units)
	for i, unit := range units {
		if unit == 0 {
			end = i
			break
		}
	}
	return string(utf16.Decode(units[:end]))
}
