package serviceinventory

import (
	"encoding/binary"
	"syscall"
	"unsafe"
)

// The production Windows wiring: standard-library lazy-DLL
// calls to advapi32.dll only. The query access masks are the
// pinned constants from scm.go; handles are closed by the
// backend logic on every path and never inherited.

var advapi32 = syscall.NewLazyDLL("advapi32.dll")

var (
	procOpenManager   = advapi32.NewProc("OpenSCManagerW")
	procOpenService   = advapi32.NewProc("OpenServiceW")
	procEnumServices  = advapi32.NewProc("EnumServicesStatusExW")
	procQueryStatusEx = advapi32.NewProc("QueryServiceStatusEx")
	procQueryConfig   = advapi32.NewProc("QueryServiceConfigW")
	procQueryConfig2  = advapi32.NewProc("QueryServiceConfig2W")
	procCloseService  = advapi32.NewProc("CloseServiceHandle")
)

func hostBackend() (string, Backend) {
	return "windows", &windowsBackend{api: windowsSCMAPI{}}
}

func scmErrno(err error) uint32 {
	if errno, ok := err.(syscall.Errno); ok {
		return uint32(errno)
	}
	return 1
}

// enumServiceStatusProcess mirrors
// ENUM_SERVICE_STATUS_PROCESSW on 64-bit Windows: two pointers
// then the nine-DWORD status process block. Its size is the
// enumeration stride (asserted in the windows tests).
type enumServiceStatusProcess struct {
	NamePtr                 uintptr
	DisplayPtr              uintptr
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
	ProcessID               uint32
	ServiceFlags            uint32
}

// serviceStatusProcess mirrors SERVICE_STATUS_PROCESS.
type serviceStatusProcess struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
	ProcessID               uint32
	ServiceFlags            uint32
}

type windowsSCMAPI struct{}

func (windowsSCMAPI) openManager(access uint32) (uintptr, uint32) {
	if err := procOpenManager.Find(); err != nil {
		return 0, 1
	}
	ret, _, callErr := procOpenManager.Call(0, 0, uintptr(access))
	if ret == 0 {
		return 0, scmErrno(callErr)
	}
	return ret, errorSuccess
}

func (windowsSCMAPI) openService(manager uintptr, name string, access uint32) (uintptr, uint32) {
	if err := procOpenService.Find(); err != nil {
		return 0, 1
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, 87
	}
	ret, _, callErr := procOpenService.Call(manager, uintptr(unsafe.Pointer(namePtr)), uintptr(access))
	if ret == 0 {
		return 0, scmErrno(callErr)
	}
	return ret, errorSuccess
}

// scEnumProcessInfo is SC_ENUM_PROCESS_INFO, the InfoLevel
// argument of EnumServicesStatusExW(hSCManager, InfoLevel,
// dwServiceType, dwServiceState, lpBuffer, cbBufSize,
// pBytesNeeded, lpServicesReturned, lpResumeHandle).
const scEnumProcessInfo = 0

func (windowsSCMAPI) enumServices(manager uintptr, serviceType, state uint32) ([]byte, uintptr, uint32, uint32) {
	if err := procEnumServices.Find(); err != nil {
		return nil, 0, 0, 1
	}
	stride := uint32(unsafe.Sizeof(enumServiceStatusProcess{}))
	size := initialEnumBuffer
	for try := 0; try < 8; try++ {
		buffer := make([]byte, size)
		var needed, returned, resume uint32
		ret, _, callErr := procEnumServices.Call(
			manager, uintptr(scEnumProcessInfo), uintptr(serviceType), uintptr(state),
			uintptr(unsafe.Pointer(&buffer[0])), uintptr(size),
			uintptr(unsafe.Pointer(&needed)),
			uintptr(unsafe.Pointer(&returned)),
			uintptr(unsafe.Pointer(&resume)))
		if ret == 0 {
			errno := scmErrno(callErr)
			if errno == errorMoreData {
				if needed == 0 || needed > maxEnumBufferBytes {
					return nil, 0, 0, errno
				}
				size = int(needed)
				continue
			}
			return nil, 0, 0, errno
		}
		used := int(returned * stride)
		if used > len(buffer) {
			return nil, 0, 0, 1
		}
		// Return the full allocation, not buffer[:used]: the
		// name and display strings live after the struct
		// array, and the parser bounds-checks every offset.
		return buffer, uintptr(unsafe.Pointer(&buffer[0])), returned, errorSuccess
	}
	return nil, 0, 0, errorMoreData
}

func (windowsSCMAPI) queryStatus(service uintptr, buffer []byte) uint32 {
	if err := procQueryStatusEx.Find(); err != nil {
		return 1
	}
	var status serviceStatusProcess
	var needed uint32
	ret, _, callErr := procQueryStatusEx.Call(
		service, uintptr(scStatusProcess),
		uintptr(unsafe.Pointer(&status)), uintptr(unsafe.Sizeof(status)),
		uintptr(unsafe.Pointer(&needed)))
	if ret == 0 {
		return scmErrno(callErr)
	}
	fields := []uint32{
		status.ServiceType, status.CurrentState, status.ControlsAccepted,
		status.Win32ExitCode, status.ServiceSpecificExitCode, status.CheckPoint,
		status.WaitHint, status.ProcessID, status.ServiceFlags,
	}
	for i, field := range fields {
		if i*4+4 <= len(buffer) {
			binary.LittleEndian.PutUint32(buffer[i*4:], field)
		}
	}
	return errorSuccess
}

func (windowsSCMAPI) queryConfig(service uintptr, buffer []byte) (uint32, uint32) {
	if err := procQueryConfig.Find(); err != nil {
		return 0, 1
	}
	return queryConfigBuffer(procQueryConfig, service, 0, buffer, false)
}

func (windowsSCMAPI) queryConfigDelayed(service uintptr, buffer []byte) (uint32, uint32) {
	if err := procQueryConfig2.Find(); err != nil {
		return 0, 127 // ERROR_PROC_NOT_FOUND: best-effort call
	}
	return queryConfigBuffer(procQueryConfig2, service, serviceConfigDelay, buffer, true)
}

func queryConfigBuffer(proc *syscall.LazyProc, service uintptr, infoLevel uint32, buffer []byte, withLevel bool) (uint32, uint32) {
	var needed uint32
	var ret uintptr
	var callErr error
	if withLevel {
		ret, _, callErr = proc.Call(service, uintptr(infoLevel),
			uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&needed)))
	} else {
		ret, _, callErr = proc.Call(service,
			uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer)),
			uintptr(unsafe.Pointer(&needed)))
	}
	if ret == 0 {
		return needed, scmErrno(callErr)
	}
	return needed, errorSuccess
}

func (windowsSCMAPI) closeHandle(handle uintptr) {
	if handle != 0 && procCloseService.Find() == nil {
		_, _, _ = procCloseService.Call(handle)
	}
}
