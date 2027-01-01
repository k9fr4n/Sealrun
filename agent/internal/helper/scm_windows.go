//go:build windows

package helper

// The production SCM binding: syscall lazy-DLL calls to
// advapi32.dll only (OpenSCManagerW, OpenServiceW,
// QueryServiceStatus, ControlService, StartServiceW,
// CloseServiceHandle). No x/sys, no sc.exe, no PowerShell, no
// WMI. Handles are never inherited (none of these calls
// creates an inheritable handle here beyond the service
// objects themselves, which are closed on every path by the
// sequencer). Standard library only.

import (
	"syscall"
	"unsafe"
)

var (
	scmProcOpenManager    = advapi32.NewProc("OpenSCManagerW")
	scmProcOpenService    = advapi32.NewProc("OpenServiceW")
	scmProcQueryStatus    = advapi32.NewProc("QueryServiceStatus")
	scmProcControlService = advapi32.NewProc("ControlService")
	scmProcStartService   = advapi32.NewProc("StartServiceW")
	scmProcCloseHandle    = advapi32.NewProc("CloseServiceHandle")
	scmProcQueryStatusEx  = advapi32.NewProc("QueryServiceStatusEx")
	scmProcQueryConfig    = advapi32.NewProc("QueryServiceConfigW")
)

const scmControlStop = 1 // SERVICE_CONTROL_STOP

// serviceStatus mirrors the Win32 SERVICE_PROCESS_STATUS
// prefix the sequence reads (dwCurrentState is the second
// DWORD).
type serviceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

func scmErrno(err error) uint32 {
	if en, ok := err.(syscall.Errno); ok {
		return uint32(en)
	}
	return 0
}

type windowsSCMAPI struct{}

// newSCMController returns the production Windows controller.
func newSCMController() *scmController {
	return &scmController{api: windowsSCMAPI{}, pollInterval: scmPollInterval}
}

func (windowsSCMAPI) OpenManager(access uint32) (uintptr, uint32) {
	ret, _, callErr := scmProcOpenManager.Call(0, 0, uintptr(access))
	if ret == 0 {
		return 0, scmErrno(callErr)
	}
	return ret, 0
}

func (windowsSCMAPI) OpenService(manager uintptr, name string, access uint32) (uintptr, uint32) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, scErrNoService
	}
	ret, _, callErr := scmProcOpenService.Call(manager, uintptr(unsafe.Pointer(namePtr)), uintptr(access))
	if ret == 0 {
		return 0, scmErrno(callErr)
	}
	return ret, 0
}

func (windowsSCMAPI) QueryStatus(service uintptr) (uint32, uint32) {
	var status serviceStatus
	ret, _, callErr := scmProcQueryStatus.Call(service, uintptr(unsafe.Pointer(&status)))
	if ret == 0 {
		return 0, scmErrno(callErr)
	}
	return status.CurrentState, 0
}

func (windowsSCMAPI) ControlStop(service uintptr) uint32 {
	var status serviceStatus
	ret, _, callErr := scmProcControlService.Call(service, scmControlStop, uintptr(unsafe.Pointer(&status)))
	if ret == 0 {
		return scmErrno(callErr)
	}
	return 0
}

func (windowsSCMAPI) StartService(service uintptr) uint32 {
	// No arguments: lpNumberOfArguments 0, lpArguments NULL.
	// This command has no parameter beyond the service name,
	// and arguments are parameters.
	ret, _, callErr := scmProcStartService.Call(service, 0, 0)
	if ret == 0 {
		return scmErrno(callErr)
	}
	return 0
}

func (windowsSCMAPI) CloseHandle(handle uintptr) {
	if handle != 0 {
		_, _, _ = scmProcCloseHandle.Call(handle)
	}
}

// QueryStatusEx reads SERVICE_STATUS_PROCESS_INFO
// (SC_STATUS_PROCESS_INFO = 0): dwCurrentState is the
// second DWORD and dwWin32ExitCode the fourth.
func (windowsSCMAPI) QueryStatusEx(service uintptr) (uint32, uint32, uint32) {
	var buf [64]byte
	ret, _, callErr := scmProcQueryStatusEx.Call(service, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if ret == 0 {
		return 0, 0, scmErrno(callErr)
	}
	state := uint32(buf[4]) | uint32(buf[5])<<8 | uint32(buf[6])<<16 | uint32(buf[7])<<24
	win32Exit := uint32(buf[12]) | uint32(buf[13])<<8 | uint32(buf[14])<<16 | uint32(buf[15])<<24
	return state, win32Exit, 0
}

// QueryConfigStartType reads dwStartType, the second DWORD
// of QUERY_SERVICE_CONFIGW, sizing the buffer from the
// first call's required-length report.
func (windowsSCMAPI) QueryConfigStartType(service uintptr) (uint32, uint32) {
	var buf [4096]byte
	var needed uint32
	ret, _, callErr := scmProcQueryConfig.Call(
		service, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), uintptr(unsafe.Pointer(&needed)))
	if ret == 0 {
		code := scmErrno(callErr)
		if code != 122 { // ERROR_INSUFFICIENT_BUFFER
			return 0, code
		}
		if needed == 0 || needed > 1<<20 {
			return 0, code
		}
		big := make([]byte, needed)
		ret, _, callErr = scmProcQueryConfig.Call(
			service, uintptr(unsafe.Pointer(&big[0])), uintptr(len(big)), uintptr(unsafe.Pointer(&needed)))
		if ret == 0 {
			return 0, scmErrno(callErr)
		}
		startType := uint32(big[4]) | uint32(big[5])<<8 | uint32(big[6])<<16 | uint32(big[7])<<24
		return startType, 0
	}
	startType := uint32(buf[4]) | uint32(buf[5])<<8 | uint32(buf[6])<<16 | uint32(buf[7])<<24
	return startType, 0
}
