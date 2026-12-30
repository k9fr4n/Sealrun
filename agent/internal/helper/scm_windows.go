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
