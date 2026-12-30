// Windows service hosting bindings: the service dispatcher
// entry point, control-handler registration and status
// reporting, through syscall lazy DLLs in the standard
// library only (no x/sys dependency). A process hosts at
// most one service, so the dispatcher callbacks reach the
// active host through package-level slots.
package winservice

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	advapi32dll = syscall.NewLazyDLL("advapi32.dll")

	procStartServiceCtrlDispatcherW   = advapi32dll.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = advapi32dll.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi32dll.NewProc("SetServiceStatus")
)

const errorFailedServiceControllerConnect = 1063

// svcStatus mirrors the Win32 SERVICE_STATUS structure.
type svcStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

// svcTableEntry mirrors SERVICE_TABLE_ENTRY.
type svcTableEntry struct {
	ServiceName *uint16
	ServiceMain uintptr
}

// Package-level slots for the single hosted service.
var (
	activeMain    func()
	activeHandler func(control uint32)
)

// serviceMainThunk is the dispatcher callback (service main
// function signature). It runs the active host's execute on
// the dispatcher-owned thread. NewCallback requires exactly
// one uintptr-sized result, hence the return value.
func serviceMainThunk(argc uintptr, argv unsafe.Pointer) uintptr {
	if activeMain != nil {
		activeMain()
	}
	return 0
}

// controlHandlerThunk is the registered control callback.
func controlHandlerThunk(control uint32, eventType uint32, eventData unsafe.Pointer, contextPtr unsafe.Pointer) uintptr {
	if activeHandler != nil {
		activeHandler(control)
	}
	return 0 // ERROR_SUCCESS
}

var (
	serviceMainCallback    = syscall.NewCallback(serviceMainThunk)
	controlHandlerCallback = syscall.NewCallback(controlHandlerThunk)
)

type windowsAPI struct {
	name   string
	handle uintptr
}

func platformAPI() API { return &windowsAPI{} }

// SetName records the hosted service name for dispatcher
// table construction and handler registration.
func (a *windowsAPI) SetName(name string) { a.name = name }

// Dispatch blocks in the service dispatcher until the
// service stops. ERROR_FAILED_SERVICE_CONTROLLER_CONNECT
// (not SCM-launched) maps to ErrNotService; any other
// dispatcher failure is reported as a plain error, which
// Main treats the same way (foreground fallback).
func (a *windowsAPI) Dispatch(main func()) error {
	activeMain = main
	namePtr, err := syscall.UTF16PtrFromString(a.name)
	if err != nil {
		return fmt.Errorf("winservice: invalid service name")
	}
	table := [2]svcTableEntry{
		{ServiceName: namePtr, ServiceMain: serviceMainCallback},
		{ServiceName: nil, ServiceMain: 0},
	}
	r1, _, lerr := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	runtime.KeepAlive(namePtr)
	activeMain = nil
	if r1 != 0 {
		return nil
	}
	if errnoCode(lerr) == errorFailedServiceControllerConnect {
		return ErrNotService
	}
	return fmt.Errorf("winservice: service dispatcher unavailable (%v)", lerr)
}

func (a *windowsAPI) RegisterHandler(handler func(control uint32)) (uintptr, error) {
	activeHandler = handler
	namePtr, err := syscall.UTF16PtrFromString(a.name)
	if err != nil {
		return 0, fmt.Errorf("winservice: invalid service name")
	}
	r1, _, lerr := procRegisterServiceCtrlHandlerExW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		controlHandlerCallback,
		0,
	)
	runtime.KeepAlive(namePtr)
	if r1 == 0 {
		return 0, fmt.Errorf("winservice: cannot register control handler (%v)", lerr)
	}
	a.handle = r1
	return r1, nil
}

func (a *windowsAPI) SetStatus(handle uintptr, status Status) error {
	st := svcStatus{
		ServiceType:             0x10, // SERVICE_WIN32_OWN_PROCESS
		CurrentState:            status.State,
		ControlsAccepted:        status.ControlsAccepted,
		Win32ExitCode:           status.Win32ExitCode,
		ServiceSpecificExitCode: 0,
		CheckPoint:              status.CheckPoint,
		WaitHint:                status.WaitHint,
	}
	r1, _, lerr := procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&st)))
	if r1 == 0 {
		return fmt.Errorf("winservice: cannot set service status (%v)", lerr)
	}
	return nil
}

func errnoCode(err error) int {
	if err == nil {
		return 0
	}
	if en, ok := err.(syscall.Errno); ok {
		return int(en)
	}
	return -1
}
