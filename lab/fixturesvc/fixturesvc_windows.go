//go:build windows

package main

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

// Windows SCM hosting for the fixture service, hand-rolled
// over stdlib syscall lazy advapi32 bindings (mirroring
// agent/internal/winservice, which lab code cannot import).

var advapi32 = syscall.NewLazyDLL("advapi32.dll")

var (
	procStartServiceCtrlDispatcherW   = advapi32.NewProc("StartServiceCtrlDispatcherW")
	procRegisterServiceCtrlHandlerExW = advapi32.NewProc("RegisterServiceCtrlHandlerExW")
	procSetServiceStatus              = advapi32.NewProc("SetServiceStatus")
)

const (
	stateStopped      = 1 // SERVICE_STOPPED
	stateStartPending = 2 // SERVICE_START_PENDING
	stateStopPending  = 3 // SERVICE_STOP_PENDING
	stateRunning      = 4 // SERVICE_RUNNING

	acceptStop     = 0x00000001 // SERVICE_ACCEPT_STOP
	acceptShutdown = 0x00000004 // SERVICE_ACCEPT_SHUTDOWN

	controlStop        = 0x00000001 // SERVICE_CONTROL_STOP
	controlInterrogate = 0x00000004 // SERVICE_CONTROL_INTERROGATE
	controlShutdown    = 0x00000005 // SERVICE_CONTROL_SHUTDOWN

	errorFailedServiceControllerConnect = 1063
)

// svcStatusT mirrors the Win32 SERVICE_STATUS structure.
type svcStatusT struct {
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

var (
	svcMu         sync.Mutex
	svcName       string
	svcStatePath  string
	svcHandle     uintptr
	svcLastStatus svcStatusT
	svcStopOnce   sync.Once
	svcStopCh     = make(chan struct{})
	svcMainThunk  = syscall.NewCallback(serviceMainThunk)
	svcCtrlThunk  = syscall.NewCallback(controlHandlerThunk)
)

func serviceMainThunk(argc uintptr, argv unsafe.Pointer) uintptr {
	serviceMain()
	return 0
}

func controlHandlerThunk(control uint32, eventType uint32, eventData unsafe.Pointer, contextPtr unsafe.Pointer) uintptr {
	onControl(control)
	return 0 // ERROR_SUCCESS
}

func setServiceStatus(st svcStatusT) {
	svcMu.Lock()
	svcLastStatus = st
	handle := svcHandle
	svcMu.Unlock()
	if handle != 0 {
		_, _, _ = procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&st)))
	}
}

func onControl(control uint32) {
	switch control {
	case controlStop, controlShutdown:
		setServiceStatus(svcStatusT{
			ServiceType: 0x10, CurrentState: stateStopPending,
			CheckPoint: 1, WaitHint: 5000,
		})
		logReceipt(svcStatePath, "stop_pending", svcName)
		svcStopOnce.Do(func() { close(svcStopCh) })
	case controlInterrogate:
		svcMu.Lock()
		st := svcLastStatus
		handle := svcHandle
		svcMu.Unlock()
		if handle != 0 {
			if st.CurrentState == stateStartPending {
				st.CheckPoint++
				svcMu.Lock()
				svcLastStatus = st
				svcMu.Unlock()
			}
			_, _, _ = procSetServiceStatus.Call(handle, uintptr(unsafe.Pointer(&st)))
		}
	default:
		// Unknown or unsupported control: ignore.
	}
}

func serviceMain() {
	namePtr, err := syscall.UTF16PtrFromString(svcName)
	if err != nil {
		return
	}
	r1, _, lerr := procRegisterServiceCtrlHandlerExW.Call(
		uintptr(unsafe.Pointer(namePtr)), svcCtrlThunk, 0)
	runtime.KeepAlive(namePtr)
	if r1 == 0 {
		fmt.Fprintf(os.Stderr, "fixturesvc: RegisterServiceCtrlHandlerExW failed: %v\n", lerr)
		return
	}
	svcMu.Lock()
	svcHandle = r1
	svcMu.Unlock()

	setServiceStatus(svcStatusT{
		ServiceType: 0x10, CurrentState: stateStartPending,
		CheckPoint: 1, WaitHint: 30000,
	})
	logReceipt(svcStatePath, "start_pending", svcName)
	setServiceStatus(svcStatusT{
		ServiceType:      0x10,
		CurrentState:     stateRunning,
		ControlsAccepted: acceptStop | acceptShutdown,
	})
	logReceipt(svcStatePath, "running", svcName)

	<-svcStopCh

	logReceipt(svcStatePath, "stopped", svcName)
	setServiceStatus(svcStatusT{
		ServiceType:   0x10,
		CurrentState:  stateStopped,
		Win32ExitCode: 0,
	})
}

// runPlatform dispatches into the SCM when launched by it;
// otherwise it runs the foreground fallback with receipts.
func runPlatform(name, statePath string) int {
	svcName = name
	svcStatePath = statePath
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fixturesvc: invalid service name: %v\n", err)
		return 2
	}
	table := [2]svcTableEntry{
		{ServiceName: namePtr, ServiceMain: svcMainThunk},
		{ServiceName: nil, ServiceMain: 0},
	}
	r1, _, lerr := procStartServiceCtrlDispatcherW.Call(uintptr(unsafe.Pointer(&table[0])))
	runtime.KeepAlive(namePtr)
	if r1 != 0 {
		return 0
	}
	if errno, ok := lerr.(syscall.Errno); !ok || uint32(errno) != errorFailedServiceControllerConnect {
		fmt.Fprintf(os.Stderr, "fixturesvc: service dispatcher unavailable (%v); foreground fallback\n", lerr)
	}
	// Foreground fallback (not SCM-launched): same receipts,
	// blocks until SIGINT/SIGTERM via the signal channel.
	logReceipt(statePath, "start_pending", name)
	logReceipt(statePath, "running", name)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	logReceipt(statePath, "stop_pending", name)
	logReceipt(statePath, "stopped", name)
	return 0
}
