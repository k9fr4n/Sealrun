package systemresources

import (
	"syscall"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGetSystemInfo        = kernel32.NewProc("GetSystemInfo")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
)

// systemInfo mirrors SYSTEM_INFO.
type systemInfo struct {
	processorArchitecture     uint16
	reserved                  uint16
	pageSize                  uint32
	minimumApplicationAddress uintptr
	maximumApplicationAddress uintptr
	activeProcessorMask       uintptr
	numberOfProcessors        uint32
	processorType             uint32
	allocationGranularity     uint32
	processorLevel            uint16
	processorRevision         uint16
}

// memoryStatusEx mirrors MEMORYSTATUSEX; length must be its size.
type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

func hostSource() source {
	return windowsSource(windowsAPI{
		processorCount: processorCount,
		systemTimes:    systemTimes,
		memoryStatus:   globalMemoryStatus,
	})
}

func processorCount() (uint32, bool) {
	if procGetSystemInfo.Find() != nil {
		return 0, false
	}
	var info systemInfo
	// GetSystemInfo returns nothing.
	_, _, _ = procGetSystemInfo.Call(uintptr(unsafe.Pointer(&info)))
	return info.numberOfProcessors, info.numberOfProcessors > 0
}

func systemTimes() (uint64, uint64, uint64, bool) {
	if procGetSystemTimes.Find() != nil {
		return 0, 0, 0, false
	}
	var idle, kernel, user syscall.Filetime
	ret, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idle)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)))
	ticks := func(f syscall.Filetime) uint64 {
		return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime)
	}
	return ticks(idle), ticks(kernel), ticks(user), ret != 0
}

func globalMemoryStatus() (memoryStatus, bool) {
	if procGlobalMemoryStatusEx.Find() != nil {
		return memoryStatus{}, false
	}
	status := memoryStatusEx{length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	ret, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status)))
	return memoryStatus{
		totalPhys:     status.totalPhys,
		availPhys:     status.availPhys,
		totalPageFile: status.totalPageFile,
		availPageFile: status.availPageFile,
	}, ret != 0
}
