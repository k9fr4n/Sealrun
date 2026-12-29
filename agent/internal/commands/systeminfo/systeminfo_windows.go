//go:build windows

package systeminfo

import (
	"syscall"
	"unsafe"
)

// Native Windows collection via syscall.NewLazyDLL only: no x/sys
// windows package, no registry, no WMI, no shell. unsafe use is confined
// to this file: it builds the RTL_OSVERSIONINFOEXW struct whose layout
// RtlGetVersion requires, and passes its address to the API.

// rtlOSVersionInfoExW mirrors the Windows RTL_OSVERSIONINFOEXW layout
// (284 bytes). dwOSVersionInfoSize must be set to the struct size.
type rtlOSVersionInfoExW struct {
	DwOSVersionInfoSize uint32
	DwMajorVersion      uint32
	DwMinorVersion      uint32
	DwBuildNumber       uint32
	DwPlatformID        uint32
	SzCSDVersion        [128]uint16
	WServicePackMajor   uint16
	WServicePackMinor   uint16
	WSuiteMask          uint16
	WProductType        byte
	WReserved           byte
}

var (
	procRtlGetVersion  = syscall.NewLazyDLL("ntdll.dll").NewProc("RtlGetVersion")
	procGetTickCount64 = syscall.NewLazyDLL("kernel32.dll").NewProc("GetTickCount64")
)

// newCollector wires the Windows collector.
func newCollector() *collector {
	c := newCollectorFields("windows")
	c.windowsVersion = rtlVersion
	c.tickCount64 = tickCount64Millis
	return c
}

// rtlVersion calls ntdll RtlGetVersion. A Find error, a non-zero
// NTSTATUS or a zero major version is a field failure (ok == false).
func rtlVersion() (major, minor, build uint32, ok bool) {
	if err := procRtlGetVersion.Find(); err != nil {
		return 0, 0, 0, false
	}
	info := rtlOSVersionInfoExW{
		DwOSVersionInfoSize: uint32(unsafe.Sizeof(rtlOSVersionInfoExW{})),
	}
	ret, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&info)))
	if int32(ret) != 0 {
		return 0, 0, 0, false
	}
	if info.DwMajorVersion == 0 {
		return 0, 0, 0, false
	}
	return info.DwMajorVersion, info.DwMinorVersion, info.DwBuildNumber, true
}

// tickCount64Millis calls kernel32 GetTickCount64. A Find error is a
// field failure (ok == false).
func tickCount64Millis() (uint64, bool) {
	if err := procGetTickCount64.Find(); err != nil {
		return 0, false
	}
	ret, _, _ := procGetTickCount64.Call()
	return uint64(ret), true
}
