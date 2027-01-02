//go:build windows

package helper

import (
	"context"
	"syscall"
	"unsafe"
)

// The Windows reboot initiator (issue #70): enable
// SeShutdownPrivilege on this process's token for the call
// only, invoke InitiateSystemShutdownEx with no machine
// name, no message, timeout 0, forceAppsClosed false and
// rebootAfterShutdown true, then disable the privilege and
// close the token handle on every path (deferred). The
// privilege is machine-wide while enabled, which is why it
// is enabled around the single initiation call only.
var (
	shutdownProcOpenProcessToken       = advapi32.NewProc("OpenProcessToken")
	shutdownProcLookupPrivilegeValue   = advapi32.NewProc("LookupPrivilegeValueW")
	shutdownProcAdjustTokenPrivileges  = advapi32.NewProc("AdjustTokenPrivileges")
	shutdownProcInitiateSystemShutdown = advapi32.NewProc("InitiateSystemShutdownExW")
	shutdownProcCloseHandle            = advapi32.NewProc("CloseHandle")
)

const (
	tokenAdjustPrivileges = 0x0020 // TOKEN_ADJUST_PRIVILEGES
	// TOKEN_QUERY (0x0008) is the existing tokenQuery constant
	// from endpoint_windows.go in this package.
	sePrivilegeEnabled  = 0x00000002
	errPrivilegeNotHeld = 1314 // ERROR_PRIVILEGE_NOT_HELD
)

type luidStruct struct {
	LowPart  uint32
	HighPart int32
}

type luidAndAttributes struct {
	Luid       luidStruct
	Attributes uint32
}

type tokenPrivileges struct {
	PrivilegeCount uint32
	Privileges     [1]luidAndAttributes
}

// windowsShutdownInitiator is the production initiator.
type windowsShutdownInitiator struct{}

func (windowsShutdownInitiator) Initiate(_ context.Context, reasonCode string) rebootInitiateKind {
	flags := windowsShutdownFlags(reasonCode)
	// GetCurrentProcess returns the pseudo-handle -1.
	token, code := openProcessTokenForShutdown()
	if code != 0 {
		return mapWindowsShutdownError(code)
	}
	defer func() { _, _, _ = shutdownProcCloseHandle.Call(token) }()
	enabled, code := adjustShutdownPrivilege(token, true)
	if code != 0 {
		return mapWindowsShutdownError(code)
	}
	if enabled {
		defer func() { _, _ = adjustShutdownPrivilege(token, false) }()
	}
	// InitiateSystemShutdownExW(NULL, NULL, 0, FALSE, TRUE, flags)
	ret, _, callErr := shutdownProcInitiateSystemShutdown.Call(0, 0, 0, 0, 1, uintptr(flags))
	if ret == 0 {
		return mapWindowsShutdownError(scmErrno(callErr))
	}
	return rebootOK
}

func openProcessTokenForShutdown() (uintptr, uint32) {
	var token uintptr
	ret, _, callErr := shutdownProcOpenProcessToken.Call(
		uintptr(^uintptr(0)), // pseudo-handle for the current process
		uintptr(tokenAdjustPrivileges|tokenQuery),
		uintptr(unsafe.Pointer(&token)),
	)
	if ret == 0 {
		return 0, scmErrno(callErr)
	}
	return token, 0
}

// adjustShutdownPrivilege enables or disables
// SeShutdownPrivilege. It reports whether the privilege is
// enabled after an enable call (AdjustTokenPrivileges can
// succeed while not assigning the privilege, surfaced via
// GetLastError-equivalent ERROR_NOT_ALL_ASSIGNED = 1300).
func adjustShutdownPrivilege(token uintptr, enable bool) (bool, uint32) {
	namePtr, err := syscall.UTF16PtrFromString("SeShutdownPrivilege")
	if err != nil {
		return false, 5
	}
	var luid luidStruct
	ret, _, callErr := shutdownProcLookupPrivilegeValue.Call(
		0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&luid)))
	if ret == 0 {
		return false, scmErrno(callErr)
	}
	attrs := uint32(0)
	if enable {
		attrs = sePrivilegeEnabled
	}
	tp := tokenPrivileges{PrivilegeCount: 1, Privileges: [1]luidAndAttributes{{Luid: luid, Attributes: attrs}}}
	ret, _, callErr = shutdownProcAdjustTokenPrivileges.Call(
		token, 0, uintptr(unsafe.Pointer(&tp)), 0, 0, 0)
	if ret == 0 {
		return false, scmErrno(callErr)
	}
	// ERROR_NOT_ALL_ASSIGNED (1300) is reported through the
	// call-error return even on a TRUE return in Go's
	// syscall layer when the last error is set; treat a
	// non-enabling adjust as a denial on the enable path.
	if enable {
		if en, ok := callErr.(syscall.Errno); ok && uint32(en) == 1300 {
			return false, 1300
		}
	}
	return enable, 0
}
