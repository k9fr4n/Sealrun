//go:build windows

package main

import (
	"time"
	"unsafe"
)

// Process-creation-time derivation for the ready line's
// started_at (S-NEW2): GetProcessTimes on the current-process
// pseudo-handle, FILETIME converted exactly like the helper's
// backend_terminate_windows.go filetimeToTimeTerminate
// (100ns intervals since 1601, truncated to seconds). On any
// failure the fallback is time.Now truncated to seconds —
// best effort, documented; the 20-char RFC3339 shape is kept
// either way. All four FILETIME pointers are passed (none
// NULL): NULL pointers crash with an access violation on
// this Windows build, and the all-pointers form mirrors the
// helper's processTimes; exit/kernel/user values are discarded.

var procGetCurrentProcess = kernel32Fixture.NewProc("GetCurrentProcess")
var procGetProcessTimes = kernel32Fixture.NewProc("GetProcessTimes")

type filetime struct {
	Low  uint32
	High uint32
}

func processStartedAt() time.Time {
	now := time.Now()
	handle, _, _ := procGetCurrentProcess.Call()
	var creation, exit, kernel, user filetime
	r1, _, _ := procGetProcessTimes.Call(
		handle,
		uintptr(unsafe.Pointer(&creation)),
		uintptr(unsafe.Pointer(&exit)),
		uintptr(unsafe.Pointer(&kernel)),
		uintptr(unsafe.Pointer(&user)),
	)
	if r1 == 0 {
		return now
	}
	ft := uint64(creation.High)<<32 | uint64(creation.Low)
	const unixEpochOffset100ns = 11644473600 * 10000000
	if ft < unixEpochOffset100ns {
		return now
	}
	sec := (ft - unixEpochOffset100ns) / 10000000
	if sec > 253402300799 {
		return now
	}
	return time.Unix(int64(sec), 0).UTC()
}
