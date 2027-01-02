//go:build windows

package cli

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"
)

// currentBootIDHash returns the lowercase hex SHA-256 of the
// Windows boot identity: the BootTime from
// NtQuerySystemInformation(SystemTimeOfDayInformation),
// rendered as decimal 100-ns intervals since 1601 (issue
// #70). The raw value is never logged or returned; failures
// return ("", err) so the caller treats the identity as
// unavailable honestly.
var procNtQuerySystemInformation = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQuerySystemInformation")

const systemTimeOfDayInformation = 3

func currentBootIDHash() (string, error) {
	var buf [48]byte
	ret, _, callErr := procNtQuerySystemInformation.Call(
		uintptr(systemTimeOfDayInformation),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		0,
	)
	if ret != 0 {
		return "", fmt.Errorf("boot identity query failed: %v", callErr)
	}
	bootTime := int64(binary.LittleEndian.Uint64(buf[0:8]))
	if bootTime <= 0 {
		return "", fmt.Errorf("boot identity query returned an invalid value")
	}
	return bootTimeHashText(bootTime), nil
}
