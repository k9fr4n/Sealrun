//go:build windows

package helper

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"syscall"
	"unsafe"
)

// helperBootIDHash returns the lowercase hex SHA-256 of
// the Windows boot identity: the BootTime from
// NtQuerySystemInformation(SystemTimeOfDayInformation),
// rendered as decimal 100-ns intervals since 1601 (the
// same rendering the agent-side reboot proof uses). The
// raw value is never returned.
var procNtQuerySystemInformationHelper = syscall.NewLazyDLL("ntdll.dll").NewProc("NtQuerySystemInformation")

const systemTimeOfDayInformationHelper = 3

func helperBootIDHash() (string, error) {
	var buf [48]byte
	ret, _, callErr := procNtQuerySystemInformationHelper.Call(
		uintptr(systemTimeOfDayInformationHelper),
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
	sum := sha256.Sum256([]byte(strconv.FormatInt(bootTime, 10)))
	return hex.EncodeToString(sum[:]), nil
}
