package softwareinventory

import (
	"runtime"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// The production Windows wiring: standard-library lazy-DLL
// calls to advapi32.dll only. Exactly the machine-wide
// uninstall key is opened, with KEY_READ plus the view
// flag and nothing more; handles are closed by the backend
// logic on every path and never inherited.

var advapi32dll = syscall.NewLazyDLL("advapi32.dll")

var (
	procRegOpenKeyExW    = advapi32dll.NewProc("RegOpenKeyExW")
	procRegEnumKeyExW    = advapi32dll.NewProc("RegEnumKeyExW")
	procRegQueryValueExW = advapi32dll.NewProc("RegQueryValueExW")
	procRegCloseKey      = advapi32dll.NewProc("RegCloseKey")
)

const (
	hklm               = 0x80000002 // HKEY_LOCAL_MACHINE (0x80000000 is HKEY_CLASSES_ROOT)
	uninstallKeyPath   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	errorMoreData      = 234
	maxEnumNameChars   = 256
	maxQueryAllocBytes = 1 << 20
)

func hostBackend() Backend {
	return &windowsBackend{api: windowsNativeAPI{}, goarch: runtime.GOARCH}
}

type windowsNativeAPI struct{}

func regStatus(ret uintptr, callErr error) uint32 {
	if ret == 0 && callErr == nil {
		return winSuccess
	}
	if ret != 0 {
		return uint32(ret)
	}
	if errno, ok := callErr.(syscall.Errno); ok {
		return uint32(errno)
	}
	return 1
}

func (windowsNativeAPI) openUninstall(viewFlag uint32) (uintptr, uint32) {
	if procRegOpenKeyExW.Find() != nil {
		return 0, 1
	}
	pathPtr, err := syscall.UTF16PtrFromString(uninstallKeyPath)
	if err != nil {
		return 0, 1
	}
	var handle uintptr
	ret, _, callErr := procRegOpenKeyExW.Call(
		hklm, uintptr(unsafe.Pointer(pathPtr)), 0,
		uintptr(keyRead|viewFlag), uintptr(unsafe.Pointer(&handle)))
	if status := regStatus(ret, nil); status != winSuccess {
		return 0, status
	}
	_ = callErr
	return handle, winSuccess
}

func (windowsNativeAPI) enumSubKey(handle uintptr, index uint32) (string, uint32) {
	if procRegEnumKeyExW.Find() != nil {
		return "", 1
	}
	buffer := make([]uint16, maxEnumNameChars)
	sizeChars := uint32(maxEnumNameChars)
	ret, _, _ := procRegEnumKeyExW.Call(
		handle, uintptr(index),
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&sizeChars)),
		0, 0, 0, 0)
	if uint32(ret) == winErrorNoMoreItems {
		return "", winErrorNoMoreItems
	}
	if ret != 0 {
		return "", uint32(ret)
	}
	if int(sizeChars) > len(buffer) {
		return "", errorMoreData
	}
	return string(utf16.Decode(buffer[:sizeChars])), winSuccess
}

func (windowsNativeAPI) openSubKey(handle uintptr, name string, viewFlag uint32) (uintptr, uint32) {
	if procRegOpenKeyExW.Find() != nil {
		return 0, 1
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, 1
	}
	var subHandle uintptr
	ret, _, _ := procRegOpenKeyExW.Call(
		handle, uintptr(unsafe.Pointer(namePtr)), 0,
		uintptr(keyRead|viewFlag), uintptr(unsafe.Pointer(&subHandle)))
	if ret != 0 {
		return 0, uint32(ret)
	}
	return subHandle, winSuccess
}

func (windowsNativeAPI) queryValue(handle uintptr, name string) (uint32, []byte, uint32) {
	if procRegQueryValueExW.Find() != nil {
		return 0, nil, 1
	}
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, nil, 1
	}
	// Sizing probe: a null data pointer reports the type
	// and the required byte count.
	var valueType, needed uint32
	ret, _, _ := procRegQueryValueExW.Call(
		handle, uintptr(unsafe.Pointer(namePtr)), 0,
		uintptr(unsafe.Pointer(&valueType)), 0,
		uintptr(unsafe.Pointer(&needed)))
	if ret != 0 {
		return valueType, nil, uint32(ret)
	}
	if needed == 0 {
		return valueType, nil, winSuccess
	}
	if needed > maxQueryAllocBytes {
		// Absurdly large for a display string; the field
		// degrades as unusable instead of allocating to an
		// attacker-chosen size. Retained bytes are capped
		// at maxValueBytes below.
		return valueType, nil, errorMoreData
	}
	buffer := make([]byte, needed)
	size := needed
	ret, _, _ = procRegQueryValueExW.Call(
		handle, uintptr(unsafe.Pointer(namePtr)), 0,
		uintptr(unsafe.Pointer(&valueType)),
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)))
	if ret != 0 {
		return valueType, nil, uint32(ret)
	}
	if size > needed {
		size = needed
	}
	take := int(size)
	if take > maxValueBytes {
		take = maxValueBytes
	}
	retained := append([]byte(nil), buffer[:take]...)
	return valueType, retained, winSuccess
}

func (windowsNativeAPI) closeHandle(handle uintptr) {
	if handle != 0 && procRegCloseKey.Find() == nil {
		_, _, _ = procRegCloseKey.Call(handle)
	}
}
