package storagevolumes

import (
	"errors"
	"syscall"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

const (
	fileReadOnlyVolume = 0x00080000
	errorNotReady      = syscall.Errno(21)
	// nameChars is MAX_PATH+1.
	nameChars = 261
)

var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	procGetLogicalDriveString = kernel32.NewProc("GetLogicalDriveStringsW")
	procGetDriveType          = kernel32.NewProc("GetDriveTypeW")
	procGetVolumeInformation  = kernel32.NewProc("GetVolumeInformationW")
	procGetVolumeName         = kernel32.NewProc("GetVolumeNameForVolumeMountPointW")
	procGetDiskFreeSpaceEx    = kernel32.NewProc("GetDiskFreeSpaceExW")
)

func hostEnumerator() (string, enumerator) {
	return "windows", windowsEnumerator(windowsAPI{
		driveStrings: driveStrings,
		driveType:    driveType,
		information:  information,
		volumeName:   volumeName,
		diskSpace:    diskSpace,
	})
}

func errorReason(err error) datacontract.Reason {
	switch {
	case errors.Is(err, syscall.ERROR_ACCESS_DENIED):
		return datacontract.ReasonPermissionDenied
	case errors.Is(err, errorNotReady):
		return datacontract.ReasonSourceUnavailable
	case errors.Is(err, syscall.ERROR_PATH_NOT_FOUND), errors.Is(err, syscall.ERROR_FILE_NOT_FOUND):
		return datacontract.ReasonNotFound
	}
	return datacontract.ReasonSourceUnavailable
}

func driveStrings() ([]uint16, bool) {
	if procGetLogicalDriveString.Find() != nil {
		return nil, false
	}
	// 26 drives of four units each, and the final NUL.
	var buffer [105]uint16
	n, _, _ := procGetLogicalDriveString.Call(uintptr(len(buffer)), uintptr(unsafe.Pointer(&buffer[0])))
	if n == 0 || n >= uintptr(len(buffer)) {
		return nil, false
	}
	return buffer[:n], true
}

func driveType(root string) uint32 {
	p, err := syscall.UTF16PtrFromString(root)
	if err != nil || procGetDriveType.Find() != nil {
		return driveUnknown
	}
	ret, _, _ := procGetDriveType.Call(uintptr(unsafe.Pointer(p)))
	return uint32(ret)
}

func information(root string) volumeInfo {
	p, err := syscall.UTF16PtrFromString(root)
	if err != nil || procGetVolumeInformation.Find() != nil {
		return volumeInfo{reason: datacontract.ReasonSourceUnavailable}
	}
	var flags uint32
	var filesystem [nameChars]uint16
	ret, _, callErr := procGetVolumeInformation.Call(
		uintptr(unsafe.Pointer(p)), 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&flags)),
		uintptr(unsafe.Pointer(&filesystem[0])), uintptr(len(filesystem)))
	if ret == 0 {
		return volumeInfo{reason: errorReason(callErr)}
	}
	return volumeInfo{filesystem: syscall.UTF16ToString(filesystem[:]), readOnly: flags&fileReadOnlyVolume != 0}
}

func volumeName(root string) (string, bool) {
	p, err := syscall.UTF16PtrFromString(root)
	if err != nil || procGetVolumeName.Find() != nil {
		return "", false
	}
	var name [nameChars]uint16
	ret, _, _ := procGetVolumeName.Call(
		uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)))
	if ret == 0 {
		return "", false
	}
	return syscall.UTF16ToString(name[:]), true
}

func diskSpace(root string) capacity {
	p, err := syscall.UTF16PtrFromString(root)
	if err != nil || procGetDiskFreeSpaceEx.Find() != nil {
		return capacity{reason: datacontract.ReasonSourceUnavailable}
	}
	var callerFree, total, totalFree uint64
	ret, _, callErr := procGetDiskFreeSpaceEx.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&callerFree)),
		uintptr(unsafe.Pointer(&total)),
		uintptr(unsafe.Pointer(&totalFree)))
	if ret == 0 {
		return capacity{reason: errorReason(callErr)}
	}
	// A per-user quota can make the total smaller than the free space
	// of the volume; that is reported as invalid rather than adjusted.
	return capacityOf(1, total, totalFree, callerFree)
}
