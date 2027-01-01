package sessionlist

import (
	"errors"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// The production Windows wiring: standard-library lazy-DLL
// calls to wtsapi32.dll only, against the local server
// (NULL handle). Every returned buffer is copied out and
// freed with WTSFreeMemory on all paths. Only the pinned
// information classes are ever requested.

var wtsapi32dll = syscall.NewLazyDLL("wtsapi32.dll")

var (
	procWTSEnumerateSessionsW       = wtsapi32dll.NewProc("WTSEnumerateSessionsW")
	procWTSQuerySessionInformationW = wtsapi32dll.NewProc("WTSQuerySessionInformationW")
	procWTSFreeMemory               = wtsapi32dll.NewProc("WTSFreeMemory")
)

const (
	maxEnumeratedSessions = 10000
	maxQueryBytes         = 64 << 10
)

func hostBackend() Backend {
	return &windowsBackend{api: wtsNativeAPI{}}
}

type wtsNativeAPI struct{}

// wtsSessionInfoW mirrors WTS_SESSION_INFO_W on 64-bit
// Windows: DWORD, padding, pointer, DWORD state.
type wtsSessionInfoW struct {
	sessionID uint32
	_         uint32
	namePtr   *uint16
	state     int32
	_         uint32
}

// errnoOf extracts the Windows error code a lazy-DLL
// Call reported through its third return value. Reading
// it there (not via a separate last-error call) is the
// only reliable source: the error belongs to the thread
// that made the call.
func errnoOf(err error) uint32 {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uint32(errno)
	}
	return 0
}

// enumerateFailureCode derives the failure code for a
// failed BOOL-returning WTS call from its captured errno.
func enumerateFailureCode(ret uintptr, callErr error) uint32 {
	if ret != 0 {
		return 1
	}
	if code := errnoOf(callErr); code != 0 {
		return code
	}
	return 1
}

func (wtsNativeAPI) enumerate() ([]wtsSessionEntry, uint32) {
	if procWTSEnumerateSessionsW.Find() != nil || procWTSFreeMemory.Find() != nil {
		return nil, 1
	}
	var buffer unsafe.Pointer
	var count uint32
	ret, _, callErr := procWTSEnumerateSessionsW.Call(
		0, 0, 1, uintptr(unsafe.Pointer(&buffer)), uintptr(unsafe.Pointer(&count)))
	if ret == 0 || buffer == nil {
		return nil, enumerateFailureCode(ret, callErr)
	}
	defer procWTSFreeMemory.Call(uintptr(buffer))
	if count > maxEnumeratedSessions {
		return nil, 1
	}
	entries := make([]wtsSessionEntry, 0, count)
	stride := unsafe.Sizeof(wtsSessionInfoW{})
	for i := uint32(0); i < count; i++ {
		ptr := unsafe.Add(buffer, int(i)*int(stride))
		entry := (*wtsSessionInfoW)(ptr)
		entries = append(entries, wtsSessionEntry{id: entry.sessionID, state: entry.state})
	}
	return entries, 0
}

// queryRaw runs one WTSQuerySessionInformationW query and
// returns a bounded copy of the returned bytes.
func (wtsNativeAPI) queryRaw(sessionID uint32, class uint32) ([]byte, bool) {
	if procWTSQuerySessionInformationW.Find() != nil || procWTSFreeMemory.Find() != nil {
		return nil, false
	}
	var buffer unsafe.Pointer
	var returned uint32
	ret, _, callErr := procWTSQuerySessionInformationW.Call(
		0, uintptr(sessionID), uintptr(class),
		uintptr(unsafe.Pointer(&buffer)), uintptr(unsafe.Pointer(&returned)))
	_ = callErr // any failure degrades this session's field to unknown; the errno changes no mapping
	if ret == 0 || buffer == nil || returned == 0 || returned > maxQueryBytes {
		if buffer != nil {
			procWTSFreeMemory.Call(uintptr(buffer))
		}
		return nil, false
	}
	defer procWTSFreeMemory.Call(uintptr(buffer))
	raw := unsafe.Slice((*byte)(buffer), int(returned))
	return append([]byte(nil), raw...), true
}

func (a wtsNativeAPI) queryText(sessionID uint32, class uint32) (string, bool) {
	raw, ok := a.queryRaw(sessionID, class)
	if !ok || len(raw)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	end := len(units)
	for i, unit := range units {
		if unit == 0 {
			end = i
			break
		}
	}
	return string(utf16.Decode(units[:end])), true
}

func (a wtsNativeAPI) queryLogonTime(sessionID uint32) (uint64, bool) {
	raw, ok := a.queryRaw(sessionID, wtsLogonTime)
	if !ok || len(raw) < 8 {
		return 0, false
	}
	var value uint64
	for i := 0; i < 8; i++ {
		value |= uint64(raw[i]) << (8 * i)
	}
	return value, true
}

func (a wtsNativeAPI) queryProtocol(sessionID uint32) (uint32, bool) {
	raw, ok := a.queryRaw(sessionID, wtsClientProtocolType)
	if !ok || len(raw) < 4 {
		return 0, false
	}
	return uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24, true
}

func (a wtsNativeAPI) querySessionFlags(sessionID uint32) (int32, bool) {
	raw, ok := a.queryRaw(sessionID, wtsSessionInfoEx)
	if !ok || len(raw) < 16 {
		return 0, false
	}
	level := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24
	if level != 1 {
		return 0, false
	}
	flags := int32(uint32(raw[12]) | uint32(raw[13])<<8 | uint32(raw[14])<<16 | uint32(raw[15])<<24)
	return flags, true
}
