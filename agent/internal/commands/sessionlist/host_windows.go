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
// returns a bounded copy of the returned bytes. Production
// callers ignore the errno: any failure degrades the one
// field to unknown and no mapping distinguishes failures.
func (wtsNativeAPI) queryRaw(sessionID uint32, class uint32) ([]byte, bool) {
	raw, _, ok := wtsNativeAPI{}.queryRawErrno(sessionID, class)
	return raw, ok
}

// queryRawErrno is queryRaw plus the errno captured from
// the failed call itself, for the native smoke test's
// availability discrimination. The buffer is copied out
// before it is freed on every path.
func (wtsNativeAPI) queryRawErrno(sessionID uint32, class uint32) ([]byte, uint32, bool) {
	if procWTSQuerySessionInformationW.Find() != nil || procWTSFreeMemory.Find() != nil {
		return nil, 0, false
	}
	var buffer unsafe.Pointer
	var returned uint32
	ret, _, callErr := procWTSQuerySessionInformationW.Call(
		0, uintptr(sessionID), uintptr(class),
		uintptr(unsafe.Pointer(&buffer)), uintptr(unsafe.Pointer(&returned)))
	if ret == 0 || buffer == nil || returned == 0 || returned > maxQueryBytes {
		if buffer != nil {
			procWTSFreeMemory.Call(uintptr(buffer))
		}
		return nil, errnoOf(callErr), false
	}
	defer procWTSFreeMemory.Call(uintptr(buffer))
	raw := unsafe.Slice((*byte)(buffer), int(returned))
	return append([]byte(nil), raw...), 0, true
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

func (a wtsNativeAPI) queryProtocol(sessionID uint32) (uint32, bool) {
	raw, ok := a.queryRaw(sessionID, wtsClientProtocolType)
	if !ok || len(raw) < 4 {
		return 0, false
	}
	return uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24, true
}

// queryInfoEx runs the single WTSSessionInfoEx query and
// decodes lock flags + logon FILETIME from the bounded
// copy. A call that succeeds but yields a short or
// wrong-level buffer reports ok=false with errno 0 (no
// call error to discriminate).
func (a wtsNativeAPI) queryInfoEx(sessionID uint32) (wtsInfoEx, uint32, bool) {
	raw, errno, ok := a.queryRawErrno(sessionID, wtsSessionInfoEx)
	if !ok {
		return wtsInfoEx{}, errno, false
	}
	info, parsed := parseInfoEx(raw)
	if !parsed {
		return wtsInfoEx{}, 0, false
	}
	return info, 0, true
}
