package processterminate

// Pure Windows buffer parsers: wide-name decoding and
// FILETIME conversion, exercised directly by tests and the
// fuzz target on every platform. The native calls that fill
// the buffers live in host_windows.go.

import (
	"time"
	"unicode/utf16"
)

// decodeWideName decodes wide characters up to the first NUL
// (or the slice end).
func decodeWideName(units []uint16) string {
	end := len(units)
	for i, unit := range units {
		if unit == 0 {
			end = i
			break
		}
	}
	return string(utf16.Decode(units[:end]))
}

// filetimeToTime converts a Windows FILETIME (100ns units
// since 1601-01-01) to a UTC time at second precision.
func filetimeToTime(filetime uint64) (time.Time, bool) {
	const unixEpochOffset100ns = 11644473600 * 10000000
	if filetime < unixEpochOffset100ns {
		return time.Time{}, false
	}
	sec := (filetime - unixEpochOffset100ns) / 10000000
	if sec > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0).UTC(), true
}
