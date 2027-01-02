package processterminate

import "testing"

// FuzzTerminateWindowsBuffers exercises the pure Windows
// buffer parsers against arbitrary bytes (issue #71). Like
// processlist's FuzzWindowsBuffers it is deliberately
// untagged: the parsers it drives (windows_buffers.go) are
// pure and compile on every platform, so the CI fuzz job on
// Linux actually executes this target; only the native host
// bindings in host_windows.go are Windows-only.
func FuzzTerminateWindowsBuffers(f *testing.F) {
	f.Add([]byte{1, 0, 2, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		units := make([]uint16, 0, len(data)/2)
		for i := 0; i+1 < len(data); i += 2 {
			units = append(units, uint16(data[i])|uint16(data[i+1])<<8)
		}
		_ = decodeWideName(units)
		if len(data) == 8 {
			filetime := uint64(data[0]) | uint64(data[1])<<8 | uint64(data[2])<<16 | uint64(data[3])<<24 |
				uint64(data[4])<<32 | uint64(data[5])<<40 | uint64(data[6])<<48 | uint64(data[7])<<56
			_, _ = filetimeToTime(filetime)
		}
	})
}
