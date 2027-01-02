//go:build linux

package helper

import "testing"

// FuzzTerminateProcStatHelper exercises the helper-side Linux
// stat parser against arbitrary bodies (issue #71).
func FuzzTerminateProcStatHelper(f *testing.F) {
	f.Add([]byte(linuxStatBody(4242, "sshd", "S", 900, 4242, 0, 360000)), int64(4242))
	f.Add([]byte(""), int64(1))
	f.Add([]byte("garbage"), int64(42))
	f.Fuzz(func(t *testing.T, data []byte, pid int64) {
		id := parseTerminateStat(data, pid, 1767225600, true, 100, true)
		if id.Present && !id.Err && id.SessionKnown && id.SessionID > 4294967295 {
			t.Fatalf("session out of range: %d", id.SessionID)
		}
		_, _ = parseBtimeHelper(data)
	})
}
