//go:build linux

package processterminate

import "testing"

// FuzzTerminateProcStat exercises the pure Linux stat parser
// against arbitrary bodies (issue #71).
func FuzzTerminateProcStat(f *testing.F) {
	f.Add([]byte(statBody(4242, "sshd", "S", 100, 4242, 0, 360000)), int64(4242))
	f.Add([]byte(""), int64(1))
	f.Add([]byte("garbage"), int64(42))
	f.Fuzz(func(t *testing.T, data []byte, pid int64) {
		_ = parseProcStatIdentity(data, pid, 1767225600, true, 100, true)
		_, _ = parseBtimeBody(data)
	})
}
