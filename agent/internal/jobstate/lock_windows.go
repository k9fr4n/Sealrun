//go:build windows

package jobstate

import "syscall"

// processQueryLimitedInformation is PROCESS_QUERY_LIMITED_INFORMATION
// (0x1000), not exported by the standard syscall package.
const processQueryLimitedInformation = 0x1000

// pidAlive reports whether pid exists on this machine by opening
// it for limited query access. The handle is closed immediately;
// pid-reuse ambiguity for a live pid is handled by the stale
// heartbeat rule in AcquireLock.
func pidAlive(pid int) bool {
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return false
	}
	_ = syscall.CloseHandle(h)
	return true
}
