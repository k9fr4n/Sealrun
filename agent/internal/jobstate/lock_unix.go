//go:build linux || darwin

package jobstate

import "syscall"

// pidAlive reports whether pid exists on this machine (signal 0
// probe: EPERM still means the process exists).
func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}
