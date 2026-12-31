//go:build !linux && !windows

package networkinterfaces

import "runtime"

// hostEnumerator is empty: Execute fails closed on other platforms.
func hostEnumerator() (string, enumerator) { return runtime.GOOS, nil }
