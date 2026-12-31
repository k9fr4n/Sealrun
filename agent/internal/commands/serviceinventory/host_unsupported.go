//go:build !linux && !windows

package serviceinventory

import "runtime"

// hostBackend is empty: Execute fails closed on other
// platforms.
func hostBackend() (string, Backend) { return runtime.GOOS, nil }
