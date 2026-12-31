//go:build !linux && !windows

package updatespending

// hostBackend is empty: Execute fails closed on other
// platforms.
func hostBackend() Backend { return nil }
