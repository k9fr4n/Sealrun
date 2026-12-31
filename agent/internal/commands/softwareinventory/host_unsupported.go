//go:build !linux && !windows

package softwareinventory

// hostBackend is empty: Execute fails closed on other
// platforms.
func hostBackend() Backend { return nil }
