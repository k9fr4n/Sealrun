//go:build !linux && !windows

package certificatesinventory

// hostBackend is empty: Execute fails closed on other
// platforms.
func hostBackend() Backend { return nil }
