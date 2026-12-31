//go:build !linux && !windows

package systemresources

// hostSource is empty: Execute fails closed on other platforms.
func hostSource() source { return source{} }
