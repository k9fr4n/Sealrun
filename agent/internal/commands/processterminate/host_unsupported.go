//go:build !linux && !windows

package processterminate

// newHostSource is empty: the checker fails closed with a
// mismatch on other platforms.
func newHostSource() Source { return nil }
