//go:build !linux && !windows

package cli

// currentBootIDHash is unavailable off Linux and Windows.
// An empty hash records no boot identity, so recovery falls
// back to the helper-proof rules.
func currentBootIDHash() (string, error) {
	return "", nil
}
