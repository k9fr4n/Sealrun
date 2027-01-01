//go:build !linux

package cli

// currentBootIDHash is unavailable off Linux in this issue:
// the reboot command issue (4B.2) pins the Windows boot
// identity source. An empty hash records no boot identity, so
// recovery falls back to the helper-proof rules.
func currentBootIDHash() (string, error) {
	return "", nil
}
