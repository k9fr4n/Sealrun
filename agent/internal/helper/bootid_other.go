//go:build !linux && !windows

package helper

import "fmt"

// helperBootIDHash is unavailable off Linux and Windows.
func helperBootIDHash() (string, error) {
	return "", fmt.Errorf("boot identity unavailable on this platform")
}
