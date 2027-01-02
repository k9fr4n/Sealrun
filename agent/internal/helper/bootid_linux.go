//go:build linux

package helper

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// helperBootIDHash returns the lowercase hex SHA-256 of
// the Linux boot identifier (/proc/sys/kernel/random/
// boot_id). The raw identifier is never returned.
func helperBootIDHash() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", fmt.Errorf("boot identity unreadable")
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return "", fmt.Errorf("boot identity empty")
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:]), nil
}
