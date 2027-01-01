//go:build linux

package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
)

// currentBootIDHash returns the lowercase hex SHA-256 of the
// Linux boot identifier (/proc/sys/kernel/random/boot_id),
// recorded agent-side at reboot admission as the pre-reboot
// boot identity for the recovery proof (issue #69). The raw
// boot id never leaves this function hashed only.
func currentBootIDHash() (string, error) {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(data))
	if id == "" {
		return "", nil
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:]), nil
}
