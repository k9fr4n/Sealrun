package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// bootTimeHashText renders a Windows boot time (100-ns
// intervals since 1601) as its decimal string and returns
// the lowercase hex SHA-256 of those bytes. Pure formatting,
// separated so it is unit-testable on every platform; the
// raw value never leaves the caller.
func bootTimeHashText(bootTime int64) string {
	text := strconv.FormatInt(bootTime, 10)
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
