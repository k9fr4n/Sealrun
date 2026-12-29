//go:build linux

package helperclient

import (
	"net"
	"os"
	"time"
)

// checkEndpointShape (Linux) verifies the pinned endpoint is
// a Unix socket before dialling, where the platform permits.
func checkEndpointShape(endpoint string) error {
	info, err := os.Stat(endpoint)
	if err != nil {
		return unavailable("helper endpoint is missing")
	}
	if info.Mode()&os.ModeSocket == 0 {
		return unavailable("helper endpoint is not a socket")
	}
	return nil
}

func dialPinnedEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", endpoint, timeout)
}
