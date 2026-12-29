//go:build !linux && !windows

package helperclient

import (
	"fmt"
	"net"
	"time"
)

func checkEndpointShape(endpoint string) error {
	return unavailable("unsupported platform: no pinned helper endpoint")
}

func dialPinnedEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	return nil, fmt.Errorf("helperclient: unsupported platform")
}
