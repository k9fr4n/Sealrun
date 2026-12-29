//go:build !linux && !windows

package helper

import "fmt"

// ProductionConfig fails closed on unsupported platforms.
func ProductionConfig() (*Config, error) {
	return nil, fmt.Errorf("unsupported operating system: no pinned helper locations")
}
