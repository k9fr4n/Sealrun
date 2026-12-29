//go:build !linux && !windows

package systeminfo

import "runtime"

// newCollector wires the unsupported-platform collector: Execute returns
// execution_failed if reached. The runner already refuses unsupported
// platforms before execution; this stub only keeps the tree building
// everywhere.
func newCollector() *collector {
	return newCollectorFields(runtime.GOOS)
}
