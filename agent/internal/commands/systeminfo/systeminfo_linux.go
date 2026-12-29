//go:build linux

package systeminfo

import "os"

// newCollector wires the Linux collector: real file reads on the exact
// pinned absolute paths, os.Hostname and time.Now.
func newCollector() *collector {
	c := newCollectorFields("linux")
	c.readFile = os.ReadFile
	return c
}
