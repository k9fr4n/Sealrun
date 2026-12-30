//go:build !windows

package main

import (
	"fmt"
	"os"
)

// runProbe exists only on Windows (the smoke probe runs
// against the Windows installation as a standard user).
func runProbe(outFile, pdRoot, pfRoot string) int {
	fmt.Fprintln(os.Stderr, "probe is a Windows-only smoke helper")
	return 1
}
