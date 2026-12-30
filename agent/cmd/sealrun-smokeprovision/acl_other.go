//go:build !windows

package main

import (
	"fmt"
	"os"
)

// runACLMode exists only on Windows (Win32 security
// descriptors); off Windows it reports the limitation.
func runACLMode(args []string) int {
	fmt.Fprintln(os.Stderr, "acl modes are Windows-only smoke helpers")
	return 1
}
