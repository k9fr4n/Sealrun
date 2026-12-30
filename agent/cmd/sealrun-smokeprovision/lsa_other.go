//go:build !windows

package main

import (
	"fmt"
	"os"
)

// runLSA exists only on Windows (LSA account rights).
func runLSA(account string, add bool) int {
	fmt.Fprintln(os.Stderr, "lsa modes are Windows-only smoke helpers")
	return 1
}
