// Package buildinfo holds version information stamped into the binary at build time.
package buildinfo

import "fmt"

// Version is the Sealrun version string. Release builds override it with
// the -ldflags -X option documented in the README.
var Version = "0.1.0-dev"

// Commit is the source commit the binary was built from. Release and CI
// builds override it with the -ldflags -X option documented in the README.
var Commit = "unknown"

// VersionLine returns the formatted version line for the given GOOS and
// GOARCH, without a trailing newline.
func VersionLine(goos, goarch string) string {
	return fmt.Sprintf("sealrun version %s (commit %s, %s/%s)", Version, Commit, goos, goarch)
}
