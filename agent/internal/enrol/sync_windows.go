//go:build windows

package enrol

// Directory fsync is unsupported on Windows; rename durability
// there relies on the filesystem journal. The staging/rename
// sequence itself is identical on both operating systems.
func syncDirPlatform(dir string) {}
