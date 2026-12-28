// Package paths defines the default configuration and state locations.
//
// No configuration via environment variables is used in v0.1, except that
// on Windows the operating-system-defined ProgramData location is read
// from the environment: in standalone mode whoever controls the process
// environment is the local administrator (threat model section 3.5), and
// service packaging in a later phase fixes paths and ACLs. Standalone CLI
// flags added in a later issue may override paths explicitly.
//
// Defaults fail closed: unsupported operating systems and an unset or
// non-absolute ProgramData on Windows return a plain error, never a
// guessed path.
package paths

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// File and directory names used under the default locations.
const (
	CatalogueFileName      = "catalogue.json"
	TrustDirName           = "trust"
	PolicyFileName         = "policy.yaml"
	CatalogueStateFileName = "catalogue-state.json"
	AuditLogFileName       = "audit.log"
)

// DefaultConfigDir returns the default configuration directory for the
// running operating system. It fails closed (a plain error) on unsupported
// systems or, on Windows, when ProgramData is unset or not absolute.
func DefaultConfigDir() (string, error) {
	configDir, _, err := decide(runtime.GOOS, os.Getenv("ProgramData"))
	return configDir, err
}

// DefaultStateDir returns the default state directory for the running
// operating system. It fails closed (a plain error) on unsupported systems
// or, on Windows, when ProgramData is unset or not absolute.
func DefaultStateDir() (string, error) {
	_, stateDir, err := decide(runtime.GOOS, os.Getenv("ProgramData"))
	return stateDir, err
}

// decide is the pure (goos, programData) decision behind the defaults, so
// table-driven tests cover every case on either CI operating system.
// Paths are joined with path/filepath (native separators). Errors are
// plain fmt errors, not rejection errors: a missing default location is a
// local installation problem surfaced before any catalogue exists.
func decide(goos, programData string) (string, string, error) {
	switch goos {
	case "linux":
		return filepath.Join("/etc", "sealrun"), filepath.Join("/var", "lib", "sealrun"), nil
	case "windows":
		if programData == "" {
			return "", "", fmt.Errorf("ProgramData environment variable is not set")
		}
		if !isWindowsAbs(programData) {
			return "", "", fmt.Errorf("ProgramData %q is not an absolute path", programData)
		}
		return filepath.Join(programData, "Sealrun"), filepath.Join(programData, "Sealrun", "state"), nil
	default:
		return "", "", fmt.Errorf("unsupported operating system %q: no default paths", goos)
	}
}

// isWindowsAbs reports whether p is an absolute Windows path. It works on
// any host operating system (the pure decision is tested cross-platform):
// a drive-letter path with a separator after the colon, or a UNC path.
func isWindowsAbs(p string) bool {
	if len(p) >= 2 && p[0] == '\\' && p[1] == '\\' {
		return len(p) > 2
	}
	if len(p) >= 3 && isASCIILetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return true
	}
	return false
}

func isASCIILetter(c byte) bool {
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}
