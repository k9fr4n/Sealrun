// Package buildinfo holds version information stamped into the binary at build time.
package buildinfo

import (
	"fmt"
	"strconv"
	"strings"
)

// Version is the Sealrun version string. Release builds override it with
// the -ldflags -X option documented in the README.
var Version = "0.1.0-dev"

// Commit is the source commit the binary was built from. Release and CI
// builds override it with the -ldflags -X option documented in the README.
var Commit = "unknown"

// BuildNumber is the monotonic release build counter stamped into the
// binary at build time (signed-update amendment A). It is the decimal
// encoding of Version: MAJOR*1000000 + MINOR*1000 + PATCH. The default
// "0" marks a development build, which cannot check, stage or apply
// updates. Release builds override it with -ldflags -X in CI and
// packaging, exactly like Version and Commit.
var BuildNumber = "0"

// MaxBuildNumber is the largest valid build number.
const MaxBuildNumber = 999999999

// BuildNumberValue strictly parses BuildNumber: decimal digits only, no
// sign, no leading zero unless the value is exactly "0", range
// 0..999999999. The second result is false for any other form; callers
// treat an invalid build as update-disabled, never as a guess.
func BuildNumberValue() (uint64, bool) {
	return ParseBuildNumber(BuildNumber)
}

// ParseBuildNumber strictly parses a build-number string under the
// amendment A rules.
func ParseBuildNumber(s string) (uint64, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > MaxBuildNumber {
		return 0, false
	}
	return n, true
}

// EncodeVersionBuild applies the amendment A version-to-build mapping:
// the version must be exactly MAJOR.MINOR.PATCH with each component a
// decimal integer 0..999 and no leading zero unless the component is
// zero itself. It returns MAJOR*1000000 + MINOR*1000 + PATCH.
func EncodeVersionBuild(version string) (uint64, bool) {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return 0, false
	}
	var comps [3]uint64
	for i, p := range parts {
		if p == "" || len(p) > 3 {
			return 0, false
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return 0, false
			}
		}
		if len(p) > 1 && p[0] == '0' {
			return 0, false
		}
		n, err := strconv.ParseUint(p, 10, 64)
		if err != nil || n > 999 {
			return 0, false
		}
		comps[i] = n
	}
	return comps[0]*1000000 + comps[1]*1000 + comps[2], true
}

// VersionLine returns the formatted version line for the given GOOS and
// GOARCH, without a trailing newline.
func VersionLine(goos, goarch string) string {
	return fmt.Sprintf("sealrun version %s (build %s, commit %s, %s/%s)", Version, BuildNumber, Commit, goos, goarch)
}
