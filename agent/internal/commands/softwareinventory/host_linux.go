package softwareinventory

import (
	"io"
	"os"
)

// The production Linux wiring: the pinned dpkg status file
// opened read-only, and stat-only existence checks for the
// two RPM database directory locations. No database file
// under either directory is ever opened.

const (
	dpkgStatusPath = "/var/lib/dpkg/status"
)

var rpmDBDirs = []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"}

func hostBackend() Backend {
	return &linuxBackend{source: realLinuxSource{}}
}

type realLinuxSource struct{}

func (realLinuxSource) openStatus() (io.ReadCloser, error) {
	return os.Open(dpkgStatusPath)
}

func (realLinuxSource) rpmDBPresent() bool {
	for _, dir := range rpmDBDirs {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}
