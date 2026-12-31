package updatespending

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The production Linux wiring: read/stat-only access to
// the pinned evidence files. No file is created, locked,
// or written; symlink resolution is contained to the apt
// lists directory.

const (
	dpkgStatusPath  = "/var/lib/dpkg/status"
	aptListsDir     = "/var/lib/apt/lists"
	rebootMarkerVar = "/var/run/reboot-required"
	rebootMarkerRun = "/run/reboot-required"
)

var dnfEvidenceDirs = []string{"/var/cache/dnf", "/var/lib/rpm"}

func hostBackend() Backend {
	return &linuxBackend{source: realLinuxSource{
		statusPath:  dpkgStatusPath,
		listsDir:    aptListsDir,
		dnfDirs:     dnfEvidenceDirs,
		markerPaths: []string{rebootMarkerVar, rebootMarkerRun},
	}}
}

// realLinuxSource carries its pinned paths as fields so
// tests can point it at temp directories.
type realLinuxSource struct {
	statusPath  string
	listsDir    string
	dnfDirs     []string
	markerPaths []string
}

func (s realLinuxSource) statusExists() bool {
	info, err := os.Stat(s.statusPath)
	return err == nil && !info.IsDir()
}

func (s realLinuxSource) openStatus() (io.ReadCloser, error) {
	return os.Open(s.statusPath)
}

func (s realLinuxSource) listListFiles() ([]listFile, int, error) {
	resolvedRoot, err := filepath.EvalSymlinks(s.listsDir)
	if err != nil {
		return nil, 0, err
	}
	entries, err := os.ReadDir(s.listsDir)
	if err != nil {
		return nil, 0, err
	}
	files := []listFile{}
	escaped := 0
	for _, entry := range entries {
		name := entry.Name()
		if !isListFileName(name) {
			continue
		}
		full := filepath.Join(s.listsDir, name)
		info, statErr := os.Stat(full)
		if statErr != nil || info.IsDir() {
			continue
		}
		resolved, evalErr := filepath.EvalSymlinks(full)
		if evalErr != nil {
			escaped++
			continue
		}
		if resolved != resolvedRoot && !strings.HasPrefix(resolved, resolvedRoot+string(os.PathSeparator)) {
			escaped++
			continue
		}
		files = append(files, listFile{
			path:     full,
			security: suiteIsSecurity(name),
			mtime:    info.ModTime(),
			mtimeOK:  true,
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })
	return files, escaped, nil
}

func (s realLinuxSource) openListFile(path string) (io.ReadCloser, error) {
	return os.Open(path)
}

func (s realLinuxSource) dnfEvidence() bool {
	for _, dir := range s.dnfDirs {
		if info, err := os.Stat(dir); err == nil && info.IsDir() {
			return true
		}
	}
	return false
}

func (s realLinuxSource) rebootMarker() (bool, bool) {
	readable := true
	for _, path := range s.markerPaths {
		if _, err := os.Stat(path); err == nil {
			return true, true
		} else if !errors.Is(err, fs.ErrNotExist) {
			readable = false
		}
	}
	return false, readable
}
