package certificatesinventory

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// The production Linux wiring: bounded read-only file
// access with symlink containment inside the enumerated
// system directory.

func hostBackend() Backend {
	return &linuxBackend{source: realCertSource{}}
}

type realCertSource struct{}

func (realCertSource) statPath(path string) (bool, bool) {
	if _, err := os.Stat(path); err == nil {
		return true, true
	} else if errors.Is(err, fs.ErrNotExist) {
		return false, true
	}
	return false, false
}

func (realCertSource) readCapped(path string, capBytes int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, capBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > capBytes {
		return nil, errOverCap
	}
	return data, nil
}

func (realCertSource) listDir(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names, nil
}

func (realCertSource) resolveContained(dir, path string) (string, bool) {
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", false
	}
	if resolved == resolvedDir || strings.HasPrefix(resolved, resolvedDir+string(os.PathSeparator)) {
		return resolved, true
	}
	return resolved, false
}
