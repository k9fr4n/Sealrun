package sessionlist

import (
	"errors"
	"io"
	"io/fs"
	"os"
)

// The production Linux wiring: bounded read-only access
// to the pinned evidence files and directories.

func hostBackend() Backend {
	return &linuxBackend{source: realLinuxSource{}}
}

type realLinuxSource struct{}

func (realLinuxSource) statPath(path string) (bool, bool) {
	if _, err := os.Stat(path); err == nil {
		return true, true
	} else if errors.Is(err, fs.ErrNotExist) {
		return false, true
	}
	return false, false
}

func (realLinuxSource) isRegular(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func (realLinuxSource) listDir(path string) ([]string, error) {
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

func (realLinuxSource) readCapped(path string, capBytes int64) ([]byte, error) {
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

func (s realLinuxSource) readPasswd() ([]byte, error) {
	return s.readCapped(passwdPath, maxPasswdBytes)
}
