package processlist

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

// The production Linux wiring: bounded reads of exactly
// the pinned /proc files and /etc/passwd. Sizes are capped
// with a limit reader before allocation; /proc files are
// never trusted to be small.

const procRoot = "/proc"

func hostBackend() Backend {
	return &linuxBackend{source: realProcSource{root: procRoot}}
}

type realProcSource struct {
	root string
}

func (s realProcSource) listPIDs(ctx context.Context) ([]int64, error) {
	entries, err := os.ReadDir(s.root)
	if err != nil {
		return nil, err
	}
	pids := make([]int64, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !entry.IsDir() {
			// Numeric /proc entries are directories; a
			// non-directory numeric name is not a process.
			continue
		}
		pid, parseErr := parseStrictUint(entry.Name())
		if parseErr != nil || pid == 0 || pid > uint64(maxInt64Value) {
			continue
		}
		pids = append(pids, int64(pid))
	}
	return pids, nil
}

// readCapped reads one whole file under a byte cap. More
// than cap bytes is reported as an invalid body (the
// sentinel error here) rather than a grown allocation.
func readCapped(path string, capBytes int64) ([]byte, error) {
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
		return data, errSourceFailed
	}
	return data, nil
}

func (s realProcSource) readStat(pid int64) ([]byte, error) {
	return readCapped(filepath.Join(s.root, strconv.FormatInt(pid, 10), "stat"), maxStatBytes)
}

func (s realProcSource) readStatus(pid int64) ([]byte, error) {
	return readCapped(filepath.Join(s.root, strconv.FormatInt(pid, 10), "status"), maxStatusBytes)
}

func (s realProcSource) readCmdline(pid int64) ([]byte, bool, error) {
	path := filepath.Join(s.root, strconv.FormatInt(pid, 10), "cmdline")
	file, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxCmdlineBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(data) > maxCmdlineBytes {
		return data[:maxCmdlineBytes], true, nil
	}
	return data, false, nil
}

func (s realProcSource) readProcStat() ([]byte, error) {
	return readCapped(filepath.Join(s.root, "stat"), maxProcStatBytes)
}

func (s realProcSource) readPasswd() ([]byte, error) {
	return readCapped("/etc/passwd", maxPasswdBytes)
}

// clockTicksPerSecond reports unavailable: the pure
// standard-library build has no sysconf-style tick-rate
// query, and assuming a rate (such as 100 Hz) silently is
// forbidden. Tick-derived fields therefore degrade per
// the pinned rule.
func (s realProcSource) clockTicksPerSecond() (int64, bool) {
	return 0, false
}
