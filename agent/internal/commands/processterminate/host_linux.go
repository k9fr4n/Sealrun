package processterminate

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// The production Linux wiring: bounded reads of exactly the
// pinned stat files. No other per-process file is opened.

const procRoot = "/proc"

type linuxSource struct {
	root  string
	ticks func() (int64, bool)
}

func newHostSource() Source {
	return &linuxSource{root: procRoot, ticks: unknownTickRate}
}

// unknownTickRate reports the tick rate unavailable: the
// pure standard-library build has no sysconf-style tick-rate
// query on any supported architecture, and assuming a rate
// silently is forbidden. Start times therefore stay unknown
// on real Linux backends and identity verification fails
// closed as mismatch, exactly like process.list started_at.
// Tests inject a rate through the ticks seam.
func unknownTickRate() (int64, bool) { return 0, false }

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
		return nil, errIdentityParse
	}
	return data, nil
}

func (s *linuxSource) readStat(pid int64) ([]byte, error) {
	return readCapped(filepath.Join(s.root, strconv.FormatInt(pid, 10), "stat"), maxStatBytes)
}

func (s *linuxSource) ReadIdentity(pid int64) Identity {
	data, err := s.readStat(pid)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return Identity{Present: false}
		}
		return Identity{Err: true}
	}
	var ticks int64
	var ticksKnown bool
	if s.ticks != nil {
		ticks, ticksKnown = s.ticks()
	}
	var bootSeconds uint64
	var bootKnown bool
	if ticksKnown {
		if global, gerr := readCapped(filepath.Join(s.root, "stat"), 256<<10); gerr == nil {
			bootSeconds, bootKnown = parseBtimeBody(global)
		}
	}
	return parseProcStatIdentity(data, pid, bootSeconds, bootKnown, ticks, ticksKnown)
}

func (s *linuxSource) ParentOf(pid int64) (int64, bool) {
	if pid <= 0 {
		return 0, false
	}
	data, err := s.readStat(pid)
	if err != nil {
		return 0, false
	}
	identity := parseProcStatIdentity(data, pid, 0, false, 0, false)
	if identity.Err || !identity.Present {
		return 0, false
	}
	return identity.ParentPID, true
}
