//go:build linux

package helper

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The production Linux terminate driver: identity re-read
// from the single pinned stat file (plus the global stat for
// boot time under an injected tick rate), graceful and forced
// signals to the single positive PID only. The production
// tick rate is unknown (no pure-stdlib sysconf query exists),
// so start times stay unknown and identity verification fails
// closed as mismatch without signalling, exactly like
// process.list started_at; tests inject a rate through the
// ticks seam.

const pfKThreadFlag = 0x200000

type linuxTerminateSource interface {
	readStat(pid int64) ([]byte, error)
	readProcStat() ([]byte, error)
	clockTicksPerSecond() (int64, bool)
}

type realLinuxTerminateSource struct{ root string }

func (s realLinuxTerminateSource) readStat(pid int64) ([]byte, error) {
	return readCappedTerminate(filepath.Join(s.root, strconv.FormatInt(pid, 10), "stat"), 64<<10)
}

func (s realLinuxTerminateSource) readProcStat() ([]byte, error) {
	return readCappedTerminate(filepath.Join(s.root, "stat"), 256<<10)
}

func (s realLinuxTerminateSource) clockTicksPerSecond() (int64, bool) {
	return 0, false
}

func readCappedTerminate(path string, capBytes int64) ([]byte, error) {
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
		return nil, errors.New("terminate source failed")
	}
	return data, nil
}

// signalSeam is the single-PID signal call. Tests record
// every invocation and assert the positive PID invariant
// here; production asserts it again before the call.
type signalSeam func(pid int64, signal syscall.Signal) error

func realSignalJoin(pid int64, sig syscall.Signal) error {
	if pid <= 0 {
		return errors.New("terminate: non-positive pid refused")
	}
	return syscall.Kill(int(pid), sig)
}

type linuxTerminateDriver struct {
	source linuxTerminateSource
	signal signalSeam
}

func newLinuxTerminateDriver() *linuxTerminateDriver {
	return &linuxTerminateDriver{
		source: realLinuxTerminateSource{root: "/proc"},
		signal: realSignalJoin,
	}
}

func (d *linuxTerminateDriver) ReadIdentity(pid int64, _ bool) terminateIdentity {
	data, err := d.source.readStat(pid)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return terminateIdentity{Present: false}
		}
		return terminateIdentity{Err: true}
	}
	ticks, ticksKnown := d.source.clockTicksPerSecond()
	var bootSeconds uint64
	var bootKnown bool
	if ticksKnown {
		if global, gerr := d.source.readProcStat(); gerr == nil {
			bootSeconds, bootKnown = parseBtimeHelper(global)
		}
	}
	return parseTerminateStat(data, pid, bootSeconds, bootKnown, ticks, ticksKnown)
}

func (d *linuxTerminateDriver) ParentOf(pid int64) (int64, bool) {
	data, err := d.source.readStat(pid)
	if err != nil {
		return 0, false
	}
	identity := parseTerminateStat(data, pid, 0, false, 0, false)
	if identity.Err || !identity.Present {
		return 0, false
	}
	return identity.ParentPID, true
}

func (d *linuxTerminateDriver) Graceful(pid int64) string {
	return d.send(pid, syscall.SIGTERM)
}

func (d *linuxTerminateDriver) Force(pid int64) string {
	return d.send(pid, syscall.SIGKILL)
}

func (d *linuxTerminateDriver) send(pid int64, sig syscall.Signal) string {
	if pid <= 0 || d.signal == nil {
		return "failed"
	}
	err := d.signal(pid, sig)
	if err == nil {
		return "ok"
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return "denied"
	}
	if errors.Is(err, syscall.ESRCH) {
		// ESRCH alone does not prove the authorised instance
		// exited: it returns the same generic "failed" as
		// every other non-permission error, and the
		// orchestration re-reads identity once to classify
		// (gone or start-changed -> already_exited, still
		// matching -> outcome_unknown, other mismatch ->
		// identity_mismatch).
		return "failed"
	}
	return "failed"
}

// parseTerminateStat parses one stat body with the bounded
// discipline of 4A.5: last ')' for comm, field count and
// integer range checks.
func parseTerminateStat(data []byte, pid int64, bootSeconds uint64, bootKnown bool, ticksPerSecond int64, ticksKnown bool) terminateIdentity {
	if len(data) == 0 || len(data) > 64<<10 {
		return terminateIdentity{Err: true}
	}
	text := string(data)
	open := strings.IndexByte(text, '(')
	closeIdx := strings.LastIndexByte(text, ')')
	if open < 0 || closeIdx < open {
		return terminateIdentity{Err: true}
	}
	parsedPID, err := parseStrictUintHelper(strings.TrimSpace(text[:open]))
	if err != nil || int64(parsedPID) != pid {
		return terminateIdentity{Err: true}
	}
	rest := strings.Fields(text[closeIdx+1:])
	if len(rest) < 20 || len(rest[0]) != 1 {
		return terminateIdentity{Err: true}
	}
	ppid, err := parseStrictUintHelper(rest[1])
	if err != nil || ppid > uint64(maxInt64Helper) {
		return terminateIdentity{Err: true}
	}
	session, err := parseStrictUintHelper(rest[3])
	if err != nil || session > 4294967295 {
		return terminateIdentity{Err: true}
	}
	flags, err := parseStrictUintHelper(rest[6])
	if err != nil {
		return terminateIdentity{Err: true}
	}
	startTicks, err := parseStrictUintHelper(rest[19])
	if err != nil {
		return terminateIdentity{Err: true}
	}
	out := terminateIdentity{
		Present:      true,
		Name:         text[open+1 : closeIdx],
		Zombie:       rest[0][0] == 'Z',
		ParentPID:    int64(ppid),
		KernelThread: flags&pfKThreadFlag != 0 || ppid == 0,
		SessionID:    session,
		SessionKnown: true,
	}
	if ticksKnown && bootKnown {
		if at, ok := ticksToStartHelper(bootSeconds, startTicks, ticksPerSecond); ok {
			out.StartedAt = at
			out.StartedKnown = true
		}
	}
	return out
}

func parseBtimeHelper(data []byte) (uint64, bool) {
	if len(data) == 0 || len(data) > 256<<10 {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "btime ") && !strings.HasPrefix(line, "btime\t") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return 0, false
		}
		value, err := parseStrictUintHelper(fields[1])
		if err != nil || value > 253402300799 {
			return 0, false
		}
		return value, true
	}
	return 0, false
}

func ticksToStartHelper(bootSeconds uint64, startTicks uint64, ticksPerSecond int64) (time.Time, bool) {
	if ticksPerSecond <= 0 {
		return time.Time{}, false
	}
	hz := uint64(ticksPerSecond)
	sec := bootSeconds + startTicks/hz
	if sec < bootSeconds || sec > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0).UTC(), true
}

const maxInt64Helper = int64(^uint64(0) >> 1)

func parseStrictUintHelper(text string) (uint64, error) {
	if text == "" || len(text) > 20 {
		return 0, errTerminateSource
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, errTerminateSource
		}
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, errTerminateSource
	}
	return value, nil
}

var errTerminateSource = errors.New("terminate source failed")
