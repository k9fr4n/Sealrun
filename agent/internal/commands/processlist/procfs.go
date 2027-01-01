package processlist

// The Linux backend logic: bounded parsers over /proc and
// /etc/passwd behind a file-read seam, so the sequencing is
// tested against a fake on both operating systems and the
// parsers are pure and fuzzed. Per target process the only
// files read are stat and status, plus cmdline when command
// lines were requested. /proc/stat is read once for the boot
// time and /etc/passwd once when owners were requested.
// No other per-process file is ever opened, even to discard
// its contents.

import (
	"context"
	"errors"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Per-file byte caps, enforced with a limit reader before
// allocation (one byte past the cap proves truncation).
const (
	maxStatBytes     = 64 << 10
	maxStatusBytes   = 256 << 10
	maxProcStatBytes = 256 << 10
	maxPasswdBytes   = 4 << 20
	maxCmdlineBytes  = 8192
)

// procSource is the Linux file-read seam. Errors keep their
// os-level classification so the backend can distinguish a
// permission failure from a vanished process.
type procSource interface {
	listPIDs(ctx context.Context) ([]int64, error)
	readStat(pid int64) ([]byte, error)
	readStatus(pid int64) ([]byte, error)
	// readCmdline returns at most maxCmdlineBytes bytes and
	// reports whether the source held more.
	readCmdline(pid int64) ([]byte, bool, error)
	readProcStat() ([]byte, error)
	readPasswd() ([]byte, error)
	// clockTicksPerSecond is the operating-system clock
	// tick rate. The pure-standard-library build exposes
	// no sysconf-style rate query on any supported
	// architecture, so the production source reports
	// unavailable and the tick-derived fields degrade to
	// null with not_supported rather than assuming a
	// rate. Tests inject a rate through this seam.
	clockTicksPerSecond() (int64, bool)
}

var errSourceFailed = errors.New("process source failed")

// linuxState maps a /proc/<pid>/stat state character to the
// normalised vocabulary. The mapping is exhaustive: every
// other character is unknown.
func linuxState(state byte) string {
	switch state {
	case 'R':
		return stateRunning
	case 'S', 'I':
		return stateSleeping
	case 'T', 't':
		return stateStopped
	case 'Z':
		return stateZombie
	}
	return stateUnknown
}

type procStat struct {
	pid        int64
	name       string
	state      byte
	parentPID  int64
	utimeTicks uint64
	stimeTicks uint64
	startTicks uint64
}

// parseProcStat parses one /proc/<pid>/stat body. The comm
// field may contain spaces and parentheses, so it is cut
// between the first '(' and the last ')'; fields after it
// are split and count-checked, and every integer is
// range-checked. Malformed input is an error, never a
// guessed value.
func parseProcStat(data []byte) (procStat, error) {
	if len(data) == 0 || len(data) > maxStatBytes {
		return procStat{}, errSourceFailed
	}
	text := string(data)
	open := strings.IndexByte(text, '(')
	closeIdx := strings.LastIndexByte(text, ')')
	if open < 0 || closeIdx < open {
		return procStat{}, errSourceFailed
	}
	pidText := strings.TrimSpace(text[:open])
	pid, err := parseStrictUint(pidText)
	if err != nil || pid <= 0 || pid > uint64(maxInt64Value) {
		return procStat{}, errSourceFailed
	}
	rest := strings.Fields(text[closeIdx+1:])
	// rest[0] is field 3 (state); field 22 (starttime) is
	// rest[19], so at least 20 fields must follow comm.
	if len(rest) < 20 {
		return procStat{}, errSourceFailed
	}
	if len(rest[0]) != 1 {
		return procStat{}, errSourceFailed
	}
	parentPID, err := parseStrictUint(rest[1])
	if err != nil || parentPID > uint64(maxInt64Value) {
		return procStat{}, errSourceFailed
	}
	utime, err := parseStrictUint(rest[11])
	if err != nil {
		return procStat{}, errSourceFailed
	}
	stime, err := parseStrictUint(rest[12])
	if err != nil {
		return procStat{}, errSourceFailed
	}
	start, err := parseStrictUint(rest[19])
	if err != nil {
		return procStat{}, errSourceFailed
	}
	return procStat{
		pid:        int64(pid),
		name:       text[open+1 : closeIdx],
		state:      rest[0][0],
		parentPID:  int64(parentPID),
		utimeTicks: utime,
		stimeTicks: stime,
		startTicks: start,
	}, nil
}

const maxInt64Value = int64(^uint64(0) >> 1)

// parseStrictUint parses an unsigned decimal with no sign,
// no leading-plus and no overflow.
func parseStrictUint(text string) (uint64, error) {
	if text == "" || len(text) > 20 {
		return 0, errSourceFailed
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, errSourceFailed
		}
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, errSourceFailed
	}
	return value, nil
}

type procStatus struct {
	residentKiB     uint64
	residentKnown   bool
	residentInvalid bool
	virtualKiB      uint64
	virtualKnown    bool
	virtualInvalid  bool
	effectiveUID    uint64
	uidKnown        bool
	uidInvalid      bool
}

// parseProcStatus parses the VmRSS, VmSize and Uid lines of
// one /proc/<pid>/status body by exact key prefix. A missing
// VmRSS or VmSize line is a known-none (kernel threads have
// none); a present but malformed value flags the field
// invalid instead of guessing.
func parseProcStatus(data []byte) procStatus {
	var out procStatus
	if len(data) > maxStatusBytes {
		out.residentInvalid, out.virtualInvalid, out.uidInvalid = true, true, true
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "VmRSS:"):
			value, ok := parseStatusKiB(line[len("VmRSS:"):])
			if !ok {
				out.residentInvalid = true
			} else {
				out.residentKiB, out.residentKnown = value, true
			}
		case strings.HasPrefix(line, "VmSize:"):
			value, ok := parseStatusKiB(line[len("VmSize:"):])
			if !ok {
				out.virtualInvalid = true
			} else {
				out.virtualKiB, out.virtualKnown = value, true
			}
		case strings.HasPrefix(line, "Uid:"):
			fields := strings.Fields(line[len("Uid:"):])
			if len(fields) < 2 {
				out.uidInvalid = true
				break
			}
			uid, err := parseStrictUint(fields[1])
			if err != nil || uid > uint64(maxInt64Value) {
				out.uidInvalid = true
				break
			}
			out.effectiveUID, out.uidKnown = uid, true
		}
	}
	return out
}

// parseStatusKiB parses the numeric token of a status
// value such as " 12582912 kB"; anything after the number
// is not read.
func parseStatusKiB(text string) (uint64, bool) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return 0, false
	}
	value, err := parseStrictUint(fields[0])
	if err != nil {
		return 0, false
	}
	return value, true
}

// parseBtime extracts the boot time (seconds since the
// epoch) from the btime line of /proc/stat. A value past
// 9999-12-31T23:59:59Z cannot be represented by the result
// timestamps, so it is malformed input, never a guess.
func parseBtime(data []byte) (uint64, bool) {
	if len(data) == 0 || len(data) > maxProcStatBytes {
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
		value, err := parseStrictUint(fields[1])
		if err != nil || value > 253402300799 {
			return 0, false
		}
		return value, true
	}
	return 0, false
}

// parseCmdlineBody joins a NUL-separated cmdline body with
// single spaces. An empty body (a kernel thread) is the
// empty string, known and complete.
func parseCmdlineBody(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	parts := strings.Split(string(data), "\x00")
	// A trailing NUL terminates the last argument; it does
	// not add an empty argument.
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, " ")
}

// parsePasswd resolves numeric UIDs to account names from
// /etc/passwd content. Only the name and UID fields are
// read; malformed lines are skipped. The first entry for a
// UID wins.
func parsePasswd(data []byte) map[uint64]string {
	out := map[uint64]string{}
	if len(data) > maxPasswdBytes {
		return out
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 3 || fields[0] == "" {
			continue
		}
		uid, err := parseStrictUint(fields[2])
		if err != nil || uid > uint64(maxInt64Value) {
			continue
		}
		if _, exists := out[uid]; !exists {
			out[uid] = fields[0]
		}
	}
	return out
}

func sourceReasonFor(err error) datacontract.Reason {
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return datacontract.ReasonPermissionDenied
	}
	if errors.Is(err, fs.ErrNotExist) {
		return datacontract.ReasonSourceUnavailable
	}
	return datacontract.ReasonSourceUnavailable
}

type linuxBackend struct {
	source procSource
}

func (b *linuxBackend) List(ctx context.Context, opts requestOptions) ([]record, []datacontract.Unavailable, error) {
	if b.source == nil {
		return nil, nil, errSourceFailed
	}
	pids, err := b.source.listPIDs(ctx)
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })

	// Global reads, once per job.
	ticksPerSecond, tickKnown := b.source.clockTicksPerSecond()
	var bootSeconds uint64
	bootKnown := false
	if data, readErr := b.source.readProcStat(); readErr == nil {
		bootSeconds, bootKnown = parseBtime(data)
	}
	var owners map[uint64]string
	ownersKnown := false
	if opts.includeOwner {
		if data, readErr := b.source.readPasswd(); readErr == nil {
			owners = parsePasswd(data)
			ownersKnown = true
		}
	}

	var aggregated []datacontract.Unavailable
	if len(pids) > maxProcesses {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
		pids = pids[:maxProcesses]
	}

	records := make([]record, 0, len(pids))
	for _, pid := range pids {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if pid <= 0 {
			continue
		}
		rec, keep, omitReason := b.collectOne(pid, opts, ticksPerSecond, tickKnown, bootSeconds, bootKnown, owners, ownersKnown)
		if !keep {
			aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: omitReason})
			continue
		}
		records = append(records, rec)
	}
	return records, aggregated, nil
}

func (b *linuxBackend) collectOne(
	pid int64,
	opts requestOptions,
	ticksPerSecond int64,
	tickKnown bool,
	bootSeconds uint64,
	bootKnown bool,
	owners map[uint64]string,
	ownersKnown bool,
) (record, bool, datacontract.Reason) {
	statData, err := b.source.readStat(pid)
	if err != nil {
		return record{}, false, sourceReasonFor(err)
	}
	stat, parseErr := parseProcStat(statData)
	if parseErr != nil || stat.pid != pid {
		return record{}, false, datacontract.ReasonInvalidSourceData
	}

	rec := record{
		pid:       pid,
		parentPID: stat.parentPID,
		name:      stat.name,
		state:     linuxState(stat.state),
	}

	// Tick-derived fields share one degradation rule.
	if !tickKnown {
		rec.startedReason = datacontract.ReasonNotSupported
		rec.cpuReason = datacontract.ReasonNotSupported
	} else {
		if !bootKnown {
			rec.startedReason = datacontract.ReasonSourceUnavailable
		} else if at, ok := ticksToStartTime(bootSeconds, stat.startTicks, ticksPerSecond); ok {
			rec.startedAt, rec.startedKnown = at, true
		} else {
			rec.startedReason = datacontract.ReasonInvalidSourceData
		}
		if total := stat.utimeTicks + stat.stimeTicks; total < stat.utimeTicks {
			rec.cpuReason = datacontract.ReasonInvalidSourceData
		} else if ms, ok := ticksToMilliseconds(total, ticksPerSecond); ok {
			rec.cpuTimeMs, rec.cpuKnown = ms, true
		} else {
			rec.cpuReason = datacontract.ReasonInvalidSourceData
		}
	}

	statusData, statusErr := b.source.readStatus(pid)
	if statusErr != nil {
		reason := sourceReasonFor(statusErr)
		rec.residentReason = reason
		rec.virtualReason = reason
		if opts.includeOwner {
			rec.ownerReason = reason
		}
	} else {
		status := parseProcStatus(statusData)
		if status.residentInvalid {
			rec.residentReason = datacontract.ReasonInvalidSourceData
		}
		if status.virtualInvalid {
			rec.virtualReason = datacontract.ReasonInvalidSourceData
		}
		if opts.includeOwner && status.uidInvalid {
			rec.ownerReason = datacontract.ReasonInvalidSourceData
		}
		if status.residentKnown {
			if bytes, ok := kibToBytes(status.residentKiB); ok {
				rec.residentBytes, rec.residentKnown = bytes, true
			} else {
				rec.residentReason = datacontract.ReasonInvalidSourceData
			}
		}
		if status.virtualKnown {
			if bytes, ok := kibToBytes(status.virtualKiB); ok {
				rec.virtualBytes, rec.virtualKnown = bytes, true
			} else {
				rec.virtualReason = datacontract.ReasonInvalidSourceData
			}
		}
		if opts.includeOwner && status.uidKnown {
			if !ownersKnown {
				rec.ownerReason = datacontract.ReasonSourceUnavailable
			} else if name, ok := owners[status.effectiveUID]; ok {
				rec.owner, rec.ownerKnown = name, true
			} else {
				// The numeric UID is never emitted as a
				// fallback owner name.
				rec.ownerReason = datacontract.ReasonSourceUnavailable
			}
		}
	}

	if opts.includeCommandLine {
		body, sourceCut, cmdErr := b.source.readCmdline(pid)
		if cmdErr != nil {
			rec.commandLineReason = sourceReasonFor(cmdErr)
		} else {
			rec.commandLine = parseCmdlineBody(body)
			rec.commandLineKnown = true
			rec.commandLineSourceCut = sourceCut
		}
	}
	return rec, true, ""
}
