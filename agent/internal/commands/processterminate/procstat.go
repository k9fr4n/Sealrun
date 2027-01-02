package processterminate

// The pure Linux identity parser: bounded, range-checked
// parsing of one proc stat body plus the boot-time line,
// shared by the production reader and the fuzz target. The
// parser reads nothing itself. Tick-derived start times
// degrade exactly like process.list: no tick rate, no start
// time, and no assumed rate.

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

const maxStatBytes = 64 << 10

// pfKThread is the kernel-thread flag bit in the stat flags
// field (field 9).
const pfKThread = 0x200000

// parseProcStatIdentity parses one proc stat body for pid.
// bootSeconds/bootKnown come from parseBtimeBody and
// ticksPerSecond/ticksKnown from the reader's tick seam.
// Any malformed input yields Err identity, never a guess.
func parseProcStatIdentity(data []byte, pid int64, bootSeconds uint64, bootKnown bool, ticksPerSecond int64, ticksKnown bool) Identity {
	if len(data) == 0 || len(data) > maxStatBytes {
		return Identity{Err: true}
	}
	text := string(data)
	open := strings.IndexByte(text, '(')
	closeIdx := strings.LastIndexByte(text, ')')
	if open < 0 || closeIdx < open {
		return Identity{Err: true}
	}
	pidText := strings.TrimSpace(text[:open])
	parsedPID, err := parseStrictUint(pidText)
	if err != nil || int64(parsedPID) != pid {
		return Identity{Err: true}
	}
	rest := strings.Fields(text[closeIdx+1:])
	// rest[0] is field 3 (state); field 22 (starttime) is
	// rest[19], so at least 20 fields must follow comm.
	if len(rest) < 20 || len(rest[0]) != 1 {
		return Identity{Err: true}
	}
	ppid, err := parseStrictUint(rest[1])
	if err != nil || ppid > uint64(maxInt64Value) {
		return Identity{Err: true}
	}
	session, err := parseStrictUint(rest[3])
	if err != nil || session > 4294967295 {
		return Identity{Err: true}
	}
	flags, err := parseStrictUint(rest[6])
	if err != nil {
		return Identity{Err: true}
	}
	startTicks, err := parseStrictUint(rest[19])
	if err != nil {
		return Identity{Err: true}
	}
	out := Identity{
		Present:      true,
		Name:         text[open+1 : closeIdx],
		Zombie:       rest[0][0] == 'Z',
		ParentPID:    int64(ppid),
		KernelThread: flags&pfKThread != 0 || ppid == 0,
		SessionID:    session,
		SessionKnown: true,
	}
	if ticksKnown && bootKnown {
		if at, ok := ticksToStartTime(bootSeconds, startTicks, ticksPerSecond); ok {
			out.StartedAt = at
			out.StartedKnown = true
		}
	}
	return out
}

// parseBtimeBody extracts the boot time (seconds since the
// epoch) from the btime line of the global stat body.
func parseBtimeBody(data []byte) (uint64, bool) {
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
		value, err := parseStrictUint(fields[1])
		if err != nil || value > 253402300799 {
			return 0, false
		}
		return value, true
	}
	return 0, false
}

const maxInt64Value = int64(^uint64(0) >> 1)

func parseStrictUint(text string) (uint64, error) {
	if text == "" || len(text) > 20 {
		return 0, errIdentityParse
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, errIdentityParse
		}
	}
	value, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, errIdentityParse
	}
	return value, nil
}

var errIdentityParse = errors.New("identity source failed")

// ticksToStartTime converts a start tick count to an absolute
// UTC time at second precision: boot time plus the tick
// offset at the given rate. Overflow and out-of-range
// results reject, never wrap.
func ticksToStartTime(bootSeconds uint64, startTicks uint64, ticksPerSecond int64) (time.Time, bool) {
	if ticksPerSecond <= 0 {
		return time.Time{}, false
	}
	hz := uint64(ticksPerSecond)
	wholeSeconds := startTicks / hz
	sec := bootSeconds + wholeSeconds
	if sec < bootSeconds || sec > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0).UTC(), true
}
