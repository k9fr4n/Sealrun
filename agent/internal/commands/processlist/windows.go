package processlist

// The Windows backend logic: Toolhelp32 snapshot data plus
// per-process queries behind an API seam, so the sequencing
// is tested against a fake on both operating systems and
// the buffer parsers here are pure and fuzzed. Processes
// are opened with PROCESS_QUERY_LIMITED_INFORMATION only;
// the command line comes from the native
// ProcessCommandLineInformation query class, never from
// reading target memory, and no privilege is ever enabled.

import (
	"context"
	"encoding/binary"
	"errors"
	"sort"
	"unicode/utf16"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// The one pinned process access mask and the token access
// requested on top of it. No other mask is ever requested.
const (
	processQueryLimitedInformation = 0x1000 // PROCESS_QUERY_LIMITED_INFORMATION
	tokenQuery                     = 0x0008 // TOKEN_QUERY
)

// Win32 error codes the degradation mapping distinguishes.
const (
	winErrorSuccess          = 0
	winErrorAccessDenied     = 5
	winErrorNotSupported     = 50
	winErrorInvalidParameter = 87
)

var errWindowsFailed = errors.New("process source failed")

// winReason maps a Win32 error code onto an unavailable
// reason. Access-denied is permission_denied; an unsupported
// operation is not_supported; everything else degrades as
// source_unavailable.
func winReason(errno uint32) datacontract.Reason {
	switch errno {
	case winErrorAccessDenied:
		return datacontract.ReasonPermissionDenied
	case winErrorNotSupported:
		return datacontract.ReasonNotSupported
	}
	return datacontract.ReasonSourceUnavailable
}

// snapshotEntry is one Toolhelp32 snapshot row.
type snapshotEntry struct {
	pid       uint32
	parentPID uint32
	name      string
}

// windowsAPI is the native-call seam. Each query returns a
// Win32 error code (0 on success) so the backend can apply
// the degradation mapping without string matching.
type windowsAPI interface {
	snapshot() ([]snapshotEntry, uint32)
	openProcess(pid uint32, access uint32) (uintptr, uint32)
	processTimes(handle uintptr) (creation, kernel, user uint64, errno uint32)
	workingSetSize(handle uintptr) (uint64, uint32)
	virtualSize(handle uintptr) (uint64, uint32)
	// tokenUserSID returns the raw SID bytes of the
	// process token's user.
	tokenUserSID(handle uintptr) ([]byte, uint32)
	// lookupAccount resolves SID bytes to account and
	// domain names.
	lookupAccount(sid []byte) (account, domain string, errno uint32)
	// commandLine returns the process command line as
	// UTF-8, whether it was cut to the source byte cap,
	// and a Win32/NTSTATUS-mapped error code.
	commandLine(handle uintptr) (string, bool, uint32)
	closeHandle(handle uintptr)
}

type windowsBackend struct {
	api windowsAPI
}

func (b *windowsBackend) List(ctx context.Context, opts requestOptions) ([]record, []datacontract.Unavailable, error) {
	if b.api == nil {
		return nil, nil, errWindowsFailed
	}
	entries, errno := b.api.snapshot()
	if errno != winErrorSuccess {
		return nil, nil, errWindowsFailed
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].pid < entries[j].pid })

	var aggregated []datacontract.Unavailable
	if len(entries) > maxProcesses {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
		entries = entries[:maxProcesses]
	}

	records := make([]record, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if entry.pid == 0 {
			continue
		}
		records = append(records, b.collectOne(ctx, entry, opts))
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
	}
	return records, aggregated, nil
}

func (b *windowsBackend) collectOne(_ context.Context, entry snapshotEntry, opts requestOptions) record {
	rec := record{
		pid:       int64(entry.pid),
		parentPID: int64(entry.parentPID),
		name:      entry.name,
		// The snapshot exposes no per-process state in
		// schema 1: every enumerated process is running,
		// and suspended processes are not distinguished.
		state: stateRunning,
	}

	handle, errno := b.api.openProcess(entry.pid, processQueryLimitedInformation)
	if errno != winErrorSuccess || handle == 0 {
		reason := winReason(errno)
		if errno == winErrorSuccess {
			reason = datacontract.ReasonSourceUnavailable
		}
		rec.startedReason = reason
		rec.cpuReason = reason
		rec.residentReason = reason
		rec.virtualReason = reason
		if opts.includeOwner {
			rec.ownerReason = reason
		}
		if opts.includeCommandLine {
			rec.commandLineReason = reason
		}
		return rec
	}
	defer b.api.closeHandle(handle)

	creation, kernel, user, timesErrno := b.api.processTimes(handle)
	if timesErrno != winErrorSuccess {
		reason := winReason(timesErrno)
		rec.startedReason = reason
		rec.cpuReason = reason
	} else {
		if at, ok := filetimeToTime(creation); ok {
			rec.startedAt, rec.startedKnown = at, true
		} else {
			rec.startedReason = datacontract.ReasonInvalidSourceData
		}
		if total := kernel + user; total >= kernel {
			if ms, ok := hundredNsToMilliseconds(total); ok {
				rec.cpuTimeMs, rec.cpuKnown = ms, true
			} else {
				rec.cpuReason = datacontract.ReasonInvalidSourceData
			}
		} else {
			rec.cpuReason = datacontract.ReasonInvalidSourceData
		}
	}

	if workingSet, memErrno := b.api.workingSetSize(handle); memErrno != winErrorSuccess {
		rec.residentReason = winReason(memErrno)
	} else if workingSet > uint64(maxInt64Value) {
		rec.residentReason = datacontract.ReasonInvalidSourceData
	} else {
		rec.residentBytes, rec.residentKnown = int64(workingSet), true
	}

	if virtual, vmErrno := b.api.virtualSize(handle); vmErrno != winErrorSuccess {
		rec.virtualReason = winReason(vmErrno)
	} else if virtual > uint64(maxInt64Value) {
		rec.virtualReason = datacontract.ReasonInvalidSourceData
	} else {
		rec.virtualBytes, rec.virtualKnown = int64(virtual), true
	}

	if opts.includeOwner {
		b.fillOwner(&rec, handle)
	}
	if opts.includeCommandLine {
		line, sourceCut, cmdErrno := b.api.commandLine(handle)
		if cmdErrno != winErrorSuccess {
			rec.commandLineReason = winReason(cmdErrno)
		} else {
			rec.commandLine = line
			rec.commandLineKnown = true
			rec.commandLineSourceCut = sourceCut
		}
	}
	return rec
}

// fillOwner resolves the process token user to a formatted
// account name. An unresolvable SID degrades to
// source_unavailable; the SID string is never emitted.
func (b *windowsBackend) fillOwner(rec *record, handle uintptr) {
	sid, errno := b.api.tokenUserSID(handle)
	if errno != winErrorSuccess {
		rec.ownerReason = winReason(errno)
		return
	}
	if !validSID(sid) {
		rec.ownerReason = datacontract.ReasonSourceUnavailable
		return
	}
	account, domain, lookupErrno := b.api.lookupAccount(sid)
	if lookupErrno != winErrorSuccess {
		rec.ownerReason = datacontract.ReasonSourceUnavailable
		return
	}
	owner, ok := formatAccountName(account, domain)
	if !ok {
		rec.ownerReason = datacontract.ReasonSourceUnavailable
		return
	}
	rec.owner, rec.ownerKnown = owner, true
}

// formatAccountName renders DOMAIN\user, or the bare user
// for local and well-known accounts as the API returns
// them.
func formatAccountName(account, domain string) (string, bool) {
	if account == "" {
		return "", false
	}
	if domain == "" {
		return account, true
	}
	return domain + `\` + account, true
}

// validSID reports whether data holds one well-formed SID:
// revision 1, a sub-authority count that fits the buffer,
// and the implied total length present.
func validSID(data []byte) bool {
	if len(data) < 8 {
		return false
	}
	if data[0] != 1 { // revision
		return false
	}
	count := int(data[1])
	length := 8 + 4*count
	return length <= len(data)
}

// parseVirtualSize extracts VirtualSize (the second SIZE_T)
// from a VM_COUNTERS buffer. Both the declared return
// length and the buffer itself are bounds-checked.
func parseVirtualSize(buffer []byte, returned uint32) (uint64, bool) {
	if returned < 16 || uint64(returned) > uint64(len(buffer)) {
		return 0, false
	}
	return binary.LittleEndian.Uint64(buffer[8:16]), true
}

// parseUnicodeStringHeader reads a 64-bit UNICODE_STRING
// header: Length and MaximumLength (bytes), then the
// buffer pointer value. The caller validates the pointer
// against its own allocation before reading any pointed-to
// bytes; this parser only checks the header's own bounds.
func parseUnicodeStringHeader(buffer []byte, returned uint32) (lengthBytes int, maxBytes int, bufferPtr uint64, ok bool) {
	if returned < 16 || uint64(returned) > uint64(len(buffer)) || len(buffer) < 16 {
		return 0, 0, 0, false
	}
	lengthBytes = int(binary.LittleEndian.Uint16(buffer[0:2]))
	maxBytes = int(binary.LittleEndian.Uint16(buffer[2:4]))
	bufferPtr = binary.LittleEndian.Uint64(buffer[8:16])
	if lengthBytes%2 != 0 || maxBytes < lengthBytes {
		return 0, 0, 0, false
	}
	return lengthBytes, maxBytes, bufferPtr, true
}

// utf16BytesToString decodes a little-endian UTF-16 byte
// body (even length required) to a string. Invalid
// surrogate pairs decode as U+FFFD via the standard
// decoder, never as a truncation or panic.
func utf16BytesToString(data []byte) (string, bool) {
	if len(data)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[2*i:])
	}
	return string(utf16.Decode(units)), true
}
