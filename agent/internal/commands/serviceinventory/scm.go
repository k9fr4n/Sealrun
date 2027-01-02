package serviceinventory

// The Windows backend logic: Service Control Manager reads
// with query-only access masks. The native calls sit behind
// scmAPI so this sequencing is tested against a fake on both
// operating systems; the buffer parsers here are pure and
// fuzzed. Display names in enumeration buffers are bounds-
// checked and discarded, never decoded into a record.

import (
	"context"
	"encoding/binary"
	"errors"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Query-only access masks (pinned; no other mask is ever
// requested on any handle).
const (
	scManagerConnect          = 0x0001 // SC_MANAGER_CONNECT
	scManagerEnumerateService = 0x0004 // SC_MANAGER_ENUMERATE_SERVICE
	scManagerAccess           = scManagerConnect | scManagerEnumerateService

	serviceQueryConfig = 0x0001 // SERVICE_QUERY_CONFIG
	serviceQueryStatus = 0x0004 // SERVICE_QUERY_STATUS
	serviceAccess      = serviceQueryConfig | serviceQueryStatus

	serviceWin32       = 0x00000030 // SERVICE_WIN32
	serviceStateAll    = 0x00000003 // SERVICE_STATE_ALL
	scStatusProcess    = 0          // SC_STATUS_PROCESS_INFO
	serviceConfigDelay = 3          // SERVICE_CONFIG_DELAYED_AUTO_START_INFO

	errorSuccess         = 0
	errorAccessDeniedWin = 5
	errorMoreData        = 234
	errorInsufficientBuf = 122
	errorServiceNotExist = 1060
	maxEnumBufferBytes   = 4 << 20
	maxConfigBufferBytes = 1 << 20
	// initialEnumBuffer is deliberately large (1 MiB, a
	// quarter of the cap) so typical systems complete the
	// enumeration in a single call. The ERROR_MORE_DATA
	// retry (resize to the required size and restart with
	// a fresh resume handle) was observed to crash inside
	// advapi32 on windows-latest runners (AV read at 0x200
	// in EnumServicesStatusExW); a single call avoids it.
	// The resize-and-restart retry remains for larger
	// enumerations.
	initialEnumBuffer   = 1 << 20
	initialConfigBuffer = 4 << 10
	enumEntryStride     = 56 // 64-bit ENUM_SERVICE_STATUS_PROCESSW
	statusProcessBytes  = 36 // SERVICE_STATUS_PROCESS: nine DWORDs
	configHeaderBytes   = 8  // dwServiceType and dwStartType lead the config
)

var errSCMCall = errors.New("scm call failed")

// scmAPI is the native-call seam. Buffer-growing calls return
// the required size with errorMoreData/errorInsufficientBuf
// when the supplied buffer is too small.
type scmAPI interface {
	openManager(access uint32) (uintptr, uint32)
	openService(manager uintptr, name string, access uint32) (uintptr, uint32)
	// enumServices runs the bounded sizing loop itself
	// (production impl) or returns a synthetic buffer (fakes),
	// returning the filled prefix, its base address, and the
	// entry count.
	enumServices(manager uintptr, serviceType, state uint32) (raw []byte, base uintptr, count uint32, errno uint32)
	queryStatus(service uintptr, buffer []byte) uint32
	queryConfig(service uintptr, buffer []byte) (bytesNeeded uint32, errno uint32)
	queryConfigDelayed(service uintptr, buffer []byte) (bytesNeeded uint32, errno uint32)
	closeHandle(handle uintptr)
}

type winStatus struct {
	serviceType             uint32
	currentState            uint32
	controlsAccepted        uint32
	win32ExitCode           uint32
	serviceSpecificExitCode uint32
	checkPoint              uint32
	waitHint                uint32
	processID               uint32
	serviceFlags            uint32
}

// parseStatusProcess decodes a SERVICE_STATUS_PROCESS buffer.
func parseStatusProcess(buffer []byte) (winStatus, bool) {
	if len(buffer) < statusProcessBytes {
		return winStatus{}, false
	}
	fields := make([]uint32, 9)
	for i := range fields {
		fields[i] = binary.LittleEndian.Uint32(buffer[i*4:])
	}
	return winStatus{
		serviceType:             fields[0],
		currentState:            fields[1],
		controlsAccepted:        fields[2],
		win32ExitCode:           fields[3],
		serviceSpecificExitCode: fields[4],
		checkPoint:              fields[5],
		waitHint:                fields[6],
		processID:               fields[7],
		serviceFlags:            fields[8],
	}, true
}

type enumEntry struct {
	name         string
	currentState uint32
	win32Exit    uint32
	processID    uint32
	serviceType  uint32
}

// parseEnumBuffer walks an ENUM_SERVICE_STATUS_PROCESSW buffer
// (64-bit layout) treating it as untrusted: counts and every
// pointer are bounds-checked before use, service names are
// strictly UTF-16-decoded, and display-name pointers are
// validated for position only, never read.
func parseEnumBuffer(buffer []byte, base uintptr, count uint32) ([]enumEntry, error) {
	if count > maxServices {
		// The caller caps collection; a larger declared count
		// against this buffer is malformed input.
		if uint64(count)*enumEntryStride > uint64(len(buffer)) {
			return nil, errSCMCall
		}
	}
	needed := uint64(count) * enumEntryStride
	if needed > uint64(len(buffer)) {
		return nil, errSCMCall
	}
	entries := make([]enumEntry, 0, count)
	for i := uint32(0); i < count; i++ {
		offset := int(i) * enumEntryStride
		namePtr := uintptr(binary.LittleEndian.Uint64(buffer[offset:]))
		displayPtr := uintptr(binary.LittleEndian.Uint64(buffer[offset+8:]))
		statusOff := offset + 16
		status := winStatus{
			serviceType:             binary.LittleEndian.Uint32(buffer[statusOff:]),
			currentState:            binary.LittleEndian.Uint32(buffer[statusOff+4:]),
			controlsAccepted:        binary.LittleEndian.Uint32(buffer[statusOff+8:]),
			win32ExitCode:           binary.LittleEndian.Uint32(buffer[statusOff+12:]),
			serviceSpecificExitCode: binary.LittleEndian.Uint32(buffer[statusOff+16:]),
			checkPoint:              binary.LittleEndian.Uint32(buffer[statusOff+20:]),
			waitHint:                binary.LittleEndian.Uint32(buffer[statusOff+24:]),
			processID:               binary.LittleEndian.Uint32(buffer[statusOff+28:]),
			serviceFlags:            binary.LittleEndian.Uint32(buffer[statusOff+32:]),
		}
		name, err := bufferName(buffer, base, namePtr)
		if err != nil {
			return nil, err
		}
		if displayPtr != 0 {
			if _, err := bufferNameOffset(buffer, base, displayPtr); err != nil {
				return nil, err
			}
		}
		entries = append(entries, enumEntry{
			name:         name,
			currentState: status.currentState,
			win32Exit:    status.win32ExitCode,
			processID:    status.processID,
			serviceType:  status.serviceType,
		})
	}
	return entries, nil
}

func bufferNameOffset(buffer []byte, base, ptr uintptr) (int, error) {
	if base == 0 || ptr < base {
		return 0, errSCMCall
	}
	offset := int(ptr - base)
	if offset < 0 || offset >= len(buffer) {
		return 0, errSCMCall
	}
	// The string must terminate inside the buffer.
	found := false
	for i := offset; i+2 <= len(buffer); i += 2 {
		if binary.LittleEndian.Uint16(buffer[i:]) == 0 {
			found = true
			break
		}
	}
	if !found {
		return 0, errSCMCall
	}
	return offset, nil
}

func bufferName(buffer []byte, base, ptr uintptr) (string, error) {
	offset, err := bufferNameOffset(buffer, base, ptr)
	if err != nil {
		return "", err
	}
	units := make([]uint16, 0, 32)
	for i := offset; i+2 <= len(buffer); i += 2 {
		unit := binary.LittleEndian.Uint16(buffer[i:])
		if unit == 0 {
			break
		}
		units = append(units, unit)
		if len(units) > 1024 {
			return "", errSCMCall
		}
	}
	runes := utf16.Decode(units)
	text := string(runes)
	if !utf8.ValidString(text) {
		return "", errSCMCall
	}
	return text, nil
}

type windowsBackend struct {
	api scmAPI
}

func (b *windowsBackend) statusFor(service uintptr) (winStatus, uint32) {
	buffer := make([]byte, statusProcessBytes)
	errno := b.api.queryStatus(service, buffer)
	if errno != errorSuccess {
		return winStatus{}, errno
	}
	status, ok := parseStatusProcess(buffer)
	if !ok {
		return winStatus{}, errorInsufficientBuf
	}
	return status, errorSuccess
}

// configStartType grows the config buffer under a hard cap and
// returns dwStartType (the second DWORD of the config header).
// In delayed mode it instead returns the delayed-auto-start
// BOOL, which occupies the first DWORD of its reply struct;
// callers read it best-effort and the normalised start mode is
// automatic either way.
func (b *windowsBackend) configStartType(service uintptr, delayed bool) (uint32, uint32) {
	size := initialConfigBuffer
	for try := 0; try < 4; try++ {
		buffer := make([]byte, size)
		var needed uint32
		var errno uint32
		if delayed {
			needed, errno = b.api.queryConfigDelayed(service, buffer)
		} else {
			needed, errno = b.api.queryConfig(service, buffer)
		}
		switch errno {
		case errorSuccess:
			if delayed {
				if len(buffer) < 4 {
					return 0, errorInsufficientBuf
				}
				return binary.LittleEndian.Uint32(buffer[0:]), errorSuccess
			}
			if len(buffer) < configHeaderBytes {
				return 0, errorInsufficientBuf
			}
			return binary.LittleEndian.Uint32(buffer[4:]), errorSuccess
		case errorInsufficientBuf:
			if needed == 0 || needed > maxConfigBufferBytes {
				return 0, errno
			}
			size = int(needed)
		default:
			return 0, errno
		}
	}
	return 0, errorInsufficientBuf
}

func degradeReason(errno uint32) datacontract.Reason {
	if errno == errorAccessDeniedWin {
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}

// List enumerates WIN32 services, then reads each service's
// status and start type with query-only handles. A service
// that cannot be opened or queried keeps its enumerated state
// with an unknown start mode.
func (b *windowsBackend) List(ctx context.Context) ([]record, []datacontract.Unavailable, error) {
	if b.api == nil {
		return nil, nil, errSCMCall
	}
	manager, errno := b.api.openManager(scManagerAccess)
	if manager == 0 || errno != errorSuccess {
		return nil, nil, errSCMCall
	}
	defer b.api.closeHandle(manager)

	entries, truncated, err := b.enumerate(manager)
	if err != nil {
		return nil, nil, err
	}
	aggregated := []datacontract.Unavailable{}
	if truncated {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	records := make([]record, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		records = append(records, b.listRecord(manager, entry))
	}
	return records, aggregated, nil
}

func (b *windowsBackend) enumerate(manager uintptr) ([]enumEntry, bool, error) {
	raw, base, count, errno := b.api.enumServices(manager, serviceWin32, serviceStateAll)
	if errno != errorSuccess {
		return nil, false, errSCMCall
	}
	// The full enumeration may exceed the collection cap; the
	// parser is given only the prefix that will be collected,
	// and the remainder is reported as truncated.
	truncated := count > maxServices
	if truncated {
		count = maxServices
	}
	entries, err := parseEnumBuffer(raw, base, count)
	if err != nil {
		return nil, false, err
	}
	return entries, truncated, nil
}

func (b *windowsBackend) listRecord(manager uintptr, entry enumEntry) record {
	rec := record{
		name:            entry.name,
		winCurrentState: entry.currentState,
		win32ExitCode:   entry.win32Exit,
		winProcessID:    entry.processID,
	}
	service, errno := b.api.openService(manager, entry.name, serviceQueryStatus)
	if service == 0 || errno != errorSuccess {
		rec.startModeReason = degradeReason(errno)
		if errno == 0 {
			rec.startModeReason = datacontract.ReasonSourceUnavailable
		}
		return rec
	}
	defer b.api.closeHandle(service)

	status, errno := b.statusFor(service)
	if errno != errorSuccess {
		rec.startModeReason = degradeReason(errno)
		return rec
	}
	rec.winCurrentState = status.currentState
	rec.win32ExitCode = status.win32ExitCode
	rec.winProcessID = status.processID

	// The config read uses its own query-config handle,
	// best-effort: a missing grant degrades only the start
	// mode, never the status fields read above.
	cfgService, errno := b.api.openService(manager, entry.name, serviceQueryConfig)
	// Close the config handle whenever one was returned,
	// even alongside an error code.
	if cfgService != 0 {
		defer b.api.closeHandle(cfgService)
	}
	if cfgService == 0 || errno != errorSuccess {
		rec.startModeReason = degradeReason(errno)
		return rec
	}
	startType, errno := b.configStartType(cfgService, false)
	if errno != errorSuccess {
		rec.startModeReason = degradeReason(errno)
		return rec
	}
	rec.winStartType = startType
	rec.winStartKnown = true
	// Delayed-auto-start is read best-effort where available;
	// the normalised start mode is automatic either way, so a
	// failure here degrades nothing.
	_, _ = b.configStartType(cfgService, true)
	return rec
}

// Status opens one service by its exact key name with
// query-only masks.
func (b *windowsBackend) Status(ctx context.Context, name string) (record, statusOutcome, error) {
	if b.api == nil {
		return record{}, statusFound, errSCMCall
	}
	manager, errno := b.api.openManager(scManagerAccess)
	if manager == 0 || errno != errorSuccess {
		return record{}, statusFound, errSCMCall
	}
	defer b.api.closeHandle(manager)

	service, errno := b.api.openService(manager, name, serviceQueryStatus)
	switch errno {
	case errorServiceNotExist:
		return record{}, statusNotFound, nil
	case errorAccessDeniedWin:
		return record{}, statusPermissionDenied, nil
	case errorSuccess:
		if service == 0 {
			return record{}, statusFound, errSCMCall
		}
	default:
		return record{}, statusFound, errSCMCall
	}
	defer b.api.closeHandle(service)
	if err := ctx.Err(); err != nil {
		return record{}, statusFound, err
	}

	status, errno := b.statusFor(service)
	if errno == errorAccessDeniedWin {
		return record{}, statusPermissionDenied, nil
	}
	if errno != errorSuccess {
		return record{}, statusFound, errSCMCall
	}
	rec := record{
		name:            name,
		winCurrentState: status.currentState,
		win32ExitCode:   status.win32ExitCode,
		winProcessID:    status.processID,
	}
	// The config read uses its own query-config handle,
	// best-effort: a missing grant degrades only the start
	// mode below, never the status already read.
	cfgService, cfgErrno := b.api.openService(manager, name, serviceQueryConfig)
	// Close the config handle whenever one was returned,
	// even alongside an error code.
	if cfgService != 0 {
		defer b.api.closeHandle(cfgService)
	}
	if cfgService == 0 || cfgErrno != errorSuccess {
		rec.startModeReason = degradeReason(cfgErrno)
	} else {
		startType, errno := b.configStartType(cfgService, false)
		if errno != errorSuccess {
			rec.startModeReason = degradeReason(errno)
		} else {
			rec.winStartType = startType
			rec.winStartKnown = true
			_, _ = b.configStartType(cfgService, true)
		}
	}
	if err := ctx.Err(); err != nil {
		return record{}, statusFound, err
	}
	return rec, statusFound, nil
}
