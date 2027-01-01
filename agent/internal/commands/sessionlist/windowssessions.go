package sessionlist

// The Windows session backend logic: WTS session
// enumeration behind a narrow seam. Only the pinned
// information classes are ever queried (session-info-ex
// for lock flags and logon time, protocol type, and —
// only under the identity double opt-in — user/domain
// names);
// client address/name and every other class are
// structurally absent from this seam.

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// WTS information classes (pinned; no other class exists
// in this file or its adapter). There is deliberately no
// WTSLogonTime (18) query: Microsoft Learn documents that
// class as always returning FALSE with
// ERROR_NOT_SUPPORTED. Started_at comes from the LogonTime
// field inside the WTSSessionInfoEx Level-1 structure
// instead, queried once per session below.
const (
	wtsUserName           = 5
	wtsDomainName         = 7
	wtsClientProtocolType = 16
	wtsSessionInfoEx      = 25
)

// WTSSessionInfoEx wire layout (wtsapi32.h
// WTSINFOEXW/WTSINFOEX_LEVEL1_W, as returned by
// WTSQuerySessionInformationW on amd64/arm64): Level@0,
// padding, Level1@8 { SessionId@8, SessionState@12,
// SessionFlags@16, WinStationName@20[33], UserName@86[21],
// DomainName@128[18], padding, LogonTime@168 (FILETIME) }.
const (
	infoExFlagsOffset     = 16
	infoExLogonTimeOffset = 168
	infoExMinBytes        = infoExLogonTimeOffset + 8
)

// wtsInfoEx is the decoded Level-1 evidence this command
// consumes: lock flags and logon FILETIME only. Session
// name, user and domain strings inside the same structure
// are never decoded into the result (identity comes from
// the dedicated name classes, only under opt-in).
type wtsInfoEx struct {
	flags     int32
	logonTime uint64 // FILETIME (100ns since 1601)
}

// parseInfoEx decodes one WTSSessionInfoEx buffer. The
// whole buffer must reach the LogonTime field: a shorter
// or wrong-level buffer is a failed query, never a
// partial decode.
func parseInfoEx(raw []byte) (wtsInfoEx, bool) {
	if len(raw) < infoExMinBytes {
		return wtsInfoEx{}, false
	}
	if level := binary.LittleEndian.Uint32(raw[0:4]); level != 1 {
		return wtsInfoEx{}, false
	}
	return wtsInfoEx{
		flags:     int32(binary.LittleEndian.Uint32(raw[infoExFlagsOffset : infoExFlagsOffset+4])),
		logonTime: binary.LittleEndian.Uint64(raw[infoExLogonTimeOffset : infoExLogonTimeOffset+8]),
	}, true
}

// decodeProtocolType decodes a WTSClientProtocolType
// buffer. Microsoft Learn documents the value as a
// USHORT: a successful query returns exactly 2 bytes
// (0 console, 1 ICA, 2 RDP). Requiring 4 bytes here
// rejected every real answer and pinned kind to
// unknown on Windows.
func decodeProtocolType(raw []byte) (uint32, bool) {
	if len(raw) < 2 {
		return 0, false
	}
	return uint32(binary.LittleEndian.Uint16(raw[:2])), true
}

// WTS connect states.
const (
	wtsActive       = 0
	wtsConnected    = 1
	wtsConnectQuery = 2
	wtsShadow       = 3
	wtsDisconnected = 4
	wtsIdle         = 5
)

// SessionFlags values from WTSSessionInfoEx level 1.
const (
	sessionFlagLock    = 0
	sessionFlagUnlock  = 1
	sessionFlagUnknown = -1 // 0xFFFFFFFF
)

// wtsSessionEntry is one level-0 enumeration row.
type wtsSessionEntry struct {
	id    uint32
	state int32
}

// wtsAPI is the native Terminal Services seam.
type wtsAPI interface {
	enumerate() ([]wtsSessionEntry, uint32)
	// queryText reads a string class (user/domain name).
	// Logic calls it only under the identity opt-in.
	queryText(sessionID uint32, class uint32) (string, bool)
	// queryProtocol returns the client protocol type:
	// 0 console, 1 ICA, 2 RDP.
	queryProtocol(sessionID uint32) (uint32, bool)
	// queryInfoEx returns the decoded Level-1 lock flags and
	// logon FILETIME for one session. The errno is the
	// captured call error on failure (0 on success) for
	// caller-side availability discrimination in tests.
	queryInfoEx(sessionID uint32) (wtsInfoEx, uint32, bool)
}

type windowsBackend struct {
	api wtsAPI
}

func (b *windowsBackend) List(ctx context.Context, _ context.Context, opts requestOptions) (backendResult, error) {
	if b.api == nil {
		return backendResult{}, errSourceFailed
	}
	if err := ctx.Err(); err != nil {
		return backendResult{}, err
	}
	entries, code := b.api.enumerate()
	if code != 0 || entries == nil {
		reason := wtsFailureReason(code)
		return backendResult{
			summaryKnown: false, itemsKnown: false, failReason: reason,
			aggregated: []datacontract.Unavailable{
				{Field: "items", Reason: reason},
				{Field: "summary", Reason: reason},
			},
		}, nil
	}

	var records []record
	timedOut := false
	for _, entry := range entries {
		if ctx.Err() != nil {
			timedOut = true
			break
		}
		records = append(records, b.mapSession(entry, opts))
	}
	res := backendResult{
		records: records, itemsKnown: true, summaryKnown: true, timedOut: timedOut,
	}
	res.summary = summarise(records)
	if timedOut && len(records) == 0 {
		res.summaryKnown = false
		res.itemsKnown = false
		res.failReason = datacontract.ReasonTimeout
		res.aggregated = append(res.aggregated,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout},
			datacontract.Unavailable{Field: "summary", Reason: datacontract.ReasonTimeout})
	}
	return res, nil
}

func (b *windowsBackend) mapSession(entry wtsSessionEntry, opts requestOptions) record {
	rec := record{
		id:      itoa64(int64(entry.id)),
		idValid: true,
	}
	// Kind from the client protocol type.
	if protocol, ok := b.api.queryProtocol(entry.id); ok {
		switch protocol {
		case 0:
			rec.kind = "console"
		case 1, 2:
			rec.kind = "remote"
		default:
			rec.kind = "unknown"
		}
	} else {
		rec.kind = "unknown"
	}
	// One InfoEx query per session supplies both the lock
	// evidence and the logon time. Started_at mapping mirrors
	// the former logon-class query exactly: a failed query
	// is source_unavailable; a successful query whose value
	// is not a representable instant (zero, pre-1970, or
	// past 9999) is invalid_source_data.
	infoEx, _, infoOK := b.api.queryInfoEx(entry.id)
	rec.state = mapWTSState(entry.state, infoEx.flags, infoOK)
	if !infoOK {
		rec.startedReason = datacontract.ReasonSourceUnavailable
	} else if at, valid := filetimeToTime(infoEx.logonTime); valid {
		rec.startedAt, rec.startedKnown = at, true
	} else {
		rec.startedReason = datacontract.ReasonInvalidSourceData
	}
	if opts.includeIdentity {
		user, userOK := b.api.queryText(entry.id, wtsUserName)
		domain, _ := b.api.queryText(entry.id, wtsDomainName)
		if userOK && user != "" {
			if domain != "" {
				rec.identity = domain + `\` + user
			} else {
				rec.identity = user
			}
			rec.identityKnown = true
		} else {
			rec.identityFailed = true
		}
	}
	return rec
}

// wtsFailureReason maps a Windows error code from a
// failed WTS call (the call's own errno, or the HRESULT
// form) to the aggregated unavailable reason.
func wtsFailureReason(code uint32) datacontract.Reason {
	if code == 5 || code == 0x80070005 { // ERROR_ACCESS_DENIED / E_ACCESSDENIED
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}

// mapWTSState maps connect state plus lock evidence.
// An active session whose lock state cannot be read is
// unknown, never assumed unlocked.
func mapWTSState(connectState int32, flags int32, flagsOK bool) string {
	switch connectState {
	case wtsActive:
		if !flagsOK {
			return "unknown"
		}
		switch flags {
		case sessionFlagLock:
			return "locked"
		case sessionFlagUnlock:
			return "active"
		}
		return "unknown"
	case wtsConnected:
		return "active"
	case wtsDisconnected:
		return "disconnected"
	case wtsIdle:
		// Idle is not disconnected evidence: the session
		// may still be live, so it stays unknown.
		return "unknown"
	}
	return "unknown"
}

func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for v > 0 {
		pos--
		buf[pos] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[pos:])
}

// filetimeToTime converts a Windows FILETIME (100ns
// units since 1601-01-01) to UTC time.
func filetimeToTime(filetime uint64) (time.Time, bool) {
	const offset100ns = 11644473600 * 10000000
	if filetime < offset100ns {
		return time.Time{}, false
	}
	sec := (filetime - offset100ns) / 10000000
	if sec > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0).UTC(), true
}
