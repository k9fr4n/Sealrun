package sessionlist

// The Windows session backend logic: WTS session
// enumeration behind a narrow seam. Only the pinned
// information classes are ever queried (logon time,
// protocol type, session-info-ex lock flags, and — only
// under the identity double opt-in — user/domain names);
// client address/name and every other class are
// structurally absent from this seam.

import (
	"context"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/datacontract"
)

// WTS information classes (pinned; no other class exists
// in this file or its adapter).
const (
	wtsUserName           = 5
	wtsDomainName         = 7
	wtsClientProtocolType = 16
	wtsLogonTime          = 18
	wtsSessionInfoEx      = 25
)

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
	// queryLogonTime returns FILETIME (100ns since 1601).
	queryLogonTime(sessionID uint32) (uint64, bool)
	// queryProtocol returns the client protocol type:
	// 0 console, 1 ICA, 2 RDP.
	queryProtocol(sessionID uint32) (uint32, bool)
	// querySessionFlags returns the Level1 SessionFlags.
	querySessionFlags(sessionID uint32) (int32, bool)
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
	// State: connect state plus lock evidence only.
	rec.state = mapWTSState(entry.state, func() (int32, bool) {
		return b.api.querySessionFlags(entry.id)
	})
	if filetime, ok := b.api.queryLogonTime(entry.id); ok {
		if at, valid := filetimeToTime(filetime); valid {
			rec.startedAt, rec.startedKnown = at, true
		} else {
			rec.startedReason = datacontract.ReasonInvalidSourceData
		}
	} else {
		rec.startedReason = datacontract.ReasonSourceUnavailable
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
func mapWTSState(connectState int32, flags func() (int32, bool)) string {
	switch connectState {
	case wtsActive:
		value, ok := flags()
		if !ok {
			return "unknown"
		}
		switch value {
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
