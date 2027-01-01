package logsquery

import (
	"context"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// The Windows backend: native Event Log queries through
// wevtapi.dll, bound lazily through the standard library.
// The XPath predicate is compiled locally from the
// validated source enum, level floor and window; message
// text is formatted only when explicitly allowed.
var wevtapiDLL = syscall.NewLazyDLL("wevtapi.dll")

var (
	procEvtQuery         = wevtapiDLL.NewProc("EvtQuery")
	procEvtNext          = wevtapiDLL.NewProc("EvtNext")
	procEvtRender        = wevtapiDLL.NewProc("EvtRender")
	procEvtFormatMessage = wevtapiDLL.NewProc("EvtFormatMessage")
	procEvtClose         = wevtapiDLL.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x00000001
	evtQueryReverseDirection = 0x00000200
	evtRenderEventXML        = 0x00000001
	evtFormatMessageEvent    = 0x00000001

	errAccessDenied       = syscall.Errno(5)
	errFileNotFound       = syscall.Errno(2)
	errInsufficientBuffer = syscall.Errno(122)
	errMoreData           = syscall.Errno(234)
	errNoMoreItems        = syscall.Errno(259)
	errTimeout            = syscall.Errno(1460)

	maxCandidateEvents = 10000
	nextBatch          = 64
	nextWaitMillis     = 1000
)

type windowsBackend struct{}

func newWindowsBackend() *windowsBackend { return &windowsBackend{} }

// Query implements Backend over the fixed channels.
func (b *windowsBackend) Query(ctx context.Context, source string, start, end time.Time, minLevel int, includeMessage bool) (backendResult, error) {
	if source == "journal" {
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonNotSupported)}, nil
	}
	channel, ok := windowsChannelFor(source)
	if !ok {
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
	}
	xpath, ok := buildXPath(source, minLevel, start, end)
	if !ok {
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
	}
	channelPtr, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
	}
	xpathPtr, err := syscall.UTF16PtrFromString(xpath)
	if err != nil {
		return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
	}
	r1, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(channelPtr)),
		uintptr(unsafe.Pointer(xpathPtr)),
		evtQueryChannelPath|evtQueryReverseDirection,
	)
	if r1 == 0 {
		switch callErr {
		case errAccessDenied:
			return backendResult{unavailable: itemsUnavailable(datacontract.ReasonPermissionDenied)}, nil
		case errFileNotFound:
			return backendResult{unavailable: itemsUnavailable(datacontract.ReasonNotFound)}, nil
		default:
			return backendResult{unavailable: itemsUnavailable(datacontract.ReasonSourceUnavailable)}, nil
		}
	}
	queryHandle := syscall.Handle(r1)
	defer func() { _, _, _ = procEvtClose.Call(uintptr(queryHandle)) }()

	result := backendResult{}
	messageFailed := false
	examined := 0
scan:
	for examined < maxCandidateEvents {
		if ctx.Err() != nil {
			result.timedOut = true
			break
		}
		var handles [nextBatch]uintptr
		count, nextErr, endOfSet := evtNextBatch(queryHandle, handles[:])
		if endOfSet {
			break
		}
		if nextErr != nil {
			result.unavailable = append(result.unavailable, itemsUnavailable(datacontract.ReasonSourceUnavailable)...)
			break
		}
		if count == 0 {
			// Wait slice elapsed with no events ready;
			// loop re-checks the context and retries.
			continue
		}
		for i := 0; i < count; i++ {
			eventHandle := syscall.Handle(handles[i])
			xmlBytes, renderOK := renderEventXML(eventHandle)
			entry, parsed := parsedEntry(xmlBytes, renderOK, includeMessage, eventHandle, &messageFailed)
			_, _, _ = procEvtClose.Call(uintptr(eventHandle))
			examined++
			if parsed {
				result.entries = append(result.entries, entry)
			}
			if examined >= maxCandidateEvents {
				result.scanCapped = true
				result.unavailable = append(result.unavailable, itemsUnavailable(datacontract.ReasonTruncated)...)
				break scan
			}
		}
	}
	if messageFailed {
		result.unavailable = append(result.unavailable,
			datacontract.Unavailable{Field: "message", Reason: datacontract.ReasonInvalidSourceData})
	}
	return result, nil
}

// evtNextBatch pulls one bounded batch. endOfSet reports
// ERROR_NO_MORE_ITEMS; a zero count with no error is a
// wait slice that elapsed before any event was ready.
func evtNextBatch(queryHandle syscall.Handle, handles []uintptr) (int, error, bool) {
	r1, _, callErr := procEvtNext.Call(
		uintptr(queryHandle),
		uintptr(len(handles)),
		uintptr(unsafe.Pointer(&handles[0])),
		nextWaitMillis,
		0,
	)
	count := int(r1)
	if count > 0 {
		return count, nil, false
	}
	switch callErr {
	case errNoMoreItems:
		return 0, nil, true
	case errTimeout:
		return 0, nil, false
	default:
		return 0, callErr, false
	}
}

// renderEventXML renders one event as XML (system
// properties path only; no message formatting happens
// here). The second return reports success.
func renderEventXML(eventHandle syscall.Handle) ([]byte, bool) {
	var used uint32
	var size uint32
	r1, _, callErr := procEvtRender.Call(
		0,
		uintptr(eventHandle),
		evtRenderEventXML,
		0, 0,
		uintptr(unsafe.Pointer(&used)),
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 != 0 {
		if size == 0 {
			return nil, false
		}
	} else if callErr != errInsufficientBuffer && callErr != errMoreData {
		return nil, false
	}
	if size == 0 {
		return nil, false
	}
	buffer := make([]byte, size)
	used = 0
	var bufferSize = size
	r1, _, callErr = procEvtRender.Call(
		0,
		uintptr(eventHandle),
		evtRenderEventXML,
		0, 0,
		uintptr(unsafe.Pointer(&used)),
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&bufferSize)),
	)
	if r1 == 0 {
		return nil, false
	}
	if used > 0 && used <= uint32(len(buffer)) {
		buffer = buffer[:used]
	}
	return buffer, true
}

// formatEventMessage renders the message text of one
// event. It runs only when messages are allowed.
func formatEventMessage(eventHandle syscall.Handle) (string, bool) {
	var size uint32
	r1, _, callErr := procEvtFormatMessage.Call(
		0,
		uintptr(eventHandle),
		0,
		0, 0,
		evtFormatMessageEvent,
		0,
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 && callErr != errInsufficientBuffer && callErr != errMoreData {
		return "", false
	}
	if size == 0 {
		return "", false
	}
	buffer := make([]uint16, size)
	var bufferSize = size
	r1, _, _ = procEvtFormatMessage.Call(
		0,
		uintptr(eventHandle),
		0,
		0, 0,
		evtFormatMessageEvent,
		uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&bufferSize)),
	)
	if r1 == 0 {
		return "", false
	}
	return syscall.UTF16ToString(buffer), true
}

// parsedEntry converts one rendered event into a raw
// entry, formatting the message only when allowed. A
// formatting failure keeps the entry with a null message
// and records the aggregate failure once.
func parsedEntry(xmlBytes []byte, renderOK bool, includeMessage bool, eventHandle syscall.Handle, messageFailed *bool) (rawEntry, bool) {
	if !renderOK {
		return rawEntry{}, false
	}
	parsed, ok := parseEventXML(xmlBytes)
	if !ok {
		return rawEntry{}, false
	}
	entry := rawEntry{
		ts:    parsed.ts,
		level: levelRankFromWindows(parsed.level),
		fp:    fingerprintOf(xmlBytes),
	}
	if eventID := strings.TrimSpace(parsed.eventID); eventID != "" {
		entry.eventID = strPtr(eventID)
	}
	if provider := strings.TrimSpace(parsed.provider); provider != "" {
		entry.provider = strPtr(provider)
	}
	if includeMessage {
		if message, formatted := formatEventMessage(eventHandle); formatted {
			entry.message = strPtr(message)
		} else {
			*messageFailed = true
		}
	}
	return entry, true
}
