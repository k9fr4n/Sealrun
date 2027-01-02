package logsquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
)

// The Windows backend's pure conversion path: rendered
// XML becomes a raw entry without ever formatting a
// message when messages are not allowed (the event
// handle is unused on that path).
func TestParsedEntryMetadataOnly(t *testing.T) {
	failed := false
	entry, ok := parsedEntry([]byte(sampleEventXML), true, false, syscall.Handle(0), &failed)
	if !ok {
		t.Fatal("entry refused")
	}
	if entry.eventID == nil || *entry.eventID != "7036" {
		t.Errorf("eventID = %v", entry.eventID)
	}
	if entry.provider == nil || *entry.provider != "Service Control Manager" {
		t.Errorf("provider = %v", entry.provider)
	}
	if entry.message != nil {
		t.Errorf("message = %v, want nil (messages not allowed)", entry.message)
	}
	if failed {
		t.Errorf("message failure recorded on the metadata-only path")
	}
	if entry.level != levelError {
		t.Errorf("level = %d, want error", entry.level)
	}
	// Unrendered/unparseable input yields no entry.
	if _, ok := parsedEntry(nil, false, false, syscall.Handle(0), &failed); ok {
		t.Errorf("unrendered event accepted")
	}
	if _, ok := parsedEntry([]byte("<Event></Event>"), true, false, syscall.Handle(0), &failed); ok {
		t.Errorf("system-less event accepted")
	}
}

// TestWindowsApplicationQueryEvtNext exercises the
// production windowsBackend.Query over the Application
// channel (windowsChannelFor("application")) with the
// widest level floor (debug admits every level) over the
// last seven days. Regression: evtNextBatch called
// EvtNext with five arguments, omitting the sixth
// Returned *DWORD out-parameter, and derived the count
// from the BOOL result instead. On a real Windows host
// EvtNext then wrote the count through whatever occupied
// the sixth-argument slot and the process died with
// 0xc0000005 (access violation); this test binary AVs the
// same way pre-fix whenever the channel returns events,
// and completes with a nil error post-fix.
//
// Choice documented for the entry assertion below: this
// Query-level check is a sanity check only: at least one
// parsed entry OR a reported unavailable item. It refuses
// the pre-fix silent-drop outcome (zero entries, nothing
// unavailable) but is not the strict proof; that is
// TestWindowsRenderEventXML, which asserts on a real
// event handle whenever one is obtainable. An empty
// Application channel yields neither entries nor
// unavailable items and would fail this sanity check; that
// is accepted here because the CI Windows runner and the
// live test host carry Application events inside a
// seven-day debug window, whereas the render test skips
// only when no handle is obtainable at all.
func TestWindowsApplicationQueryEvtNext(t *testing.T) {
	backend := &windowsBackend{}
	end := time.Now().UTC()
	start := end.Add(-7 * 24 * time.Hour)
	result, err := backend.Query(context.Background(), "application", start, end, levelDebug, false)
	if err != nil {
		t.Fatalf("Query(application) error = %v, want nil", err)
	}
	if len(result.entries) == 0 && len(result.unavailable) == 0 {
		t.Fatalf("Query(application) returned no entries and no unavailable items (silent-drop regression: renderEventXML EvtRender argument shift)")
	}
}

// firstApplicationEventHandle opens the Application
// channel exactly as windowsBackend.Query does
// (windowsChannelFor + buildXPath over the last seven
// days at the debug floor, EvtQuery, then the fixed
// evtNextBatch) and returns the first event handle. The
// caller owns and must close the event handle; the query
// handle is closed by cleanup. It skips the test only
// when no event is obtainable at all (empty channel or
// only elapsed wait slices); once a handle is returned,
// callers assert strictly on it.
func firstApplicationEventHandle(t *testing.T) syscall.Handle {
	t.Helper()
	end := time.Now().UTC()
	start := end.Add(-7 * 24 * time.Hour)
	channel, ok := windowsChannelFor("application")
	if !ok {
		t.Fatal("windowsChannelFor(application) refused")
	}
	xpath, ok := buildXPath("application", levelDebug, start, end)
	if !ok {
		t.Fatal("buildXPath(application, debug) refused")
	}
	channelPtr, err := syscall.UTF16PtrFromString(channel)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(channel): %v", err)
	}
	xpathPtr, err := syscall.UTF16PtrFromString(xpath)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(xpath): %v", err)
	}
	r1, _, callErr := procEvtQuery.Call(
		0,
		uintptr(unsafe.Pointer(channelPtr)),
		uintptr(unsafe.Pointer(xpathPtr)),
		evtQueryChannelPath|evtQueryReverseDirection,
	)
	if r1 == 0 {
		t.Fatalf("EvtQuery(Application) failed: %v", callErr)
	}
	queryHandle := syscall.Handle(r1)
	closeQuery := func() { _, _, _ = procEvtClose.Call(uintptr(queryHandle)) }
	// One handle at a time so no EvtNext handles leak.
	var handles [1]uintptr
	for attempt := 0; attempt < 5; attempt++ {
		count, nextErr, endOfSet := evtNextBatch(queryHandle, handles[:])
		if nextErr != nil {
			closeQuery()
			t.Fatalf("EvtNext(Application): %v", nextErr)
		}
		if count > 0 {
			t.Cleanup(closeQuery)
			return syscall.Handle(handles[0])
		}
		if endOfSet {
			break
		}
		// Zero count without end-of-set is an elapsed
		// wait slice; retry as Query does.
	}
	closeQuery()
	t.Skip("no Application events in the last seven days at debug level; no handle obtainable")
	return 0
}

// TestWindowsRenderEventXML is the strict regression
// proof for the EvtRender argument shift: pre-fix the
// sizing call passed eight arguments, so the required
// size landed in BufferUsed while the agent's size
// variable (the ignored eighth argument) stayed zero,
// renderEventXML always returned (nil,false), and every
// event was silently skipped (0 entries, partial=false,
// no unavailable). Post-fix a real first event renders
// to XML containing "<Event".
//
// It also proves the UTF-16LE conversion: EvtRender
// returns UTF-16LE bytes ("<" as 0x3C 0x00), which
// encoding/xml cannot decode, so pre-conversion-fix the
// rendered bytes contained no "<Event" and parseEventXML
// refused every event (parsedEntry dropped it silently:
// 0 entries, partial=false, no unavailable). The parse
// assertion below fails on those raw bytes and passes
// only once renderEventXML returns UTF-8.
func TestWindowsRenderEventXML(t *testing.T) {
	eventHandle := firstApplicationEventHandle(t)
	defer func() { _, _, _ = procEvtClose.Call(uintptr(eventHandle)) }()
	xmlBytes, ok := renderEventXML(eventHandle)
	if !ok {
		t.Fatalf("renderEventXML returned ok=false for a real Application event")
	}
	if !bytes.Contains(xmlBytes, []byte("<Event")) {
		t.Fatalf("rendered XML does not contain <Event: %q", xmlBytes)
	}
	if _, parsedOK := parseEventXML(xmlBytes); !parsedOK {
		t.Fatalf("rendered XML does not parse (UTF-16LE bytes not converted to UTF-8): %q", xmlBytes)
	}
}

// TestUTF16LEToUTF8 is the pure conversion regression
// test for utf16LEToUTF8: EvtRender yields UTF-16LE
// without a BOM, so the helper must round-trip such
// bytes to the exact UTF-8 text, tolerate an FF FE BOM
// and a trailing U+0000 terminator, and fail closed on
// an odd byte count. A helper that returned its input
// unchanged would fail every equality below (UTF-16LE
// bytes differ from the UTF-8 want) and the converted
// sample would still refuse parseEventXML. The helper
// lives in the windows-only render path, so this test
// lives in this windows-only file; it runs wherever the
// windows test binary runs.
func TestUTF16LEToUTF8(t *testing.T) {
	encode := func(s string) []byte {
		units := utf16.Encode([]rune(s))
		out := make([]byte, 2*len(units))
		for i, unit := range units {
			binary.LittleEndian.PutUint16(out[2*i:], unit)
		}
		return out
	}
	nonASCII := "<Event>caf\u00e9 \U0001F600</Event>"
	cases := []struct {
		name  string
		input []byte
		want  string
	}{
		{"sample without BOM", encode(sampleEventXML), sampleEventXML},
		{"sample with BOM", append([]byte{0xff, 0xfe}, encode(sampleEventXML)...), sampleEventXML},
		{"sample with BOM and terminator", append(append([]byte{0xff, 0xfe}, encode(sampleEventXML)...), 0x00, 0x00), sampleEventXML},
		{"non-ASCII without BOM", encode(nonASCII), nonASCII},
		{"empty", nil, ""},
	}
	for _, tc := range cases {
		converted, ok := utf16LEToUTF8(tc.input)
		if !ok {
			t.Errorf("%s: utf16LEToUTF8 ok=false, want true", tc.name)
			continue
		}
		if string(converted) != tc.want {
			t.Errorf("%s: converted = %q, want %q", tc.name, converted, tc.want)
		}
	}
	// The converted sample must be parseable event XML:
	// that is the exact downstream step that silently
	// dropped every entry before the conversion existed.
	converted, ok := utf16LEToUTF8(encode(sampleEventXML))
	if !ok {
		t.Fatalf("utf16LEToUTF8(sample) ok=false")
	}
	if _, parsedOK := parseEventXML(converted); !parsedOK {
		t.Errorf("parseEventXML(utf16LEToUTF8(sample)) ok=false, want true")
	}
	// Odd byte counts cannot be UTF-16 and fail closed.
	for _, input := range [][]byte{{0x3c}, encode(sampleEventXML)[:len(encode(sampleEventXML))-1]} {
		if converted, ok := utf16LEToUTF8(input); ok || converted != nil {
			t.Errorf("utf16LEToUTF8(%d bytes) = (%q, %v), want (nil, false)", len(input), converted, ok)
		}
	}
}

// TestWindowsFormatMessageNoCrash is a smoke test for the
// EvtFormatMessage argument shift. Pre-fix the extra zero
// before Flags put Flags=0 and BufferSize=the flag
// constant (one character) into both calls, so formatting
// used the wrong flags and a one-character buffer. The
// API guarantees no message for events without resources
// (formatted=false is legitimate), so the only strict
// assertions are that the call returns and, when it does
// produce text, that text is valid UTF-8 (the existing
// UTF16ToString contract; no trimming is promised).
func TestWindowsFormatMessageNoCrash(t *testing.T) {
	eventHandle := firstApplicationEventHandle(t)
	defer func() { _, _, _ = procEvtClose.Call(uintptr(eventHandle)) }()
	message, formatted := formatEventMessage(eventHandle)
	if formatted && message != "" && !utf8.ValidString(message) {
		t.Errorf("formatted message is not valid UTF-8: %q", message)
	}
}
