package logsquery

import (
	"syscall"
	"testing"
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
