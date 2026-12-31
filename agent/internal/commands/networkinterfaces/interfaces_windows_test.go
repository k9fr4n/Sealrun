package networkinterfaces

import (
	"context"
	"encoding/json"
	"testing"
	"unsafe"
)

// The Go mirror must lay out exactly like the C MIB_IF_ROW2 on
// amd64 and arm64; the counters are read through it.
func TestMibIfRow2Layout(t *testing.T) {
	if got := unsafe.Sizeof(mibIfRow2{}); got != 1352 {
		t.Errorf("sizeof(MIB_IF_ROW2) = %d, want 1352", got)
	}
	if got := unsafe.Offsetof(mibIfRow2{}.InOctets); got != 1208 {
		t.Errorf("offsetof(InOctets) = %d, want 1208", got)
	}
	if got := unsafe.Offsetof(mibIfRow2{}.OutOctets); got != 1280 {
		t.Errorf("offsetof(OutOctets) = %d, want 1280", got)
	}
	if got := unsafe.Offsetof(mibIfRow2{}.Type); got != 1128 {
		t.Errorf("offsetof(Type) = %d, want 1128", got)
	}
}

// Against a real Windows host the native buffer must walk
// cleanly: at least one adapter, and counters for at least one
// of them through GetIfEntry2.
func TestWindowsLiveEnumeration(t *testing.T) {
	buffer, err := windowsAdapters()
	if err != nil {
		t.Fatal(err)
	}
	out, partial := parseAdapters(buffer, bufferBase(buffer), windowsCounters)
	if len(out) == 0 {
		t.Fatalf("no adapters parsed from the live buffer (partial = %v)", partial)
	}
	anyCounters := false
	for _, f := range out {
		if f.rxReason == "" && f.txReason == "" {
			anyCounters = true
		}
	}
	if !anyCounters {
		t.Error("no adapter returned counters through GetIfEntry2")
	}
	executed, err := New().Execute(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := executed.(Data); !ok {
		t.Errorf("executed type %T", executed)
	}
}
