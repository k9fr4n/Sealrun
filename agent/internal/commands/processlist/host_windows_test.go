package processlist

import (
	"testing"
	"unsafe"
)

// The Go mirrors must lay out exactly like their C
// counterparts on amd64/arm64 Windows; the snapshot walk
// and the memory query read through them.
func TestWindowsStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(processEntry32W{}); got != 568 {
		t.Errorf("sizeof(PROCESSENTRY32W) = %d, want 568", got)
	}
	if got := unsafe.Offsetof(processEntry32W{}.Th32ParentProcessID); got != 32 {
		t.Errorf("offsetof(Th32ParentProcessID) = %d, want 32", got)
	}
	if got := unsafe.Offsetof(processEntry32W{}.SzExeFile); got != 44 {
		t.Errorf("offsetof(SzExeFile) = %d, want 44", got)
	}
	if got := unsafe.Sizeof(processMemoryCountersEx{}); got != 80 {
		t.Errorf("sizeof(PROCESS_MEMORY_COUNTERS_EX) = %d, want 80", got)
	}
	if got := unsafe.Offsetof(processMemoryCountersEx{}.WorkingSetSize); got != 16 {
		t.Errorf("offsetof(WorkingSetSize) = %d, want 16", got)
	}
	if got := unsafe.Offsetof(processMemoryCountersEx{}.Cb); got != 0 {
		t.Errorf("offsetof(Cb) = %d, want 0", got)
	}
}
