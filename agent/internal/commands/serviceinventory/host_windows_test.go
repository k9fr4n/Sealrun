package serviceinventory

import (
	"testing"
	"unsafe"
)

// The Go mirrors must lay out exactly like their C
// counterparts on amd64/arm64 Windows; the enumeration stride
// and buffers are read through them.
func TestWindowsStructLayouts(t *testing.T) {
	if got := unsafe.Sizeof(enumServiceStatusProcess{}); got != 56 {
		t.Errorf("sizeof(ENUM_SERVICE_STATUS_PROCESSW) = %d, want 56", got)
	}
	if got := unsafe.Offsetof(enumServiceStatusProcess{}.CurrentState); got != 20 {
		t.Errorf("offsetof(CurrentState) = %d, want 20", got)
	}
	if got := unsafe.Offsetof(enumServiceStatusProcess{}.ProcessID); got != 44 {
		t.Errorf("offsetof(ProcessID) = %d, want 44", got)
	}
	if got := unsafe.Sizeof(serviceStatusProcess{}); got != 36 {
		t.Errorf("sizeof(SERVICE_STATUS_PROCESS) = %d, want 36", got)
	}
	if enumEntryStride != 56 {
		t.Errorf("stride constant = %d, want 56", enumEntryStride)
	}
}
