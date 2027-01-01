package certificatesinventory

import (
	"crypto/x509"
	"testing"
	"unsafe"
)

// TestWindowsNativeStoreSmoke exercises the reachable
// native store adapter on a Windows host (CI): open the
// machine MY store read-only, enumerate a bounded prefix,
// copy DER, free contexts, close. Store-open failures are
// availability skips; a DER copy that fails to parse after
// a context was obtained is an adapter defect and fails.
func TestWindowsNativeStoreSmoke(t *testing.T) {
	api := certNativeAPI{}
	store, hr := api.openStore("MY")
	if hr != 0 || store == nil {
		t.Skipf("MY store open unavailable (hr %#x)", hr)
	}
	defer api.closeStore(store)

	var prev unsafe.Pointer
	for i := 0; i < 3; i++ {
		current := api.enumNext(store, prev)
		prev = nil
		if current == nil {
			break
		}
		prev = current
		der := api.certDER(current)
		if der == nil {
			t.Fatalf("certDER returned nil for an enumerated context")
		}
		if _, err := x509.ParseCertificate(der); err != nil {
			t.Fatalf("enumerated DER does not parse: %v", err)
		}
		_, _, _ = api.keyPresent(current)
	}
	if prev != nil {
		api.freeContext(prev)
	}
}
