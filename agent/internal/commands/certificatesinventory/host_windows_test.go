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

// TestWindowsOpenStoreReturnsHandle is the regression test
// for the retPtr holder trick. openStore("MY") must return
// a non-nil handle: pre-fix the CertOpenStore result was
// written through a uintptr alias into a typed holder
// field and read back as nil under this toolchain, so
// openStore returned (nil, 0) and every store degraded to
// source_unavailable; this test fails pre-fix at the nil
// check. The MY store may legitimately be empty, so the
// DER check is conditional on a certificate existing;
// closing the store is exercised on every path.
func TestWindowsOpenStoreReturnsHandle(t *testing.T) {
	api := certNativeAPI{}
	store, hr := api.openStore("MY")
	if hr != 0 || store == nil {
		t.Fatalf("openStore(MY) = (%p, %d), want non-nil handle and success", store, hr)
	}
	defer api.closeStore(store)
	current := api.enumNext(store, nil)
	if current != nil {
		der := api.certDER(current)
		api.freeContext(current)
		if len(der) == 0 {
			t.Fatal("certDER returned empty DER for an enumerated context")
		}
	}
}
