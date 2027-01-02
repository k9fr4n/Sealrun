package updatespending

import (
	"runtime"
	"testing"
)

// TestWindowsNativeOfflineSearch exercises the real COM
// adapter on a Windows host (CI): activation, offline
// setting, and one fixed-criteria search. It asserts no
// machine-specific result content and skips cleanly when
// the update service is unavailable to this account.
//
// Failure semantics: activation, searcher creation and
// the search itself skip on any HRESULT (the service may
// legitimately be unavailable or disabled on a runner).
// putOffline and resultCount stay fatal: reaching them
// means activation and searcher creation already
// succeeded against a live WUA, put_Online is a local
// flag set with no service contact, and a successful
// search returning an uncountable result indicates an
// adapter defect (wrong slot or release), not runner
// availability — those must fail loudly.
func TestWindowsNativeOfflineSearch(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	api := windowsNativeAPI{}
	session, owned, hr := api.activate()
	if hr != 0 || session == nil {
		t.Skipf("update session activation unavailable (hr %#x)", hr)
	}
	defer api.closeSession(session, owned)

	searcher, hr := api.createSearcher(session)
	if hr != 0 || searcher == nil {
		t.Skipf("searcher creation unavailable (hr %#x)", hr)
	}
	defer api.release(searcher)

	if hr := api.putOffline(searcher); hr != 0 {
		t.Fatalf("putOffline failed (hr %#x)", hr)
	}
	result, hr := api.search(searcher, pendingCriteria)
	if hr != 0 || result == nil {
		t.Skipf("offline search unavailable on this host (hr %#x)", hr)
	}
	defer api.release(result)
	count, hr := api.resultCount(result)
	if hr != 0 {
		t.Fatalf("resultCount failed (hr %#x)", hr)
	}
	if count < 0 {
		t.Fatalf("negative result count %d", count)
	}
	present, readable := api.rebootChecks()
	_ = present
	_ = readable
}

// TestWindowsHKLMRegistryRead is the regression test for
// the hklm constant. regOpenRead must reach
// HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion, present
// on every stock Windows image (the pending-reboot marker
// probes open their keys under the same hive). With the
// former value 0x80000000 (HKEY_CLASSES_ROOT, not
// HKEY_LOCAL_MACHINE) that path is absent under the hive
// and the open fails, so this test fails pre-fix.
func TestWindowsHKLMRegistryRead(t *testing.T) {
	handle, errno := regOpenRead(`SOFTWARE\Microsoft\Windows\CurrentVersion`)
	if errno != 0 || handle == nil {
		t.Fatalf("regOpenRead(CurrentVersion) = (handle %p, errno %d), want success", handle, errno)
	}
	regClose(handle)
}

// TestWindowsAllocBSTRRoundTrip is the regression test for
// the allocBSTR holder trick: the allocated BSTR must be
// non-nil and must round-trip through bstrToString. Pre-fix
// the SysAllocString result was written through a uintptr
// alias into a typed holder field and read back as nil
// under this toolchain, so allocBSTR returned nil (and the
// WUA search criteria BSTR was nil); this test fails
// pre-fix at the nil check.
func TestWindowsAllocBSTRRoundTrip(t *testing.T) {
	bstr := allocBSTR("SealrunProbe")
	if bstr == nil {
		t.Fatal("allocBSTR(SealrunProbe) = nil, want non-nil BSTR")
	}
	defer freeBSTR(bstr)
	if got := bstrToString(bstr); got != "SealrunProbe" {
		t.Fatalf("bstrToString(allocBSTR) = %q, want %q", got, "SealrunProbe")
	}
}
