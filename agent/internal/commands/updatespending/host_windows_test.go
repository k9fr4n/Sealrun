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
