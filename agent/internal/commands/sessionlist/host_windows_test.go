package sessionlist

import (
	"testing"
)

// TestWindowsNativeWTSSmoke exercises the reachable WTS
// adapter on a Windows host (CI) against a real
// interactive session.
//
// Started_at comes from the LogonTime field inside
// WTSSessionInfoEx: the dedicated WTSLogonTime class is
// documented by Microsoft Learn to always return FALSE
// with ERROR_NOT_SUPPORTED, so it is never queried (in
// production or here). Session selection therefore
// probes the InfoEx seam on each non-zero session: a
// failed query is logged with its errno and the next
// session is tried (per-session availability: access
// denied for another user's session, RPC unavailable),
// and a successful query with a zero LogonTime counts
// as not yielding a start time. ERROR_INVALID_PARAMETER
// (87) is never availability — it means an invalid
// class or session argument, i.e. an adapter defect —
// and fails immediately, so a wrong class constant
// cannot hide behind the skip. If no session yields a
// logon time, the smoke skips as an environment
// limitation.
//
// Once a session yields a logon time the adapter has
// demonstrably reached a real session object, so the
// remaining pinned classes — protocol type and the
// user/domain identity classes (values discarded;
// adapter proof only, never a result) — must answer
// there: a failure is a Fatalf adapter defect. No
// other information class is queried, and all buffers
// are freed by the adapter.
func TestWindowsNativeWTSSmoke(t *testing.T) {
	api := wtsNativeAPI{}
	entries, code := api.enumerate()
	if code != 0 {
		t.Skipf("WTS enumeration unavailable (code %#x)", code)
	}
	const errorInvalidParameter = 87 // ERROR_INVALID_PARAMETER
	nonzero := 0
	var chosenID uint32
	found := false
	var lastErrno uint32
	for i := range entries {
		id := entries[i].id
		if id == 0 {
			continue
		}
		nonzero++
		info, errno, ok := api.queryInfoEx(id)
		if !ok {
			if errno == errorInvalidParameter {
				t.Fatalf("session-info-ex query returned ERROR_INVALID_PARAMETER for session %d (invalid class/session: adapter defect)", id)
			}
			t.Logf("session %d: session-info-ex unavailable (errno %d), trying next", id, errno)
			lastErrno = errno
			continue
		}
		if info.logonTime == 0 {
			t.Logf("session %d: session-info-ex logon time is zero, trying next", id)
			lastErrno = 0
			continue
		}
		chosenID, found = id, true
		break
	}
	if !found {
		if nonzero == 0 {
			t.Skipf("no non-zero session enumerated (%d session(s) total)", len(entries))
		}
		t.Skipf("no session yielded an InfoEx logon time (last errno %d): per-session availability (access denied/RPC) or zero logon times on this host", lastErrno)
	}
	id := chosenID
	if _, ok := api.queryProtocol(id); !ok {
		t.Fatalf("protocol type query failed for session %d", id)
	}
	if _, ok := api.queryText(id, wtsUserName); !ok {
		t.Fatalf("user name query failed for session %d", id)
	}
	if _, ok := api.queryText(id, wtsDomainName); !ok {
		t.Fatalf("domain name query failed for session %d", id)
	}
}
