package sessionlist

import (
	"testing"
)

// TestWindowsNativeWTSSmoke exercises the reachable WTS
// adapter on a Windows host (CI) against a real
// interactive session: enumeration failure skips (the
// service is unavailable on this host), and no non-zero
// session skips with a log. On a chosen interactive
// session every pinned production query class must
// answer — logon time, protocol type, session-info-ex
// flags and the user/domain identity classes (values
// discarded; this is adapter proof only, never a result)
// — a failure is an adapter defect, not a skip. No other
// information class is queried.
func TestWindowsNativeWTSSmoke(t *testing.T) {
	api := wtsNativeAPI{}
	entries, code := api.enumerate()
	if code != 0 {
		t.Skipf("WTS enumeration unavailable (code %#x)", code)
	}
	var chosen *wtsSessionEntry
	for i := range entries {
		if entries[i].id != 0 {
			chosen = &entries[i]
			break
		}
	}
	if chosen == nil {
		t.Logf("no interactive (non-zero id) session to probe; %d session(s) enumerated", len(entries))
		return
	}
	id := chosen.id
	if _, ok := api.queryLogonTime(id); !ok {
		t.Fatalf("logon time query failed for session %d", id)
	}
	if _, ok := api.queryProtocol(id); !ok {
		t.Fatalf("protocol type query failed for session %d", id)
	}
	if _, ok := api.querySessionFlags(id); !ok {
		t.Fatalf("session-info-ex query failed for session %d", id)
	}
	if _, ok := api.queryText(id, wtsUserName); !ok {
		t.Fatalf("user name query failed for session %d", id)
	}
	if _, ok := api.queryText(id, wtsDomainName); !ok {
		t.Fatalf("domain name query failed for session %d", id)
	}
}
