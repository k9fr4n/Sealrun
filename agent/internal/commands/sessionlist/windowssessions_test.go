package sessionlist

import (
	"context"
	"testing"
	"time"
)

type fakeWTSAPI struct {
	entries    []wtsSessionEntry
	enumCode   uint32
	protocol   map[uint32]uint32
	protocolOK map[uint32]bool
	flags      map[uint32]int32
	flagsOK    map[uint32]bool
	logon      map[uint32]uint64
	users      map[uint32]string
	domains    map[uint32]string
	queried    []uint32 // info classes queried, in order
	enumerateN int
}

func (f *fakeWTSAPI) enumerate() ([]wtsSessionEntry, uint32) {
	f.enumerateN++
	if f.enumCode != 0 {
		return nil, f.enumCode
	}
	return f.entries, 0
}

func (f *fakeWTSAPI) queryText(sessionID uint32, class uint32) (string, bool) {
	f.queried = append(f.queried, class)
	switch class {
	case wtsUserName:
		v, ok := f.users[sessionID]
		return v, ok && v != ""
	case wtsDomainName:
		v, ok := f.domains[sessionID]
		return v, ok
	}
	return "", false
}

func (f *fakeWTSAPI) queryLogonTime(sessionID uint32) (uint64, bool) {
	f.queried = append(f.queried, wtsLogonTime)
	v, ok := f.logon[sessionID]
	return v, ok
}

func (f *fakeWTSAPI) queryProtocol(sessionID uint32) (uint32, bool) {
	f.queried = append(f.queried, wtsClientProtocolType)
	v, ok := f.protocol[sessionID]
	if !ok {
		return 0, false
	}
	if f.protocolOK != nil {
		return v, f.protocolOK[sessionID]
	}
	return v, true
}

func (f *fakeWTSAPI) querySessionFlags(sessionID uint32) (int32, bool) {
	f.queried = append(f.queried, wtsSessionInfoEx)
	v, ok := f.flags[sessionID]
	if !ok {
		return 0, false
	}
	if f.flagsOK != nil {
		return v, f.flagsOK[sessionID]
	}
	return v, true
}

func filetimeFor(t time.Time) uint64 {
	return uint64(t.Unix()+11644473600) * 10000000
}

func baseFakeWTS() *fakeWTSAPI {
	return &fakeWTSAPI{
		entries: []wtsSessionEntry{
			{id: 0, state: wtsActive},
			{id: 1, state: wtsActive},
			{id: 2, state: wtsDisconnected},
			{id: 3, state: wtsActive},
		},
		protocol: map[uint32]uint32{0: 0, 1: 0, 2: 2, 3: 2},
		flags: map[uint32]int32{
			0: sessionFlagUnlock,
			1: sessionFlagLock,
			3: sessionFlagUnknown,
		},
		logon: map[uint32]uint64{
			0: filetimeFor(fixedTime.Add(-2 * time.Hour)),
			1: filetimeFor(fixedTime.Add(-time.Hour)),
			2: filetimeFor(fixedTime.Add(-30 * time.Minute)),
			3: filetimeFor(fixedTime.Add(-10 * time.Minute)),
		},
		users:   map[uint32]string{1: "alice", 2: "bob"},
		domains: map[uint32]string{1: "CORP"},
	}
}

func listWindowsSessions(t *testing.T, api *fakeWTSAPI, include bool) backendResult {
	t.Helper()
	backend := &windowsBackend{api: api}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeIdentity: include})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return res
}

func TestWindowsSessionMapping(t *testing.T) {
	api := baseFakeWTS()
	res := listWindowsSessions(t, api, true)
	if !res.itemsKnown || len(res.records) != 4 {
		t.Fatalf("res = %+v", res)
	}
	byID := map[string]record{}
	for _, rec := range res.records {
		byID[rec.id] = rec
	}
	if byID["0"].kind != "console" || byID["0"].state != "active" {
		t.Errorf("session 0 = %+v, want console/active", byID["0"])
	}
	if byID["1"].state != "locked" {
		t.Errorf("session 1 = %+v, want locked (flags=LOCK)", byID["1"])
	}
	if byID["1"].identity != `CORP\alice` {
		t.Errorf("session 1 identity = %q, want CORP\\alice", byID["1"].identity)
	}
	if byID["2"].state != "disconnected" || byID["2"].kind != "remote" {
		t.Errorf("session 2 = %+v, want disconnected/remote", byID["2"])
	}
	if byID["3"].state != "unknown" {
		t.Errorf("session 3 = %+v, want unknown (flags unknown)", byID["3"])
	}
	if !byID["1"].startedKnown || byID["1"].startedAt.Format(time.RFC3339) != "2026-12-30T17:00:00Z" {
		t.Errorf("session 1 started = %v", byID["1"].startedAt)
	}
	if res.summary.total != 4 || res.summary.active != 1 || res.summary.locked != 1 ||
		res.summary.disconnected != 1 || res.summary.remote != 2 {
		t.Errorf("summary = %+v", res.summary)
	}
	// Identity classes were queried only because opted in.
	foundUser, foundDomain := false, false
	for _, class := range api.queried {
		if class == wtsUserName {
			foundUser = true
		}
		if class == wtsDomainName {
			foundDomain = true
		}
	}
	if !foundUser || !foundDomain {
		t.Errorf("identity classes not queried under opt-in: %v", api.queried)
	}
}

func TestWindowsIdleMapsUnknown(t *testing.T) {
	api := baseFakeWTS()
	api.entries = append(api.entries, wtsSessionEntry{id: 4, state: wtsIdle})
	api.protocol[4] = 2
	api.logon[4] = filetimeFor(fixedTime)
	res := listWindowsSessions(t, api, false)
	var idle *record
	for i := range res.records {
		if res.records[i].id == "4" {
			idle = &res.records[i]
		}
	}
	if idle == nil {
		t.Fatalf("idle session missing from %+v", res.records)
	}
	if idle.state != "unknown" {
		t.Errorf("idle state = %q, want unknown (never disconnected)", idle.state)
	}
	if idle.kind != "remote" {
		t.Errorf("idle kind = %q, want remote (protocol still applies)", idle.kind)
	}
	if res.summary.total != 5 || res.summary.disconnected != 1 {
		t.Errorf("summary = %+v, want total 5 with disconnected still 1 (idle inflates neither)", res.summary)
	}
}

func TestWindowsIdentityNeverQueriedWhenSuppressed(t *testing.T) {
	api := baseFakeWTS()
	res := listWindowsSessions(t, api, false)
	for _, class := range api.queried {
		if class == wtsUserName || class == wtsDomainName {
			t.Fatalf("identity class %d queried under suppression", class)
		}
	}
	for _, rec := range res.records {
		if rec.identityKnown || rec.identityFailed {
			t.Errorf("identity populated under suppression: %+v", rec)
		}
	}
}

func TestWindowsEnumerateDeniedAllNull(t *testing.T) {
	// Both the raw errno form (ERROR_ACCESS_DENIED from
	// the call's captured errno) and the HRESULT form map
	// to permission_denied.
	for _, code := range []uint32{5, 0x80070005} {
		api := baseFakeWTS()
		api.enumCode = code
		res := listWindowsSessions(t, api, true)
		if res.itemsKnown || res.summaryKnown {
			t.Fatalf("code %#x: denied enumerate = %+v, want all-null", code, res)
		}
		if res.failReason != "permission_denied" {
			t.Errorf("code %#x: failReason = %q, want permission_denied", code, res.failReason)
		}
	}
	// Any other failure code is source_unavailable.
	api := baseFakeWTS()
	api.enumCode = 87 // ERROR_INVALID_PARAMETER
	res := listWindowsSessions(t, api, true)
	if res.itemsKnown || res.failReason != "source_unavailable" {
		t.Fatalf("other-code enumerate = %+v, want all-null source_unavailable", res)
	}
}

func TestWindowsLockUnknownNeverAssumedUnlocked(t *testing.T) {
	api := baseFakeWTS()
	// Session 1 flags query fails: active session must be
	// unknown, not active.
	api.flagsOK = map[uint32]bool{1: false}
	res := listWindowsSessions(t, api, false)
	for _, rec := range res.records {
		if rec.id == "1" && rec.state == "active" {
			t.Errorf("lock-unreadable session assumed unlocked: %+v", rec)
		}
	}
	// Protocol query failure: kind unknown, not console.
	api = baseFakeWTS()
	delete(api.protocol, 1)
	res = listWindowsSessions(t, api, false)
	for _, rec := range res.records {
		if rec.id == "1" && rec.kind != "unknown" {
			t.Errorf("protocol-unreadable kind = %+v, want unknown", rec)
		}
	}
}
