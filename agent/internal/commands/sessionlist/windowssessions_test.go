package sessionlist

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeWTSAPI struct {
	entries    []wtsSessionEntry
	enumCode   uint32
	protocol   map[uint32]uint32
	protocolOK map[uint32]bool
	infoEx     map[uint32]wtsInfoEx
	infoExOK   map[uint32]bool // sessionID -> query succeeds (default: present in infoEx)
	infoExErr  map[uint32]uint32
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

func (f *fakeWTSAPI) queryInfoEx(sessionID uint32) (wtsInfoEx, uint32, bool) {
	f.queried = append(f.queried, wtsSessionInfoEx)
	if f.infoExOK != nil {
		if ok, marked := f.infoExOK[sessionID]; marked && !ok {
			return wtsInfoEx{}, f.infoExErr[sessionID], false
		}
	}
	v, ok := f.infoEx[sessionID]
	if !ok {
		return wtsInfoEx{}, f.infoExErr[sessionID], false
	}
	return v, 0, true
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
		infoEx: map[uint32]wtsInfoEx{
			0: {flags: sessionFlagUnlock, logonTime: filetimeFor(fixedTime.Add(-2 * time.Hour))},
			1: {flags: sessionFlagLock, logonTime: filetimeFor(fixedTime.Add(-time.Hour))},
			2: {flags: sessionFlagUnlock, logonTime: filetimeFor(fixedTime.Add(-30 * time.Minute))},
			3: {flags: sessionFlagUnknown, logonTime: filetimeFor(fixedTime.Add(-10 * time.Minute))},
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
		t.Errorf("session 1 started = %v, want InfoEx LogonTime 2026-12-30T17:00:00Z", byID["1"].startedAt)
	}
	// Logon time is independent of connect state: the
	// disconnected session still reports its start.
	if !byID["2"].startedKnown || byID["2"].startedAt.Format(time.RFC3339) != "2026-12-30T17:30:00Z" {
		t.Errorf("session 2 started = %v known=%v, want 2026-12-30T17:30:00Z", byID["2"].startedAt, byID["2"].startedKnown)
	}
	if res.summary.total != 4 || res.summary.active != 1 || res.summary.locked != 1 ||
		res.summary.disconnected != 1 || res.summary.remote != 2 {
		t.Errorf("summary = %+v", res.summary)
	}
	// Identity classes were queried only because opted in.
	// Started/lock evidence comes from InfoEx (25) alone:
	// the documented-always-FALSE logon class (18) is
	// never queried.
	foundUser, foundDomain, foundInfoEx := false, false, false
	for _, class := range api.queried {
		if class == wtsUserName {
			foundUser = true
		}
		if class == wtsDomainName {
			foundDomain = true
		}
		if class == wtsSessionInfoEx {
			foundInfoEx = true
		}
		if class == 18 {
			t.Errorf("WTSLogonTime class 18 queried (documented always FALSE): %v", api.queried)
		}
	}
	if !foundInfoEx {
		t.Errorf("InfoEx class never queried: %v", api.queried)
	}
	if !foundUser || !foundDomain {
		t.Errorf("identity classes not queried under opt-in: %v", api.queried)
	}
}

func TestWindowsIdleMapsUnknown(t *testing.T) {
	api := baseFakeWTS()
	api.entries = append(api.entries, wtsSessionEntry{id: 4, state: wtsIdle})
	api.protocol[4] = 2
	api.infoEx[4] = wtsInfoEx{flags: sessionFlagUnlock, logonTime: filetimeFor(fixedTime)}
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
	if !idle.startedKnown {
		t.Errorf("idle startedKnown = false, want InfoEx logon time populated regardless of connect state")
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
	// Session 1 InfoEx query fails: active session must be
	// unknown, not active, and started_at degrades with
	// source_unavailable (the former logon-query-failure
	// mapping).
	api.infoExOK = map[uint32]bool{1: false}
	api.infoExErr = map[uint32]uint32{1: 5}
	res := listWindowsSessions(t, api, false)
	for _, rec := range res.records {
		if rec.id == "1" {
			if rec.state != "unknown" {
				t.Errorf("lock-unreadable session state = %q, want unknown: %+v", rec.state, rec)
			}
			if rec.startedKnown || rec.startedReason != datacontract.ReasonSourceUnavailable {
				t.Errorf("InfoEx-failed started = %+v, want null + source_unavailable", rec)
			}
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

func TestParseInfoExOffsets(t *testing.T) {
	// Synthetic WTSSessionInfoEx buffer in C layout
	// (wtsapi32.h WTSINFOEXW/WTSINFOEX_LEVEL1_W on
	// amd64/arm64): Level@0, Level1@8 { SessionId@8,
	// SessionState@12, SessionFlags@16, WinStationName@20,
	// UserName@86, DomainName@128, pad, LogonTime@168 }.
	// SessionState is Active (0) at offset 12 while
	// SessionFlags is UNLOCK (1) at offset 16: reading
	// flags at 12 would report this active session locked.
	raw := make([]byte, 240)
	binary.LittleEndian.PutUint32(raw[0:4], 1)
	binary.LittleEndian.PutUint32(raw[12:16], uint32(wtsActive))
	binary.LittleEndian.PutUint32(raw[16:20], uint32(sessionFlagUnlock))
	want := fixedTime.Add(-90 * time.Minute)
	binary.LittleEndian.PutUint64(raw[infoExLogonTimeOffset:infoExLogonTimeOffset+8], filetimeFor(want))
	info, ok := parseInfoEx(raw)
	if !ok {
		t.Fatalf("parseInfoEx(full buffer) ok=false")
	}
	if info.flags != sessionFlagUnlock {
		t.Errorf("flags = %d, want UNLOCK(%d) from offset 16, not SessionState at 12", info.flags, sessionFlagUnlock)
	}
	at, valid := filetimeToTime(info.logonTime)
	if !valid || !at.Equal(want) {
		t.Errorf("logonTime converts to %v valid=%v, want %v", at, valid, want)
	}
	if _, ok := parseInfoEx(raw[:100]); ok {
		t.Errorf("short buffer parsed ok, want rejection")
	}
	bad := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(bad[0:4], 2)
	if _, ok := parseInfoEx(bad); ok {
		t.Errorf("level-2 buffer parsed ok, want rejection")
	}
}

func TestWindowsInfoExZeroLogonTime(t *testing.T) {
	api := &fakeWTSAPI{
		entries:  []wtsSessionEntry{{id: 1, state: wtsActive}},
		protocol: map[uint32]uint32{1: 0},
		infoEx:   map[uint32]wtsInfoEx{1: {flags: sessionFlagUnlock, logonTime: 0}},
	}
	res := listWindowsSessions(t, api, false)
	if len(res.records) != 1 {
		t.Fatalf("records = %+v", res.records)
	}
	rec := res.records[0]
	// A successful query with a zero (unrepresentable)
	// logon instant keeps the former invalid mapping.
	if rec.startedKnown || rec.startedReason != datacontract.ReasonInvalidSourceData {
		t.Fatalf("record = %+v, want started null + invalid_source_data", rec)
	}
	if rec.state != "active" {
		t.Errorf("state = %q, want active (flags still read)", rec.state)
	}
	cmd := newCommand(&windowsBackend{api: api}, func() time.Time { return fixedTime })
	data := execData(t, cmd, `{}`)
	if len(data.Items) != 1 || data.Items[0].StartedAt != nil {
		t.Fatalf("items = %+v, want started_at null", data.Items)
	}
	if !hasEntry(data, "items[].started_at", datacontract.ReasonInvalidSourceData) {
		t.Errorf("envelope = %+v, want started_at invalid_source_data entry", data.Envelope)
	}
}

func TestWindowsInfoExFailureStartedEntry(t *testing.T) {
	api := &fakeWTSAPI{
		entries:   []wtsSessionEntry{{id: 1, state: wtsActive}},
		protocol:  map[uint32]uint32{1: 0},
		infoExOK:  map[uint32]bool{1: false},
		infoExErr: map[uint32]uint32{1: 5},
	}
	cmd := newCommand(&windowsBackend{api: api}, func() time.Time { return fixedTime })
	data := execData(t, cmd, `{}`)
	if len(data.Items) != 1 || data.Items[0].StartedAt != nil || data.Items[0].State != "unknown" {
		t.Fatalf("items = %+v, want started_at null and state unknown on InfoEx failure", data.Items)
	}
	if !hasEntry(data, "items[].started_at", datacontract.ReasonSourceUnavailable) {
		t.Errorf("envelope = %+v, want started_at source_unavailable entry", data.Envelope)
	}
}

func TestDecodeProtocolTypeUSHORT(t *testing.T) {
	// WTSClientProtocolType is a USHORT: a successful
	// query returns exactly 2 bytes. The 2-byte console
	// answer is the shape real Windows returns (and the
	// shape a former 4-byte minimum rejected wholesale).
	cases := []struct {
		raw   []byte
		want  uint32
		valid bool
	}{
		{[]byte{0, 0}, 0, true},
		{[]byte{1, 0}, 1, true},
		{[]byte{2, 0}, 2, true},
		{[]byte{2, 0, 0xFF, 0xFF}, 2, true},
		{[]byte{7}, 0, false},
		{[]byte{}, 0, false},
		{nil, 0, false},
	}
	for _, tc := range cases {
		got, ok := decodeProtocolType(tc.raw)
		if ok != tc.valid || (tc.valid && got != tc.want) {
			t.Errorf("decodeProtocolType(%v) = %d, %v; want %d, %v", tc.raw, got, ok, tc.want, tc.valid)
		}
	}
}
