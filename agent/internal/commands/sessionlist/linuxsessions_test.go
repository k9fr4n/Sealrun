package sessionlist

import (
	"context"
	"encoding/binary"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeLinuxSessionSource struct {
	files   map[string][]byte
	stats   map[string][2]bool
	dirs    map[string][]string
	dirErrs map[string]error
	isReg   map[string]bool
	readErr map[string]error
	opened  []string
}

func (f *fakeLinuxSessionSource) statPath(path string) (bool, bool) {
	if v, ok := f.stats[path]; ok {
		return v[0], v[1]
	}
	if _, ok := f.dirs[path]; ok {
		return true, true
	}
	if _, ok := f.files[path]; ok {
		return true, true
	}
	return false, true
}

func (f *fakeLinuxSessionSource) isRegular(path string) bool {
	if v, ok := f.isReg[path]; ok {
		return v
	}
	_, ok := f.files[path]
	return ok
}

func (f *fakeLinuxSessionSource) listDir(path string) ([]string, error) {
	if err, ok := f.dirErrs[path]; ok {
		return nil, err
	}
	names, ok := f.dirs[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return names, nil
}

func (f *fakeLinuxSessionSource) readCapped(path string, capBytes int64) ([]byte, error) {
	f.opened = append(f.opened, path)
	if err, ok := f.readErr[path]; ok {
		return nil, err
	}
	data, ok := f.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if int64(len(data)) > capBytes {
		return nil, errOverCap
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeLinuxSessionSource) readPasswd() ([]byte, error) {
	f.opened = append(f.opened, passwdPath)
	if err, ok := f.readErr[passwdPath]; ok {
		return nil, err
	}
	data, ok := f.files[passwdPath]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return data, nil
}

func baseFakeSessions() *fakeLinuxSessionSource {
	return &fakeLinuxSessionSource{
		files:   map[string][]byte{},
		stats:   map[string][2]bool{},
		dirs:    map[string][]string{},
		isReg:   map[string]bool{},
		readErr: map[string]error{},
	}
}

func logindFile(uid, state, seat, typ, class, remote, active, realtime string) []byte {
	var b strings.Builder
	b.WriteString("# This is private data. Do not parse.\n")
	b.WriteString("UID=" + uid + "\n")
	b.WriteString("ACTIVE=" + active + "\n")
	b.WriteString("STATE=" + state + "\n")
	b.WriteString("REMOTE=" + remote + "\n")
	b.WriteString("USER=planted-username-must-not-leak\n")
	b.WriteString("TYPE=" + typ + "\n")
	b.WriteString("CLASS=" + class + "\n")
	if seat != "" {
		b.WriteString("SEAT=" + seat + "\n")
	}
	b.WriteString("REMOTE_HOST=secret-host-must-not-leak\n")
	if realtime != "" {
		b.WriteString("REALTIME=" + realtime + "\n")
	}
	return []byte(b.String())
}

func listLinuxSessions(t *testing.T, src *fakeLinuxSessionSource, include bool) backendResult {
	t.Helper()
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeIdentity: include})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return res
}

func TestLogindMappingAndIdentity(t *testing.T) {
	src := baseFakeSessions()
	src.dirs[logindSessionsDir] = []string{"c1", "2", "3", "4", "bad"}
	// 2026-12-30T17:00:00Z in epoch microseconds.
	ts := "1798614000000000"
	src.files[logindSessionsDir+"/c1"] = logindFile("1000", "active", "seat0", "x11", "user", "0", "1", ts)
	src.files[logindSessionsDir+"/2"] = logindFile("1001", "active", "", "web", "user", "1", "0", ts)
	src.files[logindSessionsDir+"/3"] = logindFile("1001", "closing", "seat0", "tty", "user", "0", "0", "")
	src.files[logindSessionsDir+"/4"] = logindFile("1002", "active", "seat0", "tty", "lock-screen", "0", "1", ts)
	src.files[logindSessionsDir+"/bad"] = []byte("STATE=active\nSTATE=active\n")
	src.files[passwdPath] = []byte("alice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n")

	res := listLinuxSessions(t, src, true)
	if !res.itemsKnown || !res.summaryKnown {
		t.Fatalf("res = %+v, want known", res)
	}
	byID := map[string]record{}
	for _, rec := range res.records {
		byID[rec.id] = rec
	}
	if len(byID) != 4 {
		t.Fatalf("records = %+v, want 4 parsed (bad skipped)", res.records)
	}
	c1 := byID["c1"]
	if c1.kind != "console" || c1.state != "active" || !c1.startedKnown ||
		c1.startedAt.Format(time.RFC3339) != "2026-12-30T07:00:00Z" {
		t.Errorf("c1 = %+v", c1)
	}
	if !c1.identityKnown || c1.identity != "alice" {
		t.Errorf("c1 identity = %q known=%v, want alice via UID->passwd", c1.identity, c1.identityKnown)
	}
	if byID["2"].kind != "remote" {
		t.Errorf("session 2 kind = %+v, want remote (REMOTE=1)", byID["2"])
	}
	if byID["3"].state != "disconnected" || byID["3"].startedKnown {
		t.Errorf("session 3 = %+v, want disconnected, started unstated", byID["3"])
	}
	if byID["4"].state != "locked" {
		t.Errorf("lock-screen class = %+v, want locked", byID["4"])
	}
	if res.summary.total != 4 || res.summary.active != 2 || res.summary.locked != 1 ||
		res.summary.disconnected != 1 || res.summary.remote != 1 {
		t.Errorf("summary = %+v", res.summary)
	}
	foundInvalid := false
	for _, e := range res.aggregated {
		if e.Reason == datacontract.ReasonInvalidSourceData {
			foundInvalid = true
		}
	}
	if !foundInvalid {
		t.Errorf("aggregated = %+v, want invalid for duplicate-key file", res.aggregated)
	}
	// USER/REMOTE_HOST values never retained in records.
	for _, rec := range res.records {
		if strings.Contains(rec.identity, "planted") || strings.Contains(rec.id, "secret") {
			t.Errorf("planted source values retained: %+v", rec)
		}
	}
}

func TestLogindIdentityNotReadWhenSuppressed(t *testing.T) {
	src := baseFakeSessions()
	src.dirs[logindSessionsDir] = []string{"c1"}
	src.files[logindSessionsDir+"/c1"] = logindFile("1000", "active", "seat0", "tty", "user", "0", "1", "")
	src.files[passwdPath] = []byte("alice:x:1000:1000::/home/alice:/bin/sh\n")
	res := listLinuxSessions(t, src, false)
	for _, opened := range src.opened {
		if opened == passwdPath {
			t.Fatalf("passwd read while identity suppressed: %v", src.opened)
		}
	}
	for _, rec := range res.records {
		if rec.identityKnown || rec.identityFailed {
			t.Errorf("identity populated under suppression: %+v", rec)
		}
	}
}

func TestLogindDirPresentEmptyVsAbsentFallback(t *testing.T) {
	// Directory present but empty: all-zero known summary,
	// utmp NOT consulted.
	src := baseFakeSessions()
	src.dirs[logindSessionsDir] = []string{}
	src.files[utmpRunPath] = utmpRecord(7, "tty1", "1", "", fixedTime.Unix())
	res := listLinuxSessions(t, src, false)
	if !res.itemsKnown || !res.summaryKnown || res.summary.total != 0 {
		t.Errorf("empty logind dir = %+v, want known zeros (no utmp fallback)", res)
	}
	// Directory absent: utmp fallback engages.
	src = baseFakeSessions()
	src.files[utmpRunPath] = utmpRecord(7, "tty1", "1", "", fixedTime.Unix())
	res = listLinuxSessions(t, src, false)
	if !res.itemsKnown || res.summary.total != 1 {
		t.Errorf("utmp fallback = %+v, want 1 session", res)
	}
	// Neither exists: all-null not_supported.
	src = baseFakeSessions()
	res = listLinuxSessions(t, src, false)
	if res.itemsKnown || res.failReason != datacontract.ReasonNotSupported {
		t.Errorf("no source = %+v, want all-null not_supported", res)
	}
}

func utmpRecord(typ int16, line, id, host string, sec int64) []byte {
	rec := make([]byte, utmpRecordBytes)
	binary.LittleEndian.PutUint16(rec[0:], uint16(typ))
	copy(rec[8:40], line)
	copy(rec[40:44], id)
	copy(rec[44:76], "someuser-must-not-leak")
	copy(rec[76:332], host)
	binary.LittleEndian.PutUint32(rec[340:], uint32(sec))
	return rec
}

func TestUtmpFallbackMapping(t *testing.T) {
	var data []byte
	data = append(data, utmpRecord(7, "tty1", "1", "", 1798614000)...)
	data = append(data, utmpRecord(7, "pts/3", "", "remote-host-secret", 1798614100)...)
	data = append(data, utmpRecord(8, "tty2", "2", "", 1798614200)...) // DEAD_PROCESS ignored
	data = append(data, 0xFF, 0xFF, 0xFF)                              // truncated tail
	src := baseFakeSessions()
	src.files[utmpVarRunPath] = data
	res := listLinuxSessions(t, src, true)
	if !res.itemsKnown {
		t.Fatalf("res = %+v", res)
	}
	if len(res.records) != 2 {
		t.Fatalf("records = %+v, want tty + pts only", res.records)
	}
	if res.records[0].kind != "local" || res.records[0].state != "active" || !res.records[0].startedKnown {
		t.Errorf("tty record = %+v", res.records[0])
	}
	pts := res.records[1]
	if pts.kind != "remote" {
		t.Errorf("pts with host kind = %+v, want remote", pts)
	}
	// utmp identity is always unresolved (never the user field).
	for _, rec := range res.records {
		if rec.identityKnown || !rec.identityFailed {
			t.Errorf("utmp identity = %+v, want unresolved under opt-in", rec)
		}
		if strings.Contains(rec.id, "someuser") || strings.Contains(rec.kind, "secret") {
			t.Errorf("utmp user/host leaked: %+v", rec)
		}
	}
	found := false
	for _, e := range res.aggregated {
		if e.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want invalid for truncated tail", res.aggregated)
	}
	if res.summary.total != 2 {
		t.Errorf("summary total = %d, want 2 USER_PROCESS", res.summary.total)
	}
}

func TestLogindMalformedAndOversized(t *testing.T) {
	src := baseFakeSessions()
	src.dirs[logindSessionsDir] = []string{"a", "b", "c"}
	src.files[logindSessionsDir+"/a"] = logindFile("1000", "active", "seat0", "tty", "user", "0", "1", "notanumber")
	src.files[logindSessionsDir+"/b"] = []byte(strings.Repeat("X", maxSessionLineBytes+10) + "\nSTATE=active\n")
	src.files[logindSessionsDir+"/c"] = logindFile("1000", "active", "seat0", "tty", "user", "0", "1", "")
	res := listLinuxSessions(t, src, false)
	if len(res.records) != 2 {
		t.Fatalf("records = %+v, want a (started invalid but parsed) + c", res.records)
	}
	for _, rec := range res.records {
		if rec.id == "a" && rec.startedKnown {
			t.Errorf("bad REALTIME accepted as started: %+v", rec)
		}
	}
	_ = errors.New
}

func TestLogindOversizeFilenameCountedNotListed(t *testing.T) {
	oversize := strings.Repeat("s", 200)
	src := baseFakeSessions()
	src.dirs[logindSessionsDir] = []string{oversize, "c1"}
	src.files[logindSessionsDir+"/"+oversize] = logindFile("1000", "active", "seat0", "tty", "user", "0", "1", "")
	src.files[logindSessionsDir+"/c1"] = logindFile("1000", "closing", "seat0", "tty", "user", "0", "0", "")
	res := listLinuxSessions(t, src, false)
	if len(res.records) != 2 {
		t.Fatalf("records = %+v, want oversize-name session retained", res.records)
	}
	if res.summary.total != 2 || res.summary.active != 1 || res.summary.disconnected != 1 {
		t.Errorf("summary = %+v, want oversize counted (total 2, active 1, disconnected 1)", res.summary)
	}
	for _, rec := range res.records {
		if rec.id == oversize && rec.idValid {
			t.Errorf("oversize filename marked valid: %+v", rec)
		}
	}
	// Rendered: counted in the summary, absent from items,
	// with the aggregated invalid entry.
	cmd := newCommand(&linuxBackend{source: src}, func() time.Time { return fixedTime })
	data := execData(t, cmd, `{}`)
	if len(data.Items) != 1 || data.Items[0].SessionID != "c1" {
		t.Fatalf("items = %+v, want only c1 listed", data.Items)
	}
	if data.Summary.Total == nil || *data.Summary.Total != 2 {
		t.Errorf("rendered summary total = %v, want 2", data.Summary.Total)
	}
	if !hasEntry(data, "items", datacontract.ReasonInvalidSourceData) {
		t.Errorf("envelope = %+v, want items invalid_source_data", data.Envelope)
	}
}

func TestLogindMissingUIDIdentityRetained(t *testing.T) {
	content := []byte("STATE=active\nSEAT=seat0\nACTIVE=1\nUSER=alice\nREALTIME=1798614000000000\n")
	src := baseFakeSessions()
	src.dirs[logindSessionsDir] = []string{"c1"}
	src.files[logindSessionsDir+"/c1"] = content
	src.files[passwdPath] = []byte("alice:x:1000:1000::/home/alice:/bin/sh\n")

	res := listLinuxSessions(t, src, true)
	if len(res.records) != 1 {
		t.Fatalf("records = %+v, want session retained despite missing UID", res.records)
	}
	rec := res.records[0]
	if !rec.identityFailed || rec.identityKnown {
		t.Errorf("record = %+v, want identityFailed (USER key never used as identity)", rec)
	}
	if res.summary.total != 1 {
		t.Errorf("summary = %+v, want total 1", res.summary)
	}
	cmd := newCommand(&linuxBackend{source: src}, func() time.Time { return fixedTime })
	data := execData(t, cmd, `{"include_identity":true}`)
	if len(data.Items) != 1 || data.Items[0].Identity != nil {
		t.Fatalf("items = %+v, want the session listed with identity null", data.Items)
	}
	if !hasEntry(data, "items[].identity", datacontract.ReasonNotFound) || !data.Partial {
		t.Errorf("envelope = %+v, want items[].identity not_found partial", data.Envelope)
	}

	// Identity off: the missing UID is irrelevant, no entry.
	resOff := listLinuxSessions(t, src, false)
	if len(resOff.records) != 1 || resOff.records[0].identityFailed {
		t.Fatalf("identity-off records = %+v, want retained with no identity failure", resOff.records)
	}
}

func TestLogindRealtimeOutOfRange(t *testing.T) {
	src := baseFakeSessions()
	src.dirs[logindSessionsDir] = []string{"huge", "max"}
	src.files[logindSessionsDir+"/huge"] = logindFile("1000", "active", "seat0", "tty", "user", "0", "1", "999999999999999999")
	src.files[logindSessionsDir+"/max"] = logindFile("1000", "active", "seat0", "tty", "user", "0", "1", "253402300799000000")
	res := listLinuxSessions(t, src, false)
	if len(res.records) != 2 {
		t.Fatalf("records = %+v, want both sessions retained", res.records)
	}
	for _, rec := range res.records {
		switch rec.id {
		case "huge":
			if rec.startedKnown || rec.startedReason != datacontract.ReasonInvalidSourceData {
				t.Errorf("huge REALTIME record = %+v, want started null + invalid_source_data", rec)
			}
		case "max":
			if !rec.startedKnown || rec.startedAt.Format(time.RFC3339) != "9999-12-31T23:59:59Z" {
				t.Errorf("boundary REALTIME record = %+v, want 9999-12-31T23:59:59Z", rec)
			}
		}
	}
	cmd := newCommand(&linuxBackend{source: src}, func() time.Time { return fixedTime })
	data := execData(t, cmd, `{}`)
	if !hasEntry(data, "items[].started_at", datacontract.ReasonInvalidSourceData) {
		t.Errorf("envelope = %+v, want started_at invalid_source_data entry", data.Envelope)
	}
}
