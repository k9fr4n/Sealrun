package updatespending

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// fakeComAPI scripts the COM seam and records the exact
// call sequence: activation, offline setting, criteria,
// and per-field reads. Handles are distinct allocations.
type fakeComAPI struct {
	mu sync.Mutex

	activateHR      uint32
	searcherHR      uint32
	offlineHR       uint32
	searchHR        uint32
	updates         []comUpdate
	identityHRIndex map[int]uint32
	titleHRs        map[int]uint32

	calls          []string
	criteria       string
	titleReads     int
	released       int
	sessionsOff    int
	uninitCalls    int
	rebootPresent  bool
	rebootReadable bool

	nextID  int
	objects map[unsafe.Pointer]int
}

type fakeComObject struct{ id int }

func (f *fakeComAPI) newHandle() unsafe.Pointer {
	f.nextID++
	obj := &fakeComObject{id: f.nextID}
	ptr := unsafe.Pointer(obj)
	if f.objects == nil {
		f.objects = map[unsafe.Pointer]int{}
	}
	f.objects[ptr] = obj.id
	return ptr
}

func (f *fakeComAPI) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeComAPI) activate() (unsafe.Pointer, bool, uint32) {
	f.record("activate")
	usable, owned := classifyActivateHR(f.activateHR)
	if !usable {
		return nil, false, f.activateHR
	}
	return f.newHandle(), owned, 0
}

func (f *fakeComAPI) createSearcher(session unsafe.Pointer) (unsafe.Pointer, uint32) {
	f.record("createSearcher")
	if session == nil || f.searcherHR != 0 {
		return nil, f.searcherHR
	}
	return f.newHandle(), 0
}

func (f *fakeComAPI) putOffline(searcher unsafe.Pointer) uint32 {
	f.record("putOffline")
	return f.offlineHR
}

func (f *fakeComAPI) search(searcher unsafe.Pointer, criteria string) (unsafe.Pointer, uint32) {
	f.record("search")
	f.mu.Lock()
	f.criteria = criteria
	f.mu.Unlock()
	if f.searchHR != 0 {
		return nil, f.searchHR
	}
	return f.newHandle(), 0
}

func (f *fakeComAPI) resultCount(result unsafe.Pointer) (int32, uint32) {
	f.record("resultCount")
	return int32(len(f.updates)), 0
}

func (f *fakeComAPI) resultItem(result unsafe.Pointer, index int32) (unsafe.Pointer, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("resultItem(%d)", index))
	// Encode the update index in the handle identity via a
	// per-call allocation tracked in a side map keyed by
	// the pointer's allocation id.
	ptr := f.newHandle()
	if f.objects == nil {
		f.objects = map[unsafe.Pointer]int{}
	}
	f.objects[ptr] = int(index) + 1000
	return ptr, 0
}

func (f *fakeComAPI) indexOf(update unsafe.Pointer) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objects[update] - 1000
}

func (f *fakeComAPI) updateIdentity(update unsafe.Pointer) (string, int32, uint32) {
	idx := f.indexOf(update)
	f.record(fmt.Sprintf("identity(%d)", idx))
	if hr, ok := f.identityHRIndex[idx]; ok && hr != 0 {
		return "", 0, hr
	}
	u := f.updates[idx]
	return u.guid, u.revision, 0
}

func (f *fakeComAPI) updateTitle(update unsafe.Pointer) (string, uint32) {
	idx := f.indexOf(update)
	f.mu.Lock()
	f.titleReads++
	f.mu.Unlock()
	f.record(fmt.Sprintf("title(%d)", idx))
	if hr, ok := f.titleHRs[idx]; ok && hr != 0 {
		return "", hr
	}
	return f.updates[idx].title, 0
}

func (f *fakeComAPI) updateMsrcSeverity(update unsafe.Pointer) (string, uint32) {
	return f.updates[f.indexOf(update)].msrcSeverity, 0
}

func (f *fakeComAPI) updateCategories(update unsafe.Pointer) ([]string, []string, uint32) {
	u := f.updates[f.indexOf(update)]
	return u.categoryIDs, u.categoryNames, 0
}

func (f *fakeComAPI) updatePublished(update unsafe.Pointer) (float64, uint32) {
	u := f.updates[f.indexOf(update)]
	if !u.publishedKnown {
		return 0, 1
	}
	return u.publishedDays, 0
}

func (f *fakeComAPI) updateRebootBehavior(update unsafe.Pointer) (int32, uint32) {
	u := f.updates[f.indexOf(update)]
	return u.rebootBehavior, 0
}

func (f *fakeComAPI) release(ptr unsafe.Pointer) {
	if ptr != nil {
		f.mu.Lock()
		f.released++
		f.mu.Unlock()
	}
}

func (f *fakeComAPI) closeSession(session unsafe.Pointer, owned bool) {
	f.mu.Lock()
	f.sessionsOff++
	if owned {
		f.uninitCalls++
	}
	f.mu.Unlock()
}

func (f *fakeComAPI) rebootChecks() (bool, bool) {
	return f.rebootPresent, f.rebootReadable
}

func (f *fakeComAPI) callSequence() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.calls, ",")
}

func comFixture() []comUpdate {
	// OLE DATE for 2026-11-02: unix 1793577600 (+2209161600)/86400.
	days := float64(1793577600+2209161600) / 86400
	return []comUpdate{
		{
			guid: "{AAAAAAAA-1111-2222-3333-444444444444}", revision: 3,
			title: "Security Update KB1", msrcSeverity: "Critical",
			categoryIDs:   []string{"{0FA1201D-4330-4FA8-8AE9-B877473B6441}"},
			publishedDays: days, publishedKnown: true,
			rebootBehavior: 1, rebootKnown: true,
		},
		{
			guid: "bbbbbbbb-1111-2222-3333-444444444444", revision: 1,
			title: "Critical Fix", msrcSeverity: "",
			categoryIDs:   []string{"e6cf1350-c01b-414d-a61f-263d14d133b4"},
			publishedDays: days, publishedKnown: true,
			rebootBehavior: 0, rebootKnown: true,
		},
		{
			guid: "cccccccc-1111-2222-3333-444444444444", revision: 2,
			title: "Feature Pack", msrcSeverity: "Moderate",
			publishedDays: days, publishedKnown: false,
			rebootBehavior: 2, rebootKnown: true,
		},
		{
			guid: "not-a-guid", revision: 1, title: "Broken Identity",
		},
	}
}

func TestWindowsBackendMappingAndSequence(t *testing.T) {
	api := &fakeComAPI{updates: comFixture(), rebootReadable: true}
	backend := &windowsBackend{api: api}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeTitles: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.source != sourceWindowsUpdate || !res.itemsKnown {
		t.Fatalf("res = %+v", res)
	}
	if api.criteria != pendingCriteria {
		t.Errorf("criteria = %q, want the fixed %q verbatim", api.criteria, pendingCriteria)
	}
	seq := api.callSequence()
	if strings.Index(seq, "putOffline") > strings.Index(seq, "search") || !strings.Contains(seq, "putOffline") {
		t.Errorf("call sequence = %s, want offline set before search", seq)
	}
	if len(res.records) != 3 {
		t.Fatalf("records = %+v, want invalid identity dropped", res.records)
	}
	byID := map[string]record{}
	for _, rec := range res.records {
		byID[rec.updateID] = rec
	}
	sec := byID["aaaaaaaa-1111-2222-3333-444444444444:3"]
	if sec.category != "security" || sec.severity != "critical" || sec.title != "Security Update KB1" ||
		sec.rebootRequired == nil || !*sec.rebootRequired || !sec.publishedKnown ||
		sec.publishedAt.Format(time.RFC3339) != "2026-11-02T00:00:00Z" {
		t.Errorf("security record = %+v", sec)
	}
	crit := byID["bbbbbbbb-1111-2222-3333-444444444444:1"]
	if crit.category != "critical" || crit.severity != "unknown" {
		t.Errorf("critical record = %+v", crit)
	}
	feature := byID["cccccccc-1111-2222-3333-444444444444:2"]
	// MSRC severity present => security per pinned mapping.
	if feature.category != "security" || feature.severity != "medium" || feature.publishedKnown {
		t.Errorf("feature record = %+v, want security via MSRC severity, no published date", feature)
	}
	if feature.rebootRequired == nil || !*feature.rebootRequired {
		t.Errorf("reboot can-request = %v, want true", feature.rebootRequired)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want invalid entry for bad identity", res.aggregated)
	}
	if res.rebootPending == nil || *res.rebootPending {
		t.Errorf("reboot pending = %v, want false (readable, none present)", res.rebootPending)
	}
	if api.released == 0 || api.sessionsOff != 1 {
		t.Errorf("releases=%d session closes=%d, want deterministic cleanup", api.released, api.sessionsOff)
	}
}

func TestWindowsBackendTitleGetterFailure(t *testing.T) {
	api := &fakeComAPI{updates: comFixture(), rebootReadable: true, titleHRs: map[int]uint32{0: 0x80070005}}
	backend := &windowsBackend{api: api}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeTitles: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.records) == 0 {
		t.Fatalf("records = %+v, want other fields kept", res.records)
	}
	sec := res.records[0]
	if sec.titleKnown || !sec.titleFailed || sec.title != "" {
		t.Errorf("security record after title failure = %+v, want titleFailed with no title", sec)
	}
	// Core rendering: failed title is null plus a
	// source_unavailable entry (not a silent empty title).
	cmd := fixedCommand(&fakeBackend{result: backendResult{
		source: sourceWindowsUpdate, itemsKnown: true, records: res.records,
		rebootPending: boolPtr(false),
	}})
	data := execData(t, cmd, `{}`)
	if !hasEntry(data, "items.title", datacontract.ReasonSourceUnavailable) {
		t.Errorf("envelope = %+v, want items.title source_unavailable", data.Unavailable)
	}
	for _, item := range data.Items {
		if item.UpdateID == "aaaaaaaa-1111-2222-3333-444444444444:3" && item.Title != nil {
			t.Errorf("failed title rendered non-null: %+v", item)
		}
	}
}

func TestWindowsBackendTitlesSuppressedNeverRead(t *testing.T) {
	api := &fakeComAPI{updates: comFixture(), rebootReadable: true}
	backend := &windowsBackend{api: api}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeTitles: false})
	if err != nil {
		t.Fatal(err)
	}
	if api.titleReads != 0 {
		t.Errorf("title reads = %d, want 0 when titles suppressed", api.titleReads)
	}
	for _, rec := range res.records {
		if rec.titleKnown {
			t.Errorf("title populated while suppressed: %+v", rec)
		}
	}
}

func TestWindowsBackendOfflineFailureSkipsSearch(t *testing.T) {
	api := &fakeComAPI{updates: comFixture(), offlineHR: 0x80070005, rebootReadable: true}
	backend := &windowsBackend{api: api}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeTitles: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.itemsKnown || len(res.records) != 0 {
		t.Fatalf("res = %+v, want items unknown and no search", res)
	}
	if api.criteria != "" {
		t.Errorf("search ran with criteria %q despite offline failure", api.criteria)
	}
	found := false
	for _, e := range res.aggregated {
		if e.Field == "items" && e.Reason == datacontract.ReasonPermissionDenied {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want permission_denied from E_ACCESSDENIED", res.aggregated)
	}
}

func TestWindowsBackendActivationAndSearchFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		api  *fakeComAPI
	}{
		{"activate denied", &fakeComAPI{activateHR: hrAccessDenied}},
		{"search unavailable", &fakeComAPI{searchHR: 0x8024001e, rebootReadable: true}},
	} {
		backend := &windowsBackend{api: tc.api}
		res, err := backend.List(context.Background(), context.Background(), requestOptions{includeTitles: true})
		if err != nil || res.source != sourceWindowsUpdate || res.itemsKnown || len(res.aggregated) == 0 {
			t.Errorf("%s = %+v err=%v, want windows_update items:null partial", tc.name, res, err)
		}
	}
}

func TestWindowsBackendRebootCombine(t *testing.T) {
	cases := []struct {
		present, readable bool
		want              *bool
	}{
		{true, true, boolPtr(true)},
		{true, false, boolPtr(true)},
		{false, true, boolPtr(false)},
		{false, false, nil},
	}
	for _, tc := range cases {
		api := &fakeComAPI{rebootPresent: tc.present, rebootReadable: tc.readable, activateHR: hrAccessDenied}
		backend := &windowsBackend{api: api}
		res, _ := backend.List(context.Background(), context.Background(), requestOptions{})
		if (res.rebootPending == nil) != (tc.want == nil) {
			t.Errorf("present=%v readable=%v reboot=%v, want %v", tc.present, tc.readable, res.rebootPending, tc.want)
			continue
		}
		if tc.want != nil && *res.rebootPending != *tc.want {
			t.Errorf("present=%v readable=%v reboot=%v, want %v", tc.present, tc.readable, *res.rebootPending, *tc.want)
		}
	}
}

func TestClassifyActivateHR(t *testing.T) {
	cases := []struct {
		hr     uint32
		usable bool
		owned  bool
	}{
		{0, true, true},            // S_OK: owns init
		{1, true, false},           // S_FALSE: already init, same model
		{0x80010106, true, false},  // RPC_E_CHANGED_MODE: usable, not owned
		{0x80070005, false, false}, // E_ACCESSDENIED
		{0x80004005, false, false}, // E_FAIL
	}
	for _, tc := range cases {
		usable, owned := classifyActivateHR(tc.hr)
		if usable != tc.usable || owned != tc.owned {
			t.Errorf("classifyActivateHR(%#x) = %v,%v want %v,%v", tc.hr, usable, owned, tc.usable, tc.owned)
		}
	}
}

func TestWindowsBackendAlreadyInitializedApartment(t *testing.T) {
	// S_FALSE (already initialized on this thread): the
	// search proceeds and close does not uninitialize.
	api := &fakeComAPI{updates: comFixture(), rebootReadable: true, activateHR: 1}
	backend := &windowsBackend{api: api}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeTitles: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.records) == 0 {
		t.Fatalf("records = %+v, want search results under pre-initialized apartment", res.records)
	}
	if api.sessionsOff != 1 || api.uninitCalls != 0 {
		t.Errorf("close: sessionsOff=%d uninit=%d, want 1 close and no uninit (not owned)", api.sessionsOff, api.uninitCalls)
	}
}

func TestFormatUpdateIDAndOADate(t *testing.T) {
	id, ok := formatUpdateID("{AAAAAAAA-1111-2222-3333-444444444444}", 3)
	if !ok || id != "aaaaaaaa-1111-2222-3333-444444444444:3" {
		t.Errorf("formatUpdateID = %q %v", id, ok)
	}
	for _, bad := range []string{"", "xyz", "aaaaaaaa111122223333444444444444", "gggggggg-1111-2222-3333-444444444444"} {
		if _, ok := formatUpdateID(bad, 1); ok {
			t.Errorf("formatUpdateID(%q) accepted", bad)
		}
	}
	if _, ok := formatUpdateID("aaaaaaaa-1111-2222-3333-444444444444", -1); ok {
		t.Errorf("negative revision accepted")
	}
	days := float64(1793577600+2209161600) / 86400
	at, ok := oaDateToTime(days)
	if !ok || at.Format(time.RFC3339) != "2026-11-02T00:00:00Z" {
		t.Errorf("oaDateToTime = %v %v", at, ok)
	}
	for _, bad := range []float64{-1e9, 1e9} {
		if _, ok := oaDateToTime(bad); ok {
			t.Errorf("oaDateToTime(%v) accepted", bad)
		}
	}
}

func TestMapSeverityAndCategory(t *testing.T) {
	sev := map[string]string{
		"Critical": "critical", "important": "high", "Moderate": "medium",
		"LOW": "low", "None": "none", "": "unknown", "Weird": "unknown",
	}
	for in, want := range sev {
		if got := mapSeverity(in); got != want {
			t.Errorf("mapSeverity(%q) = %q, want %q", in, got, want)
		}
	}
	if got := mapCategory(comUpdate{categoryIDs: []string{"{0FA1201D-4330-4FA8-8AE9-B877473B6441}"}}); got != "security" {
		t.Errorf("security GUID category = %q", got)
	}
	if got := mapCategory(comUpdate{msrcSeverity: "Low"}); got != "security" {
		t.Errorf("MSRC-present category = %q, want security", got)
	}
	if got := mapCategory(comUpdate{categoryIDs: []string{"E6CF1350-C01B-414D-A61F-263D14D133B4"}}); got != "critical" {
		t.Errorf("critical GUID category = %q", got)
	}
	if got := mapCategory(comUpdate{categoryNames: []string{"Critical Updates"}}); got != "critical" {
		t.Errorf("critical name category = %q", got)
	}
	if got := mapCategory(comUpdate{}); got != "other" {
		t.Errorf("empty category = %q, want other", got)
	}
}
