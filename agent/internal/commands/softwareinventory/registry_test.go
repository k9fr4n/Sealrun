package softwareinventory

import (
	"context"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeValue struct {
	kind uint32
	data []byte
}

func szValue(s string) fakeValue {
	units := make([]uint16, 0, len(s)+1)
	for _, r := range s {
		units = append(units, uint16(r))
	}
	units = append(units, 0)
	data := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(data[2*i:], u)
	}
	return fakeValue{kind: regSZ, data: data}
}

func expandValue(s string) fakeValue {
	v := szValue(s)
	v.kind = regExpandSZ
	return v
}

func dwordValue(v uint32) fakeValue {
	data := make([]byte, 4)
	binary.LittleEndian.PutUint32(data, v)
	return fakeValue{kind: regDWord, data: data}
}

// fakeRegistryAPI scripts both views and records every
// opened view flag, subkey and queried value name.
type fakeRegistryAPI struct {
	mu sync.Mutex

	views       map[uint32]map[string]map[string]fakeValue // viewFlag -> subkey -> values
	viewErrno   map[uint32]uint32
	subkeyErrno map[string]uint32 // by subkey name
	enumCache   map[uint32][]string

	openedViews       []uint32
	openedSubkeys     []string
	openedSubkeyFlags []uint32
	queried           []queryRecord
	handles           map[uintptr]fakeHandle
	nextHandle        uintptr
	closedCount       int
}

type queryRecord struct {
	subkey string
	name   string
}

type fakeHandle struct {
	viewFlag uint32
	subkey   string // "" for a view handle
}

func newFakeRegistry() *fakeRegistryAPI {
	return &fakeRegistryAPI{
		views:       map[uint32]map[string]map[string]fakeValue{},
		viewErrno:   map[uint32]uint32{},
		subkeyErrno: map[string]uint32{},
		handles:     map[uintptr]fakeHandle{},
		enumCache:   map[uint32][]string{},
		nextHandle:  1000,
	}
}

func (f *fakeRegistryAPI) addEntry(view uint32, subkey string, values map[string]fakeValue) {
	if f.views[view] == nil {
		f.views[view] = map[string]map[string]fakeValue{}
	}
	f.views[view][subkey] = values
}

func (f *fakeRegistryAPI) openUninstall(viewFlag uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openedViews = append(f.openedViews, viewFlag)
	if errno, ok := f.viewErrno[viewFlag]; ok && errno != 0 {
		return 0, errno
	}
	if _, ok := f.views[viewFlag]; !ok {
		return 0, winErrorFileNotFound
	}
	f.nextHandle++
	handle := f.nextHandle
	f.handles[handle] = fakeHandle{viewFlag: viewFlag}
	return handle, 0
}

func (f *fakeRegistryAPI) enumSubKey(handle uintptr, index uint32) (string, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, ok := f.handles[handle]
	if !ok {
		return "", 1
	}
	// Cached descending list, built once per view and
	// deliberately hostile to order assumptions: the
	// backend must sort byte-wise itself.
	names, cached := f.enumCache[h.viewFlag]
	if !cached {
		names = make([]string, 0, len(f.views[h.viewFlag]))
		for name := range f.views[h.viewFlag] {
			names = append(names, name)
		}
		sort.Sort(sort.Reverse(sort.StringSlice(names)))
		f.enumCache[h.viewFlag] = names
	}
	if int(index) >= len(names) {
		return "", winErrorNoMoreItems
	}
	return names[index], 0
}

func (f *fakeRegistryAPI) openSubKey(handle uintptr, name string, viewFlag uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, ok := f.handles[handle]
	if !ok {
		return 0, 1
	}
	f.openedSubkeys = append(f.openedSubkeys, name)
	f.openedSubkeyFlags = append(f.openedSubkeyFlags, viewFlag)
	if errno, ok := f.subkeyErrno[name]; ok && errno != 0 {
		return 0, errno
	}
	if _, ok := f.views[h.viewFlag][name]; !ok {
		return 0, winErrorFileNotFound
	}
	f.nextHandle++
	sub := f.nextHandle
	f.handles[sub] = fakeHandle{viewFlag: h.viewFlag, subkey: name}
	return sub, 0
}

func (f *fakeRegistryAPI) queryValue(handle uintptr, name string) (uint32, []byte, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, ok := f.handles[handle]
	if !ok {
		return 0, nil, 1
	}
	f.queried = append(f.queried, queryRecord{subkey: h.subkey, name: name})
	values, ok := f.views[h.viewFlag][h.subkey]
	if !ok {
		return 0, nil, 1
	}
	value, present := values[name]
	if !present {
		return 0, nil, winErrorFileNotFound
	}
	data := value.data
	if len(data) > maxValueBytes {
		data = data[:maxValueBytes]
	}
	return value.kind, append([]byte(nil), data...), 0
}

func (f *fakeRegistryAPI) closeHandle(handle uintptr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if handle != 0 {
		if _, ok := f.handles[handle]; ok {
			delete(f.handles, handle)
			f.closedCount++
		}
	}
}

func (f *fakeRegistryAPI) queriedNames() map[string]bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]bool{}
	for _, q := range f.queried {
		out[q.name] = true
	}
	return out
}

func fullEntry(name string) map[string]fakeValue {
	return map[string]fakeValue{
		valueDisplayName:     szValue(name),
		valuePublisher:       szValue("Example Ltd"),
		valueDisplayVersion:  szValue("1.4.2"),
		valueInstallDate:     szValue("20261102"),
		valueInstallLocation: szValue(`C:\secret\install\path`),
	}
}

func TestRegistryBackendHappyPathViewsAndArch(t *testing.T) {
	api := newFakeRegistry()
	api.addEntry(keyWow64_64Key, "{GUID-SECRET-64}", fullEntry("Example Agent"))
	api.addEntry(keyWow64_32Key, "{GUID-SECRET-32}", fullEntry("Example Agent"))
	api.addEntry(keyWow64_32Key, "only32", fullEntry("ThirtyTwo"))

	backend := &windowsBackend{api: api, goarch: "amd64"}
	records, aggregated, err := backend.List(context.Background(), sourceAll, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(aggregated) != 0 {
		t.Fatalf("aggregated = %+v", aggregated)
	}
	if len(records) != 3 {
		t.Fatalf("records = %+v, want 64-view then 32-view entries", records)
	}
	if records[0].arch != "x86_64" || records[1].arch != "x86" || records[2].arch != "x86" {
		t.Errorf("arch by view = %q/%q/%q, want x86_64/x86/x86 (64-view first)", records[0].arch, records[1].arch, records[2].arch)
	}
	if records[0].name != "Example Agent" || !records[0].publisherKnown || !records[0].installedKnown {
		t.Errorf("record = %+v", records[0])
	}
	if records[0].installedAt.Format("2006-01-02") != "2026-11-02" {
		t.Errorf("installed_at = %v", records[0].installedAt)
	}
	// Both views opened with exactly the pinned flags, in
	// 64-before-32 order.
	if fmt.Sprint(api.openedViews) != fmt.Sprint([]uint32{keyWow64_64Key, keyWow64_32Key}) {
		t.Errorf("opened views = %v", api.openedViews)
	}
	// Every subkey open repeats its view flag (a handle
	// does not remember its view): the 64-view entry
	// carries KEY_WOW64_64KEY, both 32-view entries carry
	// KEY_WOW64_32KEY, in processing order.
	wantFlags := []uint32{keyWow64_64Key, keyWow64_32Key, keyWow64_32Key}
	if fmt.Sprint(api.openedSubkeyFlags) != fmt.Sprint(wantFlags) {
		t.Errorf("subkey open flags = %v, want %v", api.openedSubkeyFlags, wantFlags)
	}
	// Queried set is exactly the allowlist without the path
	// value (paths not requested).
	queried := api.queriedNames()
	for _, forbidden := range []string{"UninstallString", "QuietUninstallString", "ModifyPath", "ProductID", "InstallLocation"} {
		if queried[forbidden] {
			t.Errorf("forbidden value %q was queried", forbidden)
		}
	}
	for _, required := range []string{valueDisplayName, valuePublisher, valueDisplayVersion, valueInstallDate, valueSystemComponent} {
		if !queried[required] {
			t.Errorf("allowlisted value %q never queried", required)
		}
	}
	// Subkey names (GUIDs) never reach records.
	for _, rec := range records {
		if strings.Contains(rec.name, "GUID-SECRET") || strings.Contains(rec.publisher, "GUID") {
			t.Errorf("subkey name leaked into record: %+v", rec)
		}
	}
	if api.closedCount == 0 {
		t.Errorf("no handles closed")
	}

	// arm64 host: the 64-bit view is labelled arm64.
	backend = &windowsBackend{api: api, goarch: "arm64"}
	records, _, err = backend.List(context.Background(), sourceWindowsRegistry, requestOptions{})
	if err != nil || len(records) == 0 || records[0].arch != "arm64" {
		t.Errorf("arm64 records = %+v err=%v, want first arch arm64", records, err)
	}

	// 386 build: native view once, labelled x86, no view flag.
	api386 := newFakeRegistry()
	api386.addEntry(0, "native", fullEntry("NativeApp"))
	backend386 := &windowsBackend{api: api386, goarch: "386"}
	records, _, err = backend386.List(context.Background(), sourceAll, requestOptions{})
	if err != nil || len(records) != 1 || records[0].arch != "x86" {
		t.Fatalf("386 records = %+v err=%v", records, err)
	}
	if len(api386.openedViews) != 1 || api386.openedViews[0] != 0 {
		t.Errorf("386 opened views = %v, want exactly one flagless open", api386.openedViews)
	}
	if len(api386.openedSubkeyFlags) != 1 || api386.openedSubkeyFlags[0] != 0 {
		t.Errorf("386 subkey flags = %v, want one flagless open", api386.openedSubkeyFlags)
	}
}

func TestRegistryBackendInstallLocationGate(t *testing.T) {
	api := newFakeRegistry()
	api.addEntry(keyWow64_64Key, "s1", fullEntry("App"))
	backend := &windowsBackend{api: api, goarch: "amd64"}

	records, _, err := backend.List(context.Background(), sourceAll, requestOptions{includeInstallPaths: true})
	if err != nil || len(records) != 1 || !records[0].installPathKnown || records[0].installPath != `C:\secret\install\path` {
		t.Fatalf("opted-in records = %+v err=%v", records, err)
	}
	if !api.queriedNames()[valueInstallLocation] {
		t.Errorf("InstallLocation not queried while opted in")
	}
}

func TestRegistryBackendSkipRules(t *testing.T) {
	api := newFakeRegistry()
	component := fullEntry("OS Component")
	component[valueSystemComponent] = dwordValue(1)
	componentDWORD0 := fullEntry("Not Component Zero")
	componentDWORD0[valueSystemComponent] = dwordValue(0)
	componentString := fullEntry("Not Component String")
	componentString[valueSystemComponent] = szValue("1")
	noName := fullEntry("Unused")
	delete(noName, valueDisplayName)
	wrongType := fullEntry("Unused2")
	wrongType[valueDisplayName] = dwordValue(7)
	api.addEntry(keyWow64_64Key, "a-component", component)
	api.addEntry(keyWow64_64Key, "b-zero", componentDWORD0)
	api.addEntry(keyWow64_64Key, "c-string", componentString)
	api.addEntry(keyWow64_64Key, "d-noname", noName)
	api.addEntry(keyWow64_64Key, "e-wrongtype", wrongType)

	backend := &windowsBackend{api: api, goarch: "amd64"}
	records, aggregated, err := backend.List(context.Background(), sourceAll, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, rec := range records {
		names = append(names, rec.name)
	}
	if strings.Join(names, ",") != "Not Component Zero,Not Component String" {
		t.Errorf("names = %v, want SystemComponent=1 skipped silently, others kept", names)
	}
	found := false
	for _, entry := range aggregated {
		if entry.Field == "items" && entry.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want invalid_source_data for nameless entries", aggregated)
	}
	// Subkeys are processed in byte-wise name order
	// regardless of enumeration order: first opened is
	// a-component.
	if len(api.openedSubkeys) == 0 || api.openedSubkeys[0] != "a-component" {
		t.Errorf("subkey open order = %v, want byte-wise ascending", api.openedSubkeys)
	}
}

func TestRegistryBackendInstallDateReasons(t *testing.T) {
	api := newFakeRegistry()
	missing := fullEntry("Missing")
	delete(missing, valueInstallDate)
	misshapen := fullEntry("Misshapen")
	misshapen[valueInstallDate] = szValue("2026-11-02")
	impossible := fullEntry("Impossible")
	impossible[valueInstallDate] = szValue("20260230")
	wrongType := fullEntry("WrongType")
	wrongType[valueInstallDate] = dwordValue(20261102)
	api.addEntry(keyWow64_64Key, "a-missing", missing)
	api.addEntry(keyWow64_64Key, "b-misshapen", misshapen)
	api.addEntry(keyWow64_64Key, "c-impossible", impossible)
	api.addEntry(keyWow64_64Key, "d-wrongtype", wrongType)

	backend := &windowsBackend{api: api, goarch: "amd64"}
	records, _, err := backend.List(context.Background(), sourceAll, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]record{}
	for _, rec := range records {
		byName[rec.name] = rec
	}
	if byName["Missing"].installedKnown || byName["Missing"].installedReason != datacontract.ReasonSourceUnavailable {
		t.Errorf("missing date = %+v, want source_unavailable", byName["Missing"])
	}
	for _, name := range []string{"Misshapen", "Impossible"} {
		if byName[name].installedKnown || byName[name].installedReason != datacontract.ReasonInvalidSourceData {
			t.Errorf("%s date = %+v, want invalid_source_data", name, byName[name])
		}
	}
	if byName["WrongType"].installedKnown || byName["WrongType"].installedReason != datacontract.ReasonSourceUnavailable {
		t.Errorf("wrong-type date = %+v, want source_unavailable (unusable, not misshapen)", byName["WrongType"])
	}
}

func TestParseInstallDateStrict(t *testing.T) {
	valid := map[string]string{
		"20261102":   "2026-11-02T00:00:00Z",
		"20240229":   "2024-02-29T00:00:00Z", // leap year
		" 19991231 ": "1999-12-31T00:00:00Z", // surrounding whitespace trimmed
	}
	for in, want := range valid {
		at, ok := parseInstallDate(in)
		if !ok || at.Format(time.RFC3339) != want {
			t.Errorf("parseInstallDate(%q) = %v %v, want %s", in, at, ok, want)
		}
	}
	invalid := []string{
		"20260229", // 2026 not a leap year
		"20261301", "20260001", "20261100", "20261132",
		"2026-11-02", "202/11/02", "2026110", "202611021", "", "abcdefgh",
		"00000000", "2026110x",
	}
	for _, in := range invalid {
		if _, ok := parseInstallDate(in); ok {
			t.Errorf("parseInstallDate(%q) accepted", in)
		}
	}
}

func TestRegistryBackendViewFailures(t *testing.T) {
	api := newFakeRegistry()
	api.viewErrno[keyWow64_64Key] = winErrorAccessDenied
	api.addEntry(keyWow64_32Key, "s1", fullEntry("Survivor"))
	backend := &windowsBackend{api: api, goarch: "amd64"}
	records, aggregated, err := backend.List(context.Background(), sourceAll, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].name != "Survivor" {
		t.Fatalf("records = %+v, want the other view still read", records)
	}
	found := false
	for _, entry := range aggregated {
		if entry.Field == "items" && entry.Reason == datacontract.ReasonPermissionDenied {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want items permission_denied", aggregated)
	}

	// Cross-platform sources on Windows: not_supported
	// success, no view opened.
	api2 := newFakeRegistry()
	backend2 := &windowsBackend{api: api2, goarch: "amd64"}
	for _, source := range []string{sourceDebian, sourceRPM} {
		records, agg, err := backend2.List(context.Background(), source, requestOptions{})
		if err != nil || len(records) != 0 || len(agg) != 1 || agg[0].Reason != datacontract.ReasonNotSupported || len(api2.openedViews) != 0 {
			t.Errorf("%s on windows = %+v %+v err=%v opens=%v", source, records, agg, err, api2.openedViews)
		}
	}
}

func TestRegistryBackendCapsAndDeadline(t *testing.T) {
	api := newFakeRegistry()
	for i := 0; i < maxSubkeysPerView+3; i++ {
		api.addEntry(keyWow64_64Key, fmt.Sprintf("k%05d", i), fullEntry("App"))
	}
	backend := &windowsBackend{api: api, goarch: "386"}
	// 386 seam keeps the fake view flag 0; add there instead.
	api = newFakeRegistry()
	for i := 0; i < maxSubkeysPerView+3; i++ {
		api.addEntry(0, fmt.Sprintf("k%05d", i), fullEntry("App"))
	}
	backend = &windowsBackend{api: api, goarch: "386"}
	records, aggregated, err := backend.List(context.Background(), sourceAll, requestOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != maxSubkeysPerView {
		t.Errorf("records = %d, want view cap %d", len(records), maxSubkeysPerView)
	}
	found := false
	for _, entry := range aggregated {
		if entry.Reason == datacontract.ReasonTruncated {
			found = true
		}
	}
	if !found {
		t.Errorf("aggregated = %+v, want truncated at view cap", aggregated)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := backend.List(ctx, sourceAll, requestOptions{}); err == nil {
		t.Errorf("cancelled List succeeded")
	}
}

func TestRegistryDecoders(t *testing.T) {
	if text, ok := decodeStringValue(regSZ, szValue("héllo").data); !ok || text != "héllo" {
		t.Errorf("REG_SZ decode = %q %v", text, ok)
	}
	if text, ok := decodeStringValue(regExpandSZ, expandValue(`%PATH%\x`).data); !ok || text != `%PATH%\x` {
		t.Errorf("REG_EXPAND_SZ decode = %q %v (never expanded)", text, ok)
	}
	if _, ok := decodeStringValue(regDWord, dwordValue(1).data); ok {
		t.Errorf("DWORD accepted as string")
	}
	if _, ok := decodeStringValue(7, szValue("x").data); ok {
		t.Errorf("REG_MULTI_SZ accepted as string")
	}
	// Embedded NUL terminates; odd trailing byte dropped.
	data := append(szValue("ab").data, 0xFF)
	if text, ok := decodeStringValue(regSZ, data); !ok || text != "ab" {
		t.Errorf("odd-tail decode = %q %v", text, ok)
	}
	if value, ok := decodeDwordValue(regDWord, dwordValue(42).data); !ok || value != 42 {
		t.Errorf("dword decode = %d %v", value, ok)
	}
	if _, ok := decodeDwordValue(regSZ, dwordValue(42).data); ok {
		t.Errorf("string kind accepted as dword")
	}
}

func TestViewsForArch(t *testing.T) {
	if views := viewsForArch("amd64"); len(views) != 2 || views[0].arch != "x86_64" || views[1].arch != "x86" ||
		views[0].flag != keyWow64_64Key || views[1].flag != keyWow64_32Key {
		t.Errorf("amd64 views = %+v", views)
	}
	if views := viewsForArch("arm64"); len(views) != 2 || views[0].arch != "arm64" {
		t.Errorf("arm64 views = %+v", views)
	}
	if views := viewsForArch("386"); len(views) != 1 || views[0].arch != "x86" || views[0].flag != 0 {
		t.Errorf("386 views = %+v, want one native read", views)
	}
}
