package serviceinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

var fixedTime = time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)

type fakeBackend struct {
	mu           sync.Mutex
	listRecords  []record
	listAgg      []datacontract.Unavailable
	listErr      error
	statusRecord record
	statusOut    statusOutcome
	statusErr    error
	listCalls    int
	statusCalls  int
	statusNames  []string
	block        chan struct{}
	entered      chan struct{}
	active       int
	maxActive    int
}

func (f *fakeBackend) List(ctx context.Context) ([]record, []datacontract.Unavailable, error) {
	f.mu.Lock()
	f.listCalls++
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	if f.entered != nil {
		select {
		case f.entered <- struct{}{}:
		default:
		}
	}
	block := f.block
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			f.mu.Lock()
			f.active--
			f.mu.Unlock()
			return nil, nil, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active--
	return f.listRecords, f.listAgg, f.listErr
}

func (f *fakeBackend) Status(ctx context.Context, name string) (record, statusOutcome, error) {
	f.mu.Lock()
	f.statusCalls++
	f.statusNames = append(f.statusNames, name)
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	if f.entered != nil {
		select {
		case f.entered <- struct{}{}:
		default:
		}
	}
	block := f.block
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			f.mu.Lock()
			f.active--
			f.mu.Unlock()
			return record{}, statusFound, ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active--
	if f.statusErr == nil && f.statusOut == statusFound {
		rec := f.statusRecord
		rec.name = name
		return rec, statusFound, nil
	}
	return f.statusRecord, f.statusOut, f.statusErr
}

func (f *fakeBackend) counts() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listCalls, f.statusCalls
}

func fixedInventory(platform string, backend Backend) *Inventory {
	return newInventory(platform, backend, func() time.Time { return fixedTime })
}

func execList(t *testing.T, inv *Inventory, params string) ListData {
	t.Helper()
	data, err := inv.ListCommand().Execute(context.Background(), json.RawMessage(params))
	if err != nil {
		t.Fatalf("Execute(%s): %v", params, err)
	}
	rendered, ok := data.(ListData)
	if !ok {
		t.Fatalf("Execute(%s) type %T", params, data)
	}
	return rendered
}

func execListErr(t *testing.T, inv *Inventory, params string) error {
	t.Helper()
	data, err := inv.ListCommand().Execute(context.Background(), json.RawMessage(params))
	if err == nil {
		t.Fatalf("Execute(%s) unexpectedly succeeded: %+v", params, data)
	}
	if data != nil {
		t.Errorf("Execute(%s) returned data alongside error", params)
	}
	return err
}

func execStatus(t *testing.T, inv *Inventory, params string) StatusData {
	t.Helper()
	data, err := inv.StatusCommand().Execute(context.Background(), json.RawMessage(params))
	if err != nil {
		t.Fatalf("Execute(%s): %v", params, err)
	}
	rendered, ok := data.(StatusData)
	if !ok {
		t.Fatalf("Execute(%s) type %T", params, data)
	}
	return rendered
}

func hasUnavailable(dataStatus StatusData, field string, reason datacontract.Reason) bool {
	for _, entry := range dataStatus.Unavailable {
		if entry.Field == field && entry.Reason == reason {
			return true
		}
	}
	return false
}

func linuxRecord(name, active, sub, fileState string) record {
	return record{
		name:                name,
		activeState:         active,
		subState:            sub,
		unitFileState:       fileState,
		unitFileKnown:       true,
		mainPIDKnown:        true,
		activeEnterKnown:    true,
		activeEnterMicros:   1798614900000000,
		inactiveEnterKnown:  true,
		inactiveEnterMicros: 1798614900000000,
	}
}

func TestLinuxStateAndStartModeMappingExhaustive(t *testing.T) {
	cases := []struct {
		active, sub, file string
		state, start      string
		native            string
	}{
		{"active", "running", "enabled", "running", "automatic", "active/running"},
		{"active", "exited", "enabled-runtime", "running", "automatic", "active/exited"},
		{"active", "reloading", "static", "running", "automatic", "active/reloading"},
		{"reloading", "running", "disabled", "running", "manual", "reloading/running"},
		{"activating", "start", "disabled", "starting", "manual", "activating/start"},
		{"deactivating", "stop", "masked", "stopping", "masked", "deactivating/stop"},
		{"inactive", "dead", "masked-runtime", "stopped", "masked", "inactive/dead"},
		{"failed", "failed", "enabled", "failed", "automatic", "failed/failed"},
		{"maintenance", "running", "linked", "unknown", "unknown", "maintenance/running"},
		{"active", "auto-restart", "linked-runtime", "unknown", "unknown", "active/auto-restart"},
		{"inactive", "dead", "alias", "stopped", "unknown", "inactive/dead"},
		{"inactive", "dead", "indirect", "stopped", "unknown", "inactive/dead"},
		{"inactive", "dead", "generated", "stopped", "unknown", "inactive/dead"},
		{"inactive", "dead", "transient", "stopped", "unknown", "inactive/dead"},
		{"inactive", "dead", "bad", "stopped", "unknown", "inactive/dead"},
		{"inactive", "dead", "", "stopped", "unknown", "inactive/dead"},
		{"weird-state", "weird-sub", "enabled", "unknown", "automatic", "weird-state/weird-sub"},
	}
	for _, tc := range cases {
		rec := linuxRecord("svc", tc.active, tc.sub, tc.file)
		mapped := mapLinuxRecord(rec)
		if mapped.state != tc.state || mapped.startMode != tc.start || mapped.nativeState != tc.native {
			t.Errorf("%s/%s/%s = %s/%s/%s, want %s/%s/%s", tc.active, tc.sub, tc.file,
				mapped.state, mapped.startMode, mapped.nativeState, tc.state, tc.start, tc.native)
		}
		if len(mapped.entries) != 0 {
			t.Errorf("%s/%s entries = %v, want none", tc.active, tc.sub, mapped.entries)
		}
	}

	// Invalid native tokens: state unknown, invalid token
	// replaced by "unknown", one invalid_source_data entry.
	for _, tc := range []struct{ active, sub, native string }{
		{"Active", "running", "unknown/running"},
		{"active", "Running!", "active/unknown"},
		{"", "", "unknown/unknown"},
		{strings.Repeat("a", 33), "running", "unknown/running"},
		{"-active", "running", "unknown/running"},
	} {
		mapped := mapLinuxRecord(linuxRecord("svc", tc.active, tc.sub, "enabled"))
		if mapped.state != stateUnknown || mapped.nativeState != tc.native {
			t.Errorf("invalid %q/%q = %s/%s, want unknown/%s", tc.active, tc.sub, mapped.state, mapped.nativeState, tc.native)
		}
		found := false
		for _, entry := range mapped.entries {
			if entry.suffix == "native_state" && entry.reason == datacontract.ReasonInvalidSourceData {
				found = true
			}
		}
		if !found {
			t.Errorf("invalid %q/%q entries = %v, want native_state invalid_source_data", tc.active, tc.sub, mapped.entries)
		}
	}

	// A 65-character native token truncates on a boundary.
	long := strings.Repeat("a", 32) + "/" + strings.Repeat("b", 32)
	mapped := mapLinuxRecord(linuxRecord("svc", strings.Repeat("a", 32), strings.Repeat("b", 32), "enabled"))
	if len([]rune(mapped.nativeState)) != 64 || mapped.nativeState != long[:64] {
		t.Errorf("native = %q, want first 64 chars", mapped.nativeState)
	}
	found := false
	for _, entry := range mapped.entries {
		if entry.suffix == "native_state" && entry.reason == datacontract.ReasonTruncated {
			found = true
		}
	}
	if !found {
		t.Errorf("truncated native entries = %v", mapped.entries)
	}
}

func TestTruncateNativeStateUTF8Boundary(t *testing.T) {
	text := strings.Repeat("é", 70)
	out, truncated := truncateNativeState(text)
	if !truncated || len([]rune(out)) != 64 {
		t.Fatalf("out runes = %d truncated=%v", len([]rune(out)), truncated)
	}
}

func TestWindowsMappingExhaustiveAndNeverMasked(t *testing.T) {
	stateCases := []struct {
		code   uint32
		exit   uint32
		state  string
		native string
	}{
		{winServiceRunning, 0, "running", "SERVICE_RUNNING"},
		{winServiceStopped, 0, "stopped", "SERVICE_STOPPED"},
		{winServiceStopped, 1064, "stopped", "SERVICE_STOPPED"}, // B4
		{winServiceStopped, 5, "failed", "SERVICE_STOPPED"},
		{winServiceStartPending, 0, "starting", "SERVICE_START_PENDING"},
		{winServiceContinuePending, 0, "starting", "SERVICE_CONTINUE_PENDING"},
		{winServiceStopPending, 0, "stopping", "SERVICE_STOP_PENDING"},
		{winServicePausePending, 0, "stopping", "SERVICE_PAUSE_PENDING"},
		{winServicePaused, 0, "unknown", "SERVICE_PAUSED"},
		{99, 0, "unknown", "unknown"},
		{0, 0, "unknown", "unknown"},
	}
	for _, tc := range stateCases {
		rec := record{winCurrentState: tc.code, win32ExitCode: tc.exit, winStartKnown: true, winStartType: winAutoStart}
		mapped := mapWindowsRecord(rec)
		if mapped.state != tc.state || mapped.nativeState != tc.native {
			t.Errorf("code %d exit %d = %s/%s, want %s/%s", tc.code, tc.exit, mapped.state, mapped.nativeState, tc.state, tc.native)
		}
	}
	startCases := []struct {
		startType uint32
		mode      string
	}{
		{winBootStart, "automatic"}, {winSystemStart, "automatic"}, {winAutoStart, "automatic"},
		{winDemandStart, "manual"}, {winDisabled, "disabled"}, {99, "unknown"}, {5, "unknown"},
	}
	for _, tc := range startCases {
		if got := mapWindowsStartType(tc.startType); got != tc.mode {
			t.Errorf("start %d = %s, want %s", tc.startType, got, tc.mode)
		}
	}
	// Windows never emits masked for any input byte value.
	for v := uint32(0); v < 256; v++ {
		if mapWindowsStartType(v) == startMasked {
			t.Fatalf("windows start %d mapped to masked", v)
		}
	}
}

func TestListHappyPathExactFieldsAndSort(t *testing.T) {
	backend := &fakeBackend{listRecords: []record{
		linuxRecord("bravo", "inactive", "dead", "disabled"),
		linuxRecord("Alpha", "active", "running", "enabled"),
		linuxRecord("alpha", "failed", "failed", "masked"),
	}}
	inv := fixedInventory("linux", backend)
	data := execList(t, inv, `{}`)
	if data.SchemaVersion != 1 || data.CollectedAt != "2026-12-30T18:00:00Z" || data.Partial || len(data.Unavailable) != 0 {
		t.Fatalf("envelope = %+v", data.Envelope)
	}
	wantNames := []string{"Alpha", "alpha", "bravo"} // byte-wise
	if len(data.Items) != 3 {
		t.Fatalf("items = %+v", data.Items)
	}
	for i, want := range wantNames {
		if data.Items[i].Name != want {
			t.Errorf("items[%d].Name = %q, want %q (byte-wise order)", i, data.Items[i].Name, want)
		}
	}
	raw, _ := json.Marshal(data.Items[0])
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 4 {
		t.Fatalf("item fields = %v, want exactly 4", fields)
	}
	for _, key := range []string{"name", "state", "start_mode", "native_state"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("item missing %q: %v", key, fields)
		}
	}
	if data.Page.Limit != 100 || data.Page.Returned != 3 || data.Page.NextCursor != nil || data.Page.Truncated {
		t.Errorf("page = %+v", data.Page)
	}
}

func TestListPaginationWalkExactOnce(t *testing.T) {
	var records []record
	for i := 0; i < 7; i++ {
		state, sub := "active", "running"
		if i%2 == 1 {
			state, sub = "inactive", "dead"
		}
		records = append(records, linuxRecord(fmt.Sprintf("svc-%d", i), state, sub, "enabled"))
	}
	backend := &fakeBackend{listRecords: records}
	inv := fixedInventory("linux", backend)

	seen := map[string]int{}
	cursor := ""
	wantPages := []struct {
		returned  int
		truncated bool
		hasNext   bool
	}{
		{2, true, true}, {2, true, true}, {2, true, true}, {1, false, false},
	}
	for pageIndex, want := range wantPages {
		params := fmt.Sprintf(`{"limit":2,"cursor":%q}`, cursor)
		data := execList(t, inv, params)
		if data.Page.Limit != 2 || data.Page.Returned != want.returned || data.Page.Truncated != want.truncated {
			t.Fatalf("page %d = %+v, want returned %d truncated %v", pageIndex, data.Page, want.returned, want.truncated)
		}
		if want.hasNext && data.Page.NextCursor == nil {
			t.Fatalf("page %d missing next_cursor", pageIndex)
		}
		if !want.hasNext && data.Page.NextCursor != nil {
			t.Fatalf("last page next_cursor = %v, want null", *data.Page.NextCursor)
		}
		for _, item := range data.Items {
			seen[item.Name]++
		}
		if data.Page.NextCursor != nil {
			cursor = *data.Page.NextCursor
		}
	}
	if len(seen) != 7 {
		t.Fatalf("walk saw %v, want each of 7 exactly once", seen)
	}
	for name, count := range seen {
		if count != 1 {
			t.Errorf("%s seen %d times", name, count)
		}
	}
}

func TestListFilterBeforePagination(t *testing.T) {
	backend := &fakeBackend{listRecords: []record{
		linuxRecord("r1", "active", "running", "enabled"),
		linuxRecord("s1", "inactive", "dead", "enabled"),
		linuxRecord("r2", "active", "running", "enabled"),
		linuxRecord("s2", "inactive", "dead", "enabled"),
		linuxRecord("r3", "active", "running", "enabled"),
	}}
	inv := fixedInventory("linux", backend)
	first := execList(t, inv, `{"state":"running","limit":2}`)
	if first.Page.Returned != 2 || !first.Page.Truncated || first.Page.NextCursor == nil {
		t.Fatalf("first filtered page = %+v items=%+v", first.Page, first.Items)
	}
	second := execList(t, inv, fmt.Sprintf(`{"state":"running","limit":2,"cursor":%q}`, *first.Page.NextCursor))
	if second.Page.Returned != 1 || second.Page.Truncated || second.Page.NextCursor != nil {
		t.Fatalf("second filtered page = %+v", second.Page)
	}
	if second.Items[0].Name != "r3" {
		t.Errorf("second page item = %+v, want r3", second.Items[0])
	}
	// The same cursor under another filter is invalid.
	err := execListErr(t, inv, fmt.Sprintf(`{"state":"stopped","limit":2,"cursor":%q}`, *first.Page.NextCursor))
	if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
		t.Errorf("cross-filter cursor code = %q", rejection.CodeOf(err))
	}
	// Tampered cursor.
	tampered := "A" + (*first.Page.NextCursor)[1:]
	if (*first.Page.NextCursor)[0] == 'A' {
		tampered = "B" + (*first.Page.NextCursor)[1:]
	}
	err = execListErr(t, inv, fmt.Sprintf(`{"limit":2,"cursor":%q}`, tampered))
	if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
		t.Errorf("tampered cursor code = %q", rejection.CodeOf(err))
	}
	// Oversized cursor.
	err = execListErr(t, inv, fmt.Sprintf(`{"cursor":%q}`, strings.Repeat("x", 513)))
	if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
		t.Errorf("oversized cursor code = %q", rejection.CodeOf(err))
	}
}

func TestListParameterValidation(t *testing.T) {
	backend := &fakeBackend{}
	inv := fixedInventory("linux", backend)
	invalid := []string{
		`{"state":"starting"}`, `{"state":"stopping"}`, `{"state":"bogus"}`,
		`{"state":5}`, `{"state":null}`, `{"limit":0}`, `{"limit":501}`,
		`{"limit":-1}`, `{"limit":1.5}`, `{"limit":100.0}`, `{"limit":"100"}`,
		`{"limit":1e2}`, `{"cursor":5}`, `{"cursor":null}`, `{"unknown":true}`,
		`{"state":"all","state":"running"}`, `{"limit":01}`,
		`not json`, `[1,2]`, `{"limit":2} trailing`,
	}
	for _, params := range invalid {
		err := execListErr(t, inv, params)
		if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
			t.Errorf("params %s code = %q, want parameters_invalid", params, rejection.CodeOf(err))
		}
	}
	if calls, _ := backend.counts(); calls != 0 {
		t.Errorf("backend list calls = %d, want 0 for invalid params", calls)
	}
	valid := []string{
		`{}`, `{"state":"unknown"}`, `{"limit":1}`, `{"limit":500}`,
		`{"cursor":""}`, `{"state":"failed","limit":500,"cursor":""}`,
	}
	for _, params := range valid {
		data := execList(t, inv, params)
		if data.Page.Returned != 0 || data.Partial {
			t.Errorf("valid params %s produced %+v, want empty known-none", params, data)
		}
	}
	// An empty list with partial:false only on known-none.
	if len(backend.listRecords) != 0 {
		t.Fatal("fixture mutated")
	}
}

func TestListPartialHonesty(t *testing.T) {
	backend := &fakeBackend{listRecords: []record{
		linuxRecord("good", "active", "running", "enabled"),
		linuxRecord("bad/name", "active", "running", "enabled"),
		linuxRecord("sshd.service", "active", "running", "enabled"),
		linuxRecord("-bad", "active", "running", "enabled"),
		linuxRecord("", "active", "running", "enabled"),
		linuxRecord(strings.Repeat("x", 129), "active", "running", "enabled"),
		linuxRecord("é", "active", "running", "enabled"),
	}}
	inv := fixedInventory("linux", backend)
	data := execList(t, inv, `{}`)
	if len(data.Items) != 1 || data.Items[0].Name != "good" {
		t.Fatalf("items = %+v, want only good", data.Items)
	}
	if !data.Partial {
		t.Fatal("partial = false, want true")
	}
	found := false
	for _, entry := range data.Unavailable {
		if entry.Field == "items" && entry.Reason == datacontract.ReasonInvalidSourceData {
			found = true
		}
	}
	if !found {
		t.Errorf("unavailable = %+v, want items/invalid_source_data (aggregated once)", data.Unavailable)
	}
	if len(data.Unavailable) != 1 {
		t.Errorf("unavailable = %+v, want exactly one aggregated entry", data.Unavailable)
	}
}

func TestListEntryCapAndBackendAggregated(t *testing.T) {
	var records []record
	for i := 0; i < maxServices+1; i++ {
		records = append(records, linuxRecord(fmt.Sprintf("svc%05d", i), "active", "running", "enabled"))
	}
	backend := &fakeBackend{listRecords: records}
	inv := fixedInventory("linux", backend)
	data := execList(t, inv, `{"limit":500}`)
	if data.Page.Returned != 500 || !data.Page.Truncated {
		t.Fatalf("page = %+v", data.Page)
	}
	found := false
	for _, entry := range data.Unavailable {
		if entry.Field == "items" && entry.Reason == datacontract.ReasonTruncated {
			found = true
		}
	}
	if !found || !data.Partial {
		t.Errorf("unavailable = %+v, want items/truncated partial", data.Unavailable)
	}

	backend2 := &fakeBackend{
		listRecords: []record{linuxRecord("one", "active", "running", "enabled")},
		listAgg:     []datacontract.Unavailable{{Field: "items", Reason: datacontract.ReasonTruncated}},
	}
	data2 := execList(t, fixedInventory("linux", backend2), `{}`)
	if !data2.Partial || len(data2.Unavailable) != 1 {
		t.Errorf("backend aggregated = %+v", data2.Envelope)
	}
}

func TestStatusGrammarTable(t *testing.T) {
	invalid := []string{
		"sshd.service", "Print Spooler", "a/b", `a\b`, "-sshd", "",
		strings.Repeat("x", 129), "é", "a b", ".sshd", "@sshd", "a:b", "svc;x",
	}
	for _, name := range invalid {
		backend := &fakeBackend{statusOut: statusFound, statusRecord: linuxRecord("x", "active", "running", "enabled")}
		inv := fixedInventory("linux", backend)
		raw, _ := json.Marshal(map[string]string{"service_name": name})
		_, err := inv.StatusCommand().Execute(context.Background(), raw)
		if err == nil {
			t.Errorf("name %q accepted, want parameters_invalid", name)
			continue
		}
		if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
			t.Errorf("name %q code = %q", name, rejection.CodeOf(err))
		}
		if name != "" && strings.Contains(err.Error(), name) {
			t.Errorf("error for %q echoes the name: %v", name, err)
		}
		if _, calls := backend.counts(); calls != 0 {
			t.Errorf("name %q reached backend %d times", name, calls)
		}
	}
	// Extra and missing parameters.
	backend := &fakeBackend{statusOut: statusFound, statusRecord: linuxRecord("x", "active", "running", "enabled")}
	inv := fixedInventory("linux", backend)
	for _, params := range []string{
		`{"service_name":"svc-secret-9","force":true}`,
		`{}`, `{"service_name":5}`, `{"service_name":null}`,
		`{"service_name":"sshd","service_name":"sshd"}`,
	} {
		_, err := inv.StatusCommand().Execute(context.Background(), json.RawMessage(params))
		if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
			t.Errorf("params %s code = %q", params, rejection.CodeOf(err))
		}
		if strings.Contains(fmt.Sprint(err), "svc-secret-9") {
			t.Errorf("params %s error echoes name: %v", params, err)
		}
	}
	if _, calls := backend.counts(); calls != 0 {
		t.Errorf("backend status calls = %d, want 0", calls)
	}
	// 128-char and template-instance names pass the grammar.
	for _, name := range []string{strings.Repeat("x", 128), "worker@3", "_svc", "a.b-c_d@e"} {
		backend := &fakeBackend{statusOut: statusFound, statusRecord: linuxRecord("x", "active", "running", "enabled")}
		inv := fixedInventory("linux", backend)
		raw, _ := json.Marshal(map[string]string{"service_name": name})
		data := execStatus(t, inv, string(raw))
		if data.Service == nil || data.Service.Name != name {
			t.Errorf("valid name %q service = %+v", name, data.Service)
		}
		if len(backend.statusNames) != 1 || backend.statusNames[0] != name {
			t.Errorf("backend names = %v, want [%q]", backend.statusNames, name)
		}
	}
}

func TestStatusLinuxNullRules(t *testing.T) {
	cases := []struct {
		name       string
		rec        record
		state      string
		pid        *uint64
		exit       *uint64
		since      *string
		mainEntry  bool
		exitEntry  bool
		sinceEntry bool
	}{
		{
			name: "running with pid",
			rec: func() record {
				r := linuxRecord("svc", "active", "running", "enabled")
				r.mainPID = 1234
				return r
			}(),
			state: "running", pid: ptrUint64(1234), since: ptrString("2026-12-30T07:15:00Z"),
		},
		{
			name: "running pid zero reported",
			rec: func() record {
				r := linuxRecord("svc", "active", "running", "enabled")
				r.mainPID = 0
				return r
			}(),
			state: "running", mainEntry: true, since: ptrString("2026-12-30T07:15:00Z"),
		},
		{
			name: "activating pid zero plain null",
			rec: func() record {
				r := linuxRecord("svc", "activating", "start", "enabled")
				r.mainPID = 0
				r.execKnown = true
				r.execMainStatus = 9
				return r
			}(),
			state: "starting", sinceEntry: true,
		},
		{
			name: "stopped clean exit zero",
			rec: func() record {
				r := linuxRecord("svc", "inactive", "dead", "disabled")
				r.execKnown = true
				r.execMainStatus = 0
				return r
			}(),
			state: "stopped", exit: ptrUint64(0), since: ptrString("2026-12-30T07:15:00Z"),
		},
		{
			name: "failed exit code",
			rec: func() record {
				r := linuxRecord("svc", "failed", "failed", "enabled")
				r.execKnown = true
				r.execMainStatus = 1
				return r
			}(),
			state: "failed", exit: ptrUint64(1), since: ptrString("2026-12-30T07:15:00Z"),
		},
		{
			name: "stopped exit unknown reported",
			rec: func() record {
				return linuxRecord("svc", "inactive", "dead", "enabled")
			}(),
			state: "stopped", exitEntry: true, since: ptrString("2026-12-30T07:15:00Z"),
		},
		{
			name: "stopped negative exec status reported",
			rec: func() record {
				r := linuxRecord("svc", "inactive", "dead", "enabled")
				r.execKnown = true
				r.execMainStatus = -1
				return r
			}(),
			state: "stopped", exitEntry: true, since: ptrString("2026-12-30T07:15:00Z"),
			// correction below via since (inactive enter is set)
		},
		{
			name: "running exit code suppressed",
			rec: func() record {
				r := linuxRecord("svc", "active", "running", "enabled")
				r.mainPID = 7
				r.execKnown = true
				r.execMainStatus = 5
				return r
			}(),
			state: "running", pid: ptrUint64(7), since: ptrString("2026-12-30T07:15:00Z"),
		},
		{
			name: "zero timestamp reported",
			rec: func() record {
				r := linuxRecord("svc", "active", "running", "enabled")
				r.mainPID = 7
				r.activeEnterKnown = true
				r.activeEnterMicros = 0
				return r
			}(),
			state: "running", pid: ptrUint64(7), sinceEntry: true,
		},
		{
			name: "absent timestamp reported",
			rec: func() record {
				r := linuxRecord("svc", "active", "running", "enabled")
				r.mainPID = 7
				r.activeEnterKnown = false
				return r
			}(),
			state: "running", pid: ptrUint64(7), sinceEntry: true,
		},
		{
			name: "inactive uses inactive enter",
			rec: func() record {
				r := linuxRecord("svc", "inactive", "dead", "enabled")
				r.execKnown = true
				r.inactiveEnterMicros = 1798675200000000 // 2026-12-31T00:00:00Z
				r.activeEnterMicros = 1798614900000000
				return r
			}(),
			state: "stopped", exit: ptrUint64(0), since: ptrString("2026-12-31T00:00:00Z"),
			exitEntry: false,
		},
	}
	for _, tc := range cases {
		backend := &fakeBackend{statusOut: statusFound, statusRecord: tc.rec}
		inv := fixedInventory("linux", backend)
		data := execStatus(t, inv, `{"service_name":"svc"}`)
		if data.Service == nil {
			t.Fatalf("%s: service nil", tc.name)
		}
		svc := data.Service
		if svc.State != tc.state {
			t.Errorf("%s state = %s, want %s", tc.name, svc.State, tc.state)
		}
		if !equalUint64Ptr(svc.MainPID, tc.pid) {
			t.Errorf("%s pid = %v, want %v", tc.name, deref(svc.MainPID), deref(tc.pid))
		}
		if !equalUint64Ptr(svc.ExitCode, tc.exit) {
			t.Errorf("%s exit = %v, want %v", tc.name, deref(svc.ExitCode), deref(tc.exit))
		}
		if !equalStringPtr(svc.StateSince, tc.since) {
			t.Errorf("%s since = %v, want %v", tc.name, derefStr(svc.StateSince), derefStr(tc.since))
		}
		if hasUnavailable(data, "service.main_pid", datacontract.ReasonSourceUnavailable) != tc.mainEntry {
			t.Errorf("%s main_pid entry mismatch: %+v", tc.name, data.Unavailable)
		}
		if hasUnavailable(data, "service.exit_code", datacontract.ReasonSourceUnavailable) != tc.exitEntry {
			t.Errorf("%s exit_code entry mismatch: %+v", tc.name, data.Unavailable)
		}
		if hasUnavailable(data, "service.state_since", datacontract.ReasonSourceUnavailable) != tc.sinceEntry {
			t.Errorf("%s state_since entry mismatch: %+v", tc.name, data.Unavailable)
		}
		// Exactly seven fields.
		raw, _ := json.Marshal(svc)
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		if len(fields) != 7 {
			t.Errorf("%s fields = %v, want exactly 7", tc.name, fields)
		}
	}
}

func TestStatusWindowsNullRules(t *testing.T) {
	base := func(code, exit, pid, start uint32) record {
		return record{
			winCurrentState: code,
			win32ExitCode:   exit,
			winProcessID:    pid,
			winStartType:    start,
			winStartKnown:   true,
		}
	}
	cases := []struct {
		name      string
		rec       record
		state     string
		pid       *uint64
		exit      *uint64
		exitEntry bool
		mainEntry bool
	}{
		{"running", base(winServiceRunning, 0, 42, winAutoStart), "running", ptrUint64(42), nil, false, false},
		{"running pid zero", base(winServiceRunning, 0, 0, winAutoStart), "running", nil, nil, false, true},
		{"start pending pid zero plain", base(winServiceStartPending, 0, 0, winDemandStart), "starting", nil, nil, false, false},
		{"stopped clean", base(winServiceStopped, 0, 0, winDisabled), "stopped", nil, ptrUint64(0), false, false},
		{"stopped B4 1064", base(winServiceStopped, 1064, 0, winAutoStart), "stopped", nil, nil, true, false},
		{"stopped failed exit 5", base(winServiceStopped, 5, 0, winAutoStart), "failed", nil, ptrUint64(5), false, false},
		{"paused unknown", base(winServicePaused, 0, 9, winAutoStart), "unknown", ptrUint64(9), nil, false, false},
		{"stop pending", base(winServiceStopPending, 0, 0, winAutoStart), "stopping", nil, nil, false, false},
	}
	for _, tc := range cases {
		backend := &fakeBackend{statusOut: statusFound, statusRecord: tc.rec}
		inv := fixedInventory("windows", backend)
		data := execStatus(t, inv, `{"service_name":"svc"}`)
		svc := data.Service
		if svc == nil {
			t.Fatalf("%s: nil service", tc.name)
		}
		if svc.State != tc.state {
			t.Errorf("%s state = %s, want %s", tc.name, svc.State, tc.state)
		}
		if !equalUint64Ptr(svc.MainPID, tc.pid) {
			t.Errorf("%s pid = %v want %v", tc.name, deref(svc.MainPID), deref(tc.pid))
		}
		if !equalUint64Ptr(svc.ExitCode, tc.exit) {
			t.Errorf("%s exit = %v want %v", tc.name, deref(svc.ExitCode), deref(tc.exit))
		}
		if hasUnavailable(data, "service.exit_code", datacontract.ReasonSourceUnavailable) != tc.exitEntry {
			t.Errorf("%s exit entry mismatch %+v", tc.name, data.Unavailable)
		}
		if hasUnavailable(data, "service.main_pid", datacontract.ReasonSourceUnavailable) != tc.mainEntry {
			t.Errorf("%s main entry mismatch %+v", tc.name, data.Unavailable)
		}
		// Windows state_since is always null + not_supported.
		if svc.StateSince != nil {
			t.Errorf("%s state_since = %v, want null", tc.name, *svc.StateSince)
		}
		if !hasUnavailable(data, "service.state_since", datacontract.ReasonNotSupported) {
			t.Errorf("%s missing state_since/not_supported: %+v", tc.name, data.Unavailable)
		}
		if !data.Partial {
			t.Errorf("%s partial = false, want true (state_since)", tc.name)
		}
	}
}

func TestStatusOutcomesAndFailures(t *testing.T) {
	for _, tc := range []struct {
		outcome statusOutcome
		reason  datacontract.Reason
	}{
		{statusNotFound, datacontract.ReasonNotFound},
		{statusPermissionDenied, datacontract.ReasonPermissionDenied},
	} {
		backend := &fakeBackend{statusOut: tc.outcome}
		inv := fixedInventory("linux", backend)
		data := execStatus(t, inv, `{"service_name":"svc"}`)
		if data.Service != nil || !data.Partial {
			t.Errorf("outcome %v service = %+v partial %v", tc.outcome, data.Service, data.Partial)
		}
		if len(data.Unavailable) != 1 || data.Unavailable[0].Field != "service" || data.Unavailable[0].Reason != tc.reason {
			t.Errorf("outcome %v unavailable = %+v", tc.outcome, data.Unavailable)
		}
		raw, _ := json.Marshal(data)
		if strings.Contains(string(raw), "svc") && !strings.Contains(string(raw), `"service":null`) {
			// The name must not be echoed for absent services.
			t.Logf("note: raw contains svc substring in envelope keys only: %s", raw)
		}
		if strings.Contains(string(raw), `"name":"svc"`) {
			t.Errorf("absent service echoed name: %s", raw)
		}
	}
	// Wholesale failure: execution_failed, no partial JSON.
	backend := &fakeBackend{listErr: errors.New("boom"), statusErr: errors.New("boom")}
	inv := fixedInventory("linux", backend)
	if err := execListErr(t, inv, `{}`); rejection.CodeOf(err) != rejection.CodeExecutionFailed {
		t.Errorf("list wholesale code = %q", rejection.CodeOf(err))
	}
	_, err := inv.StatusCommand().Execute(context.Background(), json.RawMessage(`{"service_name":"svc"}`))
	if rejection.CodeOf(err) != rejection.CodeExecutionFailed {
		t.Errorf("status wholesale code = %q", rejection.CodeOf(err))
	}
	// Deadline already expired: context error, no data.
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	backend2 := &fakeBackend{}
	inv2 := fixedInventory("linux", backend2)
	if data, err := inv2.ListCommand().Execute(expired, json.RawMessage(`{}`)); data != nil || !strings.Contains(fmt.Sprint(err), "deadline") {
		t.Errorf("expired list = (%v, %v), want deadline error and no data", data, err)
	}
	if data, err := inv2.StatusCommand().Execute(expired, json.RawMessage(`{"service_name":"svc"}`)); data != nil || !strings.Contains(fmt.Sprint(err), "deadline") {
		t.Errorf("expired status = (%v, %v)", data, err)
	}
}

func TestStatusStartModeDegradedEntries(t *testing.T) {
	// Linux: unit-file property unreadable.
	rec := linuxRecord("svc", "active", "running", "")
	rec.unitFileKnown = false
	rec.startModeReason = datacontract.ReasonSourceUnavailable
	rec.mainPID = 3
	backend := &fakeBackend{statusOut: statusFound, statusRecord: rec}
	data := execStatus(t, fixedInventory("linux", backend), `{"service_name":"svc"}`)
	if data.Service.StartMode != "unknown" || !hasUnavailable(data, "service.start_mode", datacontract.ReasonSourceUnavailable) {
		t.Errorf("linux degraded start = %+v %+v", data.Service, data.Unavailable)
	}
	// Windows: config denied.
	recW := record{name: "svc", winCurrentState: winServiceRunning, winProcessID: 3, startModeReason: datacontract.ReasonPermissionDenied}
	backendW := &fakeBackend{statusOut: statusFound, statusRecord: recW}
	dataW := execStatus(t, fixedInventory("windows", backendW), `{"service_name":"svc"}`)
	if dataW.Service.StartMode != "unknown" || !hasUnavailable(dataW, "service.start_mode", datacontract.ReasonPermissionDenied) {
		t.Errorf("windows degraded start = %+v %+v", dataW.Service, dataW.Unavailable)
	}
	// List form aggregates under items.start_mode.
	backendL := &fakeBackend{listRecords: []record{recW}}
	dataL := execList(t, fixedInventory("windows", backendL), `{}`)
	found := false
	for _, entry := range dataL.Unavailable {
		if entry.Field == "items.start_mode" && entry.Reason == datacontract.ReasonPermissionDenied {
			found = true
		}
	}
	if !found {
		t.Errorf("list aggregated = %+v", dataL.Unavailable)
	}
}

func TestInventoryMutexSerialises(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	backend := &fakeBackend{
		block:       release,
		entered:     entered,
		statusOut:   statusNotFound,
		listRecords: []record{linuxRecord("svc", "active", "running", "enabled")},
	}
	inv := fixedInventory("linux", backend)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = inv.ListCommand().Execute(context.Background(), json.RawMessage(`{}`))
	}()
	go func() {
		defer wg.Done()
		_, _ = inv.StatusCommand().Execute(context.Background(), json.RawMessage(`{"service_name":"svc"}`))
	}()
	// Exactly one backend entry begins before release.
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("no backend entry")
	}
	select {
	case <-entered:
		t.Fatal("second inventory execution entered backend concurrently")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	wg.Wait()
	if backend.maxActive != 1 {
		t.Errorf("maxActive = %d, want 1", backend.maxActive)
	}
}

func TestHostWiringIDs(t *testing.T) {
	inv := New()
	if inv.ListCommand().ID() != "service.list" || inv.StatusCommand().ID() != "service.status" {
		t.Fatalf("ids = %q %q", inv.ListCommand().ID(), inv.StatusCommand().ID())
	}
}

func ptrUint64(v uint64) *uint64 { return &v }
func ptrString(v string) *string { return &v }

func equalUint64Ptr(a, b *uint64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalStringPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func deref(p *uint64) any {
	if p == nil {
		return nil
	}
	return *p
}

func derefStr(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}
