package processlist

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
	mu         sync.Mutex
	records    []record
	aggregated []datacontract.Unavailable
	err        error
	calls      int
	lastOpts   requestOptions
	block      chan struct{}
}

func (f *fakeBackend) List(_ context.Context, opts requestOptions) ([]record, []datacontract.Unavailable, error) {
	f.mu.Lock()
	f.calls++
	f.lastOpts = opts
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.records, f.aggregated, f.err
}

func (f *fakeBackend) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeBackend) options() requestOptions {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastOpts
}

func fixedCommand(backend Backend) *Command {
	return newCommand(backend, func() time.Time { return fixedTime })
}

func processRecord(pid int64) record {
	return record{
		pid:           pid,
		parentPID:     1,
		name:          fmt.Sprintf("proc-%d", pid),
		state:         stateRunning,
		startedAt:     time.Date(2026, 12, 30, 8, 15, 0, 0, time.UTC),
		startedKnown:  true,
		residentBytes: pid * 1000,
		residentKnown: true,
		virtualBytes:  pid * 100000,
		virtualKnown:  true,
		cpuTimeMs:     pid * 10,
		cpuKnown:      true,
	}
}

func execData(t *testing.T, cmd *Command, params string) Data {
	t.Helper()
	data, err := cmd.Execute(context.Background(), json.RawMessage(params))
	if err != nil {
		t.Fatalf("Execute(%s): %v", params, err)
	}
	rendered, ok := data.(Data)
	if !ok {
		t.Fatalf("Execute(%s) type %T", params, data)
	}
	return rendered
}

func execErr(t *testing.T, cmd *Command, params string) error {
	t.Helper()
	data, err := cmd.Execute(context.Background(), json.RawMessage(params))
	if err == nil {
		t.Fatalf("Execute(%s) unexpectedly succeeded: %+v", params, data)
	}
	if data != nil {
		t.Errorf("Execute(%s) returned data alongside error", params)
	}
	return err
}

func hasEntry(data Data, field string, reason datacontract.Reason) bool {
	for _, entry := range data.Unavailable {
		if entry.Field == field && entry.Reason == reason {
			return true
		}
	}
	return false
}

func TestProcessListHappyPathExactFields(t *testing.T) {
	backend := &fakeBackend{records: []record{processRecord(4242), processRecord(7)}}
	cmd := fixedCommand(backend)
	data := execData(t, cmd, `{}`)
	if data.SchemaVersion != 1 || data.CollectedAt != "2026-12-30T18:00:00Z" || data.Partial || len(data.Unavailable) != 0 {
		t.Fatalf("envelope = %+v", data.Envelope)
	}
	if len(data.Items) != 2 || data.Items[0].PID != 7 || data.Items[1].PID != 4242 {
		t.Fatalf("items not pid-sorted: %+v", data.Items)
	}
	item := data.Items[1]
	if item.ParentPID == nil || *item.ParentPID != 1 || item.Name != "proc-4242" ||
		item.State != stateRunning || item.StartedAt == nil || *item.StartedAt != "2026-12-30T08:15:00Z" ||
		item.ResidentBytes == nil || *item.ResidentBytes != 4242000 ||
		item.VirtualBytes == nil || *item.VirtualBytes != 424200000 ||
		item.CPUTimeMs == nil || *item.CPUTimeMs != 42420 {
		t.Errorf("item = %+v", item)
	}
	// Not-requested fields are null with no unavailable entry.
	if item.Owner != nil || item.CommandLine != nil || item.CommandLineTruncated {
		t.Errorf("withheld fields populated: %+v", item)
	}
	if got := backend.options(); got.includeOwner || got.includeCommandLine {
		t.Errorf("backend options = %+v, want both false", got)
	}
	if data.Page.Limit != 100 || data.Page.Returned != 2 || data.Page.NextCursor != nil || data.Page.Truncated {
		t.Errorf("page = %+v", data.Page)
	}
	raw, _ := json.Marshal(item)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 11 {
		t.Fatalf("item fields = %v, want exactly 11", fields)
	}
	for _, key := range []string{"pid", "parent_pid", "name", "state", "started_at",
		"resident_bytes", "virtual_bytes", "cpu_time_ms", "owner", "command_line", "command_line_truncated"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("item missing %q", key)
		}
	}
	if fields["owner"] != nil || fields["command_line"] != nil {
		t.Errorf("withheld fields encode non-null: %v", fields)
	}
}

func TestProcessListPIDZeroExcludedAndParentNull(t *testing.T) {
	zero := processRecord(0)
	child := processRecord(5)
	child.parentPID = 0
	backend := &fakeBackend{records: []record{zero, child}}
	data := execData(t, fixedCommand(backend), `{}`)
	if len(data.Items) != 1 || data.Items[0].PID != 5 {
		t.Fatalf("items = %+v, want pid 0 excluded", data.Items)
	}
	if data.Items[0].ParentPID != nil {
		t.Errorf("parent_pid = %v, want null for recorded parent 0", *data.Items[0].ParentPID)
	}
	if data.Partial {
		t.Errorf("partial = true, want false (exclusion is not degradation): %+v", data.Envelope)
	}
}

func TestProcessListParamsValidation(t *testing.T) {
	backend := &fakeBackend{records: []record{processRecord(1)}}
	cmd := fixedCommand(backend)
	invalid := []string{
		`{"limit":0}`, `{"limit":501}`, `{"limit":-1}`, `{"limit":1.5}`,
		`{"limit":"100"}`, `{"limit":null}`, `{"limit":100.0}`,
		`{"cursor":null}`, `{"cursor":123}`, `{"cursor":"` + strings.Repeat("x", 513) + `"}`,
		`{"sort":"name"}`, `{"sort":""}`, `{"sort":null}`, `{"sort":3}`,
		`{"include_owner":"yes"}`, `{"include_owner":1}`, `{"include_owner":null}`,
		`{"include_command_line":"true"}`,
		`{"pid":1}`, `{"name":"sshd"}`, `{"filter":"x"}`,
		`{"limit":1,"limit":2}`, `[1,2]`, `"x"`, `{`, ``,
	}
	for _, params := range invalid {
		before := backend.callCount()
		err := execErr(t, cmd, params)
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", params, got)
		}
		if backend.callCount() != before {
			t.Errorf("Execute(%s) reached the backend with invalid parameters", params)
		}
	}
	valid := []string{
		`{}`, `{"limit":1}`, `{"limit":500}`, `{"cursor":""}`,
		`{"sort":"memory_desc"}`, `{"sort":"cpu_desc"}`, `{"sort":"pid"}`,
		`{"include_owner":true}`, `{"include_command_line":false}`,
	}
	for _, params := range valid {
		execData(t, cmd, params)
	}
}

func TestProcessListCursorNullRejected(t *testing.T) {
	// Merged service.list precedent (approved deviation):
	// the schema subset rejects nulls, so a null cursor is
	// parameters_invalid; omit the parameter or send "".
	backend := &fakeBackend{records: []record{processRecord(1)}}
	err := execErr(t, fixedCommand(backend), `{"cursor":null}`)
	if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
		t.Fatalf("code = %q, want parameters_invalid", got)
	}
}

func TestProcessListSortOrders(t *testing.T) {
	mk := func(pid, resident, cpu int64, resKnown, cpuKnown bool) record {
		rec := processRecord(pid)
		rec.residentBytes, rec.residentKnown = resident, resKnown
		rec.cpuTimeMs, rec.cpuKnown = cpu, cpuKnown
		return rec
	}
	backend := &fakeBackend{records: []record{
		mk(30, 100, 5, true, true),
		mk(10, 300, 9, true, true),
		mk(20, 300, 9, true, true),
		mk(40, 0, 0, false, false),
		mk(50, 200, 1, true, true),
	}}
	cmd := fixedCommand(backend)

	pidOrder := execData(t, cmd, `{"sort":"pid"}`)
	wantPIDs := []int64{10, 20, 30, 40, 50}
	for i, want := range wantPIDs {
		if pidOrder.Items[i].PID != want {
			t.Fatalf("pid sort items[%d] = %d, want %d", i, pidOrder.Items[i].PID, want)
		}
	}
	memOrder := execData(t, cmd, `{"sort":"memory_desc"}`)
	wantMem := []int64{10, 20, 50, 30, 40} // 300 tie by pid, null last
	for i, want := range wantMem {
		if memOrder.Items[i].PID != want {
			t.Fatalf("memory_desc items[%d] = %d, want %d", i, memOrder.Items[i].PID, want)
		}
	}
	cpuOrder := execData(t, cmd, `{"sort":"cpu_desc"}`)
	wantCPU := []int64{10, 20, 30, 50, 40}
	for i, want := range wantCPU {
		if cpuOrder.Items[i].PID != want {
			t.Fatalf("cpu_desc items[%d] = %d, want %d", i, cpuOrder.Items[i].PID, want)
		}
	}
}

func TestProcessListPaginationWalkExactOnce(t *testing.T) {
	var records []record
	for pid := int64(1); pid <= 7; pid++ {
		records = append(records, processRecord(pid))
	}
	cmd := fixedCommand(&fakeBackend{records: records})
	seen := map[int64]int{}
	cursor := ""
	for pageIndex := 0; pageIndex < 4; pageIndex++ {
		params := fmt.Sprintf(`{"limit":2,"cursor":%q}`, cursor)
		data := execData(t, cmd, params)
		if data.Page.Limit != 2 {
			t.Fatalf("page %d limit = %d", pageIndex, data.Page.Limit)
		}
		for _, item := range data.Items {
			seen[item.PID]++
		}
		last := pageIndex == 3
		if last {
			if data.Page.NextCursor != nil || data.Page.Truncated || data.Page.Returned != 1 {
				t.Fatalf("last page = %+v", data.Page)
			}
		} else {
			if data.Page.NextCursor == nil || !data.Page.Truncated || data.Page.Returned != 2 {
				t.Fatalf("page %d = %+v", pageIndex, data.Page)
			}
			cursor = *data.Page.NextCursor
		}
	}
	if len(seen) != 7 {
		t.Fatalf("walk saw %v, want each pid exactly once", seen)
	}
	for pid, count := range seen {
		if count != 1 {
			t.Errorf("pid %d seen %d times", pid, count)
		}
	}
}

func TestProcessListCursorBindingAndTamper(t *testing.T) {
	var records []record
	for pid := int64(1); pid <= 5; pid++ {
		records = append(records, processRecord(pid))
	}
	cmd := fixedCommand(&fakeBackend{records: records})
	first := execData(t, cmd, `{"limit":2,"sort":"memory_desc"}`)
	if first.Page.NextCursor == nil {
		t.Fatal("missing next_cursor")
	}
	cursor := *first.Page.NextCursor

	// Same sort and flags: accepted, page size may change.
	execData(t, cmd, fmt.Sprintf(`{"limit":1,"sort":"memory_desc","cursor":%q}`, cursor))

	reused := []string{
		// Other sort.
		fmt.Sprintf(`{"limit":2,"sort":"pid","cursor":%q}`, cursor),
		fmt.Sprintf(`{"limit":2,"sort":"cpu_desc","cursor":%q}`, cursor),
		// Other include flags.
		fmt.Sprintf(`{"limit":2,"sort":"memory_desc","include_owner":true,"cursor":%q}`, cursor),
		fmt.Sprintf(`{"limit":2,"sort":"memory_desc","include_command_line":true,"cursor":%q}`, cursor),
		// Tampered payload.
		`{"limit":2,"sort":"memory_desc","cursor":"` + cursor[:len(cursor)-3] + `AAA"}`,
		// Not a cursor at all.
		`{"limit":2,"sort":"memory_desc","cursor":"hello"}`,
		// Oversized.
		`{"limit":2,"sort":"memory_desc","cursor":"` + strings.Repeat("A", 513) + `"}`,
	}
	for _, params := range reused {
		err := execErr(t, cmd, params)
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", params, got)
		}
	}

	// A cursor minted under the default sort does not
	// replay under another sort (binding includes sort).
	pidFirst := execData(t, cmd, `{"limit":2}`)
	err := execErr(t, cmd, fmt.Sprintf(`{"limit":2,"sort":"memory_desc","cursor":%q}`, *pidFirst.Page.NextCursor))
	if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
		t.Errorf("cross-sort replay code = %q", got)
	}
}

// A tampered or wrong-binding cursor is refused before
// the backend is touched at all — including when owner or
// command-line reads were requested — while a valid cursor
// still reaches the backend exactly once.
func TestProcessListCursorPrevalidatedBeforeBackend(t *testing.T) {
	var records []record
	for pid := int64(1); pid <= 5; pid++ {
		records = append(records, processRecord(pid))
	}
	backend := &fakeBackend{records: records}
	cmd := fixedCommand(backend)

	first := execData(t, cmd, `{"limit":2,"include_owner":true,"include_command_line":true}`)
	if first.Page.NextCursor == nil {
		t.Fatal("missing next_cursor")
	}
	cursor := *first.Page.NextCursor
	callsAfterFirst := backend.callCount()
	if callsAfterFirst != 1 {
		t.Fatalf("backend calls after first page = %d, want 1", callsAfterFirst)
	}

	rejected := []string{
		// Wrong binding: other sort.
		fmt.Sprintf(`{"limit":2,"sort":"memory_desc","include_owner":true,"include_command_line":true,"cursor":%q}`, cursor),
		// Wrong binding: other include flags.
		fmt.Sprintf(`{"limit":2,"cursor":%q}`, cursor),
		// Tampered payload.
		`{"limit":2,"include_owner":true,"include_command_line":true,"cursor":"` + cursor[:len(cursor)-3] + `AAA"}`,
		// Not a cursor at all.
		`{"limit":2,"include_owner":true,"include_command_line":true,"cursor":"hello"}`,
	}
	for _, params := range rejected {
		err := execErr(t, cmd, params)
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", params, got)
		}
		if got := backend.callCount(); got != callsAfterFirst {
			t.Errorf("backend calls after rejected cursor = %d, want %d (refused before any backend read)", got, callsAfterFirst)
		}
	}

	// The valid cursor still paginates, with exactly one
	// further backend call.
	execData(t, cmd, fmt.Sprintf(`{"limit":2,"include_owner":true,"include_command_line":true,"cursor":%q}`, cursor))
	if got := backend.callCount(); got != callsAfterFirst+1 {
		t.Errorf("backend calls after valid cursor = %d, want %d", got, callsAfterFirst+1)
	}
	// Limit may change between pages under the same binding.
	execData(t, cmd, fmt.Sprintf(`{"limit":1,"include_owner":true,"include_command_line":true,"cursor":%q}`, cursor))
	if got := backend.callCount(); got != callsAfterFirst+2 {
		t.Errorf("backend calls after limit-changed page = %d, want %d", got, callsAfterFirst+2)
	}
}

func TestProcessListOwnerAndCommandLineOptInRendering(t *testing.T) {
	rec := processRecord(9)
	rec.owner, rec.ownerKnown = "alice", true
	rec.commandLine, rec.commandLineKnown = "/usr/bin/sshd -p 22", true
	backend := &fakeBackend{records: []record{rec}}
	cmd := fixedCommand(backend)

	// Requested: backend populated, values rendered.
	data := execData(t, cmd, `{"include_owner":true,"include_command_line":true}`)
	item := data.Items[0]
	if item.Owner == nil || *item.Owner != "alice" || item.CommandLine == nil || *item.CommandLine != "/usr/bin/sshd -p 22" {
		t.Errorf("item = %+v", item)
	}
	if got := backend.options(); !got.includeOwner || !got.includeCommandLine {
		t.Errorf("backend options = %+v, want both true", got)
	}

	// Not requested: nulls with no entries even though the
	// backend record carries values.
	data = execData(t, cmd, `{}`)
	item = data.Items[0]
	if item.Owner != nil || item.CommandLine != nil || data.Partial {
		t.Errorf("withheld item = %+v envelope %+v", item, data.Envelope)
	}
}

func TestProcessListNameSanitisationAndTruncation(t *testing.T) {
	ctrl := processRecord(1)
	ctrl.name = "ss\thd\x00\x7f\x01"
	empty := processRecord(2)
	empty.name = "\x01\x02"
	long := processRecord(3)
	long.name = strings.Repeat("é", 300)
	backend := &fakeBackend{records: []record{ctrl, empty, long}}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.Items[0].Name != "ss?hd???" {
		t.Errorf("control name = %q, want controls replaced with ?", data.Items[0].Name)
	}
	if data.Items[1].Name != "??" {
		t.Errorf("name of only controls = %q, want ?? (not empty)", data.Items[1].Name)
	}
	if got := len([]rune(data.Items[2].Name)); got != 256 {
		t.Errorf("long name runes = %d, want 256 truncated on a boundary", got)
	}
	if !hasEntry(data, "items.name", datacontract.ReasonTruncated) {
		t.Errorf("missing name truncated entry: %+v", data.Unavailable)
	}
	if !data.Partial {
		t.Errorf("partial = false, want true")
	}

	// A name that is empty after sanitisation becomes
	// "unknown" with invalid_source_data.
	blank := processRecord(4)
	blank.name = ""
	data = execData(t, fixedCommand(&fakeBackend{records: []record{blank}}), `{}`)
	if data.Items[0].Name != "unknown" || !hasEntry(data, "items.name", datacontract.ReasonInvalidSourceData) {
		t.Errorf("blank name item = %+v unavailable %+v", data.Items[0], data.Unavailable)
	}
}

func TestProcessListCommandLineTruncationAndSanitisation(t *testing.T) {
	rec := processRecord(1)
	rec.commandLine = strings.Repeat("a", 1500) + "\t\x00secret"
	rec.commandLineKnown = true
	backend := &fakeBackend{records: []record{rec}}
	data := execData(t, fixedCommand(backend), `{"include_command_line":true}`)
	item := data.Items[0]
	if item.CommandLine == nil || len([]rune(*item.CommandLine)) != 1024 {
		t.Fatalf("command_line runes = %d, want 1024", len([]rune(*item.CommandLine)))
	}
	if !item.CommandLineTruncated {
		t.Errorf("command_line_truncated = false, want true")
	}
	if !hasEntry(data, "items.command_line", datacontract.ReasonTruncated) {
		t.Errorf("missing command_line truncated entry")
	}
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "secret") {
		t.Errorf("truncated command line leaked the cut-off secret tail")
	}

	// Source-cut flag alone (short returned line) also
	// marks truncation.
	rec.commandLine = "short\tline"
	rec.commandLineSourceCut = true
	data = execData(t, fixedCommand(&fakeBackend{records: []record{rec}}), `{"include_command_line":true}`)
	item = data.Items[0]
	if item.CommandLine == nil || *item.CommandLine != "short?line" || !item.CommandLineTruncated {
		t.Errorf("source-cut item = %+v", item)
	}
}

func TestProcessListNullFieldRules(t *testing.T) {
	rec := processRecord(1)
	rec.startedKnown = false
	rec.startedReason = datacontract.ReasonSourceUnavailable
	rec.residentKnown = false // known-none: no entry
	rec.virtualKnown = false
	rec.virtualReason = datacontract.ReasonPermissionDenied
	rec.cpuKnown = false
	rec.cpuReason = datacontract.ReasonNotSupported
	rec.ownerKnown = false
	rec.ownerReason = datacontract.ReasonSourceUnavailable
	rec.commandLineKnown = false
	rec.commandLineReason = datacontract.ReasonNotSupported
	backend := &fakeBackend{records: []record{rec}}
	data := execData(t, fixedCommand(backend), `{"include_owner":true,"include_command_line":true}`)
	item := data.Items[0]
	if item.StartedAt != nil || item.ResidentBytes != nil || item.VirtualBytes != nil ||
		item.CPUTimeMs != nil || item.Owner != nil || item.CommandLine != nil {
		t.Errorf("item = %+v, want all degraded fields null", item)
	}
	if item.CommandLineTruncated {
		t.Errorf("command_line_truncated true for a null command line")
	}
	for field, reason := range map[string]datacontract.Reason{
		"items.started_at":    datacontract.ReasonSourceUnavailable,
		"items.virtual_bytes": datacontract.ReasonPermissionDenied,
		"items.cpu_time_ms":   datacontract.ReasonNotSupported,
		"items.owner":         datacontract.ReasonSourceUnavailable,
		"items.command_line":  datacontract.ReasonNotSupported,
	} {
		if !hasEntry(data, field, reason) {
			t.Errorf("missing %s/%s in %+v", field, reason, data.Unavailable)
		}
	}
	if hasEntry(data, "items.resident_bytes", datacontract.ReasonSourceUnavailable) {
		t.Errorf("known-none resident null gained an unavailable entry")
	}
}

func TestProcessListWholesaleFailureAndContext(t *testing.T) {
	backend := &fakeBackend{err: errors.New("source unreachable")}
	err := execErr(t, fixedCommand(backend), `{}`)
	if got := rejection.CodeOf(err); got != rejection.CodeExecutionFailed {
		t.Fatalf("code = %q, want execution_failed", got)
	}
	if strings.Contains(err.Error(), "unreachable") {
		t.Errorf("backend error text leaked into rejection: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cmd := fixedCommand(&fakeBackend{records: []record{processRecord(1)}})
	_, err = cmd.Execute(ctx, json.RawMessage(`{}`))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled ctx err = %v", err)
	}
}

func TestProcessListOutputTooLarge(t *testing.T) {
	rec := processRecord(1)
	rec.commandLine = strings.Repeat("x", 1024)
	rec.commandLineKnown = true
	rec.owner = strings.Repeat("o", 256)
	rec.ownerKnown = true
	var records []record
	for pid := int64(1); pid <= 500; pid++ {
		r := rec
		r.pid = pid
		r.name = fmt.Sprintf("process-%d", pid)
		records = append(records, r)
	}
	backend := &fakeBackend{records: records}
	err := execErr(t, fixedCommand(backend), `{"limit":500,"include_owner":true,"include_command_line":true}`)
	if got := rejection.CodeOf(err); got != rejection.CodeOutputTooLarge {
		t.Fatalf("code = %q, want output_too_large", got)
	}
}

func TestProcessListEntryCapAggregated(t *testing.T) {
	records := make([]record, 0, maxProcesses+5)
	for pid := int64(1); pid <= maxProcesses+5; pid++ {
		records = append(records, processRecord(pid))
	}
	backend := &fakeBackend{records: records}
	data := execData(t, fixedCommand(backend), `{"limit":500}`)
	if !hasEntry(data, "items", datacontract.ReasonTruncated) {
		t.Fatalf("missing items truncated entry: %+v", data.Unavailable)
	}
	if !data.Partial {
		t.Errorf("partial = false beyond the entry cap")
	}
}

func TestProcessListBackendAggregatedEntriesPassThrough(t *testing.T) {
	backend := &fakeBackend{
		records:    []record{processRecord(3)},
		aggregated: []datacontract.Unavailable{{Field: "items", Reason: datacontract.ReasonSourceUnavailable}},
	}
	data := execData(t, fixedCommand(backend), `{}`)
	if !data.Partial || !hasEntry(data, "items", datacontract.ReasonSourceUnavailable) {
		t.Fatalf("envelope = %+v", data.Envelope)
	}
	if len(data.Items) != 1 {
		t.Errorf("items = %+v", data.Items)
	}
}

func TestProcessListSingleFlight(t *testing.T) {
	release := make(chan struct{})
	backend := &fakeBackend{records: []record{processRecord(1)}, block: release}
	cmd := fixedCommand(backend)
	done := make(chan error, 2)
	go func() {
		_, err := cmd.Execute(context.Background(), json.RawMessage(`{}`))
		done <- err
	}()
	go func() {
		_, err := cmd.Execute(context.Background(), json.RawMessage(`{}`))
		done <- err
	}()
	// One execution enters the backend; the other waits on
	// the mutex. Both complete after release.
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatalf("Execute: %v", err)
		}
	}
	if got := backend.callCount(); got != 2 {
		t.Errorf("backend calls = %d, want 2 (serialised)", got)
	}
}

func TestProcessListCommandID(t *testing.T) {
	if got := fixedCommand(&fakeBackend{}).ID(); got != "process.list" {
		t.Errorf("ID = %q", got)
	}
}

func TestProcessListWithheldFieldsNeverLeakCanary(t *testing.T) {
	rec := processRecord(9)
	rec.owner, rec.ownerKnown = "CANARY-OWNER-9f27", true
	rec.commandLine, rec.commandLineKnown = "/opt/CANARY-CMDLINE-9f27 --token secret", true
	backend := &fakeBackend{records: []record{rec}}
	data := execData(t, fixedCommand(backend), `{}`)
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "CANARY") {
		t.Error("withheld owner/command_line canary leaked into the serialised result")
	}
	if data.Items[0].Owner != nil || data.Items[0].CommandLine != nil {
		t.Errorf("withheld fields populated: %+v", data.Items[0])
	}
	if got := backend.options(); got.includeOwner || got.includeCommandLine {
		t.Errorf("backend options = %+v, want both false (withheld means never queried)", got)
	}
}
