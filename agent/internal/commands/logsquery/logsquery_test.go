package logsquery

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

var testNow = time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)

type fakeBackend struct {
	mu          sync.Mutex
	result      backendResult
	calls       int
	gotSource   string
	gotStart    time.Time
	gotEnd      time.Time
	gotMinLevel int
	gotMessage  bool
}

func (f *fakeBackend) Query(_ context.Context, source string, start, end time.Time, minLevel int, includeMessage bool) (backendResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.gotSource = source
	f.gotStart = start
	f.gotEnd = end
	f.gotMinLevel = minLevel
	f.gotMessage = includeMessage
	return f.result, nil
}

func (f *fakeBackend) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newTestCommand(fake *fakeBackend) *Command {
	return newCommand(fake, func() time.Time { return testNow })
}

func mkEntry(ts time.Time, level int, eventID, provider, message string) rawEntry {
	entry := rawEntry{ts: ts, level: level, fp: fingerprintOf([]byte(fmt.Sprintf("%s|%s|%s|%s|%v", ts.Format(time.RFC3339), eventID, provider, message, level)))}
	if eventID != "" {
		entry.eventID = strPtr(eventID)
	}
	if provider != "" {
		entry.provider = strPtr(provider)
	}
	if message != "" {
		entry.message = strPtr(message)
	}
	return entry
}

func executeData(t *testing.T, cmd *Command, ctx context.Context, raw string) Data {
	t.Helper()
	out, err := cmd.Execute(ctx, json.RawMessage(raw))
	if err != nil {
		t.Fatalf("Execute(%s) error: %v", raw, err)
	}
	data, ok := out.(Data)
	if !ok {
		t.Fatalf("Execute(%s) = %T, want Data", raw, out)
	}
	return data
}

func executeCode(t *testing.T, cmd *Command, raw string) string {
	t.Helper()
	_, err := cmd.Execute(context.Background(), json.RawMessage(raw))
	if err == nil {
		t.Fatalf("Execute(%s) succeeded, want refusal", raw)
	}
	return rejection.CodeOf(err)
}

func TestParamsDefaultsAndWindow(t *testing.T) {
	fake := &fakeBackend{}
	data := executeData(t, newTestCommand(fake), context.Background(), `{}`)
	if fake.gotSource != "system" || fake.gotMinLevel != levelWarning || fake.gotMessage {
		t.Fatalf("backend got source=%q minLevel=%d message=%v", fake.gotSource, fake.gotMinLevel, fake.gotMessage)
	}
	wantStart := testNow.Add(-time.Hour)
	if !fake.gotStart.Equal(wantStart) || !fake.gotEnd.Equal(testNow) {
		t.Fatalf("window = [%v,%v), want [%v,%v)", fake.gotStart, fake.gotEnd, wantStart, testNow)
	}
	if data.SchemaVersion != 1 || data.CollectedAt != "2026-12-30T18:00:00Z" || data.Partial {
		t.Fatalf("envelope = %+v", data.Envelope)
	}
	if data.Source != "system" || data.WindowStart != "2026-12-30T17:00:00Z" || data.WindowEnd != "2026-12-30T18:00:00Z" {
		t.Fatalf("window fields = %q %q %q", data.Source, data.WindowStart, data.WindowEnd)
	}
	if data.Page.Limit != 100 || data.Page.Returned != 0 || data.Page.NextCursor != nil || data.Page.Truncated {
		t.Fatalf("page = %+v", data.Page)
	}
	if len(data.Items) != 0 {
		t.Fatalf("items = %+v, want empty", data.Items)
	}
}

func TestParamsMatrix(t *testing.T) {
	invalid := []string{
		`{"window_seconds":59}`,
		`{"window_seconds":86401}`,
		`{"window_seconds":3600.5}`,
		`{"window_seconds":3.6e3}`,
		`{"window_seconds":"3600"}`,
		`{"limit":0}`,
		`{"limit":201}`,
		`{"limit":1.5}`,
		`{"unknown":1}`,
		`{"source":"System"}`,
		`{"source":" system"}`,
		`{"source":"system "}`,
		`{"source":"../auth.log"}`,
		`{"source":""}`,
		`{"min_level":"warn"}`,
		`{"min_level":"WARNING"}`,
		`{"include_message":"yes"}`,
		`{"include_message":1}`,
		`{"cursor":null}`,
		`{"cursor":` + fmt.Sprintf("%q", strings.Repeat("a", 513)) + `}`,
		`{"cursor":42}`,
		`{"source":"system","source":"auth"}`,
		`{"source":"system"} trailing`,
		`[]`,
		`{"source":null}`,
		`{"limit":null}`,
	}
	for _, raw := range invalid {
		fake := &fakeBackend{}
		if code := executeCode(t, newTestCommand(fake), raw); code != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", raw, code)
		}
		if fake.callCount() != 0 {
			t.Errorf("Execute(%s) called backend %d times, want 0", raw, fake.callCount())
		}
	}
	valid := []string{
		`{"window_seconds":60}`,
		`{"window_seconds":86400}`,
		`{"limit":1}`,
		`{"limit":200}`,
		`{"cursor":""}`,
		`{"cursor":"` + strings.Repeat("a", 512) + `"}`,
		`{"source":"journal","min_level":"debug","include_message":true}`,
	}
	for _, raw := range valid {
		fake := &fakeBackend{}
		cmd := newTestCommand(fake)
		if raw == `{"cursor":"`+strings.Repeat("a", 512)+`"}` {
			// A well-formed-length but malformed cursor is
			// refused at decode, still parameters_invalid,
			// before any backend call.
			if code := executeCode(t, cmd, raw); code != rejection.CodeParametersInvalid {
				t.Errorf("Execute(oversized-malformed cursor) code = %q", code)
			}
			continue
		}
		executeData(t, cmd, context.Background(), raw)
	}
}

func sampleEntries() []rawEntry {
	base := testNow.Add(-30 * time.Minute)
	return []rawEntry{
		mkEntry(base, levelInfo, "100", "svc-b", "later same ts"),
		mkEntry(base, levelError, "99", "svc-a", "error one"),
		mkEntry(base, levelError, "", "", "no ids"),
		mkEntry(base.Add(-time.Minute), levelCritical, "1", "svc-a", "crit"),
		mkEntry(base.Add(-2*time.Minute), levelWarning, "", "svc-a", "warn one"),
		mkEntry(base.Add(-2*time.Minute), levelWarning, "", "svc-a", "warn dup tuple"),
		mkEntry(base.Add(-3*time.Minute), levelDebug, "7", "svc-z", "dbg"),
	}
}

func collectAll(t *testing.T, cmd *Command, rawBase string, limit int) []Item {
	t.Helper()
	var all []Item
	cursor := ""
	for page := 0; page < 50; page++ {
		params := map[string]any{}
		if rawBase != "" {
			if err := json.Unmarshal([]byte(rawBase), &params); err != nil {
				t.Fatal(err)
			}
		}
		params["limit"] = limit
		if cursor != "" {
			params["cursor"] = cursor
		}
		raw, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		data := executeData(t, cmd, context.Background(), string(raw))
		if data.Page.Returned != len(data.Items) {
			t.Fatalf("page.returned=%d items=%d", data.Page.Returned, len(data.Items))
		}
		all = append(all, data.Items...)
		if data.Page.NextCursor == nil {
			return all
		}
		cursor = *data.Page.NextCursor
		if len(cursor) > 512 {
			t.Fatalf("cursor length %d > 512", len(cursor))
		}
	}
	t.Fatal("pagination did not terminate")
	return nil
}

func TestOrderingAndStaticPagination(t *testing.T) {
	entries := sampleEntries()
	// One entry sits outside the default warning floor and
	// every entry sits inside the default 1h window.
	fake := &fakeBackend{result: backendResult{entries: entries}}
	cmd := newTestCommand(fake)
	all := collectAll(t, cmd, `{"min_level":"debug"}`, 100)
	if len(all) != 7 {
		t.Fatalf("items = %d, want 7", len(all))
	}
	// Deterministic order: ts desc, event_id asc nulls
	// last within the same ts/provider, provider asc
	// nulls last, severity desc.
	wantFirst := all[0]
	if wantFirst.Timestamp != "2026-12-30T17:30:00Z" || wantFirst.EventID == nil || *wantFirst.EventID != "100" {
		t.Errorf("first item = %+v, want newest ts event 100", wantFirst)
	}
	// Same-ts group order: 100 (svc-b), 99 (svc-a) — wait:
	// event_id ascending puts 100 before 99 bytewise.
	if all[1].EventID == nil || *all[1].EventID != "99" {
		t.Errorf("second item = %+v, want event 99", all[1])
	}
	if all[2].EventID != nil || all[2].Provider != nil {
		t.Errorf("third item = %+v, want null event/provider last in group", all[2])
	}
	for _, limit := range []int{1, 7, 200} {
		got := collectAll(t, cmd, `{"min_level":"debug"}`, limit)
		if len(got) != 7 {
			t.Fatalf("limit %d: items = %d, want 7", limit, len(got))
		}
		serialised := map[string]int{}
		for _, item := range got {
			key := fmt.Sprintf("%s|%s|%v|%v|%v", item.Timestamp, item.Level, item.EventID, item.Provider, item.Message)
			serialised[key]++
		}
		// Duplicate-tuple messages differ, so every item
		// key must appear exactly once across pages.
		for key, count := range serialised {
			if count != 1 {
				t.Errorf("limit %d: item %q seen %d times", limit, key, count)
			}
		}
	}
}

func TestCursorTransplantAndTamper(t *testing.T) {
	fake := &fakeBackend{result: backendResult{entries: sampleEntries()}}
	cmd := newTestCommand(fake)
	first := executeData(t, cmd, context.Background(), `{"min_level":"debug","limit":2}`)
	if first.Page.NextCursor == nil {
		t.Fatal("want next_cursor on first page")
	}
	cursor := *first.Page.NextCursor
	transplants := []string{
		fmt.Sprintf(`{"min_level":"debug","limit":2,"source":"security","cursor":%q}`, cursor),
		fmt.Sprintf(`{"min_level":"error","limit":2,"cursor":%q}`, cursor),
		fmt.Sprintf(`{"min_level":"debug","limit":2,"window_seconds":7200,"cursor":%q}`, cursor),
		fmt.Sprintf(`{"min_level":"debug","limit":2,"include_message":true,"cursor":%q}`, cursor),
	}
	for _, raw := range transplants {
		if code := executeCode(t, cmd, raw); code != rejection.CodeParametersInvalid {
			t.Errorf("transplant %s code = %q, want parameters_invalid", raw, code)
		}
	}
	// Limit may change between pages.
	second := executeData(t, cmd, context.Background(),
		fmt.Sprintf(`{"min_level":"debug","limit":3,"cursor":%q}`, cursor))
	if second.WindowStart != first.WindowStart || second.WindowEnd != first.WindowEnd {
		t.Errorf("cursor page window = %q..%q, want fixed %q..%q",
			second.WindowStart, second.WindowEnd, first.WindowStart, first.WindowEnd)
	}
	if second.Page.Returned != 3 {
		t.Errorf("second page returned = %d, want 3", second.Page.Returned)
	}
	// Malformed and unknown-version cursors.
	for _, bad := range []string{"!!!", strings.Repeat("a", 513)} {
		if code := executeCode(t, cmd, fmt.Sprintf(`{"cursor":%q}`, bad)); code != rejection.CodeParametersInvalid {
			t.Errorf("cursor %q… code = %q", bad[:8], code)
		}
	}
	state := cursorState{version: 2, bind: strings.Repeat("0", 64), windowStart: testNow.Add(-time.Hour), windowEnd: testNow, returned: 1, tupleCount: 1, tupleHash: strings.Repeat("1", 64), prefixHash: strings.Repeat("2", 64)}
	encoded, err := encodeCursor(state)
	if err != nil {
		t.Fatal(err)
	}
	if code := executeCode(t, cmd, fmt.Sprintf(`{"cursor":%q}`, encoded)); code != rejection.CodeParametersInvalid {
		t.Errorf("version-2 cursor code = %q, want parameters_invalid", code)
	}
}

func TestResultShapeCapsAndCleaning(t *testing.T) {
	longMessage := strings.Repeat("é", 600) // 1200 bytes, 600 runes
	entries := []rawEntry{
		mkEntry(testNow.Add(-time.Minute), levelError, strings.Repeat("e", 200), strings.Repeat("p", 300), longMessage),
		mkEntry(testNow.Add(-2*time.Minute), levelWarning, "5", "svc\x00\x07name\ttab", "bad\x01text"),
	}
	entries[1].provider = strPtr("svc\x00\x07name\ttab")
	entries[1].message = strPtr("bad\x01text\xffinvalid")
	fake := &fakeBackend{result: backendResult{entries: entries}}
	cmd := newTestCommand(fake)
	data := executeData(t, cmd, context.Background(), `{"include_message":true}`)
	if len(data.Items) != 2 {
		t.Fatalf("items = %d, want 2", len(data.Items))
	}
	first := data.Items[0]
	if first.EventID == nil || len(*first.EventID) != 128 {
		t.Errorf("event_id len = %v, want 128", first.EventID)
	}
	if first.Provider == nil || len(*first.Provider) != 256 {
		t.Errorf("provider len = %v, want 256", first.Provider)
	}
	if first.Message == nil || len(*first.Message) > 1024 || !first.MessageTruncated {
		t.Errorf("message = %v truncated=%v, want ≤1024 bytes truncated", first.Message, first.MessageTruncated)
	}
	if first.Message != nil && len(*first.Message)%2 != 0 {
		t.Errorf("message cut mid-rune: %d bytes", len(*first.Message))
	}
	second := data.Items[1]
	if second.Provider == nil || *second.Provider != "svcname\ttab" {
		t.Errorf("provider = %v, want controls stripped, tab kept", second.Provider)
	}
	if second.Message == nil || *second.Message != "badtext\uFFFDinvalid" {
		t.Errorf("message = %v, want controls stripped and U+FFFD replacement", second.Message)
	}
	if second.MessageTruncated {
		t.Errorf("short message flagged truncated")
	}
	// Messages off: message stays null even though the
	// backend supplied text, and the flag stays false.
	off := executeData(t, cmd, context.Background(), `{}`)
	for _, item := range off.Items {
		if item.Message != nil || item.MessageTruncated {
			t.Errorf("messages-off item = %+v, want null/false", item)
		}
	}
}

func TestByteCapShorteningWithResume(t *testing.T) {
	var entries []rawEntry
	for i := 0; i < 10; i++ {
		entries = append(entries, mkEntry(
			testNow.Add(-time.Duration(i+1)*time.Minute),
			levelError, fmt.Sprint(i), "svc", strings.Repeat("m", 500)))
	}
	fake := &fakeBackend{result: backendResult{entries: entries}}
	cmd := newTestCommand(fake)
	ctx := datacontract.WithOutputCap(context.Background(), 4096)
	first := executeData(t, cmd, ctx, `{"include_message":true,"limit":10}`)
	serialised, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(serialised) > 4096 {
		t.Fatalf("serialised = %d bytes, want ≤4096", len(serialised))
	}
	if !first.Page.Truncated {
		t.Errorf("page.truncated = false, want true under byte cap")
	}
	if first.Page.NextCursor == nil {
		t.Fatal("want resumable cursor after byte-cap shortening")
	}
	if first.Partial != true {
		t.Errorf("partial = false, want true with truncated unavailable")
	}
	rest := collectAll(t, cmd, `{"include_message":true}`, 10)
	// collectAll uses a fresh cap-less context: sanity
	// that the full set is 10 through normal paging.
	if len(rest) != 10 {
		t.Errorf("full paging items = %d, want 10", len(rest))
	}
	resumed := executeData(t, cmd, ctx, fmt.Sprintf(`{"include_message":true,"limit":10,"cursor":%q}`, *first.Page.NextCursor))
	if resumed.Page.Returned == 0 && first.Page.Returned != 10 {
		t.Errorf("resumed page empty after byte-cap cut (first=%d)", first.Page.Returned)
	}
}

func TestWindowExclusionAfterBackend(t *testing.T) {
	entries := []rawEntry{
		mkEntry(testNow.Add(time.Minute), levelError, "future", "svc", "x"),
		mkEntry(testNow.Add(-time.Minute), levelError, "inside", "svc", "x"),
		mkEntry(testNow.Add(-2*time.Hour), levelError, "old", "svc", "x"),
	}
	fake := &fakeBackend{result: backendResult{entries: entries}}
	data := executeData(t, newTestCommand(fake), context.Background(), `{}`)
	if len(data.Items) != 1 || data.Items[0].EventID == nil || *data.Items[0].EventID != "inside" {
		t.Fatalf("items = %+v, want only the in-window entry", data.Items)
	}
}

type blockingBackend struct{}

func (blockingBackend) Query(context.Context, string, time.Time, time.Time, int, bool) (backendResult, error) {
	// Answer only after the parent deadline (100 ms in
	// the test) has passed, exercising the wholesale
	// timeout branch rather than the partial render.
	time.Sleep(150 * time.Millisecond)
	return backendResult{timedOut: true}, nil
}

type timedOutBackend struct{}

func (timedOutBackend) Query(context.Context, string, time.Time, time.Time, int, bool) (backendResult, error) {
	return backendResult{
		entries:  []rawEntry{mkEntry(testNow.Add(-time.Minute), levelError, "1", "svc", "partial")},
		timedOut: true,
	}, nil
}

func TestExecuteTimeoutSemantics(t *testing.T) {
	// Parent expiry mid-collection: the context error is
	// returned and no page is invented.
	cmd := newCommand(blockingBackend{}, func() time.Time { return testNow })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := cmd.Execute(ctx, json.RawMessage(`{}`))
	if err == nil {
		t.Fatal("Execute succeeded under a blocking backend, want deadline error")
	}
	if code := rejection.CodeOf(err); code != "" && code != rejection.CodeExecutionTimeout {
		// The runner maps context expiry to
		// execution_timeout; at this layer the raw
		// context error propagates.
		t.Logf("deadline error code = %q (raw: %v)", code, err)
	}
	// Backend-reported timeout with a live parent renders
	// the collected evidence as a partial page.
	cmd = newCommand(timedOutBackend{}, func() time.Time { return testNow })
	data := executeData(t, cmd, context.Background(), `{}`)
	if !data.Partial {
		t.Fatal("timed-out partial not marked partial")
	}
	found := false
	for _, entry := range data.Unavailable {
		if entry.Field == "items" && entry.Reason == datacontract.ReasonTimeout {
			found = true
		}
	}
	if !found {
		t.Fatalf("unavailable = %+v, want items/timeout", data.Unavailable)
	}
	if len(data.Items) != 1 {
		t.Fatalf("partial items = %d, want the collected entry", len(data.Items))
	}
}

func TestConcurrentExecute(t *testing.T) {
	fake := &fakeBackend{result: backendResult{entries: sampleEntries()}}
	cmd := newTestCommand(fake)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_, err := cmd.Execute(context.Background(), json.RawMessage(`{"min_level":"debug","limit":3}`))
				if err != nil {
					t.Errorf("concurrent Execute: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
