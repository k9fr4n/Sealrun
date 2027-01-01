package updatespending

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
	result     backendResult
	err        error
	calls      int
	lastOpts   requestOptions
	blockOnCtx bool
}

func (f *fakeBackend) List(ctx context.Context, _ context.Context, opts requestOptions) (backendResult, error) {
	f.mu.Lock()
	f.calls++
	f.lastOpts = opts
	res, err, block := f.result, f.err, f.blockOnCtx
	f.mu.Unlock()
	if block {
		<-ctx.Done()
	}
	return res, err
}

func (f *fakeBackend) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func fixedCommand(backend Backend) *Command {
	return newCommand(backend, func() time.Time { return fixedTime })
}

func winPending(id string) record {
	return record{
		updateID:       id,
		title:          "Security Update KB1",
		titleKnown:     true,
		category:       "security",
		severity:       "critical",
		source:         sourceWindowsUpdate,
		publishedAt:    time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC),
		publishedKnown: true,
		rebootRequired: boolPtr(false),
	}
}

func boolPtr(v bool) *bool { return &v }

func aptPending(name string) record {
	return record{
		updateID:         name,
		category:         "other",
		severity:         "unknown",
		packageName:      name,
		packageKnown:     true,
		installedVersion: "1.0",
		installedKnown:   true,
		availableVersion: "1.1",
		availableKnown:   true,
		source:           sourceAPT,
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

func cacheTime() time.Time { return fixedTime.Add(-time.Hour) }

func TestUpdatesPendingHappyPathExactFields(t *testing.T) {
	backend := &fakeBackend{result: backendResult{
		source: sourceWindowsUpdate, itemsKnown: true,
		records:        []record{winPending("11111111-2222-3333-4444-555555555555:3")},
		cacheUpdatedAt: cacheTime(), cacheKnown: true,
		rebootPending: boolPtr(false),
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.SchemaVersion != 1 || data.CollectedAt != "2026-12-30T18:00:00Z" || data.Partial {
		t.Fatalf("envelope = %+v", data.Envelope)
	}
	if data.Source != "windows_update" {
		t.Errorf("source = %q", data.Source)
	}
	if data.CacheUpdatedAt == nil || *data.CacheUpdatedAt != "2026-12-30T17:00:00Z" {
		t.Errorf("cache_updated_at = %v", data.CacheUpdatedAt)
	}
	if data.CacheAgeSeconds == nil || *data.CacheAgeSeconds != 3600 {
		t.Errorf("cache_age_seconds = %v, want 3600", data.CacheAgeSeconds)
	}
	if data.RebootPending == nil || *data.RebootPending {
		t.Errorf("reboot_pending = %v, want false", data.RebootPending)
	}
	if len(data.Items) != 1 {
		t.Fatalf("items = %+v", data.Items)
	}
	item := data.Items[0]
	if item.UpdateID != "11111111-2222-3333-4444-555555555555:3" || item.Title == nil ||
		*item.Title != "Security Update KB1" || item.Category != "security" || item.Severity != "critical" ||
		item.PackageName != nil || item.InstalledVersion != nil || item.AvailableVersion != nil ||
		item.PublishedAt == nil || *item.PublishedAt != "2026-11-02T00:00:00Z" ||
		item.RebootRequired == nil || *item.RebootRequired || item.Source != "windows_update" {
		t.Errorf("item = %+v", item)
	}
	raw, _ := json.Marshal(item)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 10 {
		t.Fatalf("item fields = %v, want exactly 10", fields)
	}
	for _, key := range []string{"update_id", "title", "category", "severity", "package_name",
		"installed_version", "available_version", "published_at", "reboot_required", "source"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("item missing %q", key)
		}
	}
	if data.Page.Limit != 100 || data.Page.Returned != 1 || data.Page.NextCursor != nil || data.Page.Truncated {
		t.Errorf("page = %+v", data.Page)
	}
}

func TestUpdatesPendingParamsValidation(t *testing.T) {
	backend := &fakeBackend{result: backendResult{source: sourceAPT, itemsKnown: true}}
	cmd := fixedCommand(backend)
	invalid := []string{
		`{"category":""}`, `{"category":"Security"}`, `{"category":"ALL"}`, `{"category":null}`,
		`{"limit":0}`, `{"limit":501}`, `{"limit":1.5}`, `{"limit":"5"}`, `{"limit":null}`,
		`{"cursor":null}`, `{"cursor":7}`, `{"cursor":"` + strings.Repeat("x", 513) + `"}`,
		`{"include_titles":"yes"}`, `{"include_titles":0}`, `{"include_titles":null}`,
		// Smuggled refresh/download/install/source/package params.
		`{"refresh":true}`, `{"download":true}`, `{"install":true}`, `{"source":"apt"}`,
		`{"package":"sshd"}`, `{"severity":"critical"}`, `{"force":true}`,
		`{"limit":1,"limit":2}`, `[1]`, `{`, ``,
	}
	for _, params := range invalid {
		before := backend.callCount()
		err := execErr(t, cmd, params)
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", params, got)
		}
		if backend.callCount() != before {
			t.Errorf("Execute(%s) reached backend with invalid parameters", params)
		}
	}
	for _, params := range []string{
		`{}`, `{"category":"security"}`, `{"category":"critical"}`, `{"category":"other"}`,
		`{"limit":1}`, `{"limit":500}`, `{"cursor":""}`, `{"include_titles":false}`, `{"include_titles":true}`,
	} {
		execData(t, cmd, params)
	}
}

func TestUpdatesPendingCursorPrevalidatedBeforeBackend(t *testing.T) {
	var records []record
	for i := 0; i < 5; i++ {
		records = append(records, aptPending(fmt.Sprintf("pkg-%d", i)))
	}
	backend := &fakeBackend{result: backendResult{
		source: sourceAPT, itemsKnown: true, records: records,
		cacheUpdatedAt: cacheTime(), cacheKnown: true, rebootPending: boolPtr(false),
	}}
	cmd := fixedCommand(backend)
	first := execData(t, cmd, `{"limit":2}`)
	if first.Page.NextCursor == nil {
		t.Fatal("missing next_cursor")
	}
	cursor := *first.Page.NextCursor
	calls := backend.callCount()
	for _, params := range []string{
		fmt.Sprintf(`{"limit":2,"category":"security","cursor":%q}`, cursor),
		fmt.Sprintf(`{"limit":2,"include_titles":false,"cursor":%q}`, cursor),
		`{"limit":2,"cursor":"` + cursor[:len(cursor)-3] + `AAA"}`,
		`{"limit":2,"cursor":"hello"}`,
	} {
		err := execErr(t, cmd, params)
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", params, got)
		}
		if backend.callCount() != calls {
			t.Errorf("backend called for rejected cursor (%s)", params)
		}
	}
	execData(t, cmd, fmt.Sprintf(`{"limit":2,"cursor":%q}`, cursor))
	if backend.callCount() != calls+1 {
		t.Errorf("calls = %d, want %d after valid cursor", backend.callCount(), calls+1)
	}
}

func TestUpdatesPendingUnknownAndNullItems(t *testing.T) {
	backend := &fakeBackend{result: backendResult{
		source: sourceUnknown, itemsKnown: false,
		aggregated: []datacontract.Unavailable{{Field: "items", Reason: datacontract.ReasonNotSupported}},
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.Source != "unknown" || data.Items != nil {
		t.Fatalf("data = %+v, want source unknown and items null (never [])", data)
	}
	if data.Page.Returned != 0 || data.Page.NextCursor != nil || data.Page.Truncated {
		t.Errorf("page = %+v, want the pinned null-items page", data.Page)
	}
	if !data.Partial || !hasEntry(data, "items", datacontract.ReasonNotSupported) {
		t.Errorf("envelope = %+v", data.Envelope)
	}
	if data.CacheUpdatedAt != nil || data.CacheAgeSeconds != nil {
		t.Errorf("cache fields = %v/%v, want null pair", data.CacheUpdatedAt, data.CacheAgeSeconds)
	}
	if !hasEntry(data, "cache_updated_at", datacontract.ReasonSourceUnavailable) {
		t.Errorf("missing cache_updated_at entry")
	}
	raw, _ := json.Marshal(data)
	if !strings.Contains(string(raw), `"items":null`) {
		t.Errorf("items encodes as non-null: %s", raw)
	}
}

func TestUpdatesPendingCategoryFilterAndOrdering(t *testing.T) {
	secCrit := winPending("b:1")
	secCrit.severity = "critical"
	secLow := winPending("a:1")
	secLow.severity = "low"
	crit := winPending("c:1")
	crit.category, crit.severity = "critical", "high"
	other := winPending("d:1")
	other.category, other.severity = "other", "unknown"
	backend := &fakeBackend{result: backendResult{
		source: sourceWindowsUpdate, itemsKnown: true,
		records:       []record{other, secLow, crit, secCrit},
		rebootPending: boolPtr(true),
	}}
	cmd := fixedCommand(backend)
	data := execData(t, cmd, `{}`)
	var ids []string
	for _, item := range data.Items {
		ids = append(ids, item.UpdateID)
	}
	// security(critical) < security(low) < critical < other.
	if strings.Join(ids, ",") != "b:1,a:1,c:1,d:1" {
		t.Errorf("order = %v", ids)
	}
	secOnly := execData(t, cmd, `{"category":"security"}`)
	if len(secOnly.Items) != 2 {
		t.Fatalf("security filter items = %+v", secOnly.Items)
	}
	none := execData(t, cmd, `{"category":"critical"}`)
	_ = none
}

func TestUpdatesPendingDedupAndDisagreement(t *testing.T) {
	a := aptPending("dup")
	b := aptPending("dup")
	b.availableVersion = "2.0" // disagrees with first occurrence
	c := aptPending("dup")     // exact duplicate of first
	backend := &fakeBackend{result: backendResult{
		source: sourceAPT, itemsKnown: true,
		records:        []record{a, b, c, aptPending("solo")},
		cacheUpdatedAt: cacheTime(), cacheKnown: true, rebootPending: boolPtr(false),
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	if len(data.Items) != 2 {
		t.Fatalf("items = %+v, want dedup to a+solo", data.Items)
	}
	for _, item := range data.Items {
		if item.UpdateID == "dup" && (item.AvailableVersion == nil || *item.AvailableVersion != "1.1") {
			t.Errorf("survivor version = %v, want first occurrence", item.AvailableVersion)
		}
	}
	if !hasEntry(data, "items", datacontract.ReasonInvalidSourceData) {
		t.Errorf("missing disagreement invalid_source_data entry: %+v", data.Unavailable)
	}
}

func TestUpdatesPendingPaginationWalk(t *testing.T) {
	var records []record
	for i := 0; i < 7; i++ {
		records = append(records, aptPending(fmt.Sprintf("pkg-%d", i)))
	}
	backend := &fakeBackend{result: backendResult{
		source: sourceAPT, itemsKnown: true, records: records,
		cacheUpdatedAt: cacheTime(), cacheKnown: true, rebootPending: boolPtr(false),
	}}
	cmd := fixedCommand(backend)
	seen := map[string]int{}
	cursor := ""
	for pageIndex := 0; pageIndex < 4; pageIndex++ {
		data := execData(t, cmd, fmt.Sprintf(`{"limit":2,"cursor":%q}`, cursor))
		for _, item := range data.Items {
			seen[item.UpdateID]++
		}
		if pageIndex == 3 {
			if data.Page.NextCursor != nil || data.Page.Truncated || data.Page.Returned != 1 {
				t.Fatalf("last page = %+v", data.Page)
			}
		} else {
			if data.Page.NextCursor == nil || !data.Page.Truncated {
				t.Fatalf("page %d = %+v", pageIndex, data.Page)
			}
			cursor = *data.Page.NextCursor
		}
	}
	if len(seen) != 7 {
		t.Fatalf("walk saw %v, want each exactly once", seen)
	}
}

func TestUpdatesPendingItemCap5000(t *testing.T) {
	records := make([]record, 0, maxItems+3)
	for i := 0; i < maxItems+3; i++ {
		records = append(records, aptPending(fmt.Sprintf("pkg-%05d", i)))
	}
	backend := &fakeBackend{result: backendResult{
		source: sourceAPT, itemsKnown: true, records: records,
		cacheUpdatedAt: cacheTime(), cacheKnown: true, rebootPending: boolPtr(false),
	}}
	data := execData(t, fixedCommand(backend), `{"limit":500}`)
	if !hasEntry(data, "items", datacontract.ReasonTruncated) || !data.Partial {
		t.Fatalf("envelope = %+v, want items truncated at 5000 cap", data.Envelope)
	}
	// Walk to the end of the capped set: exactly maxItems
	// items exist, the last page is not truncated (merged
	// page semantics) even though an internal cap cut the
	// underlying collection (signalled via unavailable).
	count := len(data.Items)
	cursor := data.Page.NextCursor
	for cursor != nil {
		page := execData(t, fixedCommand(backend), fmt.Sprintf(`{"limit":500,"cursor":%q}`, *cursor))
		count += len(page.Items)
		cursor = page.Page.NextCursor
		if cursor == nil && page.Page.Truncated {
			t.Fatalf("last page truncated=true, want merged semantics false")
		}
	}
	if count != maxItems {
		t.Errorf("walked %d items, want capped %d", count, maxItems)
	}
}

func TestUpdatesPendingTitles(t *testing.T) {
	long := winPending("11111111-2222-3333-4444-555555555555:1")
	long.title = strings.Repeat("é", 400) // 800 bytes, truncates at 512 boundary
	ctrl := winPending("11111111-2222-3333-4444-555555555555:2")
	ctrl.title = "Bad\tTitle\x01"
	backend := &fakeBackend{result: backendResult{
		source: sourceWindowsUpdate, itemsKnown: true,
		records: []record{long, ctrl}, rebootPending: boolPtr(false),
	}}
	cmd := fixedCommand(backend)
	data := execData(t, cmd, `{}`)
	byID := map[string]Item{}
	for _, item := range data.Items {
		byID[item.UpdateID] = item
	}
	longItem := byID["11111111-2222-3333-4444-555555555555:1"]
	if longItem.Title == nil || len(*longItem.Title) > 512 {
		t.Fatalf("title bytes = %d, want ≤512", len(*longItem.Title))
	}
	if !hasEntry(data, "items.title", datacontract.ReasonTruncated) {
		t.Errorf("missing title truncated entry: %+v", data.Unavailable)
	}
	ctrlItem := byID["11111111-2222-3333-4444-555555555555:2"]
	if ctrlItem.Title == nil || *ctrlItem.Title != "Bad?Title?" {
		t.Errorf("sanitised title = %v", ctrlItem.Title)
	}
	// include_titles=false: every title null, no entry.
	off := execData(t, cmd, `{"include_titles":false}`)
	for _, item := range off.Items {
		if item.Title != nil {
			t.Errorf("title present while suppressed: %+v", item)
		}
	}
	if hasEntry(off, "items.title", datacontract.ReasonTruncated) {
		t.Errorf("truncation entry present while titles suppressed")
	}
	if !backend.lastOpts.includeTitles {
		// lastOpts is from the final call above (false request)
	} else {
		t.Errorf("backend opts includeTitles = true on suppressed request")
	}
}

func TestUpdatesPendingTimeoutPartialAndWholesale(t *testing.T) {
	// Deadline after source determination: partial renders.
	backend := &fakeBackend{result: backendResult{
		source: sourceAPT, itemsKnown: true, timedOut: true,
		records:        []record{aptPending("one")},
		cacheUpdatedAt: cacheTime(), cacheKnown: true, rebootPending: boolPtr(false),
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	if !data.Partial || !hasEntry(data, "items", datacontract.ReasonTimeout) {
		t.Fatalf("envelope = %+v, want timeout partial", data.Envelope)
	}
	if len(data.Items) != 1 || data.Items[0].UpdateID != "one" {
		t.Errorf("items = %+v, want collected-so-far item kept", data.Items)
	}

	// Deadline before source determination: wholesale
	// execution_timeout (the context error propagates).
	backend2 := &fakeBackend{err: context.DeadlineExceeded}
	err := execErr(t, fixedCommand(backend2), `{}`)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline propagation", err)
	}
}

// The internal deadline fires before the parent deadline:
// the backend observes its own context, returns a
// source-known timeout partial, and Execute renders it
// while the parent context is still live — the shape the
// runner accepts (it discards only past-parent results).
func TestUpdatesPendingInternalDeadlinePartialAccepted(t *testing.T) {
	backend := &fakeBackend{
		blockOnCtx: true,
		result: backendResult{
			source: sourceAPT, itemsKnown: true, timedOut: true,
			records:        []record{aptPending("one")},
			cacheUpdatedAt: cacheTime(), cacheKnown: true, rebootPending: boolPtr(false),
		},
	}
	cmd := fixedCommand(backend)
	parent, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	data, err := cmd.Execute(parent, json.RawMessage(`{}`))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if parent.Err() != nil {
		t.Fatalf("parent context expired before Execute returned (%v after %v)", parent.Err(), elapsed)
	}
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("Execute took %v, want return at the internal deadline (<300ms parent)", elapsed)
	}
	rendered, ok := data.(Data)
	if !ok {
		t.Fatalf("data type %T", data)
	}
	if !rendered.Partial || !hasEntry(rendered, "items", datacontract.ReasonTimeout) {
		t.Fatalf("envelope = %+v, want timeout partial", rendered.Envelope)
	}
	if len(rendered.Items) != 1 || rendered.Items[0].UpdateID != "one" {
		t.Errorf("items = %+v", rendered.Items)
	}
}

func TestInternalDeadlineReserve(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	child, childCancel := internalDeadline(parent)
	defer childCancel()
	deadline, ok := child.Deadline()
	if !ok {
		t.Fatal("internal context has no deadline under a deadline parent")
	}
	parentDeadline, _ := parent.Deadline()
	reserve := time.Until(parentDeadline) - time.Until(deadline)
	// 60s remaining: reserve clamped to 5s.
	if reserve < 4*time.Second || reserve > 6*time.Second {
		t.Errorf("reserve for 60s = %v, want ~5s", reserve)
	}
	plain, plainCancel := internalDeadline(context.Background())
	defer plainCancel()
	if _, ok := plain.Deadline(); ok {
		t.Errorf("internal deadline invented without a parent deadline")
	}
}

func TestUpdatesPendingTruncationEntriesOnlyForSurvivors(t *testing.T) {
	// A filtered-out item's oversized title produces no
	// truncation entry.
	filteredOut := winPending("11111111-2222-3333-4444-555555555555:9")
	filteredOut.category = "other"
	filteredOut.title = strings.Repeat("t", 600)
	kept := winPending("11111111-2222-3333-4444-555555555555:1")
	backend := &fakeBackend{result: backendResult{
		source: sourceWindowsUpdate, itemsKnown: true,
		records: []record{filteredOut, kept}, rebootPending: boolPtr(false),
	}}
	data := execData(t, fixedCommand(backend), `{"category":"security"}`)
	if len(data.Items) != 1 {
		t.Fatalf("items = %+v, want only the security item", data.Items)
	}
	if hasEntry(data, "items.title", datacontract.ReasonTruncated) {
		t.Errorf("filtered-out item leaked a truncation entry: %+v", data.Unavailable)
	}

	// A capped-away item's oversized version produces no
	// truncation entry; the cap entry itself remains.
	var records []record
	for i := 0; i < maxItems; i++ {
		records = append(records, aptPending(fmt.Sprintf("pkg-%05d", i)))
	}
	last := aptPending("pkg-99999")
	last.availableVersion = strings.Repeat("v", 300)
	records = append(records, last)
	backend = &fakeBackend{result: backendResult{
		source: sourceAPT, itemsKnown: true, records: records,
		cacheUpdatedAt: cacheTime(), cacheKnown: true, rebootPending: boolPtr(false),
	}}
	data = execData(t, fixedCommand(backend), `{"limit":500}`)
	if !hasEntry(data, "items", datacontract.ReasonTruncated) {
		t.Fatalf("missing cap entry: %+v", data.Unavailable)
	}
	if hasEntry(data, "items.available_version", datacontract.ReasonTruncated) {
		t.Errorf("capped-away item leaked a truncation entry: %+v", data.Unavailable)
	}
}

func TestUpdatesPendingUnknownSingleRebootEntry(t *testing.T) {
	backend := &fakeBackend{result: backendResult{
		source: sourceUnknown, itemsKnown: false,
		aggregated: []datacontract.Unavailable{
			{Field: "items", Reason: datacontract.ReasonNotSupported},
			{Field: "reboot_pending", Reason: datacontract.ReasonSourceUnavailable},
		},
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	count := 0
	for _, entry := range data.Unavailable {
		if entry.Field == "reboot_pending" {
			count++
			if entry.Reason != datacontract.ReasonSourceUnavailable {
				t.Errorf("reboot entry = %+v, want the single source_unavailable", entry)
			}
		}
	}
	if count != 1 {
		t.Errorf("reboot_pending entries = %d, want exactly 1: %+v", count, data.Unavailable)
	}
}

func TestUpdatesPendingCacheAgeClamp(t *testing.T) {
	backend := &fakeBackend{result: backendResult{
		source: sourceAPT, itemsKnown: true,
		cacheUpdatedAt: fixedTime.Add(time.Hour), cacheKnown: true, // future (skew)
		rebootPending: boolPtr(false),
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.CacheAgeSeconds == nil || *data.CacheAgeSeconds != 0 {
		t.Errorf("cache_age = %v, want clamped 0", data.CacheAgeSeconds)
	}
}

func TestUpdatesPendingOutputTooLarge(t *testing.T) {
	var records []record
	for i := 0; i < 500; i++ {
		rec := winPending(fmt.Sprintf("id-%03d", i))
		rec.title = strings.Repeat("t", 512)
		records = append(records, rec)
	}
	backend := &fakeBackend{result: backendResult{
		source: sourceWindowsUpdate, itemsKnown: true, records: records,
		rebootPending: boolPtr(false),
	}}
	err := execErr(t, fixedCommand(backend), `{"limit":500}`)
	if got := rejection.CodeOf(err); got != rejection.CodeOutputTooLarge {
		t.Fatalf("code = %q, want output_too_large", got)
	}
}

func TestUpdatesPendingOversizedIdentityDropped(t *testing.T) {
	big := aptPending(strings.Repeat("x", 300))
	empty := aptPending("")
	backend := &fakeBackend{result: backendResult{
		source: sourceAPT, itemsKnown: true,
		records:        []record{big, empty, aptPending("ok")},
		cacheUpdatedAt: cacheTime(), cacheKnown: true, rebootPending: boolPtr(false),
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	if len(data.Items) != 1 || data.Items[0].UpdateID != "ok" {
		t.Fatalf("items = %+v, want oversized/empty identities dropped", data.Items)
	}
	if !hasEntry(data, "items", datacontract.ReasonInvalidSourceData) {
		t.Errorf("missing invalid entry: %+v", data.Unavailable)
	}
}
