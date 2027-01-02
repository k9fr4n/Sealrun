package softwareinventory

import (
	"context"
	"encoding/base64"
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
	lastSource string
	lastOpts   requestOptions
}

func (f *fakeBackend) List(_ context.Context, source string, opts requestOptions) ([]record, []datacontract.Unavailable, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastSource = source
	f.lastOpts = opts
	return f.records, f.aggregated, f.err
}

func (f *fakeBackend) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func fixedCommand(backend Backend) *Command {
	return newCommand(backend, func() time.Time { return fixedTime })
}

func winRecord(name string) record {
	return record{
		name: name, nameKnown: true,
		publisher: "Example Ltd", publisherKnown: true,
		version: "1.4.2", versionKnown: true,
		arch: "x86_64", source: sourceWindowsRegistry,
		installedAt:    time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC),
		installedKnown: true,
	}
}

func debRecord(name string) record {
	return record{
		name: name, nameKnown: true,
		version: "2.0-1", versionKnown: true,
		arch: "x86_64", source: sourceDebian,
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

func TestSoftwareInventoryHappyPathExactFields(t *testing.T) {
	backend := &fakeBackend{records: []record{winRecord("Example Agent"), debRecord("sshd")}}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.SchemaVersion != 1 || data.CollectedAt != "2026-12-30T18:00:00Z" {
		t.Fatalf("envelope = %+v", data.Envelope)
	}
	// Debian items always carry publisher/installed_at
	// not_supported entries, so the result is partial.
	if !data.Partial {
		t.Fatalf("partial = false, want true (Debian provenance rules)")
	}
	if len(data.Items) != 2 {
		t.Fatalf("items = %+v", data.Items)
	}
	win := data.Items[0]
	if win.Name != "Example Agent" || win.Publisher == nil || *win.Publisher != "Example Ltd" ||
		win.Version == nil || *win.Version != "1.4.2" || win.Architecture == nil || *win.Architecture != "x86_64" ||
		win.Source != "windows_registry" || win.InstalledAt == nil || *win.InstalledAt != "2026-11-02T00:00:00Z" {
		t.Errorf("windows item = %+v", win)
	}
	if win.InstallPath != nil {
		t.Errorf("install path read while not requested: %+v", win)
	}
	deb := data.Items[1]
	if deb.Name != "sshd" || deb.Publisher != nil || deb.InstalledAt != nil || deb.Source != "debian" {
		t.Errorf("debian item = %+v", deb)
	}
	if !hasEntry(data, "items.publisher", datacontract.ReasonNotSupported) ||
		!hasEntry(data, "items.installed_at", datacontract.ReasonNotSupported) {
		t.Errorf("missing Debian provenance entries: %+v", data.Unavailable)
	}
	if hasEntry(data, "items.install_path", datacontract.ReasonNotSupported) {
		t.Errorf("install_path entry present while paths not requested")
	}
	raw, _ := json.Marshal(win)
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 7 {
		t.Fatalf("item fields = %v, want exactly 7", fields)
	}
	for _, key := range []string{"name", "publisher", "version", "architecture", "source", "installed_at", "install_path"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("item missing %q", key)
		}
	}
	if fields["install_path"] != nil {
		t.Errorf("install_path encodes non-null while withheld")
	}
	if data.Page.Limit != 100 || data.Page.Returned != 2 || data.Page.NextCursor != nil || data.Page.Truncated {
		t.Errorf("page = %+v", data.Page)
	}
	if backend.lastSource != "all" {
		t.Errorf("backend source = %q, want all", backend.lastSource)
	}
}

func TestSoftwareInventoryParamsValidation(t *testing.T) {
	backend := &fakeBackend{records: []record{winRecord("A")}}
	cmd := fixedCommand(backend)
	invalid := []string{
		`{"source":""}`, `{"source":"store"}`, `{"source":null}`, `{"source":3}`,
		`{"limit":0}`, `{"limit":501}`, `{"limit":1.5}`, `{"limit":"10"}`, `{"limit":null}`,
		`{"cursor":null}`, `{"cursor":5}`, `{"cursor":"` + strings.Repeat("x", 513) + `"}`,
		`{"include_install_paths":"yes"}`, `{"include_install_paths":1}`, `{"include_install_paths":null}`,
		`{"name":"x"}`, `{"publisher":"y"}`, `{"limit":1,"limit":2}`, `[1]`, `{`, ``,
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
		`{}`, `{"source":"debian"}`, `{"source":"rpm"}`, `{"source":"windows_registry"}`,
		`{"limit":1}`, `{"limit":500}`, `{"cursor":""}`, `{"include_install_paths":true}`,
	} {
		execData(t, cmd, params)
	}
	if backend.lastSource != "windows_registry" && backend.lastSource != "all" {
		t.Errorf("source not passed through verbatim: %q", backend.lastSource)
	}
}

func TestSoftwareInventoryCursorPrevalidatedBeforeBackend(t *testing.T) {
	var records []record
	for i := 0; i < 5; i++ {
		records = append(records, winRecord(fmt.Sprintf("App%d", i)))
	}
	backend := &fakeBackend{records: records}
	cmd := fixedCommand(backend)

	first := execData(t, cmd, `{"limit":2,"include_install_paths":true}`)
	if first.Page.NextCursor == nil {
		t.Fatal("missing next_cursor")
	}
	cursor := *first.Page.NextCursor
	calls := backend.callCount()
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}
	for _, params := range []string{
		// Other source binding.
		fmt.Sprintf(`{"limit":2,"source":"debian","include_install_paths":true,"cursor":%q}`, cursor),
		// Other path-flag binding.
		fmt.Sprintf(`{"limit":2,"cursor":%q}`, cursor),
		// Tampered.
		`{"limit":2,"include_install_paths":true,"cursor":"` + cursor[:len(cursor)-3] + `AAA"}`,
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
	// Valid cursor: exactly one more backend call.
	execData(t, cmd, fmt.Sprintf(`{"limit":2,"include_install_paths":true,"cursor":%q}`, cursor))
	if backend.callCount() != calls+1 {
		t.Errorf("calls = %d, want %d", backend.callCount(), calls+1)
	}
}

func TestSoftwareInventoryCursorOtherCommandRejected(t *testing.T) {
	// Mint a real datacontract cursor for another command
	// under the same filter digest and replay it here.
	binding, err := cursorBinding(listParams{source: sourceAll, limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	foreign := datacontract.CursorBinding{
		Command:       "service.list",
		SchemaVersion: binding.SchemaVersion,
		FilterSHA256:  binding.FilterSHA256,
	}
	encoded, err := datacontract.EncodeCursor(foreign, "svc-a")
	if err != nil {
		t.Fatal(err)
	}
	backend := &fakeBackend{records: []record{winRecord("A"), winRecord("B"), winRecord("C")}}
	err = execErr(t, fixedCommand(backend), fmt.Sprintf(`{"limit":1,"cursor":%q}`, encoded))
	if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
		t.Fatalf("code = %q, want parameters_invalid", got)
	}
	if backend.callCount() != 0 {
		t.Errorf("backend called for foreign-command cursor")
	}
}

func TestSoftwareInventoryCursorOffsetBound(t *testing.T) {
	// A hash-form cursor claiming an offset past the
	// survivor ceiling is invalid, before any backend read.
	binding, err := cursorBinding(listParams{source: sourceAll, limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cursorPayload{
		V: 1, Command: binding.Command, SchemaVersion: binding.SchemaVersion,
		FilterSHA256: binding.FilterSHA256, Offset: maxItems + 1,
		Hash: strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	backend := &fakeBackend{records: []record{winRecord("A")}}
	err = execErr(t, fixedCommand(backend), fmt.Sprintf(`{"limit":1,"cursor":%q}`, encoded))
	if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
		t.Fatalf("code = %q, want parameters_invalid", got)
	}
	if backend.callCount() != 0 {
		t.Errorf("backend called for out-of-range offset cursor")
	}
}

func TestCursorStartHashMissClampsToEnd(t *testing.T) {
	cands := []candidate{
		{item: Item{Name: "a"}, tuple: [5]string{"a", "", "1", sourceDebian, ""}},
		{item: Item{Name: "b"}, tuple: [5]string{"b", "", "1", sourceDebian, ""}},
	}
	missing := decodedCursor{offset: 20000, hash: strings.Repeat("0", 64)}
	if got := cursorStart(missing, cands); got != len(cands) {
		t.Errorf("cursorStart past-end hash miss = %d, want clamp to %d (never 0)", got, len(cands))
	}
	within := decodedCursor{offset: 1, hash: strings.Repeat("0", 64)}
	if got := cursorStart(within, cands); got != 1 {
		t.Errorf("cursorStart within-range hash miss = %d, want minted offset 1", got)
	}
	hit := decodedCursor{offset: 5, hash: tupleHash(cands[0].tuple)}
	if got := cursorStart(hit, cands); got != 1 {
		t.Errorf("cursorStart hash hit on first = %d, want 1", got)
	}
}

func TestSoftwareInventoryDedupRules(t *testing.T) {
	first := winRecord("Widget")
	first.publisher = "ACME"
	first.installedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	dupe := winRecord("widget") // folded name + folded publisher collide
	dupe.publisher = "acme"
	dupe.installedAt = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	otherVersion := winRecord("Widget")
	otherVersion.version = "9.9"
	otherVersion.publisher = "ACME"
	otherArch := winRecord("Widget")
	otherArch.arch = "x86"
	otherArch.publisher = "ACME"
	otherSource := debRecord("Widget")
	otherSource.version = "1.4.2"
	backend := &fakeBackend{records: []record{first, dupe, otherVersion, otherArch, otherSource}}
	data := execData(t, fixedCommand(backend), `{}`)
	if len(data.Items) != 4 {
		t.Fatalf("items = %+v, want folded dupe collapsed, version/arch/source survivors kept", data.Items)
	}
	// Survivor is the first in source-read order: the 2026
	// installed_at wins over the folded duplicate's 2025.
	found := false
	for _, item := range data.Items {
		if item.Source == sourceWindowsRegistry && item.Architecture != nil && *item.Architecture == "x86_64" && item.Version != nil && *item.Version == "1.4.2" {
			found = true
			if item.InstalledAt == nil || *item.InstalledAt != "2026-01-01T00:00:00Z" {
				t.Errorf("survivor installed_at = %v, want first record", item.InstalledAt)
			}
		}
	}
	if !found {
		t.Errorf("survivor not found in %+v", data.Items)
	}
}

func TestSoftwareInventoryDedupIgnoresInstallPathAndDate(t *testing.T) {
	a := winRecord("Same")
	b := winRecord("Same")
	b.installPath, b.installPathKnown = `C:\other\secret-path`, true
	a.installPath, a.installPathKnown = `C:\first\path`, true
	backend := &fakeBackend{records: []record{a, b}}
	cmd := fixedCommand(backend)
	onData := execData(t, cmd, `{"include_install_paths":true}`)
	offData := execData(t, cmd, `{}`)
	if len(onData.Items) != 1 || len(offData.Items) != 1 {
		t.Fatalf("dedup counts differ with paths: on=%d off=%d", len(onData.Items), len(offData.Items))
	}
	if onData.Items[0].InstallPath == nil || *onData.Items[0].InstallPath != `C:\first\path` {
		t.Errorf("survivor path = %v, want first record's (double-opted-in only)", onData.Items[0].InstallPath)
	}
}

func TestSoftwareInventoryOrdering(t *testing.T) {
	mk := func(name, publisher, version, arch, source string) record {
		rec := winRecord(name)
		rec.publisher, rec.publisherKnown = publisher, publisher != "\x00missing"
		if publisher == "\x00missing" {
			rec.publisherKnown = false
		}
		rec.version, rec.versionKnown = version, version != ""
		rec.arch = arch
		rec.source = source
		if source == sourceDebian {
			rec.publisherKnown = false
		}
		return rec
	}
	backend := &fakeBackend{records: []record{
		mk("beta", "Zeta", "1", "x86_64", sourceWindowsRegistry),
		mk("Alpha", "\x00missing", "1", "x86_64", sourceWindowsRegistry),
		mk("alpha", "acme", "", "x86_64", sourceWindowsRegistry),
		mk("alpha", "acme", "2", "", sourceWindowsRegistry),
		mk("alpha", "acme", "2", "x86", sourceDebian),
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	type key struct{ name, publisher, version, arch, source string }
	var got []key
	for _, item := range data.Items {
		pub, ver, arch := "", "", ""
		if item.Publisher != nil {
			pub = *item.Publisher
		}
		if item.Version != nil {
			ver = *item.Version
		}
		if item.Architecture != nil {
			arch = *item.Architecture
		}
		got = append(got, key{item.Name, pub, ver, arch, item.Source})
	}
	want := []key{
		{"alpha", "acme", "2", "", "windows_registry"},      // publisher present before null publisher
		{"alpha", "acme", "", "x86_64", "windows_registry"}, // version null last within publisher
		{"Alpha", "", "1", "x86_64", "windows_registry"},    // publisher null last; version "1" < "2"
		{"alpha", "", "2", "x86", "debian"},                 // Debian publisher is always null
		{"beta", "Zeta", "1", "x86_64", "windows_registry"}, // folded name last
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("order = %+v\nwant %+v", got, want)
	}
}

func TestSoftwareInventoryPaginationWalk(t *testing.T) {
	var records []record
	for i := 0; i < 7; i++ {
		records = append(records, winRecord(fmt.Sprintf("App%d", i)))
	}
	cmd := fixedCommand(&fakeBackend{records: records})
	seen := map[string]int{}
	cursor := ""
	for pageIndex := 0; pageIndex < 4; pageIndex++ {
		data := execData(t, cmd, fmt.Sprintf(`{"limit":2,"cursor":%q}`, cursor))
		for _, item := range data.Items {
			seen[item.Name]++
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
			if len(cursor) > 512 {
				t.Fatalf("cursor over 512 chars: %d", len(cursor))
			}
		}
	}
	if len(seen) != 7 {
		t.Fatalf("walk saw %v, want each exactly once", seen)
	}
}

func TestSoftwareInventoryLongNameCursorFallback(t *testing.T) {
	// A long ordering tuple that sorts FIRST and cannot fit
	// the 512-char cursor ceiling exercises the offset+hash
	// cursor form: 256-char name plus 256-char publisher.
	longName := strings.Repeat("a", 256)
	longRec := winRecord(longName)
	longRec.publisher = strings.Repeat("p", 256)
	records := []record{longRec, winRecord("yak"), winRecord("zebra")}
	cmd := fixedCommand(&fakeBackend{records: records})

	first := execData(t, cmd, `{"limit":1}`)
	if len(first.Items) != 1 || first.Items[0].Name != longName {
		t.Fatalf("first page = %+v, want the long-named item first", first.Items)
	}
	if first.Page.NextCursor == nil || len(*first.Page.NextCursor) > 512 {
		t.Fatalf("next_cursor = %v", first.Page.NextCursor)
	}
	binding, err := cursorBinding(listParams{source: sourceAll, limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeCursor(*first.Page.NextCursor, binding)
	if err != nil {
		t.Fatalf("decode minted cursor: %v", err)
	}
	if decoded.key != nil || decoded.hash == "" || decoded.offset != 1 {
		t.Fatalf("minted cursor = %+v, want offset+hash form (offset 1)", decoded)
	}

	// Static walk: every item exactly once, cursor terminates.
	seen := map[string]int{longName: 1}
	cursor := *first.Page.NextCursor
	for cursor != "" {
		data := execData(t, cmd, fmt.Sprintf(`{"limit":1,"cursor":%q}`, cursor))
		for _, item := range data.Items {
			seen[item.Name]++
		}
		if data.Page.NextCursor == nil {
			break
		}
		cursor = *data.Page.NextCursor
	}
	if len(seen) != 3 {
		t.Fatalf("walk saw %v, want each of 3 exactly once", seen)
	}
	for name, count := range seen {
		if count != 1 {
			t.Errorf("%q seen %d times", name, count)
		}
	}

	// Hash miss: the boundary item is removed between pages.
	// Resume falls to the minted offset within the shrunken
	// table (yak is skipped by the offset rule), never back
	// to page 0, and the walk terminates.
	shortCmd := fixedCommand(&fakeBackend{records: []record{winRecord("yak"), winRecord("zebra")}})
	resumed := execData(t, shortCmd, fmt.Sprintf(`{"limit":1,"cursor":%q}`, *first.Page.NextCursor))
	if len(resumed.Items) != 1 || resumed.Items[0].Name != "zebra" {
		t.Fatalf("hash-miss resume = %+v, want [zebra] only (no page-0 replay)", resumed.Items)
	}
	if resumed.Page.NextCursor != nil {
		t.Errorf("hash-miss resume next_cursor = %v, want nil (terminates)", *resumed.Page.NextCursor)
	}
}

func TestSoftwareInventoryFieldRules(t *testing.T) {
	ctrl := winRecord("  Bad\x01Name  ")
	ctrl.publisher = strings.Repeat("p", 300)
	ctrl.version = ""
	ctrl.versionKnown = false
	empty := winRecord("  \t ")
	noName := winRecord("x")
	noName.nameKnown = false
	vmiss := winRecord("v-missing-date")
	vmiss.installedKnown = false
	vmiss.installedReason = datacontract.ReasonSourceUnavailable
	baddate := winRecord("bad-date")
	baddate.installedKnown = false
	baddate.installedReason = datacontract.ReasonInvalidSourceData
	badarch := debRecord("badarch")
	badarch.arch, badarch.archInvalid = "", true
	longver := winRecord("longver")
	longver.version = strings.Repeat("v", 200)
	backend := &fakeBackend{records: []record{ctrl, empty, noName, vmiss, baddate, badarch, longver}}
	data := execData(t, fixedCommand(backend), `{}`)
	names := map[string]Item{}
	for _, item := range data.Items {
		names[item.Name] = item
	}
	if _, ok := names["Bad?Name"]; !ok {
		t.Errorf("sanitised/trimmed name missing: %+v", data.Items)
	}
	if len(data.Items) != 5 {
		t.Fatalf("items = %d, want control/empty/no-name handling -> 5 survivors", len(data.Items))
	}
	if !hasEntry(data, "items", datacontract.ReasonInvalidSourceData) {
		t.Errorf("missing nameless-skip entry")
	}
	if item := names["Bad?Name"]; item.Publisher == nil || len([]rune(*item.Publisher)) != 256 {
		t.Errorf("publisher truncate = %+v", item.Publisher)
	}
	if !hasEntry(data, "items.publisher", datacontract.ReasonTruncated) {
		t.Errorf("missing publisher truncated entry")
	}
	if !hasEntry(data, "items.version", datacontract.ReasonSourceUnavailable) {
		t.Errorf("missing version source_unavailable entry")
	}
	if !hasEntry(data, "items.version", datacontract.ReasonTruncated) {
		t.Errorf("missing version truncated entry")
	}
	if !hasEntry(data, "items.installed_at", datacontract.ReasonSourceUnavailable) ||
		!hasEntry(data, "items.installed_at", datacontract.ReasonInvalidSourceData) {
		t.Errorf("missing split installed_at reasons: %+v", data.Unavailable)
	}
	if !hasEntry(data, "items.architecture", datacontract.ReasonInvalidSourceData) {
		t.Errorf("missing architecture invalid entry")
	}
}

func TestSoftwareInventoryInstallPathRules(t *testing.T) {
	win := winRecord("WinApp")
	win.installPath, win.installPathKnown = `  C:\Apps\secret\run.exe  `, true
	winNoPath := winRecord("WinNoPath")
	deb := debRecord("DebApp")
	backend := &fakeBackend{records: []record{win, winNoPath, deb}}
	cmd := fixedCommand(backend)

	off := execData(t, cmd, `{}`)
	for _, item := range off.Items {
		if item.InstallPath != nil {
			t.Errorf("path leaked while not requested: %+v", item)
		}
	}
	if hasEntry(off, "items.install_path", datacontract.ReasonNotSupported) ||
		hasEntry(off, "items.install_path", datacontract.ReasonSourceUnavailable) {
		t.Errorf("path entries present while not requested: %+v", off.Unavailable)
	}
	if backend.lastOpts.includeInstallPaths {
		t.Errorf("backend asked to read paths while not requested")
	}

	on := execData(t, cmd, `{"include_install_paths":true}`)
	byName := map[string]Item{}
	for _, item := range on.Items {
		byName[item.Name] = item
	}
	if byName["WinApp"].InstallPath == nil || *byName["WinApp"].InstallPath != `C:\Apps\secret\run.exe` {
		t.Errorf("opted-in path = %+v, want trimmed verbatim (double-opted-in only)", byName["WinApp"].InstallPath)
	}
	if byName["DebApp"].InstallPath != nil {
		t.Errorf("debian path synthesized: %+v", byName["DebApp"].InstallPath)
	}
	if !hasEntry(on, "items.install_path", datacontract.ReasonNotSupported) ||
		!hasEntry(on, "items.install_path", datacontract.ReasonSourceUnavailable) {
		t.Errorf("missing path entries when requested: %+v", on.Unavailable)
	}
}

func TestSoftwareInventoryWholesaleAndOutputCap(t *testing.T) {
	backend := &fakeBackend{err: errors.New("machinery broken")}
	err := execErr(t, fixedCommand(backend), `{}`)
	if got := rejection.CodeOf(err); got != rejection.CodeExecutionFailed {
		t.Fatalf("code = %q, want execution_failed", got)
	}
	if strings.Contains(err.Error(), "broken") {
		t.Errorf("backend error text leaked: %v", err)
	}

	var records []record
	for i := 0; i < 500; i++ {
		rec := winRecord(fmt.Sprintf("App-%03d", i))
		rec.installPath, rec.installPathKnown = strings.Repeat("p", 1024), true
		records = append(records, rec)
	}
	backend = &fakeBackend{records: records}
	err = execErr(t, fixedCommand(backend), `{"limit":500,"include_install_paths":true}`)
	if got := rejection.CodeOf(err); got != rejection.CodeOutputTooLarge {
		t.Fatalf("code = %q, want output_too_large", got)
	}
}

func TestSoftwareInventoryEntryCap(t *testing.T) {
	records := make([]record, 0, maxItems+2)
	for i := 0; i < maxItems+2; i++ {
		records = append(records, winRecord(fmt.Sprintf("App-%05d", i)))
	}
	data := execData(t, fixedCommand(&fakeBackend{records: records}), `{"limit":500}`)
	if !hasEntry(data, "items", datacontract.ReasonTruncated) || !data.Partial {
		t.Fatalf("envelope = %+v, want items truncated", data.Envelope)
	}
}

func TestSoftwareInventoryFold(t *testing.T) {
	for _, tc := range [][2]string{
		{"AbC", "abc"}, {"ΣΣ", "σσ"}, {"ﬀ", "ﬀ"}, {"İstanbul", "i̇stanbul"},
	} {
		if foldString(tc[0]) != foldString(tc[1]) && tc[0] != "İstanbul" {
			t.Errorf("fold(%q) != fold(%q) (%q vs %q)", tc[0], tc[1], foldString(tc[0]), foldString(tc[1]))
		}
	}
	if !strings.EqualFold("AbC", "aBc") || foldString("AbC") != foldString("aBc") {
		t.Errorf("fold disagreement with EqualFold")
	}
}

func TestSoftwareInstallPathWithheldNeverLeaksCanary(t *testing.T) {
	win := winRecord("WinApp")
	win.installPath, win.installPathKnown = `C:\CANARY-PATH-9f27\run.exe`, true
	backend := &fakeBackend{records: []record{win}}
	data := execData(t, fixedCommand(backend), `{}`)
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "CANARY") {
		t.Error("withheld install_path canary leaked into the serialised result")
	}
	if data.Items[0].InstallPath != nil {
		t.Errorf("install_path populated while not requested: %+v", data.Items[0])
	}
	if backend.lastOpts.includeInstallPaths {
		t.Error("backend asked to read install paths while not requested")
	}
}
