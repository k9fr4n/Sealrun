// Package updatespending implements the native read-only
// updates.pending command: which updates this machine
// already knows are pending, how serious they are, how
// old that knowledge is, and whether a reboot is pending.
// It never refreshes a cache, contacts an update source,
// or downloads or installs anything, and it never spawns
// a package-manager or update process. The rendering
// carries no build tag so both CI systems test it; the
// per-OS files only wire the native read-only sources.
package updatespending

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	schemaVersion       = 1
	maxItems            = 5000
	maxUpdateIDBytes    = 256
	maxTitleBytes       = 512
	maxVersionBytes     = 256
	maxPackageNameBytes = 256
	maxCursorChars      = 512
	outputCapBytes      = 262144
)

// Requested categories and item sources.
const (
	categoryAll      = "all"
	categorySecurity = "security"
	categoryCritical = "critical"
	categoryOther    = "other"

	sourceWindowsUpdate = "windows_update"
	sourceAPT           = "apt"
	sourceDNF           = "dnf"
	sourceUnknown       = "unknown"
)

// Item is one updates.pending entry. Field order is the
// pinned JSON order; exactly these ten fields are emitted.
type Item struct {
	UpdateID         string  `json:"update_id"`
	Title            *string `json:"title"`
	Category         string  `json:"category"`
	Severity         string  `json:"severity"`
	PackageName      *string `json:"package_name"`
	InstalledVersion *string `json:"installed_version"`
	AvailableVersion *string `json:"available_version"`
	PublishedAt      *string `json:"published_at"`
	RebootRequired   *bool   `json:"reboot_required"`
	Source           string  `json:"source"`
}

// Page is the pagination block; it matches the merged
// truncated semantics (more pages remain).
type Page = datacontract.Page

// Data is the updates.pending result. Items is nil exactly
// when the pending set itself is unknown.
type Data struct {
	datacontract.Envelope
	Source          string  `json:"source"`
	CacheUpdatedAt  *string `json:"cache_updated_at"`
	CacheAgeSeconds *int64  `json:"cache_age_seconds"`
	RebootPending   *bool   `json:"reboot_pending"`
	Items           []Item  `json:"items"`
	Page            Page    `json:"page"`
}

// record is one pending update in platform-neutral form,
// before rendering. Presence flags separate "the source
// states no value" from a stated value.
type record struct {
	updateID string

	title       string
	titleKnown  bool
	titleFailed bool

	category string
	severity string

	packageName      string
	packageKnown     bool
	installedVersion string
	installedKnown   bool
	availableVersion string
	availableKnown   bool

	publishedAt    time.Time
	publishedKnown bool
	rebootRequired *bool
	source         string
}

// requestOptions carries the title switch to the backend.
// When false, backends do not read titles into records.
// wantInstalled additionally collects installed/candidate
// version evidence for the snapshot API (issue #72); the
// updates.pending rendering path never sets it, so its
// backend call sequence is unchanged.
type requestOptions struct {
	includeTitles bool
	wantInstalled bool
}

// backendResult is one backend collection outcome. An
// error return means the deadline passed before any
// source could be determined (wholesale timeout) or the
// machinery failed; a result with timedOut set is a
// well-formed partial the caller renders instead.
type backendResult struct {
	source         string
	itemsKnown     bool
	records        []record
	cacheUpdatedAt time.Time
	cacheKnown     bool
	rebootPending  *bool
	timedOut       bool
	aggregated     []datacontract.Unavailable
	// Installed-evidence extension (issue #72 snapshot
	// only): installedVersions maps a package name (Linux)
	// or update identity (Windows) to its installed version
	// (empty on Windows, where presence is the evidence);
	// candidateVersions maps the same key to the candidate
	// version the cache states.
	installedVersions      map[string]string
	candidateVersions      map[string]string
	installedEvidenceKnown bool
}

// setReboot records the Linux marker outcome.
func (r *backendResult) setReboot(present, readable bool) {
	switch {
	case present:
		v := true
		r.rebootPending = &v
	case readable:
		v := false
		r.rebootPending = &v
	default:
		r.aggregated = append(r.aggregated,
			datacontract.Unavailable{Field: "reboot_pending", Reason: datacontract.ReasonSourceUnavailable})
	}
}

// setRebootFromChecks records the Windows registry-check
// outcome.
func (r *backendResult) setRebootFromChecks(anyPresent, allReadable bool) {
	switch {
	case anyPresent:
		v := true
		r.rebootPending = &v
	case allReadable:
		v := false
		r.rebootPending = &v
	default:
		r.aggregated = append(r.aggregated,
			datacontract.Unavailable{Field: "reboot_pending", Reason: datacontract.ReasonSourceUnavailable})
	}
}

func (r backendResult) sourceKnown() bool {
	return r.source == sourceWindowsUpdate || r.source == sourceAPT || r.source == sourceDNF
}

// Backend is the platform source. ctx is the internal
// collection deadline (the parent deadline minus a render
// reserve); parent is the caller's context, which a
// backend that has already obtained a complete result
// (a finished synchronous search) may consult to decide
// whether converting that result is still worthwhile.
type Backend interface {
	List(ctx context.Context, parent context.Context, opts requestOptions) (backendResult, error)
}

// Command is the updates.pending implementation. The mutex
// serialises backend access, so at most one collection
// runs at a time.
type Command struct {
	backend Backend
	mu      sync.Mutex
	now     func() time.Time
}

// New returns the command wired for the host platform.
func New() *Command {
	return &Command{backend: hostBackend(), now: time.Now}
}

func newCommand(backend Backend, now func() time.Time) *Command {
	if now == nil {
		now = time.Now
	}
	return &Command{backend: backend, now: now}
}

// ID returns the command identifier.
func (c *Command) ID() string { return catalogue.UpdatesPendingCommandID }

func parametersInvalid() error {
	return rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
}

func executionFailed() error {
	return rejection.New(rejection.CodeExecutionFailed, "command execution failed")
}

// strictObject decodes exactly one JSON object, rejecting
// duplicate keys and trailing data.
func strictObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, parametersInvalid()
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, parametersInvalid()
		}
		if _, dup := fields[key]; dup {
			return nil, parametersInvalid()
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, parametersInvalid()
	}
	return fields, nil
}

// stringField reads a strict string field. A JSON null is
// rejected: in schema 1 the cursor is omitted or the empty
// string, never null (merged precedent).
func stringField(fields map[string]json.RawMessage, name string) (string, bool, error) {
	raw, present := fields[name]
	if !present {
		return "", false, nil
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return "", true, parametersInvalid()
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, parametersInvalid()
	}
	return value, true, nil
}

// boolField reads a strict boolean field: only the literals
// true and false are accepted, with no coercion.
func boolField(fields map[string]json.RawMessage, name string) (bool, bool, error) {
	raw, present := fields[name]
	if !present {
		return false, false, nil
	}
	switch strings.TrimSpace(string(raw)) {
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	}
	return false, true, parametersInvalid()
}

// integerField reads a strict plain-integer JSON value.
func integerField(raw json.RawMessage) (int64, error) {
	text := strings.TrimSpace(string(raw))
	if !plainIntegerSyntax(text) {
		return 0, parametersInvalid()
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, parametersInvalid()
	}
	return value, nil
}

func plainIntegerSyntax(text string) bool {
	if text == "" {
		return false
	}
	start := 0
	if text[0] == '-' {
		start = 1
	}
	if start == len(text) {
		return false
	}
	if len(text)-start > 1 && text[start] == '0' {
		return false
	}
	for i := start; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

type listParams struct {
	category      string
	limit         int
	cursor        string
	includeTitles bool
}

func parseListParams(raw json.RawMessage) (listParams, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return listParams{}, parametersInvalid()
	}
	params := listParams{category: categoryAll, limit: datacontract.DefaultLimit, includeTitles: true}
	for name := range fields {
		switch name {
		case "category", "limit", "cursor", "include_titles":
		default:
			return listParams{}, parametersInvalid()
		}
	}
	if value, present, err := stringField(fields, "category"); err != nil {
		return listParams{}, err
	} else if present {
		switch value {
		case categoryAll, categorySecurity, categoryCritical, categoryOther:
			params.category = value
		default:
			return listParams{}, parametersInvalid()
		}
	}
	if rawLimit, present := fields["limit"]; present {
		value, err := integerField(rawLimit)
		if err != nil || value < 1 || value > datacontract.MaxLimit {
			return listParams{}, parametersInvalid()
		}
		params.limit = int(value)
	}
	if value, present, err := stringField(fields, "cursor"); err != nil {
		return listParams{}, err
	} else if present {
		if utf8.RuneCountInString(value) > maxCursorChars {
			return listParams{}, parametersInvalid()
		}
		params.cursor = value
	}
	if value, present, err := boolField(fields, "include_titles"); err != nil {
		return listParams{}, err
	} else if present {
		params.includeTitles = value
	}
	return params, nil
}

// cursorBinding computes the pagination binding for the
// effective category and title flag. Execute
// (pre-validation) and render (pagination) share this
// helper so the two paths can never diverge.
func cursorBinding(params listParams) (datacontract.CursorBinding, error) {
	effective, err := json.Marshal(struct {
		Category      string `json:"category"`
		IncludeTitles bool   `json:"include_titles"`
	}{params.category, params.includeTitles})
	if err != nil {
		return datacontract.CursorBinding{}, executionFailed()
	}
	digest, err := datacontract.FilterSHA256(effective)
	if err != nil {
		return datacontract.CursorBinding{}, err
	}
	return datacontract.CursorBinding{
		Command:       catalogue.UpdatesPendingCommandID,
		SchemaVersion: schemaVersion,
		FilterSHA256:  digest,
	}, nil
}

// internalDeadline derives the backend collection
// deadline from the parent deadline: the parent expiry
// minus a render reserve (10% of the remaining time,
// clamped to [5ms, 5s] and at most half the remainder).
// The backend stops at the internal deadline and returns
// a source-known timeout partial while the parent context
// is still live, so the runner — which discards results
// produced past its own deadline wholesale — accepts the
// partial. Without a parent deadline the context is
// returned unchanged.
func internalDeadline(parent context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := parent.Deadline()
	if !ok {
		return parent, func() {}
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return parent, func() {}
	}
	reserve := remaining / 10
	if reserve > 5*time.Second {
		reserve = 5 * time.Second
	}
	if reserve < 5*time.Millisecond {
		reserve = 5 * time.Millisecond
	}
	if reserve > remaining/2 {
		reserve = remaining / 2
	}
	return context.WithDeadline(parent, deadline.Add(-reserve))
}

// Execute runs the command. Parameter validation —
// including cursor decoding against its binding — happens
// before any backend call. collected_at is the moment
// collection started, captured before the backend walk.
func (c *Command) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	params, err := parseListParams(raw)
	if err != nil {
		return nil, err
	}
	if c == nil || c.backend == nil {
		return nil, executionFailed()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if params.cursor != "" {
		binding, err := cursorBinding(params)
		if err != nil {
			return nil, err
		}
		if _, err := decodeCursor(params.cursor, binding); err != nil {
			return nil, err
		}
	}
	backendCtx, cancel := internalDeadline(ctx)
	defer cancel()
	c.mu.Lock()
	// collected_at is captured after the single-flight
	// lock, immediately before the backend walk, so cache
	// age never includes lock-wait time. Cursor
	// pre-validation above stays before the lock.
	collectedAt := c.now()
	result, backendErr := c.backend.List(backendCtx, ctx, requestOptions{includeTitles: params.includeTitles})
	c.mu.Unlock()
	if backendErr != nil {
		if result.sourceKnown() && result.timedOut && ctx.Err() == nil {
			// The internal deadline struck after the
			// source was determined, with the parent
			// deadline still ahead: render the
			// well-formed partial.
			return c.renderTimedOut(params, result, collectedAt)
		}
		return nil, backendErr
	}
	if result.timedOut {
		if ctx.Err() != nil {
			// The parent deadline itself expired (for
			// example a synchronous search overran both
			// deadlines): wholesale timeout, as the
			// runner would discard the result anyway.
			return nil, ctx.Err()
		}
		if result.sourceKnown() {
			return c.renderTimedOut(params, result, collectedAt)
		}
		return nil, executionFailed()
	}
	data, err := c.render(params, result, collectedAt)
	if err != nil {
		return nil, err
	}
	serialised, err := json.Marshal(data)
	if err != nil {
		return nil, executionFailed()
	}
	if len(serialised) > outputCapBytes {
		return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
	}
	return data, nil
}

// renderTimedOut renders a deadline partial: the backend
// result plus a timeout entry when the item set is known.
// If even that partial cannot be represented within the
// output cap, the refusal is execution_timeout wholesale.
func (c *Command) renderTimedOut(params listParams, result backendResult, collectedAt time.Time) (any, error) {
	result.aggregated = append(result.aggregated,
		datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
	data, err := c.render(params, result, collectedAt)
	if err != nil {
		return nil, err
	}
	serialised, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	if len(serialised) > outputCapBytes {
		return nil, context.DeadlineExceeded
	}
	return data, nil
}

type candidate struct {
	item  Item
	tuple [3]string // category, severity, update_id
	// raw is the neutral record, for aggregated-entry rules
	// that depend on stated-vs-absent source values.
	raw record
	// entries are this candidate's own truncation entries,
	// emitted only if the candidate survives filtering and
	// the internal cap (mirroring absentFieldEntries).
	entries []datacontract.Unavailable
}

func (c *Command) render(params listParams, result backendResult, collectedAt time.Time) (Data, error) {
	unavailable := append([]datacontract.Unavailable{}, result.aggregated...)

	data := Data{
		Source: result.source,
		Page:   Page{Limit: params.limit},
	}
	if !result.itemsKnown || result.source == sourceUnknown {
		data.Source = result.source
		if data.Source == "" {
			data.Source = sourceUnknown
		}
		data.CacheUpdatedAt = nil
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "cache_updated_at", Reason: datacontract.ReasonSourceUnavailable})
		applyReboot(&data, result, &unavailable)
		data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
		return data, nil
	}

	// Deduplicate by update_id, first in source order wins;
	// a duplicate that disagrees on any field is invalid.
	seen := map[string]candidate{}
	var candidates []candidate
	disagree := false
	for _, rec := range result.records {
		if rec.updateID == "" || len(rec.updateID) > maxUpdateIDBytes {
			unavailable = append(unavailable,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
			continue
		}
		item, tuple, entries := renderRecord(rec, params)
		cand := candidate{item: item, tuple: tuple, raw: rec, entries: entries}
		if prior, dup := seen[rec.updateID]; dup {
			if !sameRecord(prior.raw, rec) {
				disagree = true
			}
			continue
		}
		seen[rec.updateID] = cand
		candidates = append(candidates, cand)
	}
	if disagree {
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
	}

	// Category filter first, then the pinned order, then
	// the 5000-item cap.
	filtered := make([]candidate, 0, len(candidates))
	for _, cand := range candidates {
		if params.category == categoryAll || cand.item.Category == params.category {
			filtered = append(filtered, cand)
		}
	}
	slices.SortStableFunc(filtered, func(a, b candidate) int {
		return compareTuple(a.tuple, b.tuple)
	})
	if len(filtered) > maxItems {
		filtered = filtered[:maxItems]
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}

	// Per-survivor entries: truncation entries ride with
	// their candidate and surface only for items that
	// survived filtering and the cap.
	for _, cand := range filtered {
		unavailable = append(unavailable, cand.entries...)
		unavailable = append(unavailable, absentFieldEntries(cand, params)...)
	}

	if result.cacheKnown {
		stamp := result.cacheUpdatedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
		data.CacheUpdatedAt = &stamp
		age := int64(collectedAt.UTC().Truncate(time.Second).Sub(result.cacheUpdatedAt.UTC().Truncate(time.Second)) / time.Second)
		if age < 0 {
			age = 0
		}
		data.CacheAgeSeconds = &age
	} else {
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "cache_updated_at", Reason: datacontract.ReasonSourceUnavailable})
	}
	applyReboot(&data, result, &unavailable)

	binding, err := cursorBinding(params)
	if err != nil {
		return Data{}, err
	}
	cursor, err := decodeCursor(params.cursor, binding)
	if err != nil {
		return Data{}, err
	}
	start := cursorStart(cursor, filtered)
	end := min(start+params.limit, len(filtered))
	pageItems := make([]Item, 0, end-start)
	for _, cand := range filtered[start:end] {
		pageItems = append(pageItems, cand.item)
	}
	data.Items = pageItems
	data.Page.Limit = params.limit
	data.Page.Returned = len(pageItems)
	data.Page.Truncated = end < len(filtered)
	if data.Page.Truncated {
		next, err := encodeCursor(binding, filtered, end-1)
		if err != nil {
			return Data{}, err
		}
		data.Page.NextCursor = &next
	}
	data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
	return data, nil
}

func applyReboot(data *Data, result backendResult, unavailable *[]datacontract.Unavailable) {
	data.RebootPending = result.rebootPending
	if result.rebootPending == nil && result.source == sourceUnknown {
		// Platform backends add their specific
		// reboot_pending entry via setReboot (a source
		// determination failure still stat'ed the marker);
		// only add the not_supported entry when none exists.
		for _, entry := range *unavailable {
			if entry.Field == "reboot_pending" {
				return
			}
		}
		*unavailable = append(*unavailable,
			datacontract.Unavailable{Field: "reboot_pending", Reason: datacontract.ReasonNotSupported})
	}
}

// absentFieldEntries emits the aggregated entries for
// fields a returned item lacks. Titles suppressed by
// request and titles the source does not state carry no
// entry; Linux per-item fields the pinned evidence does
// not state are not_supported.
func absentFieldEntries(cand candidate, params listParams) []datacontract.Unavailable {
	var entries []datacontract.Unavailable
	add := func(field string, reason datacontract.Reason) {
		entries = append(entries, datacontract.Unavailable{Field: field, Reason: reason})
	}
	item := cand.item
	if item.Source != sourceWindowsUpdate {
		add("items.published_at", datacontract.ReasonNotSupported)
		add("items.reboot_required", datacontract.ReasonNotSupported)
	} else if item.RebootRequired == nil {
		add("items.reboot_required", datacontract.ReasonSourceUnavailable)
	}
	_ = params
	return entries
}

func sameRecord(a, b record) bool {
	return a.title == b.title && a.titleKnown == b.titleKnown &&
		a.category == b.category && a.severity == b.severity &&
		a.packageName == b.packageName && a.packageKnown == b.packageKnown &&
		a.installedVersion == b.installedVersion && a.installedKnown == b.installedKnown &&
		a.availableVersion == b.availableVersion && a.availableKnown == b.availableKnown &&
		a.publishedKnown == b.publishedKnown && a.publishedAt.Equal(b.publishedAt) &&
		rebootEqual(a.rebootRequired, b.rebootRequired)
}

func rebootEqual(a, b *bool) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// renderRecord maps one neutral record to its item shape
// plus its own truncation entries.
func renderRecord(rec record, params listParams) (Item, [3]string, []datacontract.Unavailable) {
	var entries []datacontract.Unavailable
	add := func(field string, reason datacontract.Reason) {
		entries = append(entries, datacontract.Unavailable{Field: field, Reason: reason})
	}
	cleanBytes := func(value string, maxBytes int, field string) string {
		value = sanitiseText(value)
		if len(value) > maxBytes {
			add(field, datacontract.ReasonTruncated)
			value = truncateUTF8Bytes(value, maxBytes)
		}
		return value
	}

	item := Item{
		UpdateID: rec.updateID,
		Category: normaliseCategory(rec.category),
		Severity: normaliseSeverity(rec.severity),
		Source:   rec.source,
	}
	if params.includeTitles && rec.titleKnown {
		title := cleanBytes(rec.title, maxTitleBytes, "items.title")
		item.Title = &title
	}
	if params.includeTitles && rec.titleFailed {
		add("items.title", datacontract.ReasonSourceUnavailable)
	}
	if rec.packageKnown {
		name := cleanBytes(rec.packageName, maxPackageNameBytes, "items.package_name")
		item.PackageName = &name
	}
	if rec.installedKnown {
		v := cleanBytes(rec.installedVersion, maxVersionBytes, "items.installed_version")
		item.InstalledVersion = &v
	}
	if rec.availableKnown {
		v := cleanBytes(rec.availableVersion, maxVersionBytes, "items.available_version")
		item.AvailableVersion = &v
	}
	if rec.publishedKnown {
		stamp := rec.publishedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
		item.PublishedAt = &stamp
	}
	item.RebootRequired = rec.rebootRequired

	tuple := [3]string{item.Category, item.Severity, item.UpdateID}
	return item, tuple, entries
}

func normaliseCategory(category string) string {
	switch category {
	case categorySecurity, categoryCritical, categoryOther:
		return category
	}
	return categoryOther
}

func normaliseSeverity(severity string) string {
	switch severity {
	case "critical", "high", "medium", "low", "none", "unknown":
		return severity
	}
	return "unknown"
}

func categoryRank(category string) int {
	switch category {
	case categorySecurity:
		return 0
	case categoryCritical:
		return 1
	}
	return 2
}

func severityRank(severity string) int {
	switch severity {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	case "none":
		return 4
	}
	return 5
}

func compareTuple(a, b [3]string) int {
	if ra, rb := categoryRank(a[0]), categoryRank(b[0]); ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	if ra, rb := severityRank(a[1]), severityRank(b[1]); ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	return strings.Compare(a[2], b[2])
}

// sanitiseText replaces control characters (and invalid
// UTF-8, which decodes as U+FFFD) with '?'. Space is kept.
func sanitiseText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r == utf8.RuneError || unicode.IsControl(r) {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// truncateUTF8Bytes truncates to at most maxBytes bytes on
// a UTF-8 boundary.
func truncateUTF8Bytes(text string, maxBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	cut := text[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

// --- cursor codec ---
//
// Cursors are unsigned (tampering can only skip or repeat
// items the caller may already read), canonically encoded,
// and bound to command, schema version and the effective
// category/title flags through the binding digest. The
// payload carries the last returned ordering tuple when
// it fits the 512-char ceiling; for tuples too long to
// fit it carries the survivor offset plus a hash of the
// tuple instead (software.inventory precedent).

type cursorPayload struct {
	V             int      `json:"v"`
	Command       string   `json:"command"`
	SchemaVersion int      `json:"schema_version"`
	FilterSHA256  string   `json:"filter_sha256"`
	Key           []string `json:"key,omitempty"`
	Offset        int      `json:"offset,omitempty"`
	Hash          string   `json:"hash,omitempty"`
}

type decodedCursor struct {
	key    *[3]string
	offset int
	hash   string
}

func cursorInvalid() error {
	return rejection.New(rejection.CodeParametersInvalid, "cursor is invalid")
}

func tupleHash(tuple [3]string) string {
	raw, _ := json.Marshal(tuple[:])
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func encodeCursor(binding datacontract.CursorBinding, candidates []candidate, lastIndex int) (string, error) {
	tuple := candidates[lastIndex].tuple
	payload := cursorPayload{
		V:             1,
		Command:       binding.Command,
		SchemaVersion: binding.SchemaVersion,
		FilterSHA256:  binding.FilterSHA256,
		Key:           tuple[:],
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", cursorInvalid()
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	if len(encoded) <= maxCursorChars {
		return encoded, nil
	}
	payload.Key = nil
	payload.Offset = lastIndex + 1
	payload.Hash = tupleHash(tuple)
	raw, err = json.Marshal(payload)
	if err != nil {
		return "", cursorInvalid()
	}
	encoded = base64.RawURLEncoding.EncodeToString(raw)
	if len(encoded) > maxCursorChars {
		return "", cursorInvalid()
	}
	return encoded, nil
}

func decodeCursor(encoded string, binding datacontract.CursorBinding) (decodedCursor, error) {
	var out decodedCursor
	if encoded == "" {
		return out, nil
	}
	if len(encoded) > maxCursorChars {
		return out, cursorInvalid()
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return out, cursorInvalid()
	}
	var payload cursorPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return out, cursorInvalid()
	}
	if payload.V != 1 || payload.Command != binding.Command ||
		payload.SchemaVersion != binding.SchemaVersion ||
		payload.FilterSHA256 != binding.FilterSHA256 {
		return out, cursorInvalid()
	}
	canonical, err := json.Marshal(payload)
	if err != nil || !bytes.Equal(raw, canonical) {
		return out, cursorInvalid()
	}
	if payload.Key != nil {
		if len(payload.Key) != 3 || payload.Offset != 0 || payload.Hash != "" || payload.Key[2] == "" {
			return out, cursorInvalid()
		}
		switch payload.Key[0] {
		case categorySecurity, categoryCritical, categoryOther:
		default:
			return out, cursorInvalid()
		}
		switch payload.Key[1] {
		case "critical", "high", "medium", "low", "none", "unknown":
		default:
			return out, cursorInvalid()
		}
		var tuple [3]string
		copy(tuple[:], payload.Key)
		out.key = &tuple
		return out, nil
	}
	if payload.Offset < 1 || payload.Offset > maxItems || !isLowerHex64(payload.Hash) {
		return out, cursorInvalid()
	}
	out.offset = payload.Offset
	out.hash = payload.Hash
	return out, nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// cursorStart resolves a decoded cursor to a survivor
// index. An empty cursor starts at the beginning. A hash
// cursor whose item is gone resumes at the minted offset
// when within the table, and otherwise clamps to the end.
func cursorStart(cursor decodedCursor, candidates []candidate) int {
	if cursor.key != nil {
		start := 0
		for start < len(candidates) && compareTuple(candidates[start].tuple, *cursor.key) <= 0 {
			start++
		}
		return start
	}
	if cursor.hash != "" {
		for i, cand := range candidates {
			if tupleHash(cand.tuple) == cursor.hash {
				return i + 1
			}
		}
		if cursor.offset <= len(candidates) {
			return cursor.offset
		}
		return len(candidates)
	}
	return 0
}
