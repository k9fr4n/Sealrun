// Package softwareinventory implements the native
// read-only software.inventory command: a bounded,
// deduplicated, paginated view of machine-wide registered
// software from the platform package sources that can be
// read with the standard library only. It never installs,
// removes or repairs anything, never returns uninstall
// commands, product codes, licence data, or registry subkey
// names, never walks the filesystem, and never contacts
// the privileged helper. Install paths are read only when
// the request asks for them; the pipeline has already
// refused the job unless local policy opted in before
// Execute is reached. The rendering carries no build tag so
// both CI systems test it; the per-OS files only wire the
// native read-only sources.
package softwareinventory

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
	maxItems            = 20000
	maxNameRunes        = 256
	maxPublisherRunes   = 256
	maxVersionRunes     = 128
	maxInstallPathRunes = 1024
	maxCursorChars      = 512
	outputCapBytes      = 262144
)

// Requested sources (closed set) and item sources.
const (
	sourceAll             = "all"
	sourceWindowsRegistry = "windows_registry"
	sourceDebian          = "debian"
	sourceRPM             = "rpm"
)

// Item is one software.inventory entry. Field order is the
// pinned JSON order; exactly these seven fields are emitted.
type Item struct {
	Name         string  `json:"name"`
	Publisher    *string `json:"publisher"`
	Version      *string `json:"version"`
	Architecture *string `json:"architecture"`
	Source       string  `json:"source"`
	InstalledAt  *string `json:"installed_at"`
	InstallPath  *string `json:"install_path"`
}

// Data is the software.inventory result.
type Data struct {
	datacontract.Envelope
	Items []Item            `json:"items"`
	Page  datacontract.Page `json:"page"`
}

// record is one software entry in platform-neutral form,
// before rendering. Presence flags separate "the source
// offered no usable value" from a present value; rendering
// applies trimming, sanitisation, caps and the aggregated
// unavailable rules on top. Backends emit records in
// deterministic source-read order (the dedup survivor rule
// relies on it) and only for entries they could identify;
// source-level failures are reported through the aggregated
// entries instead.
type record struct {
	name           string
	nameKnown      bool
	publisher      string
	publisherKnown bool
	version        string
	versionKnown   bool

	// arch is the mapped architecture value, or "" for a
	// known null (architecture-independent). archInvalid
	// marks a present but unmappable source value.
	arch        string
	archInvalid bool

	source string

	installedAt     time.Time
	installedKnown  bool
	installedReason datacontract.Reason

	installPath      string
	installPathKnown bool
}

// requestOptions carries the install-path switch from the
// validated parameters to the backend. It is false unless
// the effective parameters requested paths.
type requestOptions struct {
	includeInstallPaths bool
}

// Backend is the platform source. An error from List means
// the execution machinery failed wholesale (or the context
// expired); an unreadable source is reported through the
// aggregated entries with the job still succeeding.
type Backend interface {
	List(ctx context.Context, source string, opts requestOptions) ([]record, []datacontract.Unavailable, error)
}

// Command is the software.inventory implementation. The
// mutex serialises backend access, so at most one inventory
// execution runs at a time.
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
func (c *Command) ID() string { return catalogue.SoftwareInventoryCommandID }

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
// string, never null (merged service.list and process.list
// precedent — the schema subset rejects nulls).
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

// integerField reads a strict plain-integer JSON value: no
// fraction, exponent, sign-plus or leading zeros.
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
	source              string
	limit               int
	cursor              string
	includeInstallPaths bool
}

func parseListParams(raw json.RawMessage) (listParams, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return listParams{}, parametersInvalid()
	}
	params := listParams{source: sourceAll, limit: datacontract.DefaultLimit}
	for name := range fields {
		switch name {
		case "source", "limit", "cursor", "include_install_paths":
		default:
			return listParams{}, parametersInvalid()
		}
	}
	if value, present, err := stringField(fields, "source"); err != nil {
		return listParams{}, err
	} else if present {
		switch value {
		case sourceAll, sourceWindowsRegistry, sourceDebian, sourceRPM:
			params.source = value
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
	if value, present, err := boolField(fields, "include_install_paths"); err != nil {
		return listParams{}, err
	} else if present {
		params.includeInstallPaths = value
	}
	return params, nil
}

// cursorBinding computes the pagination binding for the
// effective source and install-path flag. Execute
// (pre-validation) and render (pagination) share this
// helper so the two paths can never diverge.
func cursorBinding(params listParams) (datacontract.CursorBinding, error) {
	effective, err := json.Marshal(struct {
		Source              string `json:"source"`
		IncludeInstallPaths bool   `json:"include_install_paths"`
	}{params.source, params.includeInstallPaths})
	if err != nil {
		return datacontract.CursorBinding{}, executionFailed()
	}
	digest, err := datacontract.FilterSHA256(effective)
	if err != nil {
		return datacontract.CursorBinding{}, err
	}
	return datacontract.CursorBinding{
		Command:       catalogue.SoftwareInventoryCommandID,
		SchemaVersion: schemaVersion,
		FilterSHA256:  digest,
	}, nil
}

// Execute runs the command. Parameter validation —
// including cursor decoding against its binding — happens
// before any backend call, so a malformed job never touches
// a package source. Cursor pre-validation is pure
// computation and runs outside the single-flight lock; the
// backend walk it guards stays serialised.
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
	c.mu.Lock()
	records, aggregated, backendErr := c.backend.List(ctx, params.source, requestOptions{
		includeInstallPaths: params.includeInstallPaths,
	})
	c.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if backendErr != nil {
		return nil, executionFailed()
	}
	data, err := c.render(params, records, aggregated)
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

// candidate is one rendered item plus the bookkeeping the
// aggregated unavailable rules need.
type candidate struct {
	item Item
	// Ordering/dedup tuple components: folded name, folded
	// publisher or empty, exact version or empty, source,
	// architecture or empty. Empty publisher/version/arch
	// means null.
	tuple [5]string
	// entries are this survivor's own unavailable entries
	// (truncations, unmappable architecture, misshapen
	// install date), emitted once per surviving candidate.
	entries []datacontract.Unavailable
}

func (c *Command) render(params listParams, records []record, aggregated []datacontract.Unavailable) (Data, error) {
	unavailable := append([]datacontract.Unavailable{}, aggregated...)
	if len(records) > maxItems {
		records = records[:maxItems]
		unavailable = append(unavailable, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}

	// Render candidates, skipping nameless entries, then
	// deduplicate by exact key keeping the first survivor
	// in source-read order.
	candidates := make([]candidate, 0, len(records))
	seen := make(map[[5]string]struct{}, len(records))
	anyDebian := false
	for _, rec := range records {
		item, tuple, fieldEntries, skipEntry := renderRecord(rec, params)
		if item == nil {
			unavailable = append(unavailable, skipEntry)
			continue
		}
		if _, dup := seen[tuple]; dup {
			continue
		}
		seen[tuple] = struct{}{}
		candidates = append(candidates, candidate{item: *item, tuple: tuple, entries: fieldEntries})
		if rec.source == sourceDebian {
			anyDebian = true
		}
	}

	slices.SortStableFunc(candidates, func(a, b candidate) int {
		return compareTuple(a.tuple, b.tuple)
	})

	for _, cand := range candidates {
		unavailable = append(unavailable, cand.entries...)
		unavailable = append(unavailable, candidateEntries(cand.item, params)...)
	}
	if anyDebian {
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items.publisher", Reason: datacontract.ReasonNotSupported},
			datacontract.Unavailable{Field: "items.installed_at", Reason: datacontract.ReasonNotSupported},
		)
		if params.includeInstallPaths {
			unavailable = append(unavailable,
				datacontract.Unavailable{Field: "items.install_path", Reason: datacontract.ReasonNotSupported})
		}
	}

	binding, err := cursorBinding(params)
	if err != nil {
		return Data{}, err
	}
	cursor, err := decodeCursor(params.cursor, binding)
	if err != nil {
		return Data{}, err
	}
	start := cursorStart(cursor, candidates)
	end := min(start+params.limit, len(candidates))
	pageItems := make([]Item, 0, end-start)
	for _, cand := range candidates[start:end] {
		pageItems = append(pageItems, cand.item)
	}
	page := datacontract.Page{Limit: params.limit, Returned: len(pageItems), Truncated: end < len(candidates)}
	if page.Truncated {
		next, err := encodeCursor(binding, candidates, end-1)
		if err != nil {
			return Data{}, err
		}
		page.NextCursor = &next
	}
	if pageItems == nil {
		pageItems = []Item{}
	}
	return Data{
		Envelope: datacontract.NewEnvelope(schemaVersion, c.now(), unavailable),
		Items:    pageItems,
		Page:     page,
	}, nil
}

// renderRecord maps one neutral record to its item shape.
// A nil item means the entry is nameless and the caller
// must skip it with the returned entry. Otherwise the
// returned entries are the survivor's own unavailable
// entries (field truncations, unmappable architecture,
// misshapen install date).
func renderRecord(rec record, params listParams) (*Item, [5]string, []datacontract.Unavailable, datacontract.Unavailable) {
	skip := datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData}
	if !rec.nameKnown {
		return nil, [5]string{}, nil, skip
	}
	var entries []datacontract.Unavailable
	add := func(field string, reason datacontract.Reason) {
		entries = append(entries, datacontract.Unavailable{Field: field, Reason: reason})
	}
	clean := func(value string, maxRunes int, field string) string {
		value = sanitiseText(strings.TrimSpace(value))
		if utf8.RuneCountInString(value) > maxRunes {
			add(field, datacontract.ReasonTruncated)
			value = truncateRunes(value, maxRunes)
		}
		return value
	}

	name := clean(rec.name, maxNameRunes, "items.name")
	if name == "" {
		return nil, [5]string{}, nil, skip
	}
	item := Item{Name: name, Source: rec.source}

	publisher := ""
	if rec.source != sourceDebian && rec.publisherKnown {
		publisher = clean(rec.publisher, maxPublisherRunes, "items.publisher")
		if publisher != "" {
			p := publisher
			item.Publisher = &p
		}
	}

	version := ""
	if rec.versionKnown {
		version = clean(rec.version, maxVersionRunes, "items.version")
		if version != "" {
			v := version
			item.Version = &v
		}
	}

	arch := ""
	switch rec.arch {
	case "x86", "x86_64", "arm64":
		arch = rec.arch
		a := arch
		item.Architecture = &a
	}
	if rec.archInvalid {
		add("items.architecture", datacontract.ReasonInvalidSourceData)
	}

	if rec.installedKnown {
		stamp := rec.installedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
		item.InstalledAt = &stamp
	} else if rec.source != sourceDebian {
		reason := rec.installedReason
		if reason == "" {
			reason = datacontract.ReasonSourceUnavailable
		}
		add("items.installed_at", reason)
	}

	if params.includeInstallPaths && rec.source != sourceDebian && rec.installPathKnown {
		path := clean(rec.installPath, maxInstallPathRunes, "items.install_path")
		if path != "" {
			item.InstallPath = &path
		}
	}

	tuple := [5]string{
		foldString(name),
		foldString(publisher),
		version,
		rec.source,
		arch,
	}
	return &item, tuple, entries, datacontract.Unavailable{}
}

// candidateEntries collects the per-survivor aggregated
// entries for fields that are simply absent. The envelope
// deduplicates identical entries, so one entry per field
// and reason per result emerges. Install-date absence is
// carried per record (its reason distinguishes missing from
// misshapen) and emitted from renderRecord instead.
func candidateEntries(item Item, params listParams) []datacontract.Unavailable {
	var entries []datacontract.Unavailable
	add := func(field string, reason datacontract.Reason) {
		entries = append(entries, datacontract.Unavailable{Field: field, Reason: reason})
	}
	if item.Source != sourceDebian && item.Publisher == nil {
		add("items.publisher", datacontract.ReasonSourceUnavailable)
	}
	if item.Version == nil {
		add("items.version", datacontract.ReasonSourceUnavailable)
	}
	if params.includeInstallPaths && item.Source != sourceDebian && item.InstallPath == nil {
		add("items.install_path", datacontract.ReasonSourceUnavailable)
	}
	return entries
}

// compareTuple is the pinned total order over tuple
// components: folded name ascending, folded publisher with
// null (empty) last, exact version with null last, source
// ascending, architecture with null last.
func compareTuple(a, b [5]string) int {
	if c := compareNullsLastString(a[0], b[0], false); c != 0 {
		return c
	}
	if c := compareNullsLastString(a[1], b[1], true); c != 0 {
		return c
	}
	if c := compareNullsLastString(a[2], b[2], true); c != 0 {
		return c
	}
	if c := strings.Compare(a[3], b[3]); c != 0 {
		return c
	}
	return compareNullsLastString(a[4], b[4], true)
}

func compareNullsLastString(a, b string, nullLast bool) int {
	if nullLast {
		if a == "" && b == "" {
			return 0
		}
		if a == "" {
			return 1
		}
		if b == "" {
			return -1
		}
	}
	return strings.Compare(a, b)
}

// foldString maps s to its Unicode simple-fold canonical
// form: every rune replaced by the smallest rune in its
// SimpleFold orbit. strings.EqualFold agrees exactly when
// the folded forms are equal.
func foldString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(m)
	}
	return b.String()
}

// sanitiseText replaces control characters (and invalid
// UTF-8, which decodes as U+FFFD) with '?'.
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

func truncateRunes(text string, maxRunes int) string {
	count := 0
	for i := range text {
		if count == maxRunes {
			return text[:i]
		}
		count++
	}
	return text
}

// --- cursor codec ---
//
// Cursors are unsigned (tampering can only skip or repeat
// items the caller may already read), canonically encoded,
// and bound to command, schema version and the effective
// source/include flags through the binding digest — the
// datacontract cursor discipline. The payload carries the
// last returned ordering tuple when it fits the 512-char
// ceiling; for tuples too long to fit it carries the
// survivor offset plus a hash of the tuple instead, and
// resume resolves through the hash (see cursorStart).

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
	key    *[5]string
	offset int
	hash   string
}

func cursorInvalid() error {
	return rejection.New(rejection.CodeParametersInvalid, "cursor is invalid")
}

func tupleHash(tuple [5]string) string {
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
		if len(payload.Key) != 5 || payload.Offset != 0 || payload.Hash != "" || payload.Key[0] == "" {
			return out, cursorInvalid()
		}
		switch payload.Key[3] {
		case sourceWindowsRegistry, sourceDebian, sourceRPM:
		default:
			return out, cursorInvalid()
		}
		switch payload.Key[4] {
		case "", "x86", "x86_64", "arm64":
		default:
			return out, cursorInvalid()
		}
		var tuple [5]string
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
// when that is within the table, and otherwise clamps to
// the end (an empty next page), mirroring the key form
// past the last item — never back to the beginning.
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
