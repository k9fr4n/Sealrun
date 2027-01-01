// Package logsquery implements the native read-only
// logs.query command: a bounded, paginated, metadata-first
// query over enumerated operating-system log sources.
//
// The server selects among compiled enums only; every query
// string and file path is compiled into the binary or built
// locally from validated values. Message text is returned
// only when the caller requested it (local policy has
// already authorised that request in the pipeline); the
// backend does not render message text at all otherwise.
// No redaction is performed or promised.
package logsquery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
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
	schemaVersion = 1

	maxEventIDBytes   = 128
	maxProviderBytes  = 256
	maxMessageBytes   = 1024
	outputCapBytes    = 131072
	maxCursorChars    = 512
	clockSkewTolerate = 300 * time.Second
)

// Level ranks in ascending severity order.
const (
	levelDebug = iota
	levelInfo
	levelWarning
	levelError
	levelCritical
)

var levelNames = [5]string{"debug", "info", "warning", "error", "critical"}

func levelRankOf(name string) (int, bool) {
	for rank, candidate := range levelNames {
		if candidate == name {
			return rank, true
		}
	}
	return 0, false
}

// Item is one logs.query entry. Field order is the pinned
// JSON order; exactly these seven fields are emitted.
type Item struct {
	Timestamp        string  `json:"timestamp"`
	Source           string  `json:"source"`
	Level            string  `json:"level"`
	EventID          *string `json:"event_id"`
	Provider         *string `json:"provider"`
	Message          *string `json:"message"`
	MessageTruncated bool    `json:"message_truncated"`
}

// Data is the logs.query result.
type Data struct {
	datacontract.Envelope
	Source      string            `json:"source"`
	WindowStart string            `json:"window_start"`
	WindowEnd   string            `json:"window_end"`
	Items       []Item            `json:"items"`
	Page        datacontract.Page `json:"page"`
}

// rawEntry is one log entry in platform-neutral form before
// rendering. The fingerprint is a backend-internal SHA-256
// of the raw record bytes; it is never returned.
type rawEntry struct {
	ts       time.Time
	level    int
	eventID  *string
	provider *string
	message  *string
	fp       [32]byte
}

// backendResult is one backend collection outcome.
type backendResult struct {
	entries     []rawEntry
	unavailable []datacontract.Unavailable
	// scanCapped reports a backend scan cap (candidate
	// events examined, tail or line caps) stopped the
	// scan before the source was exhausted.
	scanCapped bool
	timedOut   bool
}

// Backend is the platform log source.
type Backend interface {
	Query(ctx context.Context, source string, start, end time.Time, minLevel int, includeMessage bool) (backendResult, error)
}

// Command is the logs.query implementation.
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
func (c *Command) ID() string { return catalogue.LogsQueryCommandID }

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

// stringField reads a strict JSON string field. The literal
// null is rejected: this command's cursor and enums never
// accept null (the paginated sibling convention).
func stringField(fields map[string]json.RawMessage, name string) (string, bool, error) {
	raw, present := fields[name]
	if !present {
		return "", false, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", true, parametersInvalid()
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, parametersInvalid()
	}
	return value, true, nil
}

// intField reads a strict plain-integer field: decimal
// digits with an optional sign, no fraction or exponent.
func intField(fields map[string]json.RawMessage, name string) (int64, bool, error) {
	raw, present := fields[name]
	if !present {
		return 0, false, nil
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return 0, true, parametersInvalid()
	}
	start := 0
	if text[0] == '-' || text[0] == '+' {
		start = 1
	}
	if start == len(text) {
		return 0, true, parametersInvalid()
	}
	for i := start; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, true, parametersInvalid()
		}
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, true, parametersInvalid()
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

type queryParams struct {
	source         string
	windowSeconds  int64
	minLevel       int
	limit          int
	cursor         string
	includeMessage bool
}

var logSources = map[string]bool{
	"system": true, "security": true, "application": true, "auth": true, "journal": true,
}

// parseQueryParams validates the parameter object strictly
// and applies the pinned defaults for absent fields. No
// value is normalised, trimmed, lower-cased or coerced.
func parseQueryParams(raw json.RawMessage) (queryParams, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return queryParams{}, parametersInvalid()
	}
	for name := range fields {
		switch name {
		case "source", "window_seconds", "min_level", "limit", "cursor", "include_message":
		default:
			return queryParams{}, parametersInvalid()
		}
	}
	params := queryParams{
		source:        "system",
		windowSeconds: 3600,
		minLevel:      levelWarning,
		limit:         100,
	}
	if value, present, err := stringField(fields, "source"); err != nil {
		return queryParams{}, err
	} else if present {
		if !logSources[value] {
			return queryParams{}, parametersInvalid()
		}
		params.source = value
	}
	if value, present, err := intField(fields, "window_seconds"); err != nil {
		return queryParams{}, err
	} else if present {
		if value < 60 || value > 86400 {
			return queryParams{}, parametersInvalid()
		}
		params.windowSeconds = value
	}
	if value, present, err := stringField(fields, "min_level"); err != nil {
		return queryParams{}, err
	} else if present {
		rank, ok := levelRankOf(value)
		if !ok {
			return queryParams{}, parametersInvalid()
		}
		params.minLevel = rank
	}
	if value, present, err := intField(fields, "limit"); err != nil {
		return queryParams{}, err
	} else if present {
		if value < 1 || value > 200 {
			return queryParams{}, parametersInvalid()
		}
		params.limit = int(value)
	}
	if value, present, err := stringField(fields, "cursor"); err != nil {
		return queryParams{}, err
	} else if present {
		if utf8.RuneCountInString(value) > maxCursorChars {
			return queryParams{}, parametersInvalid()
		}
		params.cursor = value
	}
	if value, present, err := boolField(fields, "include_message"); err != nil {
		return queryParams{}, err
	} else if present {
		params.includeMessage = value
	}
	return params, nil
}

// internalDeadline derives the backend collection deadline
// from the parent deadline (reserve 10% clamped to
// [5ms, 5s], at most half the remainder), mirroring the
// sibling inventory commands.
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

// Execute runs the command. Parameter validation happens
// before any backend call; collected_at is captured after
// the single-flight lock, immediately before collection.
// A cursor page re-scans the fixed window of its first
// page; a first page fixes the window ending now.
func (c *Command) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	params, err := parseQueryParams(raw)
	if err != nil {
		return nil, err
	}
	if c == nil || c.backend == nil {
		return nil, executionFailed()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	effectiveCap := datacontract.OutputCapFromContext(ctx, outputCapBytes)
	if effectiveCap > outputCapBytes {
		effectiveCap = outputCapBytes
	}
	if effectiveCap <= 0 {
		effectiveCap = outputCapBytes
	}
	backendCtx, cancel := internalDeadline(ctx)
	defer cancel()
	c.mu.Lock()
	collectedAt := c.now().UTC().Truncate(time.Second)
	windowEnd := collectedAt
	windowStart := windowEnd.Add(-time.Duration(params.windowSeconds) * time.Second)
	var cursor *cursorState
	if params.cursor != "" {
		state, err := decodeCursor(params.cursor)
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		cursor = &state
		windowStart, windowEnd = state.windowStart, state.windowEnd
		if bindingHash(params, windowStart, windowEnd) != state.bind {
			c.mu.Unlock()
			return nil, parametersInvalid()
		}
	}
	result, backendErr := c.backend.Query(backendCtx, params.source, windowStart, windowEnd, params.minLevel, params.includeMessage)
	c.mu.Unlock()
	if backendErr != nil {
		if result.timedOut && ctx.Err() == nil {
			return c.render(params, result, collectedAt, windowStart, windowEnd, cursor, effectiveCap)
		}
		return nil, backendErr
	}
	if result.timedOut && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return c.render(params, result, collectedAt, windowStart, windowEnd, cursor, effectiveCap)
}

// render filters, sorts and paginates one backend outcome
// into the pinned result shape under the effective byte cap.
func (c *Command) render(params queryParams, result backendResult, collectedAt, windowStart, windowEnd time.Time, cursor *cursorState, effectiveCap int) (any, error) {
	unavailable := append([]datacontract.Unavailable{}, result.unavailable...)
	if result.timedOut {
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
	}
	entries := make([]rawEntry, 0, len(result.entries))
	for _, entry := range result.entries {
		entry.ts = entry.ts.UTC().Truncate(time.Second)
		if entry.level < params.minLevel {
			continue
		}
		if entry.ts.Before(windowStart) || !entry.ts.Before(windowEnd) {
			continue
		}
		entries = append(entries, entry)
	}
	sortEntries(entries)

	start := 0
	if cursor != nil {
		// Position resumption: skip exactly the items the
		// cursor counts as already returned. On a static
		// source the prefix fingerprint chain matches and
		// every matching item is returned exactly once;
		// on a mutated source an item may repeat or be
		// skipped, which the contract documents.
		start = cursor.returned
		if start > len(entries) {
			start = len(entries)
		}
	}
	end := min(start+params.limit, len(entries))
	pageEntries := entries[start:end]
	items := make([]Item, 0, len(pageEntries))
	for _, entry := range pageEntries {
		items = append(items, renderItem(params, entry))
	}
	more := end < len(entries)

	data := Data{
		Source:      params.source,
		WindowStart: windowStart.UTC().Format(time.RFC3339),
		WindowEnd:   windowEnd.UTC().Format(time.RFC3339),
	}
	// Byte-budget page shortening: drop items from the end
	// until the serialised result fits the effective cap.
	// Dropped items remain reachable through next_cursor.
	byteDropped := false
	for {
		returned := items
		if returned == nil {
			returned = []Item{}
		}
		data.Items = returned
		page := datacontract.Page{Limit: params.limit, Returned: len(returned)}
		data.Page = page
		data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
		serialised, err := json.Marshal(data)
		if err != nil {
			return nil, executionFailed()
		}
		if len(serialised) <= effectiveCap {
			break
		}
		if len(items) == 0 {
			return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
		}
		items = items[:len(items)-1]
		end--
		if !byteDropped {
			unavailable = append(unavailable,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
		}
		byteDropped = true
		more = true
	}
	data.Page.Truncated = byteDropped || (result.scanCapped && len(data.Items) < params.limit)
	if more && end > 0 {
		state := cursorState{
			version:     1,
			bind:        bindingHash(params, windowStart, windowEnd),
			windowStart: windowStart,
			windowEnd:   windowEnd,
			returned:    end,
			tupleCount:  tupleCountUpTo(entries[:end]),
			tupleHash:   tupleHash(entries[end-1]),
			prefixHash:  prefixHash(entries[:end]),
		}
		encoded, err := encodeCursor(state)
		if err != nil {
			return nil, executionFailed()
		}
		data.Page.NextCursor = &encoded
	}
	data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
	return data, nil
}

// renderItem converts one raw entry to its result item,
// applying the pinned text cleaning and byte caps.
func renderItem(params queryParams, entry rawEntry) Item {
	item := Item{
		Timestamp: entry.ts.UTC().Format(time.RFC3339),
		Source:    params.source,
		Level:     levelNames[entry.level],
	}
	if entry.eventID != nil {
		value := truncateUTF8Bytes(cleanText(*entry.eventID), maxEventIDBytes)
		item.EventID = &value
	}
	if entry.provider != nil {
		value := truncateUTF8Bytes(cleanText(*entry.provider), maxProviderBytes)
		item.Provider = &value
	}
	if params.includeMessage && entry.message != nil {
		cleaned := cleanText(*entry.message)
		value := truncateUTF8Bytes(cleaned, maxMessageBytes)
		item.Message = &value
		item.MessageTruncated = len(cleaned) > maxMessageBytes
	}
	return item
}

// sortEntries orders by timestamp descending, source
// ascending (constant within one query), event_id ascending
// bytewise with nulls last, provider ascending bytewise
// with nulls last, severity rank descending, then raw
// fingerprint ascending as the stable tiebreak.
func sortEntries(entries []rawEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if !a.ts.Equal(b.ts) {
			return a.ts.After(b.ts)
		}
		if cmpNullableString(a.eventID, b.eventID) != 0 {
			return cmpNullableString(a.eventID, b.eventID) < 0
		}
		if cmpNullableString(a.provider, b.provider) != 0 {
			return cmpNullableString(a.provider, b.provider) < 0
		}
		if a.level != b.level {
			return a.level > b.level
		}
		return bytes.Compare(a.fp[:], b.fp[:]) < 0
	})
}

// cmpNullableString compares nullable strings ascending
// with nulls last.
func cmpNullableString(a, b *string) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return 1
	}
	if b == nil {
		return -1
	}
	return strings.Compare(*a, *b)
}

// cleanText replaces invalid UTF-8 with U+FFFD and strips
// control characters other than tab. No other
// transformation is applied; in particular there is no
// redaction.
func cleanText(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if r == utf8.RuneError {
			b.WriteRune(utf8.RuneError)
			continue
		}
		if unicode.IsControl(r) && r != '\t' {
			continue
		}
		b.WriteRune(r)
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

func strPtr(value string) *string { return &value }

func itemsUnavailable(reason datacontract.Reason) []datacontract.Unavailable {
	return []datacontract.Unavailable{{Field: "items", Reason: reason}}
}

// fingerprintOf hashes raw record bytes for the internal
// ordering tiebreak. The value is never returned.
func fingerprintOf(raw []byte) [32]byte {
	return sha256.Sum256(raw)
}

// bindingHash hashes the canonical effective filter set
// plus the fixed first-page window. Limit is deliberately
// excluded: page size may change between pages.
func bindingHash(params queryParams, windowStart, windowEnd time.Time) string {
	h := sha256.New()
	io.WriteString(h, params.source)
	io.WriteString(h, "\x00"+strconv.FormatInt(params.windowSeconds, 10))
	io.WriteString(h, "\x00"+levelNames[params.minLevel])
	io.WriteString(h, "\x00"+strconv.FormatBool(params.includeMessage))
	io.WriteString(h, "\x00"+windowStart.UTC().Format(time.RFC3339))
	io.WriteString(h, "\x00"+windowEnd.UTC().Format(time.RFC3339))
	return hex.EncodeToString(h.Sum(nil))
}

// tupleHash identifies one sort tuple (timestamp, event_id,
// provider, level) without retaining any provider string.
func tupleHash(entry rawEntry) string {
	h := sha256.New()
	io.WriteString(h, entry.ts.UTC().Format(time.RFC3339))
	io.WriteString(h, "\x00"+nullableTag(entry.eventID))
	io.WriteString(h, "\x00"+nullableTag(entry.provider))
	io.WriteString(h, "\x00"+levelNames[entry.level])
	return hex.EncodeToString(h.Sum(nil))
}

func nullableTag(value *string) string {
	if value == nil {
		return "n"
	}
	return "v" + *value
}

// tupleCountUpTo counts the entries sharing the last
// entry's tuple among the returned prefix.
func tupleCountUpTo(entries []rawEntry) int {
	if len(entries) == 0 {
		return 0
	}
	last := tupleHash(entries[len(entries)-1])
	count := 0
	for _, entry := range entries {
		if tupleHash(entry) == last {
			count++
		}
	}
	return count
}

// prefixHash chains the fingerprints of a returned prefix
// in order, so a resumed scan can recognise the static
// source its cursor was issued from.
func prefixHash(entries []rawEntry) string {
	h := sha256.New()
	for _, entry := range entries {
		h.Write(entry.fp[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}
