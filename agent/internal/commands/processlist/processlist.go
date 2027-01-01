// Package processlist implements the native read-only
// process.list command: a bounded, paginated view of the
// running process table. It never signals, suspends or
// otherwise acts on a process, never returns executable
// paths, environments, working directories, open files,
// connections, loaded modules, numeric owner identifiers or
// any other per-process detail beyond the eleven pinned item
// fields, and never contacts the privileged helper. Owner
// and command-line data are read only when the request asks
// for them; the pipeline has already refused the job unless
// local policy opted in before Execute is reached. The
// rendering carries no build tag so both CI systems test it;
// the per-OS files only wire the native read-only sources.
package processlist

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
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
	maxProcesses        = 32768
	maxNameRunes        = 256
	maxOwnerRunes       = 256
	maxCommandLineRunes = 1024
	maxCursorChars      = 512
	outputCapBytes      = 131072
)

// Normalised process states (closed set).
const (
	stateRunning  = "running"
	stateSleeping = "sleeping"
	stateStopped  = "stopped"
	stateZombie   = "zombie"
	stateUnknown  = "unknown"
)

// Sort orders (closed set).
const (
	sortPID        = "pid"
	sortMemoryDesc = "memory_desc"
	sortCPUDesc    = "cpu_desc"
)

// Item is one process.list entry. Field order is the pinned
// JSON order; exactly these eleven fields are emitted.
type Item struct {
	PID                  int64   `json:"pid"`
	ParentPID            *int64  `json:"parent_pid"`
	Name                 string  `json:"name"`
	State                string  `json:"state"`
	StartedAt            *string `json:"started_at"`
	ResidentBytes        *int64  `json:"resident_bytes"`
	VirtualBytes         *int64  `json:"virtual_bytes"`
	CPUTimeMs            *int64  `json:"cpu_time_ms"`
	Owner                *string `json:"owner"`
	CommandLine          *string `json:"command_line"`
	CommandLineTruncated bool    `json:"command_line_truncated"`
}

// Data is the process.list result.
type Data struct {
	datacontract.Envelope
	Items []Item            `json:"items"`
	Page  datacontract.Page `json:"page"`
}

// record is one process in platform-neutral form, before
// rendering. A numeric field with known false renders null;
// reason, when set, adds one aggregated unavailable entry
// for the field. An empty reason with known false is a
// known-none null (for example a Linux kernel thread's
// missing resident size). Owner and command-line values are
// populated by a backend only when the request asked for
// them; rendering drops them unconditionally otherwise.
type record struct {
	pid       int64
	parentPID int64 // 0 renders null

	name  string
	state string

	startedAt     time.Time
	startedKnown  bool
	startedReason datacontract.Reason

	residentBytes  int64
	residentKnown  bool
	residentReason datacontract.Reason

	virtualBytes  int64
	virtualKnown  bool
	virtualReason datacontract.Reason

	cpuTimeMs int64
	cpuKnown  bool
	cpuReason datacontract.Reason

	owner       string
	ownerKnown  bool
	ownerReason datacontract.Reason

	commandLine          string
	commandLineKnown     bool
	commandLineReason    datacontract.Reason
	commandLineSourceCut bool
}

// requestOptions carries the two include switches from the
// validated parameters to the backend. Both are false unless
// the effective parameters requested the field.
type requestOptions struct {
	includeOwner       bool
	includeCommandLine bool
}

// Backend is the platform source. An error from List means
// the source failed wholesale; per-process degradation is
// reported through the records and the aggregated entries.
type Backend interface {
	List(ctx context.Context, opts requestOptions) ([]record, []datacontract.Unavailable, error)
}

// Command is the process.list implementation. The mutex
// serialises backend access, so at most one inventory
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
func (c *Command) ID() string { return catalogue.ProcessListCommandID }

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
// string, never null (merged service.list precedent).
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
	limit              int
	cursor             string
	sort               string
	includeOwner       bool
	includeCommandLine bool
}

func parseListParams(raw json.RawMessage) (listParams, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return listParams{}, parametersInvalid()
	}
	params := listParams{limit: datacontract.DefaultLimit, sort: sortPID}
	for name := range fields {
		switch name {
		case "limit", "cursor", "sort", "include_owner", "include_command_line":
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
	if value, present, err := stringField(fields, "sort"); err != nil {
		return listParams{}, err
	} else if present {
		switch value {
		case sortPID, sortMemoryDesc, sortCPUDesc:
			params.sort = value
		default:
			return listParams{}, parametersInvalid()
		}
	}
	if value, present, err := boolField(fields, "include_owner"); err != nil {
		return listParams{}, err
	} else if present {
		params.includeOwner = value
	}
	if value, present, err := boolField(fields, "include_command_line"); err != nil {
		return listParams{}, err
	} else if present {
		params.includeCommandLine = value
	}
	return params, nil
}

// cursorBinding computes the pagination binding for the
// effective sort and include flags. Execute (pre-validation)
// and render (pagination) share this helper so the two
// paths can never diverge on what a cursor is bound to.
func cursorBinding(params listParams) (datacontract.CursorBinding, error) {
	effective, err := json.Marshal(struct {
		Sort               string `json:"sort"`
		IncludeOwner       bool   `json:"include_owner"`
		IncludeCommandLine bool   `json:"include_command_line"`
	}{params.sort, params.includeOwner, params.includeCommandLine})
	if err != nil {
		return datacontract.CursorBinding{}, executionFailed()
	}
	digest, err := datacontract.FilterSHA256(effective)
	if err != nil {
		return datacontract.CursorBinding{}, err
	}
	return datacontract.CursorBinding{
		Command:       catalogue.ProcessListCommandID,
		SchemaVersion: schemaVersion,
		FilterSHA256:  digest,
	}, nil
}

// Execute runs the command. Parameter validation —
// including cursor decoding against its binding — happens
// before any backend call, so a malformed job never touches
// a process source. Cursor pre-validation is pure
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
		if _, err := datacontract.DecodeCursor(params.cursor, binding,
			func(key string) bool { return validSortKey(key, params.sort) }); err != nil {
			return nil, err
		}
	}
	c.mu.Lock()
	records, aggregated, backendErr := c.backend.List(ctx, requestOptions{
		includeOwner:       params.includeOwner,
		includeCommandLine: params.includeCommandLine,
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

func (c *Command) render(params listParams, records []record, aggregated []datacontract.Unavailable) (Data, error) {
	unavailable := append([]datacontract.Unavailable{}, aggregated...)
	if len(records) > maxProcesses {
		records = records[:maxProcesses]
		unavailable = append(unavailable, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	items := make([]Item, 0, len(records))
	seen := make(map[int64]struct{}, len(records))
	for _, rec := range records {
		if rec.pid <= 0 {
			continue
		}
		if _, dup := seen[rec.pid]; dup {
			continue
		}
		seen[rec.pid] = struct{}{}
		item, entries := c.renderItem(rec, params)
		unavailable = append(unavailable, entries...)
		items = append(items, item)
	}
	sortItems(items, params.sort)
	binding, err := cursorBinding(params)
	if err != nil {
		return Data{}, err
	}
	pageItems, page, err := datacontract.Paginate(items, params.limit, params.cursor, binding,
		func(item Item) string { return sortKey(item, params.sort) },
		func(key string) bool { return validSortKey(key, params.sort) })
	if err != nil {
		return Data{}, err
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

// renderItem maps one neutral record to its pinned item
// shape, collecting the aggregated unavailable entries the
// record contributes. Fields that were not requested render
// null with no entry, whatever the backend supplied.
func (c *Command) renderItem(rec record, params listParams) (Item, []datacontract.Unavailable) {
	var entries []datacontract.Unavailable
	add := func(suffix string, reason datacontract.Reason) {
		entries = append(entries, datacontract.Unavailable{Field: "items." + suffix, Reason: reason})
	}

	name := sanitiseText(rec.name)
	if utf8.RuneCountInString(name) > maxNameRunes {
		name = truncateRunes(name, maxNameRunes)
		add("name", datacontract.ReasonTruncated)
	}
	if name == "" {
		name = "unknown"
		add("name", datacontract.ReasonInvalidSourceData)
	}

	item := Item{
		PID:   rec.pid,
		Name:  name,
		State: normaliseState(rec.state),
	}
	if rec.parentPID > 0 {
		parent := rec.parentPID
		item.ParentPID = &parent
	}
	if rec.startedKnown {
		stamp := rec.startedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
		item.StartedAt = &stamp
	} else if rec.startedReason != "" {
		add("started_at", rec.startedReason)
	}
	var fieldEntries []datacontract.Unavailable
	item.ResidentBytes, fieldEntries = numericField(rec.residentBytes, rec.residentKnown, rec.residentReason, "resident_bytes")
	entries = append(entries, fieldEntries...)
	item.VirtualBytes, fieldEntries = numericField(rec.virtualBytes, rec.virtualKnown, rec.virtualReason, "virtual_bytes")
	entries = append(entries, fieldEntries...)
	item.CPUTimeMs, fieldEntries = numericField(rec.cpuTimeMs, rec.cpuKnown, rec.cpuReason, "cpu_time_ms")
	entries = append(entries, fieldEntries...)

	if params.includeOwner {
		if rec.ownerKnown {
			owner := sanitiseText(rec.owner)
			if utf8.RuneCountInString(owner) > maxOwnerRunes {
				owner = truncateRunes(owner, maxOwnerRunes)
				add("owner", datacontract.ReasonTruncated)
			}
			if owner == "" {
				add("owner", datacontract.ReasonSourceUnavailable)
			} else {
				item.Owner = &owner
			}
		} else {
			reason := rec.ownerReason
			if reason == "" {
				reason = datacontract.ReasonSourceUnavailable
			}
			add("owner", reason)
		}
	}

	if params.includeCommandLine {
		if rec.commandLineKnown {
			line := sanitiseText(rec.commandLine)
			truncated := rec.commandLineSourceCut
			if utf8.RuneCountInString(line) > maxCommandLineRunes {
				line = truncateRunes(line, maxCommandLineRunes)
				truncated = true
			}
			item.CommandLine = &line
			item.CommandLineTruncated = truncated
			if truncated {
				add("command_line", datacontract.ReasonTruncated)
			}
		} else {
			reason := rec.commandLineReason
			if reason == "" {
				reason = datacontract.ReasonSourceUnavailable
			}
			add("command_line", reason)
		}
	}
	return item, entries
}

// numericField renders one nullable counter. A negative
// backend value is invalid source data, never emitted.
func numericField(value int64, known bool, reason datacontract.Reason, suffix string) (*int64, []datacontract.Unavailable) {
	if !known {
		if reason == "" {
			return nil, nil
		}
		return nil, []datacontract.Unavailable{{Field: "items." + suffix, Reason: reason}}
	}
	if value < 0 {
		return nil, []datacontract.Unavailable{{Field: "items." + suffix, Reason: datacontract.ReasonInvalidSourceData}}
	}
	out := value
	return &out, nil
}

func normaliseState(state string) string {
	switch state {
	case stateRunning, stateSleeping, stateStopped, stateZombie:
		return state
	}
	return stateUnknown
}

// sanitiseText replaces control characters (and invalid
// UTF-8, which decodes as U+FFFD) with '?'. The space
// character is kept.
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

// sortItems orders items by the pinned total order for the
// requested sort: descending counter sorts place nulls last
// and break ties by ascending pid.
func sortItems(items []Item, sortOrder string) {
	slices.SortStableFunc(items, func(a, b Item) int {
		switch sortOrder {
		case sortMemoryDesc:
			return compareDescNullsLast(a.ResidentBytes, b.ResidentBytes, a.PID, b.PID)
		case sortCPUDesc:
			return compareDescNullsLast(a.CPUTimeMs, b.CPUTimeMs, a.PID, b.PID)
		}
		return compareInt64(a.PID, b.PID)
	})
}

func compareInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func compareDescNullsLast(a, b *int64, pidA, pidB int64) int {
	switch {
	case a == nil && b == nil:
		return compareInt64(pidA, pidB)
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	if *a != *b {
		return compareInt64(*b, *a)
	}
	return compareInt64(pidA, pidB)
}

// sortKey encodes an item's position in its sort order as a
// digit string whose ascending byte order matches the sort.
// Counter sorts prefix a group digit (0 known, 1 null) and
// invert the counter so descending order sorts ascending;
// the pid suffix breaks ties.
func sortKey(item Item, sortOrder string) string {
	switch sortOrder {
	case sortMemoryDesc:
		return counterSortKey(item.ResidentBytes, item.PID)
	case sortCPUDesc:
		return counterSortKey(item.CPUTimeMs, item.PID)
	}
	return fmt.Sprintf("%020d", item.PID)
}

func counterSortKey(value *int64, pid int64) string {
	if value == nil {
		return fmt.Sprintf("1%020d%020d", 0, pid)
	}
	return fmt.Sprintf("0%020d%020d", uint64(math.MaxInt64)-uint64(*value), pid)
}

// validSortKey is the cursor key grammar for a sort order:
// exactly the shape sortKey produces.
func validSortKey(key string, sortOrder string) bool {
	wantLen := 20
	if sortOrder == sortMemoryDesc || sortOrder == sortCPUDesc {
		wantLen = 41
		if len(key) == 0 || (key[0] != '0' && key[0] != '1') {
			return false
		}
	}
	if len(key) != wantLen {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < '0' || key[i] > '9' {
			return false
		}
	}
	return true
}

// --- shared conversions (overflow-checked) ---

// kibToBytes converts a kibibyte count to bytes.
func kibToBytes(kib uint64) (int64, bool) {
	if kib > uint64(math.MaxInt64)/1024 {
		return 0, false
	}
	return int64(kib * 1024), true
}

// ticksToMilliseconds converts a clock-tick count at the
// given ticks-per-second rate to whole milliseconds,
// truncating toward zero.
func ticksToMilliseconds(ticks uint64, ticksPerSecond int64) (int64, bool) {
	if ticksPerSecond <= 0 {
		return 0, false
	}
	if ticks > uint64(math.MaxInt64)/1000 {
		return 0, false
	}
	return int64(ticks * 1000 / uint64(ticksPerSecond)), true
}

// ticksToStartTime converts a process start tick count to
// an absolute time: boot time (seconds since the epoch)
// plus the tick offset at the given rate.
func ticksToStartTime(bootSeconds uint64, startTicks uint64, ticksPerSecond int64) (time.Time, bool) {
	if ticksPerSecond <= 0 {
		return time.Time{}, false
	}
	hz := uint64(ticksPerSecond)
	wholeSeconds := startTicks / hz
	remainderTicks := startTicks % hz
	if bootSeconds > uint64(math.MaxInt64)-wholeSeconds {
		return time.Time{}, false
	}
	sec := bootSeconds + wholeSeconds
	if sec > 253402300799 { // 9999-12-31T23:59:59Z
		return time.Time{}, false
	}
	nanos := remainderTicks * 1000000000 / hz
	return time.Unix(int64(sec), int64(nanos)).UTC(), true
}

// hundredNsToMilliseconds converts a sum of 100-nanosecond
// units to milliseconds, truncating toward zero.
func hundredNsToMilliseconds(units uint64) (int64, bool) {
	ms := units / 10000
	if ms > uint64(math.MaxInt64) {
		return 0, false
	}
	return int64(ms), true
}

// filetimeToTime converts a Windows FILETIME (100ns units
// since 1601-01-01) to a UTC time at second precision.
func filetimeToTime(filetime uint64) (time.Time, bool) {
	const unixEpochOffset100ns = 11644473600 * 10000000
	if filetime < unixEpochOffset100ns {
		return time.Time{}, false
	}
	sec := (filetime - unixEpochOffset100ns) / 10000000
	if sec > 253402300799 {
		return time.Time{}, false
	}
	return time.Unix(int64(sec), 0).UTC(), true
}
