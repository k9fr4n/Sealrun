// Package sessionlist implements the native read-only
// session.list command: session counts, kinds and states
// from the enumerated platform session evidence.
// Identity is personal data and is read only under the
// double opt-in (parameter plus local policy, enforced by
// the pipeline before Execute); source addresses, client
// names, activity and every other session detail are
// never queried into the result at all.
package sessionlist

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"sort"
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
	schemaVersion     = 1
	maxSessionIDBytes = 128
	maxIdentityBytes  = 256
	maxItems          = 500
	outputCapBytes    = 32768
)

// Item is one session.list entry. Field order is the
// pinned JSON order; exactly these five fields are emitted.
type Item struct {
	SessionID string  `json:"session_id"`
	Kind      string  `json:"kind"`
	State     string  `json:"state"`
	StartedAt *string `json:"started_at"`
	Identity  *string `json:"identity"`
}

// Summary is the session.list summary object.
type Summary struct {
	Total        *int `json:"total"`
	Active       *int `json:"active"`
	Locked       *int `json:"locked"`
	Disconnected *int `json:"disconnected"`
	Remote       *int `json:"remote"`
}

// Data is the session.list result. Items is nil exactly
// when the session source could not be read at all.
type Data struct {
	datacontract.Envelope
	Summary Summary `json:"summary"`
	Items   []Item  `json:"items"`
}

// record is one session in platform-neutral form.
type record struct {
	id             string
	idValid        bool
	kind           string
	state          string
	startedAt      time.Time
	startedKnown   bool
	startedReason  datacontract.Reason
	identity       string
	identityKnown  bool
	identityFailed bool // requested+allowed but unresolvable
	// uidPresent/uidValue carry a logind session's numeric
	// UID only until the backend resolves it through
	// /etc/passwd; they never reach the result.
	uidPresent bool
	uidValue   uint64
}

// counts is the backend-computed summary over its full
// enumerated set.
type counts struct {
	total, active, locked, disconnected, remote int
}

// requestOptions carries the identity switch. When false,
// backends must not read identity evidence at all.
type requestOptions struct {
	includeIdentity bool
}

// backendResult is one backend collection outcome. An
// error return means the deadline passed before any
// session evidence could be represented wholesale (or
// the machinery failed); a result with timedOut set is
// rendered as a partial over exactly the sessions read.
type backendResult struct {
	records      []record
	summary      counts
	summaryKnown bool
	itemsKnown   bool
	timedOut     bool
	failReason   datacontract.Reason
	aggregated   []datacontract.Unavailable
}

// Backend is the platform source.
type Backend interface {
	List(ctx context.Context, parent context.Context, opts requestOptions) (backendResult, error)
}

// Command is the session.list implementation.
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
func (c *Command) ID() string { return catalogue.SessionListCommandID }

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

type listParams struct {
	includeIdentity bool
}

func parseListParams(raw json.RawMessage) (listParams, error) {
	fields, err := strictObject(raw)
	if err != nil {
		return listParams{}, parametersInvalid()
	}
	for name := range fields {
		if name != "include_identity" {
			return listParams{}, parametersInvalid()
		}
	}
	params := listParams{}
	if value, present, err := boolField(fields, "include_identity"); err != nil {
		return listParams{}, err
	} else if present {
		params.includeIdentity = value
	}
	return params, nil
}

// internalDeadline derives the backend collection
// deadline from the parent deadline (reserve 10% clamped
// to [5ms, 5s], at most half the remainder), mirroring
// updates.pending.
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
	backendCtx, cancel := internalDeadline(ctx)
	defer cancel()
	// The effective output ceiling is the tightest cap the
	// runner carries on the context (policy, catalogue and
	// registry), never above this command's registry cap;
	// byte-budget truncation in render targets it.
	effectiveCap := datacontract.OutputCapFromContext(ctx, outputCapBytes)
	if effectiveCap > outputCapBytes {
		effectiveCap = outputCapBytes
	}
	c.mu.Lock()
	collectedAt := c.now()
	result, backendErr := c.backend.List(backendCtx, ctx, requestOptions(params))
	c.mu.Unlock()
	if backendErr != nil {
		if result.timedOut && result.summaryKnown && ctx.Err() == nil {
			return c.render(params, result, collectedAt, effectiveCap)
		}
		return nil, backendErr
	}
	if result.timedOut && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return c.render(params, result, collectedAt, effectiveCap)
}

func summaryOf(c counts) Summary {
	total := c.total
	active := c.active
	locked := c.locked
	disconnected := c.disconnected
	remote := c.remote
	return Summary{
		Total: &total, Active: &active, Locked: &locked,
		Disconnected: &disconnected, Remote: &remote,
	}
}

var emptySummary = Summary{}

func (c *Command) render(params listParams, result backendResult, collectedAt time.Time, effectiveCap int) (any, error) {
	if effectiveCap <= 0 {
		effectiveCap = outputCapBytes
	}
	unavailable := append([]datacontract.Unavailable{}, result.aggregated...)
	data := Data{}
	if result.timedOut {
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTimeout})
	}
	if !result.itemsKnown || !result.summaryKnown {
		reason := result.failReason
		if reason == "" {
			reason = datacontract.ReasonSourceUnavailable
		}
		if result.timedOut {
			reason = datacontract.ReasonTimeout
		}
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items", Reason: reason},
			datacontract.Unavailable{Field: "summary", Reason: reason})
		data.Summary = emptySummary
		data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
		serialised, err := json.Marshal(data)
		if err != nil {
			return nil, executionFailed()
		}
		if len(serialised) > effectiveCap {
			return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
		}
		return data, nil
	}

	data.Summary = summaryOf(result.summary)

	items := make([]Item, 0, len(result.records))
	droppedID := false
	for _, rec := range result.records {
		if !rec.idValid {
			droppedID = true
			continue
		}
		item := Item{
			SessionID: rec.id,
			Kind:      normaliseKind(rec.kind),
			State:     normaliseState(rec.state),
		}
		if rec.startedKnown {
			stamp := rec.startedAt.UTC().Format(time.RFC3339)
			item.StartedAt = &stamp
		} else {
			reason := rec.startedReason
			if reason == "" {
				reason = datacontract.ReasonNotSupported
			}
			unavailable = append(unavailable,
				datacontract.Unavailable{Field: "items[].started_at", Reason: reason})
		}
		if params.includeIdentity {
			if rec.identityKnown {
				cleaned := sanitiseText(rec.identity)
				identity := truncateUTF8Bytes(cleaned, maxIdentityBytes)
				item.Identity = &identity
				if len(cleaned) > maxIdentityBytes {
					unavailable = append(unavailable,
						datacontract.Unavailable{Field: "items[].identity", Reason: datacontract.ReasonTruncated})
				}
			} else if rec.identityFailed {
				unavailable = append(unavailable,
					datacontract.Unavailable{Field: "items[].identity", Reason: datacontract.ReasonNotFound})
			}
		}
		items = append(items, item)
	}
	if droppedID {
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonInvalidSourceData})
	}

	var truncated bool
	items, truncated = orderAndCap(items)
	if truncated {
		unavailable = append(unavailable,
			datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	// Byte-budget truncation: after the 500-item cap,
	// drop items from the tail (preserving the pinned
	// order prefix) until the marshalled result fits the
	// effective ceiling. The summary still counts the
	// full pre-cap set. Wholesale output_too_large is
	// only the fallback when even the empty result does
	// not fit.
	byteDropped := false
	for {
		data.Items = items
		data.Envelope = datacontract.NewEnvelope(schemaVersion, collectedAt, unavailable)
		serialised, err := json.Marshal(data)
		if err != nil {
			return nil, executionFailed()
		}
		if len(serialised) <= effectiveCap {
			return data, nil
		}
		if len(items) == 0 {
			return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
		}
		items = items[:len(items)-1]
		if !truncated && !byteDropped {
			unavailable = append(unavailable,
				datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
			byteDropped = true
		}
	}
}

// orderAndCap sorts by started_at ascending with nulls
// last, then session_id bytewise, and caps the result at
// maxItems. The summary is computed by the backend over
// the full pre-cap set, so it is unaffected here.
func orderAndCap(items []Item) ([]Item, bool) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if (a.StartedAt == nil) != (b.StartedAt == nil) {
			return a.StartedAt != nil // non-null first; nulls last
		}
		if a.StartedAt != nil && b.StartedAt != nil && *a.StartedAt != *b.StartedAt {
			return *a.StartedAt < *b.StartedAt
		}
		return a.SessionID < b.SessionID
	})
	if len(items) > maxItems {
		return items[:maxItems], true
	}
	return items, false
}

func normaliseKind(kind string) string {
	switch kind {
	case "console", "remote", "local":
		return kind
	}
	return "unknown"
}

func normaliseState(state string) string {
	switch state {
	case "active", "locked", "disconnected":
		return state
	}
	return "unknown"
}

// summarise counts a record set exactly once each.
func summarise(records []record) counts {
	var out counts
	for _, rec := range records {
		out.total++
		switch rec.state {
		case "active":
			out.active++
		case "locked":
			out.locked++
		case "disconnected":
			out.disconnected++
		}
		if normaliseKind(rec.kind) == "remote" {
			out.remote++
		}
	}
	return out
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
