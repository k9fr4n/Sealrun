package sessionlist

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
	mu     sync.Mutex
	result backendResult
	err    error
	calls  int
}

func (f *fakeBackend) List(_ context.Context, _ context.Context, _ requestOptions) (backendResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.result, f.err
}

func (f *fakeBackend) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func fixedCommand(backend Backend) *Command {
	return newCommand(backend, func() time.Time { return fixedTime })
}

func sess(id, kind, state string) record {
	return record{id: id, idValid: true, kind: kind, state: state}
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

func knownResult(records []record) backendResult {
	return backendResult{
		records: records, itemsKnown: true, summaryKnown: true,
		summary: summarise(records),
	}
}

func TestSessionHappyPathExactSchema(t *testing.T) {
	now := fixedTime.Add(-time.Hour)
	r1 := sess("1", "console", "active")
	r1.startedAt, r1.startedKnown = now, true
	r1.identity, r1.identityKnown = "alice", true
	r2 := sess("2", "remote", "locked")
	r2.startedAt, r2.startedKnown = now.Add(time.Minute), true
	r3 := sess("3", "local", "disconnected")
	r3.startedAt, r3.startedKnown = now.Add(2*time.Minute), true
	backend := &fakeBackend{result: knownResult([]record{r1, r2, r3})}
	data := execData(t, fixedCommand(backend), `{"include_identity":true}`)
	if data.Partial {
		t.Fatalf("envelope = %+v, want clean", data.Envelope)
	}
	s := data.Summary
	if s.Total == nil || *s.Total != 3 || s.Active == nil || *s.Active != 1 ||
		s.Locked == nil || *s.Locked != 1 || s.Disconnected == nil || *s.Disconnected != 1 ||
		s.Remote == nil || *s.Remote != 1 {
		t.Errorf("summary = %+v", s)
	}
	if len(data.Items) != 3 || data.Items[0].SessionID != "1" || data.Items[0].Identity == nil ||
		*data.Items[0].Identity != "alice" {
		t.Errorf("items = %+v", data.Items)
	}
	raw, _ := json.Marshal(data.Items[0])
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 5 {
		t.Fatalf("item fields = %v, want exactly 5", fields)
	}
	// No page object exists in this schema.
	var top map[string]any
	rawData, _ := json.Marshal(data)
	_ = json.Unmarshal(rawData, &top)
	if _, present := top["page"]; present {
		t.Errorf("unexpected page field")
	}
}

func TestSessionParamsValidation(t *testing.T) {
	backend := &fakeBackend{result: knownResult(nil)}
	cmd := fixedCommand(backend)
	invalid := []string{
		`{"include_identity":"yes"}`, `{"include_identity":1}`, `{"include_identity":null}`,
		`{"user":"alice"}`, `{"session_id":"1"}`, `{"state":"active"}`, `{"limit":5}`, `{"cursor":"x"}`,
		`{"include_identity":true,"include_identity":false}`,
		`[true]`, `{`, ``,
	}
	for _, params := range invalid {
		before := backend.callCount()
		err := execErr(t, cmd, params)
		if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
			t.Errorf("Execute(%s) code = %q, want parameters_invalid", params, got)
		}
		if backend.callCount() != before {
			t.Errorf("Execute(%s) reached backend", params)
		}
	}
	execData(t, cmd, `{}`)
	execData(t, cmd, `{"include_identity":true}`)
	execData(t, cmd, `{"include_identity":false}`)
}

func TestSessionUnreadableAllNullShape(t *testing.T) {
	backend := &fakeBackend{result: backendResult{
		summaryKnown: false, itemsKnown: false,
		failReason: datacontract.ReasonPermissionDenied,
	}}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.Items != nil {
		t.Fatalf("items = %+v, want null", data.Items)
	}
	s := data.Summary
	if s.Total != nil || s.Active != nil || s.Locked != nil || s.Disconnected != nil || s.Remote != nil {
		t.Errorf("summary = %+v, want all null", s)
	}
	if !data.Partial || !hasEntry(data, "items", datacontract.ReasonPermissionDenied) ||
		!hasEntry(data, "summary", datacontract.ReasonPermissionDenied) {
		t.Errorf("envelope = %+v", data.Envelope)
	}
	raw, _ := json.Marshal(data)
	if !strings.Contains(string(raw), `"items":null`) {
		t.Errorf("items not null in JSON: %s", raw)
	}
}

func TestSessionEmptyReadableZeros(t *testing.T) {
	backend := &fakeBackend{result: knownResult(nil)}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.Items == nil || len(data.Items) != 0 {
		t.Fatalf("items = %+v, want empty non-null", data.Items)
	}
	if data.Summary.Total == nil || *data.Summary.Total != 0 || data.Partial {
		t.Errorf("summary/partial = %+v %v, want zeros clean", data.Summary, data.Partial)
	}
}

func TestSessionIdentitySuppressionAndFailure(t *testing.T) {
	withID := sess("1", "console", "active")
	withID.identity, withID.identityKnown = "alice", true
	without := sess("2", "remote", "active")
	without.identityFailed = true
	backend := &fakeBackend{result: knownResult([]record{withID, without})}
	cmd := fixedCommand(backend)

	off := execData(t, cmd, `{}`)
	for _, item := range off.Items {
		if item.Identity != nil {
			t.Errorf("identity present while suppressed: %+v", item)
		}
	}
	if hasEntry(off, "items[].identity", datacontract.ReasonNotFound) {
		t.Errorf("suppression produced not_found entry")
	}

	on := execData(t, cmd, `{"include_identity":true}`)
	if on.Items[0].Identity == nil || *on.Items[0].Identity != "alice" {
		t.Errorf("identity = %+v", on.Items[0].Identity)
	}
	if on.Items[1].Identity != nil {
		t.Errorf("unresolved identity rendered: %+v", on.Items[1])
	}
	if !hasEntry(on, "items[].identity", datacontract.ReasonNotFound) || !on.Partial {
		t.Errorf("envelope = %+v, want not_found partial", on.Envelope)
	}
}

func TestSessionStartedAtEntry(t *testing.T) {
	rec := sess("1", "console", "active")
	rec.startedReason = datacontract.ReasonNotSupported
	backend := &fakeBackend{result: knownResult([]record{rec})}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.Items[0].StartedAt != nil {
		t.Errorf("started_at = %v, want null", data.Items[0].StartedAt)
	}
	if !hasEntry(data, "items[].started_at", datacontract.ReasonNotSupported) {
		t.Errorf("envelope = %+v, want started_at entry", data.Envelope)
	}
}

func TestSessionOrderingAndCap(t *testing.T) {
	var records []record
	records = append(records, sess("z-last", "remote", "active"))
	for i := 0; i < 500; i++ {
		rec := sess(fmt.Sprintf("s-%03d", i), "local", "active")
		rec.startedAt = fixedTime.Add(time.Duration(i) * time.Minute)
		rec.startedKnown = true
		records = append(records, rec)
	}
	// orderAndCap directly pins the 500-item cap and the
	// nulls-last ordering the cap applies after.
	items := []Item{{SessionID: "z-last", Kind: "remote", State: "active"}}
	for i := 0; i < 500; i++ {
		stamp := fixedTime.Add(time.Duration(i) * time.Minute).UTC().Format(time.RFC3339)
		items = append(items, Item{SessionID: fmt.Sprintf("s-%03d", i), Kind: "local", State: "active", StartedAt: &stamp})
	}
	capped, truncated := orderAndCap(items)
	if !truncated {
		t.Errorf("orderAndCap truncated = false, want true over 500")
	}
	if len(capped) != 500 {
		t.Fatalf("capped items = %d, want cap 500", len(capped))
	}
	if capped[0].SessionID != "s-000" || capped[499].SessionID != "s-499" {
		t.Errorf("cap order = %q..%q, want s-000..s-499 (null-started last, dropped)", capped[0].SessionID, capped[499].SessionID)
	}
	for _, item := range capped {
		if item.SessionID == "z-last" {
			t.Errorf("null-started item survived the cap ahead of started items")
		}
	}
	// Through Execute the 501-session set byte-budgets to
	// the output ceiling: a strict order prefix fits, the
	// summary still counts the full set, and a truncated
	// entry marks the partial result.
	backend := &fakeBackend{result: knownResult(records)}
	data := execData(t, fixedCommand(backend), `{}`)
	if data.Summary.Total == nil || *data.Summary.Total != 501 {
		t.Errorf("summary total = %v, want 501 (full set)", data.Summary.Total)
	}
	if len(data.Items) >= 500 {
		t.Fatalf("byte-budgeted items = %d, want fewer than the 500 cap (output ceiling binds first)", len(data.Items))
	}
	if !data.Partial || !hasEntry(data, "items", datacontract.ReasonTruncated) {
		t.Errorf("envelope = %+v, want truncated partial", data.Envelope)
	}
	for i, item := range data.Items {
		if want := fmt.Sprintf("s-%03d", i); item.SessionID != want {
			t.Fatalf("items[%d] = %q, want order prefix %q", i, item.SessionID, want)
		}
	}
	serialised, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(serialised) > outputCapBytes {
		t.Errorf("serialised = %d bytes, want <= %d ceiling", len(serialised), outputCapBytes)
	}
}
func TestSessionTimeoutPartialAndWholesale(t *testing.T) {
	res := knownResult([]record{sess("1", "console", "active")})
	res.timedOut = true
	backend := &fakeBackend{result: res}
	data := execData(t, fixedCommand(backend), `{}`)
	if !data.Partial || !hasEntry(data, "items", datacontract.ReasonTimeout) {
		t.Fatalf("envelope = %+v, want timeout partial", data.Envelope)
	}
	backend2 := &fakeBackend{err: context.DeadlineExceeded}
	err := execErr(t, fixedCommand(backend2), `{}`)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want wholesale deadline", err)
	}
}

func TestSessionByteBudgetIdentitySet(t *testing.T) {
	// 500 sessions carrying maximum-size identities cannot
	// fit the output ceiling whole: Execute byte-budgets
	// to a fitting order prefix instead of failing.
	var records []record
	for i := 0; i < 500; i++ {
		rec := sess(fmt.Sprintf("session-%03d", i), "remote", "active")
		rec.identity = strings.Repeat("u", 256)
		rec.identityKnown = true
		records = append(records, rec)
	}
	backend := &fakeBackend{result: knownResult(records)}
	data := execData(t, fixedCommand(backend), `{"include_identity":true}`)
	if data.Summary.Total == nil || *data.Summary.Total != 500 {
		t.Errorf("summary total = %v, want 500 (full set)", data.Summary.Total)
	}
	if len(data.Items) >= 500 {
		t.Fatalf("byte-budgeted items = %d, want a fitting subset", len(data.Items))
	}
	if !data.Partial || !hasEntry(data, "items", datacontract.ReasonTruncated) {
		t.Errorf("envelope = %+v, want truncated partial", data.Envelope)
	}
	if len(data.Items) > 0 && data.Items[0].SessionID != "session-000" {
		t.Errorf("first item = %q, want order prefix session-000", data.Items[0].SessionID)
	}
	serialised, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(serialised) > outputCapBytes {
		t.Errorf("serialised = %d bytes, want <= %d ceiling", len(serialised), outputCapBytes)
	}
}

func TestSessionOutputTooLargeFallback(t *testing.T) {
	// Wholesale output_too_large is now only the fallback
	// when even the empty result exceeds the effective
	// ceiling (forced here with a tiny render cap).
	cmd := fixedCommand(&fakeBackend{result: knownResult(nil)})
	if _, err := cmd.render(listParams{}, knownResult(nil), fixedTime, 10); rejection.CodeOf(err) != rejection.CodeOutputTooLarge {
		t.Fatalf("empty render at cap 10 err = %v, want output_too_large", err)
	}
	// A tight but satisfiable cap byte-budgets instead:
	// some prefix fits, with a truncated entry.
	records := []record{sess("1", "console", "active"), sess("2", "remote", "locked"), sess("3", "local", "disconnected")}
	out, err := cmd.render(listParams{}, knownResult(records), fixedTime, 384)
	if err != nil {
		t.Fatalf("render at cap 384: %v", err)
	}
	data, ok := out.(Data)
	if !ok {
		t.Fatalf("render type %T", out)
	}
	if len(data.Items) == 0 || len(data.Items) >= 3 {
		t.Fatalf("tight-cap items = %d, want a non-empty strict prefix", len(data.Items))
	}
	if !hasEntry(data, "items", datacontract.ReasonTruncated) || !data.Partial {
		t.Errorf("envelope = %+v, want truncated partial", data.Envelope)
	}
	if data.Summary.Total == nil || *data.Summary.Total != 3 {
		t.Errorf("summary total = %v, want 3 (full set)", data.Summary.Total)
	}
}

func TestSessionIdentityTruncationEntry(t *testing.T) {
	rec := sess("1", "console", "active")
	rec.identity = strings.Repeat("u", 300)
	rec.identityKnown = true
	backend := &fakeBackend{result: knownResult([]record{rec})}
	data := execData(t, fixedCommand(backend), `{"include_identity":true}`)
	if len(data.Items) != 1 || data.Items[0].Identity == nil || len(*data.Items[0].Identity) != 256 {
		t.Fatalf("items = %+v, want one identity truncated to 256 bytes", data.Items)
	}
	if !data.Partial || !hasEntry(data, "items[].identity", datacontract.ReasonTruncated) {
		t.Errorf("envelope = %+v, want items[].identity truncated entry", data.Envelope)
	}
}

func TestSessionExecuteRegistryClamp(t *testing.T) {
	// A carried effective ceiling above the registry cap
	// is clamped to the registry cap: the byte-budgeted
	// result still fits 32768 bytes.
	var records []record
	records = append(records, sess("z-last", "remote", "active"))
	for i := 0; i < 500; i++ {
		rec := sess(fmt.Sprintf("s-%03d", i), "local", "active")
		rec.startedAt = fixedTime.Add(time.Duration(i) * time.Minute)
		rec.startedKnown = true
		records = append(records, rec)
	}
	cmd := fixedCommand(&fakeBackend{result: knownResult(records)})
	ctx := datacontract.WithOutputCap(context.Background(), 999999)
	out, err := cmd.Execute(ctx, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("Execute with oversized carried cap: %v", err)
	}
	data, ok := out.(Data)
	if !ok {
		t.Fatalf("Execute type %T", out)
	}
	serialised, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(serialised) > outputCapBytes {
		t.Errorf("serialised = %d bytes, want <= registry clamp %d", len(serialised), outputCapBytes)
	}
	if data.Summary.Total == nil || *data.Summary.Total != 501 {
		t.Errorf("summary total = %v, want 501", data.Summary.Total)
	}
	if len(data.Items) >= 500 || !hasEntry(data, "items", datacontract.ReasonTruncated) {
		t.Errorf("items = %d entries = %+v, want truncated prefix under clamp", len(data.Items), data.Envelope.Unavailable)
	}
}

func TestSessionIdentityWithheldNeverLeaksCanary(t *testing.T) {
	rec := sess("1", "console", "active")
	rec.identity, rec.identityKnown = "CANARY-IDENTITY-9f27", true
	backend := &fakeBackend{result: knownResult([]record{rec})}
	data := execData(t, fixedCommand(backend), `{}`)
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "CANARY") {
		t.Error("withheld identity canary leaked into the serialised result")
	}
	if data.Items[0].Identity != nil {
		t.Errorf("identity populated while suppressed: %+v", data.Items[0])
	}
}
