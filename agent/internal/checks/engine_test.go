package checks

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/serviceinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// --- reconciliation ------------------------------------------------

func TestReconcileLifecycle(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(9500)}
	engine, fa, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	def := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	def.FailureThreshold = 1
	pol := testPolicy(t, []string{"memory_used_percent"}, "")

	engine.Reconcile(catalogueWith(1, def), pol)
	if got := engine.Status().ActiveChecks; got != 1 {
		t.Fatalf("active = %d", got)
	}
	if fa.count("active_set_changed") != 1 {
		t.Fatalf("active-set audit = %v", fa.kinds())
	}
	// Open it.
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)
	if events := queuedEvents(engine); len(events) != 1 || events[0].State != StateOpened {
		t.Fatalf("opened = %+v", events)
	}
	// Version bump with unchanged definition: no re-alert.
	engine.Reconcile(catalogueWith(2, def), pol)
	if events := queuedEvents(engine); len(events) != 1 {
		t.Fatalf("version bump re-alerted: %d events", len(events))
	}
	// Severity-only change on the open check: updated, counters intact.
	defSev := def
	defSev.Severity = "critical"
	engine.Reconcile(catalogueWith(3, defSev), pol)
	events := queuedEvents(engine)
	if len(events) != 2 || events[1].State != StateUpdated || events[1].Severity != "critical" {
		t.Fatalf("severity change events = %+v", events)
	}
	engine.mu.Lock()
	occ := engine.state.checks[def.ID].OccurrenceCount
	engine.mu.Unlock()
	if occ != 1 {
		t.Fatalf("occurrence after severity change = %d", occ)
	}
	// Definition change resolves as check_redefined, then fresh.
	defNew := defSev
	defNew.Params = json.RawMessage(`{"threshold_basis_points":8000,"clear_basis_points":7500}`)
	engine.Reconcile(catalogueWith(4, defNew), pol)
	events = queuedEvents(engine)
	last := events[len(events)-1]
	if last.State != StateResolved || last.SummaryCode != SummaryCheckRedefined {
		t.Fatalf("redefined last = %+v", last)
	}
	engine.mu.Lock()
	st := engine.state.checks[def.ID]
	engine.mu.Unlock()
	if st == nil || st.Phase != PhaseOK || st.OccurrenceCount != 0 {
		t.Fatalf("fresh state after redefine = %+v", st)
	}
	// Re-open under the new definition, then removal resolves.
	setMemoryBP(collector, 9500)
	clock.Advance(time.Minute)
	evalOnce(t, engine, defNew)
	engine.Reconcile(catalogueWith(5), pol)
	events = queuedEvents(engine)
	last = events[len(events)-1]
	if last.State != StateResolved || last.SummaryCode != SummaryCheckRemoved {
		t.Fatalf("removed last = %+v", last)
	}
	engine.mu.Lock()
	_, exists := engine.state.checks[def.ID]
	engine.mu.Unlock()
	if exists {
		t.Fatalf("removed state still present")
	}
	// Re-adding starts clean.
	engine.Reconcile(catalogueWith(6, defNew), pol)
	engine.mu.Lock()
	st = engine.state.checks[def.ID]
	engine.mu.Unlock()
	if st == nil || st.Phase != PhaseOK || st.FailCount != 0 {
		t.Fatalf("re-added state = %+v", st)
	}
}

func TestReconcileDisablePaths(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(9500)}
	engine, fa, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	def := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	def.FailureThreshold = 1
	pol := testPolicy(t, []string{"memory_used_percent"}, "")
	engine.Reconcile(catalogueWith(1, def), pol)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)

	// Catalogue disable (enabled:false) resolves check_disabled.
	disabled := def
	disabled.Enabled = false
	engine.Reconcile(catalogueWith(2, disabled), pol)
	events := queuedEvents(engine)
	last := events[len(events)-1]
	if last.State != StateResolved || last.SummaryCode != SummaryCheckDisabled {
		t.Fatalf("catalogue disable = %+v", last)
	}
	// Re-enable and re-open, then policy disable: audit-only.
	engine.Reconcile(catalogueWith(3, def), pol)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)
	before := len(queuedEvents(engine))
	engine.Reconcile(catalogueWith(3, def), testPolicy(t, nil, ""))
	if got := len(queuedEvents(engine)); got != before {
		t.Fatalf("policy disable emitted event: %d -> %d", before, got)
	}
	suppressed := false
	for _, ev := range fa.find("resolved") {
		for _, tok := range ev.ParameterNames {
			if tok == "suppressed" {
				suppressed = true
			}
		}
	}
	if !suppressed {
		t.Fatalf("policy-disable suppression not audited: %v", fa.kinds())
	}
	engine.mu.Lock()
	_, exists := engine.state.checks[def.ID]
	engine.mu.Unlock()
	if exists {
		t.Fatalf("policy-disabled state still present")
	}
}

func TestPolicyMatrix(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	mem := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	cert := checkDef("cert", "certificate_expiry", `{"store":"system","warn_days":30}`)
	av := checkDef("av", "antivirus_state", `{"require_realtime":true}`)
	cat := catalogueWith(1, mem, cert, av)

	// Default policy (operational ceiling, no types): nothing runs.
	engine.Reconcile(cat, testPolicy(t, nil, ""))
	if got := engine.Status().ActiveChecks; got != 0 {
		t.Fatalf("default policy active = %d", got)
	}
	// Types allowed but sensitive checks stay inactive at the
	// operational ceiling; memory runs.
	engine.Reconcile(cat, testPolicy(t,
		[]string{"memory_used_percent", "certificate_expiry", "antivirus_state"}, ""))
	if got := engine.Status().ActiveChecks; got != 1 {
		t.Fatalf("operational ceiling active = %d", got)
	}
	// Raising the ceiling activates the sensitive checks. The
	// test policy uses mode read-only throughout, proving mode
	// does not disable checks, and allowed_commands is empty,
	// proving checks never consult it.
	engine.Reconcile(cat, testPolicy(t,
		[]string{"memory_used_percent", "certificate_expiry", "antivirus_state"}, "sensitive-data"))
	if got := engine.Status().ActiveChecks; got != 3 {
		t.Fatalf("sensitive-data ceiling active = %d", got)
	}
}

// --- queue ---------------------------------------------------------

func makeQueueEvent(id, checkID, state string) Event {
	return Event{
		ProtocolVersion: ProtocolVersion, MachineID: testMachineID, EventID: id,
		CheckID: checkID, CheckType: "memory_used_percent", State: state,
		Severity: "warning", ObservedAt: testNow.Format(time.RFC3339),
		FirstSeenAt: testNow.Format(time.RFC3339), LastSeenAt: testNow.Format(time.RFC3339),
		OccurrenceCount: 1, CatalogueVersion: 1, SummaryCode: SummaryThresholdCrossed,
		Metrics: map[string]int64{"used_basis_points": 9500},
	}
}

func TestQueueCoalesceAndBounds(t *testing.T) {
	dir := t.TempDir()
	q := newQueue(dir, testMachineID, func() time.Time { return testNow })
	// Updated coalescence keeps only the newest unsent updated.
	q.Enqueue(makeQueueEvent("u1", "a", StateUpdated))
	res := q.Enqueue(makeQueueEvent("u2", "a", StateUpdated))
	if !res.Enqueued || res.Coalesced != 1 || q.Len() != 1 {
		t.Fatalf("coalesce = %+v len=%d", res, q.Len())
	}
	if q.entries[0].Event.EventID != "u2" {
		t.Fatalf("coalesced survivor = %s", q.entries[0].Event.EventID)
	}
	// Opened/resolved are never coalesced or reordered.
	q.Enqueue(makeQueueEvent("o1", "a", StateOpened))
	q.Enqueue(makeQueueEvent("r1", "a", StateResolved))
	if q.Len() != 3 || q.entries[1].Event.EventID != "o1" || q.entries[2].Event.EventID != "r1" {
		t.Fatalf("opened/resolved order = %+v", q.entries)
	}
	// Persistence: order and identifiers survive a reload.
	if err := q.save(); err != nil {
		t.Fatal(err)
	}
	q2 := newQueue(dir, testMachineID, func() time.Time { return testNow })
	if q2.corrupt || q2.Len() != 3 || q2.entries[0].Event.EventID != "u2" {
		t.Fatalf("reloaded queue = corrupt=%v len=%d", q2.corrupt, q2.Len())
	}
	// Fill to cap with opened events; a new opened reports Full,
	// a new updated is dropped without blocking.
	full := newQueue(t.TempDir(), testMachineID, func() time.Time { return testNow })
	for i := 0; i < MaxQueueEvents; i++ {
		full.Enqueue(makeQueueEvent(fmt.Sprintf("e%d", i), "a", StateOpened))
	}
	if res := full.Enqueue(makeQueueEvent("late-open", "a", StateOpened)); !res.Full {
		t.Fatalf("full opened = %+v", res)
	}
	if res := full.Enqueue(makeQueueEvent("late-upd", "b", StateUpdated)); res.Enqueued || !res.Full && res.DroppedUpdated == 0 {
		t.Fatalf("full updated = %+v", res)
	}
	if full.Len() != MaxQueueEvents {
		t.Fatalf("full len = %d", full.Len())
	}
	// Oldest updated is dropped first to make room.
	mixed := newQueue(t.TempDir(), testMachineID, func() time.Time { return testNow })
	mixed.Enqueue(makeQueueEvent("old-upd", "z", StateUpdated))
	for i := 0; i < MaxQueueEvents-1; i++ {
		mixed.Enqueue(makeQueueEvent(fmt.Sprintf("m%d", i), "a", StateOpened))
	}
	res = mixed.Enqueue(makeQueueEvent("new-open", "a", StateOpened))
	if !res.Enqueued || res.DroppedUpdated != 1 {
		t.Fatalf("drop-oldest-updated = %+v len=%d", res, mixed.Len())
	}
	if mixed.entries[0].Event.EventID != "m0" {
		t.Fatalf("oldest updated survived at head: %s", mixed.entries[0].Event.EventID)
	}
	// A tampered entry fails the hash check and corrupts the queue.
	dir2 := t.TempDir()
	q3 := newQueue(dir2, testMachineID, func() time.Time { return testNow })
	q3.Enqueue(makeQueueEvent("x1", "a", StateOpened))
	if err := q3.save(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir2, eventsQueueFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"used_basis_points":9500`, `"used_basis_points":9501`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	q4 := newQueue(dir2, testMachineID, func() time.Time { return testNow })
	if !q4.corrupt {
		t.Fatalf("tampered queue loaded healthy")
	}
}

// --- delivery ------------------------------------------------------

type capturedEnvelope struct {
	PayloadType string              `json:"payloadType"`
	Payload     string              `json:"payload"`
	Signatures  []map[string]string `json:"signatures"`
}

func ackBody(batchID string, accepted, duplicate []string, rejected []RejectedEvent) []byte {
	if accepted == nil {
		accepted = []string{}
	}
	if duplicate == nil {
		duplicate = []string{}
	}
	if rejected == nil {
		rejected = []RejectedEvent{}
	}
	raw, _ := json.Marshal(map[string]any{
		"protocol_version":    "1",
		"machine_id":          testMachineID,
		"batch_id":            batchID,
		"accepted_event_ids":  accepted,
		"duplicate_event_ids": duplicate,
		"rejected":            rejected,
	})
	return raw
}

func batchIDFromBody(t *testing.T, body []byte) (string, []Event, capturedEnvelope) {
	t.Helper()
	var env capturedEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("envelope decode: %v", err)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var batch struct {
		BatchID string  `json:"batch_id"`
		Events  []Event `json:"events"`
	}
	if err := json.Unmarshal(payload, &batch); err != nil {
		t.Fatal(err)
	}
	return batch.BatchID, batch.Events, env
}

func ackAllHandler(mode string, captured *[]Event) func(transport.Call) (transport.Result, error) {
	return func(call transport.Call) (transport.Result, error) {
		// Parse the batch the way a server would.
		var env capturedEnvelope
		_ = json.Unmarshal(call.Body, &env)
		payload, _ := base64.StdEncoding.DecodeString(env.Payload)
		var batch struct {
			BatchID string  `json:"batch_id"`
			Events  []Event `json:"events"`
		}
		_ = json.Unmarshal(payload, &batch)
		if captured != nil {
			*captured = append([]Event{}, batch.Events...)
		}
		ids := make([]string, len(batch.Events))
		for i, ev := range batch.Events {
			ids[i] = ev.EventID
		}
		ok := func(body []byte) (transport.Result, error) {
			return transport.Result{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: body}, nil
		}
		switch mode {
		case "accepted":
			return ok(ackBody(batch.BatchID, ids, nil, nil))
		case "duplicate":
			return ok(ackBody(batch.BatchID, nil, ids, nil))
		case "rejected-one":
			rej := []RejectedEvent{{EventID: ids[0], ReasonCode: "event_invalid"}}
			return ok(ackBody(batch.BatchID, ids[1:], nil, rej))
		case "wrong-batch":
			return ok(ackBody("00000000-0000-4000-8000-000000000000", ids, nil, nil))
		case "missing-id":
			return ok(ackBody(batch.BatchID, ids[:1], nil, nil))
		case "duplicated-id":
			return ok(ackBody(batch.BatchID, []string{ids[0], ids[0]}, nil, nil))
		case "unknown-id":
			bad := append(append([]string{}, ids...), "unknown-id")
			return ok(ackBody(batch.BatchID, bad, nil, nil))
		case "oversized":
			return ok([]byte(strings.Repeat("x", MaxAckBytes+1)))
		case "status-404":
			return transport.Result{StatusCode: 404, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(`{}`)}, nil
		case "status-500":
			return transport.Result{StatusCode: 500, Header: http.Header{}}, nil
		case "bad-content-type":
			return transport.Result{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: ackBody(batch.BatchID, ids, nil, nil)}, nil
		}
		return ok(ackBody(batch.BatchID, ids, nil, nil))
	}
}

func engineWithTwoQueued(t *testing.T, mode string, captured *[]Event) (*Engine, *fakeAudit, *fakeClient) {
	t.Helper()
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(9500)}
	fc := &fakeClient{handler: ackAllHandler(mode, captured)}
	engine, fa, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock, client: fc})
	def := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	def.FailureThreshold = 1
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"memory_used_percent"}, ""))
	clock.Advance(time.Minute)
	evalOnce(t, engine, def) // opened
	setMemoryBP(collector, 8000)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def) // resolved
	if got := len(queuedEvents(engine)); got != 2 {
		t.Fatalf("setup queued = %d", got)
	}
	return engine, fa, fc
}

func TestDeliveryAckVariants(t *testing.T) {
	valid := []string{"accepted", "duplicate", "rejected-one"}
	for _, mode := range valid {
		t.Run(mode, func(t *testing.T) {
			var captured []Event
			engine, fa, _ := engineWithTwoQueued(t, mode, &captured)
			engine.deliver(context.Background())
			if got := len(queuedEvents(engine)); got != 0 {
				t.Fatalf("queue after %s ack = %d", mode, got)
			}
			st := engine.Status()
			if mode == "rejected-one" {
				if st.EventsRejected != 1 || st.EventsDelivered != 1 {
					t.Fatalf("counts = %+v", st)
				}
				if fa.count("batch_rejected") != 1 {
					t.Fatalf("batch_rejected audits = %v", fa.kinds())
				}
			} else if st.EventsDelivered != 2 {
				t.Fatalf("delivered = %+v", st)
			}
			if len(captured) != 2 || captured[0].State != StateOpened || captured[1].State != StateResolved {
				t.Fatalf("batch order = %+v", captured)
			}
		})
	}
	malformed := []string{"wrong-batch", "missing-id", "duplicated-id", "unknown-id", "oversized", "status-404", "status-500", "bad-content-type"}
	for _, mode := range malformed {
		t.Run(mode, func(t *testing.T) {
			engine, _, _ := engineWithTwoQueued(t, mode, nil)
			engine.deliver(context.Background())
			if got := len(queuedEvents(engine)); got != 2 {
				t.Fatalf("malformed %s drained queue to %d", mode, got)
			}
			engine.mu.Lock()
			failures := engine.deliveryFailures
			engine.mu.Unlock()
			if failures != 1 {
				t.Fatalf("delivery failures = %d", failures)
			}
		})
	}
}

func TestDeliveryEnvelopeShapeAndSignature(t *testing.T) {
	var captured []Event
	engine, _, fc := engineWithTwoQueued(t, "accepted", &captured)
	engine.deliver(context.Background())
	if fc.callCount() != 1 {
		t.Fatalf("calls = %d", fc.callCount())
	}
	body := fc.bodies[0]
	_, _, env := batchIDFromBody(t, body)
	if env.PayloadType != PayloadType {
		t.Fatalf("payloadType = %s", env.PayloadType)
	}
	if len(env.Signatures) != 1 {
		t.Fatalf("signatures = %d", len(env.Signatures))
	}
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 5 {
		t.Fatalf("payload fields = %d", len(fields))
	}
	_, pub, _ := engine.cfg.Signer()
	sig, err := base64.StdEncoding.DecodeString(env.Signatures[0]["sig"])
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, pae(env.PayloadType, payload), sig) {
		t.Fatalf("signature does not verify")
	}
	if env.Signatures[0]["keyid"] != keyIDOf(pub) {
		t.Fatalf("keyid mismatch")
	}
}

func TestDeliveryRedeliveryAfterRestart(t *testing.T) {
	engine, _, _ := engineWithTwoQueued(t, "wrong-batch", nil)
	engine.deliver(context.Background())
	if got := len(queuedEvents(engine)); got != 2 {
		t.Fatalf("retained = %d", got)
	}
	dir := engine.cfg.StateDir
	clock := newFakeClock(testNow)
	fc := &fakeClient{handler: ackAllHandler("accepted", nil)}
	engine2, _, _ := newTestEngine(t, testEngineOpts{dir: dir, clock: clock, client: fc})
	var captured []Event
	fc.handler = ackAllHandler("accepted", &captured)
	engine2.deliver(context.Background())
	if got := len(queuedEvents(engine2)); got != 0 {
		t.Fatalf("redelivered queue = %d", got)
	}
	if len(captured) != 2 || captured[0].State != StateOpened {
		t.Fatalf("redelivery batch = %+v", captured)
	}
}

func TestOptInGating(t *testing.T) {
	var captured []Event
	engine, fa, fc := engineWithTwoQueued(t, "accepted", &captured)
	ctx := context.Background()
	// Before opt-in nothing is sent.
	engine.maybeDeliver(ctx)
	time.Sleep(50 * time.Millisecond)
	if fc.callCount() != 0 {
		t.Fatalf("sent before opt-in: %d calls", fc.callCount())
	}
	engine.RecordOptIn(true)
	engine.RecordOptIn(true) // duplicate transition: audited once
	if fa.count("opt_in") != 1 {
		t.Fatalf("opt_in audits = %d", fa.count("opt_in"))
	}
	if !engine.ChecksEventsAdvertised() {
		t.Fatalf("not advertised after opt-in")
	}
	engine.maybeDeliver(ctx)
	waitFor(t, "delivery after opt-in", func() bool { return fc.callCount() == 1 })
	waitFor(t, "queue drained", func() bool { return len(queuedEvents(engine)) == 0 })
	// Withdrawal pauses delivery and resumes queueing.
	engine.RecordOptIn(false)
	engine.RecordOptIn(false)
	if fa.count("opt_out") != 1 {
		t.Fatalf("opt_out audits = %d", fa.count("opt_out"))
	}
	if engine.ChecksEventsAdvertised() {
		t.Fatalf("advertised after withdrawal")
	}
}

// --- persistence & corruption --------------------------------------

func TestPersistenceCorruption(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(9500)}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	def := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	def.FailureThreshold = 1
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"memory_used_percent"}, ""))
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)
	dir := engine.cfg.StateDir
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, checksStateFileName))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("state mode = %o", info.Mode().Perm())
		}
		info, err = os.Stat(filepath.Join(dir, eventsQueueFileName))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("queue mode = %o", info.Mode().Perm())
		}
	}
	// Corrupt the state file: new engine fails closed, file untouched.
	statePath := filepath.Join(dir, checksStateFileName)
	if err := os.WriteFile(statePath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine2, fa2, _ := newTestEngine(t, testEngineOpts{dir: dir, clock: newFakeClock(testNow)})
	if !engine2.Status().ChecksDisabled {
		t.Fatalf("corrupt state not disabled")
	}
	if fa2.count("state_corrupt") != 1 {
		t.Fatalf("state_corrupt audits = %v", fa2.kinds())
	}
	engine2.Reconcile(catalogueWith(2, def), testPolicy(t, []string{"memory_used_percent"}, ""))
	if got := engine2.Status().ActiveChecks; got != 0 {
		t.Fatalf("corrupt state active = %d", got)
	}
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "garbage" {
		t.Fatalf("corrupt state file was rewritten: %q", data)
	}
}

func TestCorruptQueueHoldsMarkersAndHidesTargets(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, eventsQueueFileName), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock := newFakeClock(testNow)
	collector := &fakeCollector{services: map[string]serviceinventory.StatusData{
		"secret-svc": serviceFixture("stopped"),
	}}
	engine, fa, _ := newTestEngine(t, testEngineOpts{dir: dir, clock: clock, collector: collector})
	if !engine.Status().QueueCorrupt {
		t.Fatalf("queue not corrupt")
	}
	def := checkDef("svcchk", "service_state", `{"service_name":"secret-svc","expected_state":"running"}`)
	def.FailureThreshold = 1
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"service_state"}, ""))
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)
	// Evaluation continued; the transition is a marker, not a drop.
	engine.mu.Lock()
	st := engine.state.checks[def.ID]
	pending := 0
	if st != nil {
		pending = len(st.PendingEvents)
	}
	engine.mu.Unlock()
	if pending != 1 {
		t.Fatalf("pending markers = %d", pending)
	}
	if fa.count("queue_corrupt") != 1 {
		t.Fatalf("queue_corrupt audits = %v", fa.kinds())
	}
	stateBytes, err := os.ReadFile(filepath.Join(dir, checksStateFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stateBytes), "secret-svc") {
		t.Fatalf("state file leaks service name")
	}
	queueBytes, _ := os.ReadFile(filepath.Join(dir, eventsQueueFileName))
	if string(queueBytes) != "garbage" {
		t.Fatalf("corrupt queue file was rewritten")
	}
}

// --- scheduling ----------------------------------------------------

func TestSchedulingJitterStableBounded(t *testing.T) {
	for _, id := range []string{"a", "b", "disk-system-low", "mem-1"} {
		d1 := jitterDelay(testMachineID, id, 300)
		d2 := jitterDelay(testMachineID, id, 300)
		if d1 != d2 {
			t.Fatalf("jitter unstable for %s", id)
		}
		if d1 < 270*time.Second || d1 > 330*time.Second {
			t.Fatalf("jitter %s = %v outside ±10%%", id, d1)
		}
	}
}

func TestSchedulingNoBurstAndDue(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(8000)}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	def := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	def.FailureThreshold = 1
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"memory_used_percent"}, ""))
	ctx := context.Background()
	engine.tick(ctx)
	time.Sleep(30 * time.Millisecond)
	if got := collector.callCount("Resources"); got != 0 {
		t.Fatalf("startup burst: %d evaluations", got)
	}
	engine.mu.Lock()
	nextRun := engine.nextRun[def.ID]
	engine.mu.Unlock()
	clock.Advance(nextRun.Sub(clock.Now()) - time.Second)
	engine.tick(ctx)
	if got := collector.callCount("Resources"); got != 0 {
		t.Fatalf("early evaluation: %d", got)
	}
	clock.Advance(2 * time.Second)
	engine.tick(ctx)
	waitFor(t, "due evaluation", func() bool { return collector.callCount("Resources") == 1 })
	waitIdle(t, engine)
}

func TestSchedulingConcurrencyCap(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(8000), blockOn: "Resources", blockCh: make(chan struct{})}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	d1 := checkDef("m1", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	d2 := checkDef("m2", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	d3 := checkDef("m3", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	engine.Reconcile(catalogueWith(1, d1, d2, d3), testPolicy(t, []string{"memory_used_percent"}, ""))
	engine.mu.Lock()
	for _, id := range []string{"m1", "m2", "m3"} {
		engine.nextRun[id] = testNow
	}
	engine.mu.Unlock()
	ctx := context.Background()
	engine.tick(ctx)
	waitFor(t, "two blocked evaluations", func() bool { return collector.callCount("Resources") == 2 })
	time.Sleep(100 * time.Millisecond)
	if got := collector.callCount("Resources"); got != 2 {
		t.Fatalf("concurrency cap violated: %d running", got)
	}
	close(collector.blockCh)
	waitFor(t, "third evaluation", func() bool {
		engine.tick(ctx)
		return collector.callCount("Resources") == 3
	})
	waitIdle(t, engine)
}

func TestSchedulingWallJumpNoBurst(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(8000)}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	def := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	def.FailureThreshold = 1
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"memory_used_percent"}, ""))
	clock.Advance(24 * time.Hour) // wall-clock jump
	engine.tick(context.Background())
	waitFor(t, "one evaluation after jump", func() bool { return collector.callCount("Resources") == 1 })
	waitIdle(t, engine)
	engine.tick(context.Background())
	time.Sleep(30 * time.Millisecond)
	if got := collector.callCount("Resources"); got != 1 {
		t.Fatalf("burst after jump: %d evaluations", got)
	}
}

func TestSchedulingTimeoutAndPanic(t *testing.T) {
	// Timeout: collector blocks until the evaluation context ends.
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(8000), blockOn: "Resources", blockCh: make(chan struct{})}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	engine.cfg.EvalTimeoutCap = 20 * time.Millisecond
	def := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	def.FailureThreshold = 1
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"memory_used_percent"}, ""))
	engine.mu.Lock()
	engine.nextRun[def.ID] = testNow
	engine.mu.Unlock()
	engine.tick(context.Background())
	waitFor(t, "timeout unavailable", func() bool { return engine.Status().EvaluationsUnavailable == 1 })
	waitIdle(t, engine)
	close(collector.blockCh)

	// Panic: recovered as unavailable, audited once per hour.
	clock2 := newFakeClock(testNow)
	collector2 := &fakeCollector{panicMethod: "Resources"}
	engine2, fa2, _ := newTestEngine(t, testEngineOpts{collector: collector2, clock: clock2})
	engine2.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"memory_used_percent"}, ""))
	engine2.mu.Lock()
	engine2.nextRun[def.ID] = testNow
	engine2.mu.Unlock()
	engine2.tick(context.Background())
	waitFor(t, "panic unavailable", func() bool { return engine2.Status().EvaluationsUnavailable == 1 })
	waitIdle(t, engine2)
	if fa2.count("collector_panic") != 1 {
		t.Fatalf("panic audits = %v", fa2.kinds())
	}
	engine2.mu.Lock()
	engine2.nextRun[def.ID] = testNow
	engine2.mu.Unlock()
	engine2.tick(context.Background())
	waitFor(t, "second panic unavailable", func() bool { return engine2.Status().EvaluationsUnavailable == 2 })
	waitIdle(t, engine2)
	if fa2.count("collector_panic") != 1 {
		t.Fatalf("panic audit repeated within hour: %v", fa2.kinds())
	}
}

// --- contact / reconnection ----------------------------------------

func TestContactReconnectionOrder(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{}
	var captured []Event
	fc := &fakeClient{handler: ackAllHandler("accepted", &captured)}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock, client: fc})
	def := checkDef("contact", "server_contact_age", `{"max_age_minutes":60}`)
	def.FailureThreshold = 1
	def.RecoveryThreshold = 1
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"server_contact_age"}, ""))
	// Fresh enrolment: no recorded contact, never opens.
	clock.Advance(2 * time.Hour)
	evalOnce(t, engine, def)
	if got := len(queuedEvents(engine)); got != 0 {
		t.Fatalf("fresh enrolment opened: %d events", got)
	}
	// Contact at T, then loss: opens while disconnected with the
	// threshold-crossing first_seen, queues (no delivery yet).
	engine.RecordContactSuccess()
	contactAt := clock.Now()
	clock.Advance(61 * time.Minute)
	evalOnce(t, engine, def)
	events := queuedEvents(engine)
	if len(events) != 1 || events[0].State != StateOpened || events[0].SummaryCode != SummaryServerContactLost {
		t.Fatalf("contact opened = %+v", events)
	}
	wantFirst := contactAt.Add(60 * time.Minute).UTC().Format(time.RFC3339)
	if events[0].FirstSeenAt != wantFirst {
		t.Fatalf("first_seen = %s want crossing %s", events[0].FirstSeenAt, wantFirst)
	}
	// Reconnection: contact success, then a passing evaluation
	// resolves; delivery preserves opened-before-resolved.
	clock.Advance(time.Hour)
	engine.RecordContactSuccess()
	evalOnce(t, engine, def)
	events = queuedEvents(engine)
	if len(events) != 2 || events[1].State != StateResolved {
		t.Fatalf("contact resolved = %+v", events)
	}
	engine.RecordOptIn(true)
	engine.deliver(context.Background())
	if len(captured) != 2 || captured[0].State != StateOpened || captured[1].State != StateResolved {
		t.Fatalf("delivered order = %+v", captured)
	}
	// Boot after long power-off behaves identically from the
	// persisted last-contact timestamp.
	dir := engine.cfg.StateDir
	clock2 := newFakeClock(clock.Now().Add(3 * 24 * time.Hour))
	engine2, _, _ := newTestEngine(t, testEngineOpts{dir: dir, clock: clock2, collector: collector})
	engine2.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"server_contact_age"}, ""))
	evalOnce(t, engine2, def)
	events = queuedEvents(engine2)
	found := false
	for _, ev := range events {
		if ev.State == StateOpened && ev.SummaryCode == SummaryServerContactLost {
			found = true
		}
	}
	if !found {
		t.Fatalf("boot-after-offline did not open: %+v", events)
	}
}

// --- event encoding ------------------------------------------------

func TestEventEncodingStrictAndTargetHash(t *testing.T) {
	clock := newFakeClock(testNow)
	collector := &fakeCollector{services: map[string]serviceinventory.StatusData{
		"evil-svc": serviceFixture("stopped"),
	}}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	def := checkDef("svcchk", "service_state", `{"service_name":"evil-svc","expected_state":"running"}`)
	def.FailureThreshold = 1
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"service_state"}, ""))
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)
	events := queuedEvents(engine)
	if len(events) != 1 {
		t.Fatalf("events = %d", len(events))
	}
	raw, _ := json.Marshal(events[0])
	if strings.Contains(string(raw), "evil-svc") {
		t.Fatalf("event leaks catalogue string: %s", raw)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 15 {
		t.Fatalf("event fields = %d: %s", len(fields), raw)
	}
	if events[0].TargetID == nil || len(*events[0].TargetID) != 64 {
		t.Fatalf("target_id = %v", events[0].TargetID)
	}
	if _, err := hex.DecodeString(*events[0].TargetID); err != nil {
		t.Fatalf("target_id not hex: %v", err)
	}
	engine.mu.Lock()
	saltHex := hex.EncodeToString(engine.state.salt)
	engine.mu.Unlock()
	if strings.Contains(string(raw), saltHex) {
		t.Fatalf("event leaks salt")
	}
	for code := range map[string]bool{events[0].SummaryCode: true} {
		if !knownSummary(code) {
			t.Fatalf("summary not in closed set: %s", code)
		}
	}
}

func knownSummary(code string) bool {
	switch code {
	case SummaryThresholdCrossed, SummaryServiceNotRunning, SummaryServiceNotStopped,
		SummaryServiceNotFound, SummaryCertificateExpiring, SummaryCertificateExpired,
		SummaryUpdatesPendingTooLong, SummaryRebootPendingTooLong, SummaryAntivirusDisabled,
		SummaryServerContactLost, SummaryRecovered, SummaryCheckRemoved,
		SummaryCheckDisabled, SummaryCheckRedefined, SummaryCheckUnavailable,
		SummaryStillFailing:
		return true
	}
	return false
}

// --- fuzz targets ---------------------------------------------------

func FuzzAckDecode(f *testing.F) {
	f.Add([]byte(`{"protocol_version":"1","machine_id":"` + testMachineID + `","batch_id":"b1","accepted_event_ids":["id1"],"duplicate_event_ids":[],"rejected":[{"event_id":"id2","reason_code":"event_invalid"}]}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeAck(data, testMachineID, "b1", []string{"id1", "id2"})
	})
}

func FuzzQueueDecode(f *testing.F) {
	ev := makeQueueEvent("id1", "a", StateOpened)
	raw, _ := json.Marshal(queueFile{SchemaVersion: 1, Entries: []queueEntry{
		{Event: ev, PayloadHash: payloadHashOf(ev), EnqueuedAt: testNow},
	}})
	f.Add(raw)
	f.Add([]byte(`{"schema_version":1,"entries":[]}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeQueue(data, testMachineID)
	})
}

func FuzzStateDecode(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"salt_hex":"` + strings.Repeat("ab", 32) + `","last_contact_at":null,"checks":{}}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = decodeState(data)
	})
}

var _ = errors.New
var _ = audit.Event{}
var _ = datacontract.ReasonNotFound
var _ = rejection.CodeEventQueueFull
