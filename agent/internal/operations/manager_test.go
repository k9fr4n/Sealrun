package operations

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

func mustCreate(t *testing.T, m *Manager, in CreateInput) Record {
	t.Helper()
	rec, err := m.CreateRecord(in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return rec
}

func TestOperationTransitionsExhaustive(t *testing.T) {
	clock := &fakeClock{t: testNow}
	m := newTestManager(t, t.TempDir(), clock, nil)
	rec := mustCreate(t, m, testCreateInput(1, FamilyServiceControl, "service.start", testNow, nil))
	// admitted -> succeeded is illegal (must pass through running).
	if _, err := m.Transition(rec.OperationID, StateSucceeded, "terminal", nil, &Outcome{Result: "succeeded"}, testNow); err == nil {
		t.Fatal("admitted -> succeeded must be refused")
	}
	// admitted -> scheduled is illegal.
	if _, err := m.Transition(rec.OperationID, StateScheduled, "scheduled", nil, nil, testNow); err == nil {
		t.Fatal("admitted -> scheduled must be refused")
	}
	if _, err := m.Transition(rec.OperationID, StateRunning, "queued", nil, nil, testNow); err != nil {
		t.Fatalf("admitted -> running: %v", err)
	}
	// running -> admitted/scheduled illegal.
	for _, to := range []string{StateAdmitted, StateScheduled} {
		if _, err := m.Transition(rec.OperationID, to, "queued", nil, nil, testNow); err == nil {
			t.Fatalf("running -> %s must be refused", to)
		}
	}
	// Outcome rules: failed requires a closed-57 reason.
	if _, err := m.Transition(rec.OperationID, StateFailed, "terminal", nil, &Outcome{Result: "failed", ReasonCode: strPtr("bogus_code")}, testNow); err == nil {
		t.Fatal("failed with unknown reason must be refused")
	}
	if _, err := m.Transition(rec.OperationID, StateFailed, "terminal", nil, &Outcome{Result: "failed"}, testNow); err == nil {
		t.Fatal("failed without reason must be refused")
	}
	if _, err := m.Transition(rec.OperationID, StateSucceeded, "terminal", nil, &Outcome{Result: "succeeded", ReasonCode: strPtr(rejection.CodeExecutionFailed)}, testNow); err == nil {
		t.Fatal("succeeded with a reason must be refused")
	}
	if _, err := m.Transition(rec.OperationID, StateSucceeded, "terminal", nil, &Outcome{Result: "succeeded"}, testNow); err != nil {
		t.Fatalf("running -> succeeded: %v", err)
	}
	// Terminal states are absorbing.
	for _, to := range []string{StateRunning, StateFailed, StateCancelled, StateOutcomeUnknown} {
		phase := "queued"
		var outcome *Outcome
		if IsTerminalState(to) {
			phase = "terminal"
			outcome = &Outcome{Result: outcomeResultForState(to)}
			if to == StateFailed || to == StateOutcomeUnknown {
				outcome.ReasonCode = strPtr(rejection.CodeExecutionFailed)
			}
		}
		if _, err := m.Transition(rec.OperationID, to, phase, nil, outcome, testNow); err == nil {
			t.Fatalf("terminal -> %s must be refused", to)
		}
	}
	// scheduled -> cancelling -> cancelled is legal; running ->
	// cancelling exists in the model (reserved, unused by 4B).
	rec2 := mustCreate(t, m, testCreateInput(2, FamilySystemReboot, "system.reboot", testNow.Add(time.Hour), strPtr(fmt.Sprintf("%064x", 42))))
	in2 := testCreateInput(3, FamilySystemReboot, "system.reboot", testNow.Add(time.Hour), strPtr(fmt.Sprintf("%064x", 42)))
	in2.State = StateScheduled
	in2.Phase = "scheduled"
	rec2 = mustCreate(t, m, in2)
	if _, err := m.Transition(rec2.OperationID, StateCancelling, "scheduled", nil, nil, testNow); err != nil {
		t.Fatalf("scheduled -> cancelling: %v", err)
	}
	if _, err := m.Transition(rec2.OperationID, StateCancelled, "terminal", nil, &Outcome{Result: "cancelled"}, testNow); err != nil {
		t.Fatalf("cancelling -> cancelled: %v", err)
	}
}

func TestStatePersistenceAndCorruption(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: testNow}
	m := newTestManager(t, dir, clock, nil)
	rec := mustCreate(t, m, testCreateInput(1, FamilyServiceControl, "service.start", testNow, nil))
	if _, err := m.MarkDispatchIntent(rec.OperationID, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Transition(rec.OperationID, StateRunning, "dispatching", intPtr(10), nil, testNow); err != nil {
		t.Fatal(err)
	}
	// Reopen: records round-trip.
	m2 := newTestManager(t, dir, clock, nil)
	got, ok := m2.Lookup(rec.OperationID)
	if !ok || got.State != StateRunning || got.Phase != "dispatching" || got.DispatchIntentAt == nil || got.NextUpdateSeq != 2 {
		t.Fatalf("round trip = %+v ok=%v", got, ok)
	}
	if _, ok := m2.LookupByJob(rec.JobID); !ok {
		t.Fatal("LookupByJob after reopen failed")
	}
	// Corrupt the state file: reopening flags corruption, the
	// file is untouched, admissions refuse.
	path := filepath.Join(dir, OperationsStateFileName)
	original, _ := os.ReadFile(path)
	corrupt := append([]byte(nil), original...)
	corrupt[10] = 'x'
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	m3 := newTestManager(t, dir, clock, nil)
	if !m3.StateCorrupt() {
		t.Fatal("corrupt state must be flagged")
	}
	if err := m3.CanAdmit(); err != ErrStateCorrupt {
		t.Fatalf("CanAdmit = %v, want ErrStateCorrupt", err)
	}
	if _, err := m3.CreateRecord(testCreateInput(9, FamilyServiceControl, "service.start", testNow, nil)); err != ErrStateCorrupt {
		t.Fatalf("create on corrupt = %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(corrupt) {
		t.Fatal("corrupt state file must be left untouched")
	}
	// Machine mismatch is corruption too.
	dir2 := t.TempDir()
	other, _ := encodeState("99999999-9999-4999-8999-999999999999", []*Record{rec.Clone()})
	if err := os.WriteFile(filepath.Join(dir2, OperationsStateFileName), other, 0o600); err != nil {
		t.Fatal(err)
	}
	m4 := newTestManager(t, dir2, clock, nil)
	if !m4.StateCorrupt() {
		t.Fatal("machine mismatch must be corruption")
	}
}

func TestOperationCaps(t *testing.T) {
	clock := &fakeClock{t: testNow}
	m := newTestManager(t, t.TempDir(), clock, nil)
	for n := 1; n <= MaxOperations; n++ {
		mustCreate(t, m, testCreateInput(n, FamilyServiceControl, "service.start", testNow, nil))
	}
	if err := m.CanAdmit(); err != ErrChannelUnavailable {
		t.Fatalf("65th admission CanAdmit = %v", err)
	}
	if _, err := m.CreateRecord(testCreateInput(65, FamilyServiceControl, "service.start", testNow, nil)); err == nil {
		t.Fatal("65th record must be refused")
	}
}

func TestQueueReserveRule(t *testing.T) {
	clock := &fakeClock{t: testNow}
	m := newTestManager(t, t.TempDir(), clock, nil)
	// Fill the queue with 255 transition-classified updates
	// (alternating states so none coalesces), then CanAdmit
	// must refuse; making them progress-classified frees the
	// reserve.
	m.mu.Lock()
	entries := make([]QueueEntry, 0, 255)
	for i := 1; i <= 255; i++ {
		state, phase := StateRunning, "queued"
		if i%2 == 0 {
			state, phase = StateScheduled, "scheduled"
		}
		entries = append(entries, QueueEntry{
			OperationID: seqUUID(1), Seq: int64(i), EnqueuedAt: formatTime(testNow),
			Update: Update{
				OperationID: seqUUID(1), JobID: jobUUID(1), CommandID: "system.reboot",
				Family: FamilySystemReboot, Seq: int64(i), State: state, Phase: phase,
				ExecuteAt: formatTime(testNow), UpdatedAt: formatTime(testNow),
				Cancellable: state == StateScheduled, Result: json.RawMessage("null"),
			},
		})
	}
	if err := m.persistQueueLocked(entries); err != nil {
		t.Fatal(err)
	}
	m.mu.Unlock()
	if err := m.CanAdmit(); err != ErrChannelUnavailable {
		t.Fatalf("255 transitions CanAdmit = %v, want unavailable", err)
	}
	// All same-state entries are progress-classified and
	// reclaimable: reserve passes again.
	m.mu.Lock()
	for i := range m.entries {
		m.entries[i].Update.State = StateRunning
		m.entries[i].Update.Phase = "queued"
		m.entries[i].Update.Cancellable = false
	}
	if err := m.persistQueueLocked(cloneEntries(m.entries)); err != nil {
		t.Fatal(err)
	}
	m.mu.Unlock()
	if err := m.CanAdmit(); err != nil {
		t.Fatalf("progress-reclaimable CanAdmit = %v, want nil", err)
	}
}

func TestProgressEmissionRules(t *testing.T) {
	clock := &fakeClock{t: testNow}
	m := newTestManager(t, t.TempDir(), clock, nil)
	rec := mustCreate(t, m, testCreateInput(1, FamilyUpdatesInstall, "updates.install", testNow, nil))
	if _, err := m.Transition(rec.OperationID, StateRunning, "preparing", intPtr(10), nil, testNow); err != nil {
		t.Fatal(err)
	}
	queued := func() int { return m.Counters().Queued }
	base := queued() // admission transition = 1
	// Percent +3 (<5) same phase: no emission, record advances.
	emitted, err := m.Progress(rec.OperationID, "preparing", intPtr(13), testNow.Add(10*time.Second))
	if err != nil || emitted || queued() != base {
		t.Fatalf("small percent step emitted=%v err=%v queued=%d base=%d", emitted, err, queued(), base)
	}
	// Percent regression refused.
	if _, err := m.Progress(rec.OperationID, "preparing", intPtr(5), testNow.Add(20*time.Second)); err == nil {
		t.Fatal("percent regression must be refused")
	}
	// Null after value refused.
	if _, err := m.Progress(rec.OperationID, "preparing", nil, testNow.Add(20*time.Second)); err == nil {
		t.Fatal("null after value must be refused")
	}
	// Percent +7 from last emitted (10 -> 17... last emitted was
	// 10 at transition; record is 13): delta vs emitted = 7.
	emitted, err = m.Progress(rec.OperationID, "preparing", intPtr(17), testNow.Add(30*time.Second))
	if err != nil || !emitted {
		t.Fatalf(">=5 step emitted=%v err=%v", emitted, err)
	}
	// Phase change inside the 5s rate limit: record advances,
	// emission deferred.
	emitted, err = m.Progress(rec.OperationID, "downloading", intPtr(17), testNow.Add(32*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if emitted {
		t.Fatal("rate limit must defer emission inside 5s")
	}
	if got, _ := m.Lookup(rec.OperationID); got.Phase != "downloading" {
		t.Fatalf("record phase must still advance, got %s", got.Phase)
	}
	// After the rate window a further call emits on the next
	// qualifying change.
	emitted, err = m.Progress(rec.OperationID, "downloading", intPtr(30), testNow.Add(40*time.Second))
	if err != nil || !emitted {
		t.Fatalf("post-rate-limit emitted=%v err=%v", emitted, err)
	}
}

func TestDeliveryByteIdenticalRetransmissionAndAck(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: testNow}
	fake := &fakeClient{}
	m := newTestManager(t, dir, clock, fake)
	m.SetOptedIn(true)
	rec := mustCreate(t, m, testCreateInput(1, FamilyServiceControl, "service.start", testNow, nil))
	if _, err := m.Transition(rec.OperationID, StateRunning, "queued", nil, nil, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Transition(rec.OperationID, StateSucceeded, "terminal", nil, &Outcome{Result: "succeeded"}, testNow); err != nil {
		t.Fatal(err)
	}
	// First attempt: malformed ack (wrong batch) retains all.
	fake.handler = func(call transport.Call) (transport.Result, error) {
		return transport.Result{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: []byte(`{"protocol_version":"1","machine_id":"` + testMachineID + `","batch_id":"99999999-9999-4999-8999-999999999999","results":[]}`)}, nil
	}
	if err := m.DeliverOnce(contextForTest()); err != nil {
		t.Fatal(err)
	}
	first := append([]byte(nil), fake.lastBody()...)
	if fake.callCount() != 1 || m.Counters().Queued != 2 {
		t.Fatalf("calls=%d queued=%d want 1/2", fake.callCount(), m.Counters().Queued)
	}
	// Assignment persisted: entries carry batch_id/sent_at.
	m.mu.Lock()
	for _, e := range m.entries {
		if e.BatchID == nil || e.SentAt == nil {
			t.Fatal("assigned batch must persist batch_id/sent_at")
		}
	}
	m.mu.Unlock()
	// Clear backoff by advancing the clock, then a correct ack.
	clock.advance(time.Hour)
	fake.handler = func(call transport.Call) (transport.Result, error) {
		return transport.Result{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: ackBody(t, call.Body)}, nil
	}
	if err := m.DeliverOnce(contextForTest()); err != nil {
		t.Fatal(err)
	}
	if string(fake.lastBody()) != string(first) {
		t.Fatalf("retransmission must be byte-identical\nfirst: %s\nsecond: %s", first, fake.lastBody())
	}
	counters := m.Counters()
	if counters.Queued != 0 || counters.Delivered != 2 {
		t.Fatalf("counters = %+v", counters)
	}
	got, _ := m.Lookup(rec.OperationID)
	if got.LastAckedSeq != 2 {
		t.Fatalf("last_acked_seq = %d, want 2 (terminal seq)", got.LastAckedSeq)
	}
	if counters.UnackedTerminal != 0 {
		t.Fatalf("unacked terminal = %d", counters.UnackedTerminal)
	}
}

func TestDeliveryRejectedAnd404(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: testNow}
	fake := &fakeClient{}
	rejectedCalls := 0
	m := NewManager(ManagerConfig{
		StateDir: dir, MachineID: testMachineID, Now: clock.now, Client: fake, Signer: testSigner,
		OnRejectedBatch: func(accepted, duplicate, rejected int, reasons map[string]int) { rejectedCalls++ },
	})
	// No opt-in: nothing sent.
	rec := mustCreate(t, m, testCreateInput(1, FamilyServiceControl, "service.start", testNow, nil))
	if _, err := m.Transition(rec.OperationID, StateRunning, "queued", nil, nil, testNow); err != nil {
		t.Fatal(err)
	}
	if err := m.DeliverOnce(contextForTest()); err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 0 {
		t.Fatal("delivery without opt-in must not send")
	}
	m.SetOptedIn(true)
	// 404 pauses until opt-in is re-signalled (false -> true).
	fake.handler = func(call transport.Call) (transport.Result, error) {
		return transport.Result{StatusCode: 404, Header: http.Header{}}, nil
	}
	if err := m.DeliverOnce(contextForTest()); err != nil {
		t.Fatal(err)
	}
	clock.advance(2 * time.Hour)
	if err := m.DeliverOnce(contextForTest()); err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 1 {
		t.Fatalf("404 pause: calls=%d want 1", fake.callCount())
	}
	m.SetOptedIn(true) // no transition: still paused
	if err := m.DeliverOnce(contextForTest()); err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 1 {
		t.Fatal("re-signalling true without transition must keep the pause")
	}
	m.SetOptedIn(false)
	m.SetOptedIn(true)
	fake.handler = func(call transport.Call) (transport.Result, error) {
		// Reject the single queued update as unknown_operation.
		var env struct{ Payload string }
		if err := json.Unmarshal(call.Body, &env); err != nil {
			t.Fatal(err)
		}
		raw, _ := base64DecodeForTest(env.Payload)
		var payload batchPayload
		_ = json.Unmarshal(raw, &payload)
		if len(payload.Updates) != 1 {
			t.Fatalf("updates=%d want 1", len(payload.Updates))
		}
		body := fmt.Sprintf(`{"protocol_version":"1","machine_id":%q,"batch_id":%q,"results":[{"operation_id":%q,"seq":%d,"disposition":"rejected","reason":"unknown_operation"}]}`,
			testMachineID, payload.BatchID, payload.Updates[0].OperationID, payload.Updates[0].Seq)
		return transport.Result{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: []byte(body)}, nil
	}
	if err := m.DeliverOnce(contextForTest()); err != nil {
		t.Fatal(err)
	}
	if fake.callCount() != 2 {
		t.Fatalf("calls=%d want 2 after resume", fake.callCount())
	}
	if m.Counters().Queued != 0 || m.Counters().Rejected != 1 || rejectedCalls != 1 {
		t.Fatalf("counters=%+v rejectedCb=%d", m.Counters(), rejectedCalls)
	}
}

func TestPurgeAcknowledgedTerminalsOnly(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: testNow}
	fake := &fakeClient{}
	fake.handler = func(call transport.Call) (transport.Result, error) {
		return transport.Result{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: ackBody(t, call.Body)}, nil
	}
	m := newTestManager(t, dir, clock, fake)
	m.SetOptedIn(true)
	// Op A terminates and is acknowledged.
	recA := mustCreate(t, m, testCreateInput(1, FamilyServiceControl, "service.start", testNow, nil))
	_, _ = m.Transition(recA.OperationID, StateRunning, "queued", nil, nil, testNow)
	_, _ = m.Transition(recA.OperationID, StateSucceeded, "terminal", nil, &Outcome{Result: "succeeded"}, testNow)
	if err := m.DeliverOnce(contextForTest()); err != nil {
		t.Fatal(err)
	}
	// Op B terminates but stays unacknowledged (opt-in off).
	m.SetOptedIn(false)
	recB := mustCreate(t, m, testCreateInput(2, FamilyServiceControl, "service.start", testNow, nil))
	_, _ = m.Transition(recB.OperationID, StateRunning, "queued", nil, nil, testNow)
	_, _ = m.Transition(recB.OperationID, StateSucceeded, "terminal", nil, &Outcome{Result: "succeeded"}, testNow)
	// 31 days later: A purged, B retained despite age.
	if purged := m.Purge(testNow.Add(31 * 24 * time.Hour)); purged != 1 {
		t.Fatalf("purged=%d want 1", purged)
	}
	if _, ok := m.Lookup(recA.OperationID); ok {
		t.Fatal("acknowledged terminal past retention must be purged")
	}
	if _, ok := m.Lookup(recB.OperationID); !ok {
		t.Fatal("unacknowledged terminal must never be purged")
	}
	// Hourly throttle: an immediate second Purge call is a no-op
	// even for a newly purgeable record.
}

func TestLockKeyFor(t *testing.T) {
	if got := LockKeyFor(FamilyServiceControl, []byte(`{"service_name":"sshd"}`)); got != "service_control:sshd" {
		t.Fatalf("service lock = %q", got)
	}
	if got := LockKeyFor(FamilySystemReboot, []byte(`{}`)); got != "system_reboot" {
		t.Fatalf("reboot lock = %q", got)
	}
	if got := LockKeyFor(FamilyUpdatesInstall, []byte(`{}`)); got != "updates_install" {
		t.Fatalf("updates lock = %q", got)
	}
	// Issue #71: the lock key is the full identity tuple from
	// the real fields (pid, started_at, process_name and
	// session_id when supplied); missing components render as
	// "?" and the legacy start_time spelling is ignored.
	if got := LockKeyFor(FamilyProcessTerminate, []byte(`{"pid":42}`)); got != "process_terminate:42:?:?" {
		t.Fatalf("pid lock = %q", got)
	}
	if got := LockKeyFor(FamilyProcessTerminate, []byte(`{"pid":42,"start_time":"2026-01-01T00:00:00Z"}`)); got != "process_terminate:42:?:?" {
		t.Fatalf("legacy start_time must be ignored, lock = %q", got)
	}
	if got := LockKeyFor(FamilyProcessTerminate, []byte(`{"pid":42,"started_at":"2026-01-01T00:00:00Z","process_name":"sshd","force":false}`)); got != "process_terminate:42:2026-01-01T00:00:00Z:sshd" {
		t.Fatalf("identity lock = %q", got)
	}
	if got := LockKeyFor(FamilyProcessTerminate, []byte(`{"pid":42,"started_at":"2026-01-01T00:00:00Z","process_name":"sshd","session_id":7,"force":false}`)); got != "process_terminate:42:2026-01-01T00:00:00Z:sshd:7" {
		t.Fatalf("identity+session lock = %q", got)
	}
	if LockKeySHA256("service_control:sshd") == LockKeySHA256("service_control:other") {
		t.Fatal("lock hashes must differ per service")
	}
}

func TestRecoveryTable(t *testing.T) {
	bootOld := fmt.Sprintf("%064x", 111)
	bootNew := fmt.Sprintf("%064x", 222)
	setup := func(t *testing.T, mutate func(m *Manager, rec Record)) (*Manager, *fakeClock, Record) {
		t.Helper()
		clock := &fakeClock{t: testNow}
		m := newTestManager(t, t.TempDir(), clock, nil)
		rec := mustCreate(t, m, testCreateInput(1, FamilyServiceControl, "service.start", testNow, nil))
		mutate(m, rec)
		return m, clock, rec
	}
	bootHash := func(v string) func() (string, error) {
		return func() (string, error) { return v, nil }
	}

	t.Run("admitted no intent fails expired", func(t *testing.T) {
		m, _, rec := setup(t, func(m *Manager, rec Record) {})
		m.Reconcile(testNow, ReconcileDeps{})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateFailed || got.Outcome == nil || got.Outcome.ReasonCode == nil || *got.Outcome.ReasonCode != rejection.CodeOperatorAuthorisationExpired {
			t.Fatalf("got %+v outcome %+v", got.State, got.Outcome)
		}
	})
	t.Run("running with intent no presentation outcome_unknown", func(t *testing.T) {
		m, _, rec := setup(t, func(m *Manager, rec Record) {
			_, _ = m.MarkDispatchIntent(rec.OperationID, testNow)
			_, _ = m.Transition(rec.OperationID, StateRunning, "queued", nil, nil, testNow)
		})
		m.Reconcile(testNow, ReconcileDeps{})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateOutcomeUnknown {
			t.Fatalf("state = %s", got.State)
		}
	})
	// Issue #71: the process_terminate family follows the
	// merged recovery table exactly (nothing here is
	// family-specific): no-intent -> failed/expired, intent
	// without presentation -> outcome_unknown, never a
	// re-signal (recovery performs no helper contact beyond
	// an in-memory presentation query).
	t.Run("process terminate no intent fails expired", func(t *testing.T) {
		clock := &fakeClock{t: testNow}
		m := newTestManager(t, t.TempDir(), clock, nil)
		rec := mustCreate(t, m, testCreateInput(1, FamilyProcessTerminate, "process.terminate", testNow, nil))
		m.Reconcile(testNow, ReconcileDeps{})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateFailed || got.Outcome == nil || got.Outcome.ReasonCode == nil || *got.Outcome.ReasonCode != rejection.CodeOperatorAuthorisationExpired {
			t.Fatalf("got %+v outcome %+v", got.State, got.Outcome)
		}
	})
	t.Run("process terminate intent no presentation outcome_unknown", func(t *testing.T) {
		clock := &fakeClock{t: testNow}
		m := newTestManager(t, t.TempDir(), clock, nil)
		rec := mustCreate(t, m, testCreateInput(1, FamilyProcessTerminate, "process.terminate", testNow, nil))
		_, _ = m.MarkDispatchIntent(rec.OperationID, testNow)
		_, _ = m.Transition(rec.OperationID, StateRunning, "waiting_exit", nil, nil, testNow)
		m.Reconcile(testNow, ReconcileDeps{})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateOutcomeUnknown {
			t.Fatalf("state = %s", got.State)
		}
	})
	t.Run("running with presentation adopts proof", func(t *testing.T) {
		m, _, rec := setup(t, func(m *Manager, rec Record) {
			_, _ = m.MarkDispatchIntent(rec.OperationID, testNow)
			_, _ = m.Transition(rec.OperationID, StateRunning, "queued", nil, nil, testNow)
		})
		m.Reconcile(testNow, ReconcileDeps{Query: func(r Record) (*HelperPresentation, bool) {
			return &HelperPresentation{State: StateSucceeded, Phase: "terminal"}, true
		}})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateSucceeded {
			t.Fatalf("state = %s", got.State)
		}
	})
	rebootSetup := func(t *testing.T) (*Manager, Record) {
		t.Helper()
		clock := &fakeClock{t: testNow}
		m := newTestManager(t, t.TempDir(), clock, nil)
		in := testCreateInput(1, FamilySystemReboot, "system.reboot", testNow, &bootOld)
		in.ExecuteAt = testNow.Add(time.Hour)
		in.State = StateScheduled
		in.Phase = "scheduled"
		rec := mustCreate(t, m, in)
		_, _ = m.MarkDispatchIntent(rec.OperationID, testNow)
		_, _ = m.MarkHelperRegistered(rec.OperationID, testNow)
		return m, rec
	}
	t.Run("scheduled reboot future remains scheduled", func(t *testing.T) {
		m, rec := rebootSetup(t)
		m.Reconcile(testNow.Add(30*time.Minute), ReconcileDeps{BootIDHash: bootHash(bootOld)})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateScheduled {
			t.Fatalf("state = %s", got.State)
		}
	})
	t.Run("scheduled reboot boot changed succeeded", func(t *testing.T) {
		m, rec := rebootSetup(t)
		m.Reconcile(testNow.Add(time.Hour+10*time.Minute), ReconcileDeps{BootIDHash: bootHash(bootNew)})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateSucceeded {
			t.Fatalf("state = %s", got.State)
		}
	})
	t.Run("scheduled reboot unchanged inside window awaiting_return", func(t *testing.T) {
		m, rec := rebootSetup(t)
		m.Reconcile(testNow.Add(time.Hour+10*time.Minute), ReconcileDeps{BootIDHash: bootHash(bootOld)})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateRunning || got.Phase != "awaiting_return" {
			t.Fatalf("state/phase = %s/%s", got.State, got.Phase)
		}
	})
	t.Run("scheduled reboot unchanged past window outcome_unknown", func(t *testing.T) {
		m, rec := rebootSetup(t)
		m.Reconcile(testNow.Add(time.Hour+1801*time.Second), ReconcileDeps{BootIDHash: bootHash(bootOld)})
		got, _ := m.Lookup(rec.OperationID)
		if got.State != StateOutcomeUnknown {
			t.Fatalf("state = %s", got.State)
		}
	})
}

func TestUndeliveredTerminalMarker(t *testing.T) {
	clock := &fakeClock{t: testNow}
	m := newTestManager(t, t.TempDir(), clock, nil)
	rec := mustCreate(t, m, testCreateInput(1, FamilyServiceControl, "service.start", testNow, nil))
	_, _ = m.Transition(rec.OperationID, StateRunning, "queued", nil, nil, testNow)
	// Fill the queue so the terminal update cannot fit.
	m.mu.Lock()
	for i := 0; i < MaxQueueUpdates; i++ {
		m.entries = append(m.entries, QueueEntry{
			OperationID: seqUUID(99), Seq: int64(i + 1), EnqueuedAt: formatTime(testNow),
			Update: Update{
				OperationID: seqUUID(99), JobID: jobUUID(99), CommandID: "service.start",
				Family: FamilyServiceControl, Seq: int64(i + 1), State: StateRunning,
				Phase: "queued", ExecuteAt: formatTime(testNow), UpdatedAt: formatTime(testNow),
				Result: json.RawMessage("null"),
			},
		})
	}
	_ = m.persistQueueLocked(cloneEntries(m.entries))
	m.mu.Unlock()
	out, err := m.Transition(rec.OperationID, StateFailed, "terminal", nil,
		&Outcome{Result: "failed", ReasonCode: strPtr(rejection.CodeExecutionFailed)}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if out.LastAckedSeq != 0 || out.TerminalSeq() != 2 {
		t.Fatalf("seqs ack=%d next=%d", out.LastAckedSeq, out.NextUpdateSeq)
	}
	if m.Counters().UnackedTerminal != 1 {
		t.Fatalf("unacked=%d want marker counted", m.Counters().UnackedTerminal)
	}
	// Free space: retry enqueues the derived terminal update
	// with the original terminal sequence.
	m.mu.Lock()
	m.entries = m.entries[:10]
	_ = m.persistQueueLocked(cloneEntries(m.entries))
	m.mu.Unlock()
	if n := m.RetryUndeliveredTerminals(testNow); n != 1 {
		t.Fatalf("retry enqueued %d want 1", n)
	}
	m.mu.Lock()
	found := false
	for _, e := range m.entries {
		if e.OperationID == rec.OperationID && e.Seq == 2 && e.Update.State == StateFailed {
			found = true
		}
	}
	m.mu.Unlock()
	if !found {
		t.Fatal("derived terminal update with seq 2 must be queued after retry")
	}
}
