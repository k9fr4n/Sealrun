package operations

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// TestAggregateAuditThrottle proves rejected-batch aggregates
// reach the AuditAggregate callback at most once per hour per
// kind, with counts and reason enumerations only.
func TestAggregateAuditThrottle(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: testNow}
	fake := &fakeClient{}
	var aggregates []struct {
		kind   string
		counts map[string]int
	}
	rejectAll := func(call transport.Call) (transport.Result, error) {
		var env struct{ Payload string }
		if err := json.Unmarshal(call.Body, &env); err != nil {
			t.Fatal(err)
		}
		raw, _ := base64DecodeForTest(env.Payload)
		var payload batchPayload
		_ = json.Unmarshal(raw, &payload)
		results := make([]map[string]any, len(payload.Updates))
		for i, u := range payload.Updates {
			results[i] = map[string]any{
				"operation_id": u.OperationID, "seq": u.Seq,
				"disposition": "rejected", "reason": "unknown_operation",
			}
		}
		body, _ := json.Marshal(map[string]any{
			"protocol_version": "1", "machine_id": testMachineID,
			"batch_id": payload.BatchID, "results": results,
		})
		return transport.Result{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: body}, nil
	}
	fake.handler = rejectAll
	m := NewManager(ManagerConfig{
		StateDir: dir, MachineID: testMachineID, Now: clock.now, Client: fake, Signer: testSigner,
		AuditAggregate: func(kind string, counts map[string]int) {
			aggregates = append(aggregates, struct {
				kind   string
				counts map[string]int
			}{kind, counts})
		},
	})
	m.SetOptedIn(true)
	drive := func(n int) {
		rec := mustCreate(t, m, testCreateInput(n, FamilyServiceControl, "service.start", clock.now(), nil))
		if _, err := m.Transition(rec.OperationID, StateRunning, "queued", nil, nil, clock.now()); err != nil {
			t.Fatal(err)
		}
		if err := m.DeliverOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	drive(1)
	drive(2)
	if len(aggregates) != 1 {
		t.Fatalf("aggregates after 2 rejected batches = %d, want 1 (hourly throttle)", len(aggregates))
	}
	if aggregates[0].kind != "rejected_updates" || aggregates[0].counts["count"] != 1 ||
		aggregates[0].counts["reason_unknown_operation"] != 1 {
		t.Fatalf("aggregate = %+v", aggregates[0])
	}
	clock.advance(61 * time.Minute)
	drive(3)
	if len(aggregates) != 2 {
		t.Fatalf("aggregates after throttle window = %d, want 2", len(aggregates))
	}
}

// TestPendingTransitionRetryAfterQueueFrees proves a
// non-terminal transition that cannot enqueue while the queue
// is full is held pending and delivered in order after space
// frees (minor 7).
func TestPendingTransitionRetryAfterQueueFrees(t *testing.T) {
	clock := &fakeClock{t: testNow}
	m := newTestManager(t, t.TempDir(), clock, nil)
	recB := mustCreate(t, m, testCreateInput(2, FamilyServiceControl, "service.start", testNow, nil))
	// Fill the queue to capacity with filler entries.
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
	if err := m.persistQueueLocked(cloneEntries(m.entries)); err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	m.mu.Unlock()
	// Transition B: cannot enqueue (full), must pend.
	if _, err := m.Transition(recB.OperationID, StateRunning, "queued", nil, nil, testNow); err != nil {
		t.Fatal(err)
	}
	counters := m.Counters()
	if counters.Pending != 1 || counters.Queued != MaxQueueUpdates {
		t.Fatalf("counters pending=%d queued=%d", counters.Pending, counters.Queued)
	}
	// Free space and retry: the pending transition lands.
	m.mu.Lock()
	m.entries = m.entries[10:]
	if err := m.persistQueueLocked(cloneEntries(m.entries)); err != nil {
		m.mu.Unlock()
		t.Fatal(err)
	}
	m.mu.Unlock()
	m.RetryUndeliveredTerminals(testNow)
	m.mu.Lock()
	found := false
	for _, e := range m.entries {
		if e.OperationID == recB.OperationID && e.Seq == 1 && e.Update.State == StateRunning {
			found = true
		}
	}
	m.mu.Unlock()
	if !found {
		t.Fatal("pending transition was not delivered after space freed")
	}
	if got := m.Counters(); got.Pending != 0 {
		t.Fatalf("pending after retry = %d", got.Pending)
	}
}

func TestCeilingSweepRunningHelperOutcomeUnknown(t *testing.T) {
	fx := newExecutorFixture(t)
	job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 41, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	// Helper keeps reporting running (not terminal proof).
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateRunning, Phase: "queued"}, nil
	}
	fx.clock.advance(301 * time.Second) // service_control ceiling 300s
	fx.exec.PollAll(context.Background())
	rec, _ := fx.manager.Lookup(opID)
	if rec.State != StateOutcomeUnknown {
		t.Fatalf("past-ceiling still-running helper: state=%s want outcome_unknown", rec.State)
	}
}

func TestCeilingSweepAdoptsHelperTerminal(t *testing.T) {
	fx := newExecutorFixture(t)
	job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 42, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateSucceeded, Phase: "terminal"}, nil
	}
	fx.clock.advance(301 * time.Second)
	fx.exec.PollAll(context.Background())
	rec, _ := fx.manager.Lookup(opID)
	if rec.State != StateSucceeded {
		t.Fatalf("past-ceiling helper terminal: state=%s want succeeded (adopted proof)", rec.State)
	}
}

func TestCeilingSweepTransportErrorOutcomeUnknown(t *testing.T) {
	fx := newExecutorFixture(t)
	job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 43, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{}, fmt.Errorf("dial failed")
	}
	// Before the ceiling a transport error keeps prior state.
	fx.clock.advance(10 * time.Second)
	fx.exec.PollAll(context.Background())
	if rec, _ := fx.manager.Lookup(opID); rec.State != StateRunning {
		t.Fatalf("transient transport error before ceiling: state=%s", rec.State)
	}
	fx.clock.advance(300 * time.Second)
	fx.exec.PollAll(context.Background())
	if rec, _ := fx.manager.Lookup(opID); rec.State != StateOutcomeUnknown {
		t.Fatalf("past ceiling with unreachable helper: state=%s", rec.State)
	}
}

func TestAwaitingReturnBootProofSweep(t *testing.T) {
	bootOld := fmt.Sprintf("%064x", 111)
	bootNew := fmt.Sprintf("%064x", 222)
	setup := func(t *testing.T) (*executorFixture, string, time.Time) {
		t.Helper()
		fx := newExecutorFixture(t)
		current := bootOld
		fx.exec.cfg.BootIDHash = func() (string, error) { return current, nil }
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateScheduled, Phase: "scheduled"}, nil
		}
		executeAt := testNow.Add(time.Hour)
		job := makeVerifiedJob(t, "system.reboot", `{"delay_seconds":3600}`, 44, executeAt)
		if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
			t.Fatal(err)
		}
		opID := fx.helper.calls[0].OperationID
		// Simulate a restart: presentations are lost.
		fx.exec.cleanupPresentation(opID)
		fx.currentBoot = &current
		return fx, opID, executeAt
	}
	t.Run("unchanged inside window then past window", func(t *testing.T) {
		fx, opID, executeAt := setup(t)
		fx.clock.t = executeAt.Add(60 * time.Second)
		fx.exec.PollAll(context.Background())
		rec, _ := fx.manager.Lookup(opID)
		if rec.State != StateRunning || rec.Phase != "awaiting_return" {
			t.Fatalf("inside window: %s/%s want running/awaiting_return", rec.State, rec.Phase)
		}
		fx.clock.t = executeAt.Add(RebootProofWindow + time.Second)
		fx.exec.PollAll(context.Background())
		rec, _ = fx.manager.Lookup(opID)
		if rec.State != StateOutcomeUnknown {
			t.Fatalf("past window: state=%s want outcome_unknown", rec.State)
		}
		if rec.Outcome == nil || rec.Outcome.ReasonCode == nil || *rec.Outcome.ReasonCode != rejection.CodeExecutionTimeout ||
			rec.Outcome.Detail == nil || *rec.Outcome.Detail != "reboot_not_proven" {
			t.Fatalf("past window outcome = %+v, want execution_timeout/reboot_not_proven", rec.Outcome)
		}
	})
	t.Run("changed hash succeeds", func(t *testing.T) {
		fx, opID, executeAt := setup(t)
		*fx.currentBoot = bootNew
		fx.clock.t = executeAt.Add(60 * time.Second)
		fx.exec.PollAll(context.Background())
		rec, _ := fx.manager.Lookup(opID)
		if rec.State != StateSucceeded {
			t.Fatalf("changed hash: state=%s want succeeded", rec.State)
		}
	})
}

// TestCompletionAllowedGraceBoundary executes the grace rows
// of spec/contracts/operations-vectors.json against the
// production predicate (minor 10).
func TestCompletionAllowedGraceBoundary(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/operations-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Windows []struct {
			Name         string   `json:"name"`
			Days         []string `json:"days"`
			Start        string   `json:"start"`
			End          string   `json:"end"`
			GraceMinutes int      `json:"grace_minutes"`
			Grace        []struct {
				WindowEnd               string `json:"window_end"`
				CompletedAt             string `json:"completed_at"`
				AllowedAfterStartInside bool   `json:"allowed_after_start_inside"`
			} `json:"grace"`
		} `json:"windows"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("vectors: %v", err)
	}
	checked := 0
	for _, w := range file.Windows {
		if len(w.Grace) == 0 {
			continue
		}
		windows := []policy.MaintenanceWindow{{Days: w.Days, Start: w.Start, End: w.End}}
		for _, grace := range w.Grace {
			endAt, err1 := time.Parse(time.RFC3339, grace.WindowEnd)
			doneAt, err2 := time.Parse(time.RFC3339, grace.CompletedAt)
			if err1 != nil || err2 != nil {
				t.Fatalf("%s: %v %v", w.Name, err1, err2)
			}
			startedAt := endAt.Add(-time.Hour) // inside the window
			if got := CompletionAllowed(windows, startedAt, doneAt); got != grace.AllowedAfterStartInside {
				t.Errorf("%s: CompletionAllowed(start=%s, at=%s)=%v want %v", w.Name, startedAt, doneAt, got, grace.AllowedAfterStartInside)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no grace rows executed")
	}
	// Start outside any window never qualifies, even inside
	// another window's grace span.
	windows := []policy.MaintenanceWindow{{Days: []string{"tue"}, Start: "02:00", End: "04:00"}}
	startedOutside := time.Date(2026, 12, 29, 5, 0, 0, 0, time.UTC) // Tuesday 05:00, after window+grace start
	if CompletionAllowed(windows, startedOutside, startedOutside.Add(time.Minute)) {
		t.Fatal("start outside window must not qualify")
	}
}

func TestCancelDigestHonestMapping(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateScheduled, Phase: "scheduled"}, nil
	}
	executeAt := testNow.Add(time.Hour)
	job := makeVerifiedJob(t, "system.reboot", `{"delay_seconds":3600}`, 45, executeAt)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	// Parameters naming a different operation -> not_found.
	other := makeVerifiedJob(t, "system.reboot_cancel", `{"operation_id":"`+seqUUID(999)+`"}`, 46, testNow)
	if _, err := fx.exec.CancelScheduledReboot(context.Background(), opID, cancelJobOf(other)); rejection.CodeOf(err) != rejection.CodeOperationNotFound {
		t.Fatalf("mismatched target err=%v want operation_not_found", err)
	}
	// Matching parameters but a digest that does not bind them
	// -> parameters_invalid.
	bad := makeVerifiedJob(t, "system.reboot_cancel", `{"operation_id":"`+opID+`"}`, 47, testNow)
	bad.ParametersSHA256 = fmt.Sprintf("%064x", 12345)
	if _, err := fx.exec.CancelScheduledReboot(context.Background(), opID, cancelJobOf(bad)); rejection.CodeOf(err) != rejection.CodeParametersInvalid {
		t.Fatalf("digest mismatch err=%v want parameters_invalid", err)
	}
}
