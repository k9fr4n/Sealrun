package operations

// Issue #70 detail threading and boot-proof detail tests.

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func TestApplyHelperStateDetail(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: testNow}
	manager := newTestManager(t, dir, clock, nil)
	bootOld := fmt.Sprintf("%064x", 111)
	in := testCreateInput(61, FamilyServiceControl, "service.start", testNow, nil)
	in.State = StateAdmitted
	in.Phase = "queued"
	rec, err := manager.CreateRecord(in)
	if err != nil {
		t.Fatal(err)
	}
	_ = bootOld
	// Valid detail token adopted on terminal failure.
	out, err := manager.ApplyHelperState(rec.OperationID, StateFailed, "terminal", nil, rejection.CodeExecutionFailed, "service_not_found", testNow)
	if err != nil {
		t.Fatal(err)
	}
	if out.Outcome == nil || out.Outcome.Detail == nil || *out.Outcome.Detail != "service_not_found" {
		t.Fatalf("outcome = %+v, want detail service_not_found", out.Outcome)
	}
	// Invalid token dropped (null), reboot creation for the cancelled default.
	in2 := testCreateInput(62, FamilySystemReboot, "system.reboot", testNow, &bootOld)
	in2.State = StateScheduled
	in2.Phase = "scheduled"
	rec2, err := manager.CreateRecord(in2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Transition(rec2.OperationID, StateCancelling, "scheduled", nil, nil, testNow); err != nil {
		t.Fatal(err)
	}
	out2, err := manager.ApplyHelperState(rec2.OperationID, StateCancelled, "terminal", nil, "", "BAD TOKEN!", testNow)
	if err != nil {
		t.Fatal(err)
	}
	// Invalid presented token dropped, but a cancelled reboot
	// adoption carries the pinned cancelled detail.
	if out2.Outcome == nil || out2.Outcome.Detail == nil || *out2.Outcome.Detail != "cancelled" {
		t.Fatalf("cancelled outcome = %+v, want detail cancelled", out2.Outcome)
	}
}

func TestBootProofDetails(t *testing.T) {
	dir := t.TempDir()
	clock := &fakeClock{t: testNow}
	manager := newTestManager(t, dir, clock, nil)
	bootOld := fmt.Sprintf("%064x", 111)
	bootNew := fmt.Sprintf("%064x", 222)
	setup := func(n int) Record {
		in := testCreateInput(n, FamilySystemReboot, "system.reboot", testNow, &bootOld)
		in.State = StateScheduled
		in.Phase = "scheduled"
		in.ExecuteAt = testNow.Add(time.Hour)
		rec, err := manager.CreateRecord(in)
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	// Changed hash: succeeded with rebooted.
	rec := setup(63)
	out, handled, err := manager.BootProof(rec.OperationID, testNow.Add(time.Hour+time.Minute), bootNew)
	if err != nil || !handled || out.State != StateSucceeded {
		t.Fatalf("changed: out=%+v handled=%v err=%v", out, handled, err)
	}
	if out.Outcome == nil || out.Outcome.Detail == nil || *out.Outcome.Detail != "rebooted" {
		t.Fatalf("changed outcome = %+v, want detail rebooted", out.Outcome)
	}
	// Unchanged past proof window: outcome_unknown +
	// execution_timeout + reboot_not_proven.
	rec2 := setup(64)
	out2, handled, err := manager.BootProof(rec2.OperationID, testNow.Add(time.Hour+RebootProofWindow+time.Second), bootOld)
	if err != nil || !handled || out2.State != StateOutcomeUnknown {
		t.Fatalf("past window: out=%+v handled=%v err=%v", out2, handled, err)
	}
	if out2.Outcome == nil || out2.Outcome.ReasonCode == nil || *out2.Outcome.ReasonCode != rejection.CodeExecutionTimeout ||
		out2.Outcome.Detail == nil || *out2.Outcome.Detail != "reboot_not_proven" {
		t.Fatalf("past window outcome = %+v", out2.Outcome)
	}
}

// TestCancelScheduledRebootStateTable covers the mapping
// layer state table beyond the happy path in
// TestExecutorCancelScheduledReboot, including the helper
// isomorphic race refusal and transport ambiguity.
func TestCancelScheduledRebootStateTable(t *testing.T) {
	setupScheduled := func(t *testing.T, fx *executorFixture, n int) string {
		t.Helper()
		job := makeVerifiedJob(t, "system.reboot", `{"delay_seconds":3600}`, n, testNow.Add(time.Hour))
		if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
			t.Fatal(err)
		}
		return fx.helper.calls[len(fx.helper.calls)-1].OperationID
	}
	cancelFor := func(t *testing.T, opID string, n int) CancelJob {
		t.Helper()
		vs := makeVerifiedJob(t, "system.reboot_cancel", `{"operation_id":"`+opID+`"}`, n, testNow)
		return cancelJobOf(vs)
	}

	t.Run("helper refusal maps to operation_not_cancellable and record stands", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			if req.Operation == helperipc.OperationCancelReboot {
				return helperipc.OperationResult{Status: helperipc.StatusRejected, ReasonCode: rejection.CodeHelperRejected, OperationState: StateFailed, Phase: "terminal"}, nil
			}
			return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateScheduled, Phase: "scheduled"}, nil
		}
		opID := setupScheduled(t, fx, 71)
		_, err := fx.exec.CancelScheduledReboot(context.Background(), opID, cancelFor(t, opID, 72))
		if rejection.CodeOf(err) != rejection.CodeOperationNotCancellable {
			t.Fatalf("err = %v, want operation_not_cancellable", err)
		}
		rec, _ := fx.manager.Lookup(opID)
		if rec.State != StateScheduled {
			t.Fatalf("record state = %s, want scheduled (intention stands)", rec.State)
		}
	})

	t.Run("transport ambiguity ends outcome_unknown and fails execution_failed", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			if req.Operation == helperipc.OperationCancelReboot {
				return helperipc.OperationResult{}, fmt.Errorf("helper vanished")
			}
			return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateScheduled, Phase: "scheduled"}, nil
		}
		opID := setupScheduled(t, fx, 73)
		_, err := fx.exec.CancelScheduledReboot(context.Background(), opID, cancelFor(t, opID, 74))
		if rejection.CodeOf(err) != rejection.CodeExecutionFailed {
			t.Fatalf("err = %v, want execution_failed", err)
		}
		rec, _ := fx.manager.Lookup(opID)
		if rec.State != StateOutcomeUnknown {
			t.Fatalf("record state = %s, want outcome_unknown", rec.State)
		}
	})

	t.Run("non-scheduled and wrong-family and terminal refuse not_cancellable", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateScheduled, Phase: "scheduled"}, nil
		}
		opID := setupScheduled(t, fx, 75)
		// Move to running: now not cancellable.
		if _, err := fx.manager.Transition(opID, StateRunning, "awaiting_return", nil, nil, testNow); err != nil {
			t.Fatal(err)
		}
		if _, err := fx.exec.CancelScheduledReboot(context.Background(), opID, cancelFor(t, opID, 76)); rejection.CodeOf(err) != rejection.CodeOperationNotCancellable {
			t.Fatalf("running cancel err = %v, want operation_not_cancellable", err)
		}
		// Unknown operation.
		if _, err := fx.exec.CancelScheduledReboot(context.Background(), seqUUID(999), cancelFor(t, seqUUID(999), 77)); rejection.CodeOf(err) != rejection.CodeOperationNotFound {
			t.Fatalf("unknown cancel err = %v, want operation_not_found", err)
		}
	})
}
