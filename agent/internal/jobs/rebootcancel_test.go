package jobs

// Issue #70 iteration 2 end-to-end cancel outcomes through
// the real poller + operations.Executor operate stage +
// jobstate store, with a fake helper client counting calls.
// Proves: rejected (exit 3, started_at null, audited once,
// helper untouched) lookup refusals; race-loser rejected;
// ambiguity failed with outcome_unknown; exact success data;
// redelivery without a second helper call; second distinct
// cancel rejected.

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type fakeCancelHelper struct {
	mu      sync.Mutex
	calls   []helperipc.OperationRequest
	handler func(req helperipc.OperationRequest) (helperipc.OperationResult, error)
}

func (f *fakeCancelHelper) RegisterOperation(_ context.Context, req helperipc.OperationRequest) (helperipc.OperationResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(req)
	}
	if req.Operation == helperipc.OperationCancelReboot {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: operations.StateCancelled, Phase: "terminal"}, nil
	}
	return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: operations.StateScheduled, Phase: "scheduled"}, nil
}

func (f *fakeCancelHelper) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type cancelE2E struct {
	e        *env
	exec     *operations.Executor
	manager  *operations.Manager
	store    *jobstate.Store
	helper   *fakeCancelHelper
	enqueued []*jobstate.Record
	poller   *Poller
}

func setupCancelE2E(t *testing.T) *cancelE2E {
	t.Helper()
	e := newEnv(t)
	setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot_cancel]\n", true)
	manager := operations.NewManager(operations.ManagerConfig{
		StateDir: e.stateDir, MachineID: e.id.MachineID, Now: e.nowFn,
	})
	store, err := jobstate.Open(jobstate.Config{StateDir: e.stateDir, MachineID: e.id.MachineID})
	if err != nil {
		t.Fatal(err)
	}
	helper := &fakeCancelHelper{}
	fx := &cancelE2E{e: e, manager: manager, store: store, helper: helper}
	exec, err := operations.NewExecutor(operations.Config{
		Manager:      manager,
		Store:        store,
		HelperClient: helper,
		AuditWrite:   func(ev audit.Event) error { return e.faudit.Write(ev) },
		Enqueue: func(rec *jobstate.Record) error {
			cp := *rec
			fx.enqueued = append(fx.enqueued, &cp)
			return nil
		},
		Now:    e.nowFn,
		Stderr: e.stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	fx.exec = exec
	e.operateNext = exec
	e.operations = manager
	fx.poller = e.buildPoller(t)
	return fx
}

func (fx *cancelE2E) createReboot(t *testing.T, opID, admitJobID string, state, phase string) {
	t.Helper()
	now := fx.e.nowFn()
	digest, _, err := operatorauth.ParametersDigest(json.RawMessage(`{"delay_seconds":3600,"reason_code":"operator_request"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.manager.CreateRecord(operations.CreateInput{
		OperationID: opID, Family: operations.FamilySystemReboot,
		CommandID: "system.reboot", JobID: admitJobID,
		CatalogueVersion: 1, ParametersSHA256: digest,
		AuthorisationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		State:           state, Phase: phase,
		ExecuteAt: now.Add(time.Hour), AdmittedAt: now,
		LockKeySHA256: operations.LockKeySHA256(operations.FamilySystemReboot),
	}); err != nil {
		t.Fatal(err)
	}
}

func (fx *cancelE2E) pollCancel(t *testing.T, n int, opID string) []byte {
	t.Helper()
	params := fmt.Sprintf(`{"operation_id":%q}`, opID)
	envJob := longJob(t, fx.e, jobID(n), "system.reboot_cancel", params, nil, n)
	fx.e.serveEnvelopes(t, envJob)
	if outcome := mustPoll(t, fx.poller); outcome != outcomeSuccess {
		t.Fatalf("poll outcome = %q, want success", outcome)
	}
	return envJob
}

func (fx *cancelE2E) jobRecord(t *testing.T, n int) *jobstate.Record {
	t.Helper()
	rec, ok := fx.store.Get(jobID(n))
	if !ok {
		t.Fatalf("no job record for %s", jobID(n))
	}
	return rec
}

func (fx *cancelE2E) auditsFor(jobID string) []audit.Event {
	var out []audit.Event
	for _, ev := range fx.e.faudit.snapshot() {
		if ev.JobID == jobID {
			out = append(out, ev)
		}
	}
	return out
}

const (
	cancelOpID     = "11111111-1111-4111-8111-111111111111"
	cancelAdmitJob = "99999999-9999-4999-8999-999999999999"
)

func TestRebootCancelOutcomes(t *testing.T) {
	t.Run("outcome1 unknown operation rejected helper untouched", func(t *testing.T) {
		fx := setupCancelE2E(t)
		fx.pollCancel(t, 1, cancelOpID)
		rec := fx.jobRecord(t, 1)
		if rec.State != jobstate.StateRejected || rec.StartedAt != nil {
			t.Fatalf("record state=%s started=%v, want rejected/null", rec.State, rec.StartedAt)
		}
		if rec.Result == nil || rec.Result.Status != "rejected" || rec.Result.ExitCode != 3 || rec.Result.Error == nil || rec.Result.Error.Code != rejection.CodeOperationNotFound {
			t.Fatalf("result = %+v", rec.Result)
		}
		if fx.helper.count() != 0 {
			t.Fatalf("helper calls = %d, want 0 (lookup refusal must not contact helper)", fx.helper.count())
		}
		evs := fx.auditsFor(jobID(1))
		if len(evs) != 1 || evs[0].Event != audit.EventRejection || evs[0].ReasonCode != rejection.CodeOperationNotFound || evs[0].ExitCode != 3 {
			t.Fatalf("audits = %+v, want exactly one rejection operation_not_found", evs)
		}
	})

	t.Run("outcome1 non-scheduled and wrong family rejected helper untouched", func(t *testing.T) {
		fx := setupCancelE2E(t)
		// Admitted (not scheduled) reboot.
		fx.createReboot(t, cancelOpID, cancelAdmitJob, operations.StateAdmitted, "initiating")
		fx.pollCancel(t, 1, cancelOpID)
		rec := fx.jobRecord(t, 1)
		if rec.State != jobstate.StateRejected || rec.Result.Error.Code != rejection.CodeOperationNotCancellable {
			t.Fatalf("result = %+v state=%s", rec.Result, rec.State)
		}
		if fx.helper.count() != 0 {
			t.Fatalf("helper calls = %d, want 0", fx.helper.count())
		}
		// Wrong family: a scheduled service_control record.
		fx2 := setupCancelE2E(t)
		now := fx2.e.nowFn()
		digest, _, _ := operatorauth.ParametersDigest(json.RawMessage(`{"service_name":"sshd"}`))
		if _, err := fx2.manager.CreateRecord(operations.CreateInput{
			OperationID: cancelOpID, Family: operations.FamilyServiceControl,
			CommandID: "service.start", JobID: cancelAdmitJob,
			CatalogueVersion: 1, ParametersSHA256: digest,
			AuthorisationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			State:           operations.StateScheduled, Phase: "queued",
			ExecuteAt: now, AdmittedAt: now,
			LockKeySHA256: operations.LockKeySHA256(operations.LockKeyFor(operations.FamilyServiceControl, json.RawMessage(`{"service_name":"sshd"}`))),
		}); err != nil {
			t.Fatal(err)
		}
		fx2.pollCancel(t, 1, cancelOpID)
		rec2 := fx2.jobRecord(t, 1)
		if rec2.Result == nil || rec2.Result.Error == nil || rec2.Result.Error.Code != rejection.CodeOperationNotCancellable {
			t.Fatalf("wrong-family result = %+v", rec2.Result)
		}
		if fx2.helper.count() != 0 {
			t.Fatalf("helper calls = %d, want 0", fx2.helper.count())
		}
	})

	t.Run("outcome2 race loser rejected helper contacted once", func(t *testing.T) {
		fx := setupCancelE2E(t)
		fx.createReboot(t, cancelOpID, cancelAdmitJob, operations.StateScheduled, "scheduled")
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			return helperipc.OperationResult{Status: helperipc.StatusRejected, ReasonCode: rejection.CodeHelperRejected, OperationState: operations.StateFailed, Phase: "terminal"}, nil
		}
		fx.pollCancel(t, 1, cancelOpID)
		rec := fx.jobRecord(t, 1)
		if rec.State != jobstate.StateRejected || rec.StartedAt != nil || rec.Result.Error.Code != rejection.CodeOperationNotCancellable {
			t.Fatalf("record = %s result=%+v", rec.State, rec.Result)
		}
		if fx.helper.count() != 1 {
			t.Fatalf("helper calls = %d, want 1", fx.helper.count())
		}
		opRec, _ := fx.manager.Lookup(cancelOpID)
		if opRec.State != operations.StateScheduled {
			t.Fatalf("operation state = %s, want scheduled (reboot proceeds)", opRec.State)
		}
		evs := fx.auditsFor(jobID(1))
		if len(evs) != 1 || evs[0].ReasonCode != rejection.CodeOperationNotCancellable {
			t.Fatalf("audits = %+v, want one operation_not_cancellable", evs)
		}
	})

	t.Run("outcome3 ambiguity failed and operation outcome_unknown", func(t *testing.T) {
		fx := setupCancelE2E(t)
		fx.createReboot(t, cancelOpID, cancelAdmitJob, operations.StateScheduled, "scheduled")
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			return helperipc.OperationResult{}, fmt.Errorf("helper vanished")
		}
		fx.pollCancel(t, 1, cancelOpID)
		rec := fx.jobRecord(t, 1)
		if rec.State != jobstate.StateCompleted || rec.StartedAt == nil || rec.Result.Status != "failed" || rec.Result.ExitCode != 1 || rec.Result.Error.Code != rejection.CodeExecutionFailed {
			t.Fatalf("record = %s started=%v result=%+v", rec.State, rec.StartedAt, rec.Result)
		}
		opRec, _ := fx.manager.Lookup(cancelOpID)
		if opRec.State != operations.StateOutcomeUnknown || opRec.Outcome == nil || opRec.Outcome.ReasonCode == nil || *opRec.Outcome.ReasonCode != rejection.CodeExecutionFailed {
			t.Fatalf("operation = %s outcome=%+v, want outcome_unknown/execution_failed", opRec.State, opRec.Outcome)
		}
		// Exactly one audit for this job via the terminal path:
		// the executor's operation_terminal entry (job = the
		// admitting reboot job). Poller writes none further.
		total := fx.e.faudit.snapshot()
		terminal := 0
		for _, ev := range total {
			if ev.Event == audit.EventOperationTerminal {
				terminal++
			}
			if ev.Event == audit.EventRejection {
				t.Fatalf("unexpected rejection audit for failed outcome: %+v", ev)
			}
		}
		if terminal != 1 {
			t.Fatalf("operation_terminal audits = %d, total=%+v", terminal, total)
		}
	})

	t.Run("outcome4 success exact data and outcome5-6 redelivery and second distinct", func(t *testing.T) {
		fx := setupCancelE2E(t)
		fx.createReboot(t, cancelOpID, cancelAdmitJob, operations.StateScheduled, "scheduled")
		envJob := fx.pollCancel(t, 1, cancelOpID)
		rec := fx.jobRecord(t, 1)
		if rec.State != jobstate.StateCompleted || rec.Result.Status != "success" || rec.Result.ExitCode != 0 {
			t.Fatalf("record = %s result=%+v", rec.State, rec.Result)
		}
		var data map[string]any
		if err := json.Unmarshal(rec.Result.Data, &data); err != nil {
			t.Fatal(err)
		}
		if len(data) != 4 || data["schema_version"] != float64(1) || data["operation_id"] != cancelOpID ||
			data["state"] != "cancelled" || data["cancelled_at"] != "2026-12-29T10:05:00Z" {
			t.Fatalf("data = %s", rec.Result.Data)
		}
		opRec, _ := fx.manager.Lookup(cancelOpID)
		if opRec.State != operations.StateCancelled || opRec.Outcome == nil || opRec.Outcome.Detail == nil || *opRec.Outcome.Detail != "cancelled" {
			t.Fatalf("operation = %s outcome=%+v", opRec.State, opRec.Outcome)
		}
		evs := fx.auditsFor(jobID(1))
		if len(evs) != 1 || evs[0].Event != audit.EventOperationCancelled {
			t.Fatalf("audits = %+v, want one operation_cancelled", evs)
		}
		if fx.helper.count() != 1 {
			t.Fatalf("helper calls = %d, want 1", fx.helper.count())
		}
		enqueuedBefore := len(fx.enqueued)
		auditsBefore := len(fx.e.faudit.snapshot())

		// Redelivery of the same job: stored result re-enqueued, no helper call, no new audit.
		fx.e.serveEnvelopes(t, envJob)
		if outcome := mustPoll(t, fx.poller); outcome != outcomeSuccess {
			t.Fatalf("redelivery poll outcome = %q", outcome)
		}
		if fx.helper.count() != 1 {
			t.Fatalf("helper calls after redelivery = %d, want 1", fx.helper.count())
		}
		if len(fx.enqueued) <= enqueuedBefore {
			t.Fatal("redelivery must re-enqueue the stored result")
		}
		if len(fx.e.faudit.snapshot()) != auditsBefore {
			t.Fatalf("redelivery audited: before=%d after=%d", auditsBefore, len(fx.e.faudit.snapshot()))
		}

		// Second DISTINCT cancel job: terminal cancelled -> rejected, helper untouched.
		fx.pollCancel(t, 2, cancelOpID)
		rec2 := fx.jobRecord(t, 2)
		if rec2.State != jobstate.StateRejected || rec2.Result.Error.Code != rejection.CodeOperationNotCancellable {
			t.Fatalf("second cancel record = %s result=%+v", rec2.State, rec2.Result)
		}
		if fx.helper.count() != 1 {
			t.Fatalf("helper calls after second distinct = %d, want 1", fx.helper.count())
		}
		evs2 := fx.auditsFor(jobID(2))
		if len(evs2) != 1 || evs2[0].ReasonCode != rejection.CodeOperationNotCancellable {
			t.Fatalf("second cancel audits = %+v, want one operation_not_cancellable", evs2)
		}
	})
}

func TestRebootCancelDifferingRedelivery(t *testing.T) {
	fx := setupCancelE2E(t)
	fx.createReboot(t, cancelOpID, cancelAdmitJob, operations.StateScheduled, "scheduled")
	fx.pollCancel(t, 1, cancelOpID)
	rec := fx.jobRecord(t, 1)
	if rec.Result == nil || rec.Result.Status != "success" {
		t.Fatalf("first cancel result = %+v", rec.Result)
	}
	origData := append([]byte(nil), rec.Result.Data...)
	enqueuedBefore := len(fx.enqueued)
	auditsBefore := len(fx.e.faudit.snapshot())

	// Same job_id, different operation_id payload: the stored
	// binding differs, so this delivery is rejected job_replay
	// with the stored record/result untouched and no helper call.
	otherParams := `{"operation_id":"22222222-2222-4222-8222-222222222222"}`
	envJob := longJob(t, fx.e, jobID(1), "system.reboot_cancel", otherParams, nil, 1)
	fx.e.serveEnvelopes(t, envJob)
	if outcome := mustPoll(t, fx.poller); outcome != outcomeSuccess {
		t.Fatalf("differing redelivery poll outcome = %q", outcome)
	}
	if fx.helper.count() != 1 {
		t.Fatalf("helper calls = %d, want 1 (unchanged)", fx.helper.count())
	}
	if len(fx.enqueued) != enqueuedBefore {
		t.Fatalf("enqueued = %d, want unchanged %d (stored result must not re-enqueue)", len(fx.enqueued), enqueuedBefore)
	}
	recAfter := fx.jobRecord(t, 1)
	if recAfter.State != jobstate.StateCompleted || string(recAfter.Result.Data) != string(origData) {
		t.Fatalf("stored record changed: state=%s data=%s", recAfter.State, recAfter.Result.Data)
	}
	audits := fx.e.faudit.snapshot()
	if len(audits) != auditsBefore+1 {
		t.Fatalf("audits = %d, want exactly one more (%d)", len(audits), auditsBefore+1)
	}
	last := audits[len(audits)-1]
	if last.Event != audit.EventRejection || last.ReasonCode != rejection.CodeJobReplay || last.JobID != jobID(1) || last.ExitCode != 3 {
		t.Fatalf("last audit = %+v, want one job_replay rejection", last)
	}
}
