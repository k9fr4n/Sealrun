package operations

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type fakeHelper struct {
	mu      sync.Mutex
	calls   []helperipc.OperationRequest
	handler func(req helperipc.OperationRequest) (helperipc.OperationResult, error)
	// onCall runs inside RegisterOperation, before the handler.
	onCall func(req helperipc.OperationRequest)
}

func (f *fakeHelper) RegisterOperation(_ context.Context, req helperipc.OperationRequest) (helperipc.OperationResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	h := f.handler
	onCall := f.onCall
	f.mu.Unlock()
	if onCall != nil {
		onCall(req)
	}
	if h == nil {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateRunning, Phase: "queued"}, nil
	}
	return h(req)
}

func (f *fakeHelper) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
	failN  int // fail the first failN writes
}

func (f *fakeAudit) write(ev audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failN > 0 {
		f.failN--
		return fmt.Errorf("audit unavailable (fake)")
	}
	f.events = append(f.events, ev)
	return nil
}

func (f *fakeAudit) snapshot() []audit.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]audit.Event(nil), f.events...)
}

type executorFixture struct {
	manager  *Manager
	store    *jobstate.Store
	helper   *fakeHelper
	audit    *fakeAudit
	clock    *fakeClock
	exec     *Executor
	dir      string
	enqueued []*jobstate.Record
	mu       sync.Mutex
	// currentBoot is the test-controlled boot hash for the
	// boot-proof sweep tests (iteration 2).
	currentBoot *string
}

func newExecutorFixture(t *testing.T) *executorFixture {
	t.Helper()
	dir := t.TempDir()
	clock := &fakeClock{t: testNow}
	manager := newTestManager(t, dir, clock, nil)
	store, err := jobstate.Open(jobstate.Config{StateDir: dir, MachineID: testMachineID})
	if err != nil {
		t.Fatal(err)
	}
	helper := &fakeHelper{}
	fa := &fakeAudit{}
	fx := &executorFixture{manager: manager, store: store, helper: helper, audit: fa, clock: clock, dir: dir}
	contracts := allOperationContracts(t)
	exec, err := NewExecutor(Config{
		Manager:      manager,
		Store:        store,
		HelperClient: helper,
		AuditWrite:   fa.write,
		Enqueue: func(rec *jobstate.Record) error {
			fx.mu.Lock()
			defer fx.mu.Unlock()
			fx.enqueued = append(fx.enqueued, rec)
			return nil
		},
		Contracts: contracts,
		Now:       clock.now,
		Stderr:    nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	fx.exec = exec
	return fx
}

func (fx *executorFixture) enqueuedCount() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return len(fx.enqueued)
}

func makeVerifiedJob(t *testing.T, commandID, params string, n int, executeAt time.Time) operatorauth.VerifiedSensitive {
	t.Helper()
	digest, canonical, err := operatorauth.ParametersDigest(json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	return operatorauth.VerifiedSensitive{
		JobID:                  jobUUID(n),
		JobNonce:               fmt.Sprintf("%064x", n+5000),
		MachineID:              testMachineID,
		CommandID:              commandID,
		Parameters:             json.RawMessage(params),
		OperatorAuthorisation:  json.RawMessage(`{"payloadType":"x","payload":"e30=","signatures":[{"keyid":"k","sig":"cw=="}]}`),
		CanonicalParameters:    canonical,
		ParametersSHA256:       digest,
		CatalogueVersion:       7,
		JobCatalogueVersion:    7,
		AuthorisationID:        fmt.Sprintf("55555555-5555-4555-8555-%012d", n),
		Nonce:                  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		OperatorKeyID:          fmt.Sprintf("%064x", 77),
		AuthorisationIssuedAt:  testNow,
		AuthorisationExpiresAt: testNow.Add(900 * time.Second),
		JobIssuedAt:            testNow,
		JobExpiresAt:           testNow.Add(time.Hour),
		SignerKeyID:            fmt.Sprintf("%064x", 88),
		PayloadSHA256:          fmt.Sprintf("%064x", n+9000),
		EffectiveTimeout:       30 * time.Second,
		ReceivedAt:             testNow,
		OperationExecuteAt:     executeAt,
	}
}

// allOperationContracts returns the production registry plus
// the remaining future entries (issue #70: service.start/stop
// and system.reboot moved into production).
func allOperationContracts(t *testing.T) *catalogue.Contracts {
	t.Helper()
	entries := catalogue.FutureContracts()
	for _, id := range catalogue.ProductionContracts().IDs() {
		c, _ := catalogue.ProductionContracts().Lookup(id)
		entries = append(entries, c)
	}
	contracts, err := catalogue.NewContracts(entries...)
	if err != nil {
		t.Fatal(err)
	}
	return contracts
}

func cancelJobOf(vs operatorauth.VerifiedSensitive) CancelJob {
	return CancelJob{
		JobID: vs.JobID, MachineID: vs.MachineID, CommandID: vs.CommandID,
		CatalogueVersion: vs.CatalogueVersion, Parameters: vs.Parameters,
		ParametersSHA256: vs.ParametersSHA256,
	}
}

func envelopeOf(t *testing.T, rec *jobstate.Record) map[string]any {
	t.Helper()
	if rec == nil || rec.Result == nil {
		t.Fatalf("no terminal result: %+v", rec)
	}
	var data map[string]any
	if err := json.Unmarshal(rec.Result.Data, &data); err != nil {
		t.Fatalf("envelope data %q: %v", rec.Result.Data, err)
	}
	return data
}

func TestExecutorImmediateAdmissionIntentBeforeHelper(t *testing.T) {
	fx := newExecutorFixture(t)
	var intentAtCall *string
	fx.helper.onCall = func(req helperipc.OperationRequest) {
		if rec, ok := fx.manager.Lookup(req.OperationID); ok {
			intentAtCall = rec.DispatchIntentAt
		}
	}
	job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 1, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if intentAtCall == nil {
		t.Fatal("dispatch intention must be persisted before helper contact")
	}
	if fx.helper.callCount() != 1 {
		t.Fatalf("helper calls=%d", fx.helper.callCount())
	}
	opID := fx.helper.calls[0].OperationID
	rec, ok := fx.manager.Lookup(opID)
	if !ok || rec.State != StateRunning || rec.HelperRegisteredAt == nil {
		t.Fatalf("manager record = %+v ok=%v", rec, ok)
	}
	jobRec, ok := fx.store.Get(job.JobID)
	if !ok || jobRec.Result == nil || jobRec.Result.Status != "success" || jobRec.Result.ExitCode != 0 {
		t.Fatalf("job record = %+v", jobRec)
	}
	data := envelopeOf(t, jobRec)
	if len(data) != 6 {
		t.Fatalf("envelope must have exactly six fields: %v", data)
	}
	if data["operation_id"] != opID || data["family"] != "service_control" ||
		data["state"] != StateRunning || data["cancellable"] != false ||
		data["schema_version"] != float64(1) || data["execute_at"] != formatTime(testNow) {
		t.Fatalf("envelope = %v", data)
	}
	events := fx.audit.snapshot()
	if len(events) != 1 || events[0].Event != audit.EventOperationAdmitted ||
		events[0].Status != "success" || events[0].ReasonCode != "" ||
		events[0].ExitCode != 0 || events[0].DurationMs != 0 || events[0].SignerKeyID != "" {
		t.Fatalf("admitted audit = %+v", events)
	}
	if len(events[0].ParameterNames) != 1 || events[0].ParameterNames[0] != "service_name" {
		t.Fatalf("audit parameter names = %v (values must never appear)", events[0].ParameterNames)
	}
	if fx.enqueuedCount() != 1 {
		t.Fatalf("enqueued=%d want 1 (admission result)", fx.enqueuedCount())
	}
}

func TestExecutorScheduledRebootAdmission(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateScheduled, Phase: "scheduled"}, nil
	}
	executeAt := testNow.Add(time.Hour)
	job := makeVerifiedJob(t, "system.reboot", `{"delay_seconds":3600}`, 2, executeAt)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	jobRec, _ := fx.store.Get(job.JobID)
	data := envelopeOf(t, jobRec)
	if data["state"] != StateScheduled || data["cancellable"] != true || data["family"] != FamilySystemReboot {
		t.Fatalf("envelope = %v", data)
	}
}

func TestExecutorHelperRefusalAndAmbiguity(t *testing.T) {
	t.Run("rejected ends failed with mapped code", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			return helperipc.OperationResult{Status: helperipc.StatusRejected, ReasonCode: rejection.CodeHelperRejected, OperationState: StateFailed, Phase: "terminal"}, nil
		}
		job := makeVerifiedJob(t, "service.stop", `{"service_name":"sshd"}`, 3, testNow)
		if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
			t.Fatal(err)
		}
		opID := fx.helper.calls[0].OperationID
		rec, _ := fx.manager.Lookup(opID)
		if rec.State != StateFailed || rec.Outcome == nil || rec.Outcome.ReasonCode == nil || *rec.Outcome.ReasonCode != rejection.CodeHelperRejected {
			t.Fatalf("record = %+v outcome %+v", rec.State, rec.Outcome)
		}
		jobRec, _ := fx.store.Get(job.JobID)
		if jobRec.Result == nil || jobRec.Result.Status != "failed" || jobRec.Result.Error == nil ||
			jobRec.Result.Error.Code != rejection.CodeHelperRejected {
			t.Fatalf("job result = %+v", jobRec.Result)
		}
		foundTerminal := false
		for _, ev := range fx.audit.snapshot() {
			if ev.Event == audit.EventOperationTerminal && ev.Status == "failed" && ev.ReasonCode == rejection.CodeHelperRejected {
				foundTerminal = true
			}
		}
		if !foundTerminal {
			t.Fatalf("terminal audit missing: %+v", fx.audit.snapshot())
		}
	})
	t.Run("transport error ends outcome_unknown with envelope", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			return helperipc.OperationResult{}, fmt.Errorf("dial failed")
		}
		job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 4, testNow)
		if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
			t.Fatal(err)
		}
		opID := fx.helper.calls[0].OperationID
		rec, _ := fx.manager.Lookup(opID)
		if rec.State != StateOutcomeUnknown {
			t.Fatalf("state = %s", rec.State)
		}
		jobRec, _ := fx.store.Get(job.JobID)
		data := envelopeOf(t, jobRec)
		if data["state"] != StateOutcomeUnknown {
			t.Fatalf("envelope state = %v", data)
		}
	})
	t.Run("unknown helper code maps to helper_rejected", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
			return helperipc.OperationResult{Status: helperipc.StatusFailed, ReasonCode: "bogus"}, nil
		}
		job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 5, testNow)
		if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
			t.Fatal(err)
		}
		opID := fx.helper.calls[0].OperationID
		rec, _ := fx.manager.Lookup(opID)
		if rec.State != StateFailed || *rec.Outcome.ReasonCode != rejection.CodeHelperRejected {
			t.Fatalf("record = %+v", rec.Outcome)
		}
	})
}

func TestExecutorAuditGates(t *testing.T) {
	t.Run("audit check failure creates nothing", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.exec.cfg.AuditCheck = func() error { return fmt.Errorf("audit down") }
		job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 6, testNow)
		if err := fx.exec.ReceiveOperation(context.Background(), job); err == nil {
			t.Fatal("want audit-check error")
		}
		if _, ok := fx.manager.LookupByJob(job.JobID); ok {
			t.Fatal("no operation must be created when the audit check fails")
		}
		if fx.helper.callCount() != 0 {
			t.Fatal("helper must not be contacted")
		}
	})
	t.Run("audit write failure after create fails the operation", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.audit.failN = 1 // admitted-event write fails; terminal write succeeds
		job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 7, testNow)
		if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
			t.Fatal(err)
		}
		rec, ok := fx.manager.LookupByJob(job.JobID)
		if !ok || rec.State != StateFailed || *rec.Outcome.ReasonCode != rejection.CodeAuditUnavailable {
			t.Fatalf("record = %+v ok=%v", rec, ok)
		}
		if fx.helper.callCount() != 0 {
			t.Fatal("helper must not be contacted after admitted-audit failure")
		}
		jobRec, _ := fx.store.Get(job.JobID)
		if jobRec.Result == nil || jobRec.Result.Error == nil || jobRec.Result.Error.Code != rejection.CodeAuditUnavailable {
			t.Fatalf("job result = %+v", jobRec.Result)
		}
	})
}

func TestExecutorPollAllAdoptionAndRegression(t *testing.T) {
	fx := newExecutorFixture(t)
	job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 8, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	pct := func(v int) *int { return &v }
	// Progress adoption: running/dispatching at 10%.
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateRunning, Phase: "dispatching", Percent: pct(10)}, nil
	}
	fx.clock.advance(6 * time.Second)
	fx.exec.PollAll(context.Background())
	rec, _ := fx.manager.Lookup(opID)
	if rec.Phase != "dispatching" || rec.Percent == nil || *rec.Percent != 10 {
		t.Fatalf("after poll = %s/%v", rec.Phase, rec.Percent)
	}
	// Percent regression refused: prior kept.
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateRunning, Phase: "waiting_state", Percent: pct(5)}, nil
	}
	fx.clock.advance(6 * time.Second)
	fx.exec.PollAll(context.Background())
	rec, _ = fx.manager.Lookup(opID)
	if *rec.Percent != 10 || rec.Phase == "waiting_state" {
		t.Fatalf("regression must keep prior: phase=%s pct=%v", rec.Phase, *rec.Percent)
	}
	// Terminal adoption audits and cleans the presentation.
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateSucceeded, Phase: "terminal", Percent: pct(100)}, nil
	}
	fx.clock.advance(6 * time.Second)
	fx.exec.PollAll(context.Background())
	rec, _ = fx.manager.Lookup(opID)
	if rec.State != StateSucceeded {
		t.Fatalf("state = %s", rec.State)
	}
	calls := fx.helper.callCount()
	fx.clock.advance(time.Minute)
	fx.exec.PollAll(context.Background())
	if fx.helper.callCount() != calls {
		t.Fatal("terminal operation must not be polled again")
	}
	found := false
	for _, ev := range fx.audit.snapshot() {
		if ev.Event == audit.EventOperationTerminal && ev.Status == "success" && ev.ReasonCode == "" {
			found = true
		}
	}
	if !found {
		t.Fatal("terminal success audit missing")
	}
}

func TestExecutorPollAllRebootWindowRemoved(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateScheduled, Phase: "scheduled"}, nil
	}
	executeAt := testNow.Add(time.Hour)
	job := makeVerifiedJob(t, "system.reboot", `{"delay_seconds":3600}`, 9, executeAt)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	// Fresh policy with no window containing execute_at.
	fx.exec.cfg.PolicyLoader = func() (*policy.Policy, error) {
		return policy.Parse([]byte("version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"02:00\"\n      end: \"04:00\"\n"))
	}
	callsBefore := fx.helper.callCount()
	// Poll inside [execute_at-300s, ...]: local veto before helper.
	fx.clock.t = executeAt.Add(-240 * time.Second)
	fx.exec.PollAll(context.Background())
	rec, _ := fx.manager.Lookup(opID)
	if rec.State != StateFailed || rec.Outcome == nil || *rec.Outcome.ReasonCode != rejection.CodeMaintenanceWindowClosed {
		t.Fatalf("record = %s outcome %+v", rec.State, rec.Outcome)
	}
	if rec.Outcome.Detail == nil || *rec.Outcome.Detail != "window_closed" {
		t.Fatalf("window-closed outcome detail = %+v, want window_closed", rec.Outcome)
	}
	if fx.helper.callCount() != callsBefore {
		t.Fatal("window re-check must refuse before helper contact")
	}
}

func TestExecutorCancelScheduledReboot(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		if req.Operation == helperipc.OperationCancelReboot {
			if len(req.OperatorAuthorisation) != 0 {
				t.Errorf("cancel must present no authorisation")
			}
			return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateCancelled, Phase: "terminal"}, nil
		}
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateScheduled, Phase: "scheduled"}, nil
	}
	executeAt := testNow.Add(time.Hour)
	job := makeVerifiedJob(t, "system.reboot", `{"delay_seconds":3600}`, 10, executeAt)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	// Unknown operation -> operation_not_found.
	cancelJob := makeVerifiedJob(t, "system.reboot_cancel", `{"operation_id":"`+opID+`"}`, 11, testNow)
	if _, err := fx.exec.CancelScheduledReboot(context.Background(), seqUUID(999), cancelJobOf(cancelJob)); rejection.CodeOf(err) != rejection.CodeOperationNotFound {
		t.Fatalf("unknown cancel err = %v", err)
	}
	if _, err := fx.exec.CancelScheduledReboot(context.Background(), opID, cancelJobOf(cancelJob)); err != nil {
		t.Fatal(err)
	}
	rec, _ := fx.manager.Lookup(opID)
	if rec.State != StateCancelled {
		t.Fatalf("state = %s", rec.State)
	}
	if rec.Outcome == nil || rec.Outcome.Detail == nil || *rec.Outcome.Detail != "cancelled" {
		t.Fatalf("cancelled outcome detail = %+v, want cancelled", rec.Outcome)
	}
	if rec.TerminalAt == nil {
		t.Fatal("cancelled record must carry terminal_at (cancelled_at source)")
	}
	found := false
	for _, ev := range fx.audit.snapshot() {
		if ev.Event == audit.EventOperationCancelled && ev.JobID == cancelJob.JobID &&
			ev.CommandID == "system.reboot_cancel" && ev.Status == "success" {
			found = true
		}
	}
	if !found {
		t.Fatalf("cancelled audit missing: %+v", fx.audit.snapshot())
	}
	// Cancelling again: terminal now, not cancellable.
	if _, err := fx.exec.CancelScheduledReboot(context.Background(), opID, cancelJobOf(cancelJob)); rejection.CodeOf(err) != rejection.CodeOperationNotCancellable {
		t.Fatalf("second cancel err = %v", err)
	}
}

func TestExecutorCrashWindows(t *testing.T) {
	t.Run("crash after intent recovers outcome_unknown", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.exec.afterIntentHook = func() { panic("simulated crash") }
		job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 12, testNow)
		func() {
			defer func() { _ = recover() }()
			_ = fx.exec.ReceiveOperation(context.Background(), job)
		}()
		// Restart: fresh manager + executor over the same dir.
		m2 := newTestManager(t, fx.dir, fx.clock, nil)
		store2, err := jobstate.Open(jobstate.Config{StateDir: fx.dir, MachineID: testMachineID})
		if err != nil {
			t.Fatal(err)
		}
		exec2, err := NewExecutor(Config{
			Manager: m2, Store: store2, HelperClient: &fakeHelper{},
			AuditWrite: fx.audit.write, Now: fx.clock.now,
			Contracts: fx.exec.cfg.Contracts,
		})
		if err != nil {
			t.Fatal(err)
		}
		exec2.Recover()
		rec, ok := m2.LookupByJob(job.JobID)
		if !ok || rec.State != StateOutcomeUnknown {
			t.Fatalf("recovered = %+v ok=%v", rec, ok)
		}
	})
	t.Run("crash after create without intent fails expired", func(t *testing.T) {
		fx := newExecutorFixture(t)
		fx.exec.afterCreateHook = func() { panic("simulated crash") }
		job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 13, testNow)
		func() {
			defer func() { _ = recover() }()
			_ = fx.exec.ReceiveOperation(context.Background(), job)
		}()
		m2 := newTestManager(t, fx.dir, fx.clock, nil)
		store2, err := jobstate.Open(jobstate.Config{StateDir: fx.dir, MachineID: testMachineID})
		if err != nil {
			t.Fatal(err)
		}
		exec2, err := NewExecutor(Config{
			Manager: m2, Store: store2, HelperClient: &fakeHelper{},
			AuditWrite: fx.audit.write, Now: fx.clock.now,
			Contracts: fx.exec.cfg.Contracts,
		})
		if err != nil {
			t.Fatal(err)
		}
		exec2.Recover()
		rec, ok := m2.LookupByJob(job.JobID)
		if !ok || rec.State != StateFailed || *rec.Outcome.ReasonCode != rejection.CodeOperatorAuthorisationExpired {
			t.Fatalf("recovered = %+v ok=%v", rec, ok)
		}
	})
}

func TestEnsureAdmissionResultQueued(t *testing.T) {
	fx := newExecutorFixture(t)
	job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 14, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	before := fx.enqueuedCount()
	if err := fx.exec.EnsureAdmissionResultQueued(context.Background(), job.JobID); err != nil {
		t.Fatal(err)
	}
	if fx.enqueuedCount() != before+1 {
		t.Fatalf("redelivery must re-enqueue the stored result (%d -> %d)", before, fx.enqueuedCount())
	}
	if err := fx.store.MarkResultAcked(job.JobID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := fx.exec.EnsureAdmissionResultQueued(context.Background(), job.JobID); err != nil {
		t.Fatal(err)
	}
	if fx.enqueuedCount() != before+1 {
		t.Fatal("acknowledged result must be a no-op")
	}
}

type recordingNext struct {
	mu    sync.Mutex
	jobs  []operatorauth.VerifiedSensitive
	label string
}

func (r *recordingNext) ReceiveSensitive(_ context.Context, job operatorauth.VerifiedSensitive) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.jobs = append(r.jobs, job)
	return nil
}

func TestDispatcherRouting(t *testing.T) {
	both := allOperationContracts(t)
	svc := &recordingNext{label: "svc"}
	ops := &recordingNext{label: "ops"}
	d := &Dispatcher{Service: svc, Operations: ops, Contracts: both}
	job := makeVerifiedJob(t, "service.start", `{}`, 20, testNow)
	if err := d.ReceiveSensitive(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	job2 := makeVerifiedJob(t, catalogue.ServiceRestartCommandID, `{}`, 21, testNow)
	if err := d.ReceiveSensitive(context.Background(), job2); err != nil {
		t.Fatal(err)
	}
	if len(ops.jobs) != 1 || len(svc.jobs) != 1 {
		t.Fatalf("routing ops=%d svc=%d", len(ops.jobs), len(svc.jobs))
	}
}

// TestExecutorAmbiguousFailedStatusOutcomeUnknown proves N2:
// a failed status carrying a non-failed operation_state (the
// helper may have effected the operation before failing to
// report it) is ambiguity, not failure.
func TestExecutorAmbiguousFailedStatusOutcomeUnknown(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{
			Status: helperipc.StatusFailed, ReasonCode: rejection.CodeHelperRejected,
			OperationState: StateRunning, Phase: "queued",
		}, nil
	}
	job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 51, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	rec, _ := fx.manager.Lookup(opID)
	if rec.State != StateOutcomeUnknown {
		t.Fatalf("state=%s want outcome_unknown (not failed)", rec.State)
	}
	jobRec, _ := fx.store.Get(job.JobID)
	data := envelopeOf(t, jobRec)
	if data["state"] != StateOutcomeUnknown {
		t.Fatalf("envelope state=%v want outcome_unknown", data["state"])
	}
	if jobRec.Result.Status != "success" {
		t.Fatalf("admission result status=%s want success envelope", jobRec.Result.Status)
	}
	// An empty operation_state on failure keeps honest failed
	// handling (existing refusal test covers the code mapping);
	// a "failed" operation_state likewise stays failed.
	fx2 := newExecutorFixture(t)
	fx2.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{
			Status: helperipc.StatusFailed, ReasonCode: rejection.CodeHelperRejected,
			OperationState: StateFailed, Phase: "terminal",
		}, nil
	}
	job2 := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 52, testNow)
	if err := fx2.exec.ReceiveOperation(context.Background(), job2); err != nil {
		t.Fatal(err)
	}
	rec2, _ := fx2.manager.Lookup(fx2.helper.calls[0].OperationID)
	if rec2.State != StateFailed {
		t.Fatalf("failed-state refusal: state=%s want failed", rec2.State)
	}
}

// TestExecutorPresentationPublishedAfterRunning proves N1: a
// PollAll racing the admission (run from the after-helper hook,
// i.e. after helper registration returns but before the
// running transition completes) cannot see the presentation
// and therefore cannot adopt; after admission completes the
// presentation becomes visible to polling. A deterministic
// race at the exact set/transition window is not injectable
// without executor-internal hooks at that point; ordering plus
// this probe is the coverage.
func TestExecutorPresentationPublishedAfterRunning(t *testing.T) {
	fx := newExecutorFixture(t)
	var stateAtHook string
	callsAtHook := 0
	fx.exec.afterHelperHook = func() {
		// Registration returned; the running transition and
		// presentation publication have NOT happened yet.
		fx.exec.PollAll(context.Background())
		callsAtHook = fx.helper.callCount()
		if rec, ok := fx.manager.Lookup(fx.helper.calls[0].OperationID); ok {
			stateAtHook = rec.State
		}
	}
	job := makeVerifiedJob(t, "service.start", `{"service_name":"sshd"}`, 53, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if stateAtHook != StateAdmitted {
		t.Fatalf("state during admission hook = %s, want admitted", stateAtHook)
	}
	if callsAtHook != 1 {
		t.Fatalf("PollAll during admission adopted/polled: helper calls=%d want 1", callsAtHook)
	}
	opID := fx.helper.calls[0].OperationID
	rec, _ := fx.manager.Lookup(opID)
	if rec.State != StateRunning {
		t.Fatalf("final state=%s want running", rec.State)
	}
	jobRec, _ := fx.store.Get(job.JobID)
	if jobRec.Result == nil || jobRec.Result.Status != "success" {
		t.Fatalf("admission result must persist after the reorder: %+v", jobRec.Result)
	}
	// Now the presentation is visible: polling re-presents.
	fx.clock.advance(6 * time.Second)
	fx.exec.PollAll(context.Background())
	if fx.helper.callCount() != 2 {
		t.Fatalf("post-admission PollAll calls=%d want 2", fx.helper.callCount())
	}
}
