package operations

// Issue #72 executor family paths: verified terminal
// adoption, admission-only synthetic terminal, restart
// reconstruction from retained job records, and the
// past-ceiling sweep.

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatesinstall"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
)

const updatesTestWindowEnd = "2026-12-28T12:00:00Z"

func updatesTestJob(t *testing.T, n int, admission string) operatorauth.VerifiedSensitive {
	t.Helper()
	params := `{"update_ids":["openssl"],"reboot_policy":"never","max_duration_minutes":240}`
	job := makeVerifiedJob(t, "updates.install", params, n, testNow)
	job.UpdatesWindowEndsAt = updatesTestWindowEnd
	items := []updatesinstall.AdmissionItem{
		{UpdateID: "openssl", Category: "security", CandidateVersion: "3.0.0", Admission: admission},
	}
	res := updatesinstall.AdmissionResult{Source: "apt", Items: items}
	job.UpdatesContext = res.ContextJSON(updatesTestWindowEnd)
	return job
}

func updatesTerminalRaw(outcome string) json.RawMessage {
	raw, _ := json.Marshal(helperipc.TerminalUpdatesResult{
		Source: "packagekit", RebootPolicy: "never",
		Items: []helperipc.TerminalUpdateItem{{UpdateID: "openssl", Category: strPassthrough("security"), Outcome: outcome}},
	})
	return raw
}

func strPassthrough(s string) *string { return &s }

func TestUpdatesInstallTerminalAdoption(t *testing.T) {
	fx := newExecutorFixture(t)
	resultRaw := updatesTerminalRaw("installed")
	fx.exec.cfg.UpdatesVerify = func(_ context.Context, _ helperipc.UpdatesParams, _ json.RawMessage, _ json.RawMessage) (json.RawMessage, string, string, string, bool) {
		return resultRaw, StateSucceeded, "", "all_installed", true
	}
	job := updatesTestJob(t, 41, updatesinstall.AdmissionInstallable)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if fx.helper.callCount() != 1 {
		t.Fatalf("helper calls = %d, want 1 registration", fx.helper.callCount())
	}
	req := fx.helper.calls[0]
	if req.WindowEndsAtText != updatesTestWindowEnd {
		t.Fatalf("registration window_ends_at = %q", req.WindowEndsAtText)
	}
	opID := req.OperationID
	// Retention persisted on the job record.
	jobRec, found := fx.store.Get(job.JobID)
	if !found || len(jobRec.EffectiveParameters) == 0 || len(jobRec.UpdatesAdmissionContext) == 0 {
		t.Fatalf("retention missing: %+v found=%v", jobRec, found)
	}
	fx.helper.handler = func(helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateSucceeded, Phase: "terminal", Result: resultRaw}, nil
	}
	fx.clock.advance(31 * time.Second)
	fx.exec.PollAll(context.Background())
	rec, ok := fx.manager.Lookup(opID)
	if !ok || rec.State != StateSucceeded {
		t.Fatalf("record = %+v ok=%v, want succeeded", rec, ok)
	}
	if rec.Percent == nil || *rec.Percent != 100 {
		t.Fatalf("percent = %v, want 100 at succeeded terminal", rec.Percent)
	}
	// The queued terminal update carries the five-field result.
	foundTerminal := false
	for _, entry := range fx.manager.entries {
		if entry.OperationID == opID && entry.Update.State == StateSucceeded {
			foundTerminal = true
			parsed, parsedOK := helperipc.ParseUpdatesTerminalResult(entry.Update.Result)
			if !parsedOK || parsed.Items[0].Outcome != "installed" {
				t.Fatalf("queued terminal result = %s", entry.Update.Result)
			}
		}
	}
	if !foundTerminal {
		t.Fatal("no terminal update queued")
	}
}

func TestUpdatesInstallAdmissionOnlyNoHelperContact(t *testing.T) {
	fx := newExecutorFixture(t)
	resultRaw := updatesTerminalRaw("already_present")
	fx.exec.cfg.UpdatesVerify = func(_ context.Context, _ helperipc.UpdatesParams, _ json.RawMessage, _ json.RawMessage) (json.RawMessage, string, string, string, bool) {
		return resultRaw, StateSucceeded, "", "all_installed", true
	}
	job := updatesTestJob(t, 42, updatesinstall.AdmissionAlreadyPresent)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if fx.helper.callCount() != 0 {
		t.Fatalf("helper contacted %d times, want 0 for admission-only", fx.helper.callCount())
	}
	rec, ok := fx.manager.LookupByJob(job.JobID)
	if !ok || rec.State != StateRunning {
		t.Fatalf("after admission record = %+v ok=%v, want running envelope state", rec, ok)
	}
	// The admission job result is the live envelope.
	jobRec, _ := fx.store.Get(job.JobID)
	if jobRec.Result == nil || jobRec.Result.Status != "success" {
		t.Fatalf("admission result = %+v", jobRec.Result)
	}
	// Next family poll terminalises from context, still with
	// no helper contact.
	fx.exec.PollAll(context.Background())
	rec, _ = fx.manager.Lookup(rec.OperationID)
	if rec.State != StateSucceeded {
		t.Fatalf("after poll record state = %s, want succeeded", rec.State)
	}
	if fx.helper.callCount() != 0 {
		t.Fatal("helper contacted during synthetic terminal")
	}
}

func TestUpdatesInstallRecoveryReconstruction(t *testing.T) {
	fx := newExecutorFixture(t)
	job := updatesTestJob(t, 43, updatesinstall.AdmissionInstallable)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	// Simulate a restart: a fresh executor over the same
	// manager/store; presentations are empty.
	resultRaw := updatesTerminalRaw("installed")
	fx.helper.handler = func(req helperipc.OperationRequest) (helperipc.OperationResult, error) {
		if req.OperationID != opID {
			t.Errorf("re-presentation operation_id = %s, want %s", req.OperationID, opID)
		}
		if req.WindowEndsAtText != updatesTestWindowEnd {
			t.Errorf("re-presentation window_ends_at = %q", req.WindowEndsAtText)
		}
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateSucceeded, Phase: "terminal", Result: resultRaw}, nil
	}
	exec2, err := NewExecutor(Config{
		Manager: fx.manager, Store: fx.store, HelperClient: fx.helper,
		AuditWrite: fx.audit.write, Contracts: fx.exec.cfg.Contracts, Now: fx.clock.now,
		UpdatesVerify: func(_ context.Context, _ helperipc.UpdatesParams, _ json.RawMessage, _ json.RawMessage) (json.RawMessage, string, string, string, bool) {
			return resultRaw, StateSucceeded, "", "all_installed", true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	exec2.Recover()
	rec, ok := fx.manager.Lookup(opID)
	if !ok || rec.State != StateSucceeded {
		t.Fatalf("after Recover record = %+v ok=%v, want succeeded adopted", rec, ok)
	}
}

// reloadManagerOK asserts a fresh Manager over the same
// state directory loads both files without corruption —
// the queue-poisoning regression check (iteration 3).
func reloadManagerOK(t *testing.T, fx *executorFixture, opID string) {
	t.Helper()
	reloaded := NewManager(ManagerConfig{StateDir: fx.dir, MachineID: testMachineID, Now: fx.clock.now})
	if reloaded.StateCorrupt() || reloaded.QueueCorrupt() {
		t.Fatalf("reloaded manager corrupt: state=%v queue=%v", reloaded.StateCorrupt(), reloaded.QueueCorrupt())
	}
	rec, ok := reloaded.Lookup(opID)
	if !ok || !rec.IsTerminal() {
		t.Fatalf("reloaded record = %+v ok=%v", rec, ok)
	}
}

func TestUpdatesInstallTransportErrorQueueDecodable(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = func(helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{}, fmt.Errorf("transport down")
	}
	job := updatesTestJob(t, 45, updatesinstall.AdmissionInstallable)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	rec, ok := fx.manager.LookupByJob(job.JobID)
	if !ok || rec.State != StateOutcomeUnknown {
		t.Fatalf("record = %+v ok=%v, want outcome_unknown", rec, ok)
	}
	reloadManagerOK(t, fx, rec.OperationID)
}

func TestUpdatesInstallAuditFailQueueDecodable(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.audit.failN = 1 // admitted-event write fails
	job := updatesTestJob(t, 46, updatesinstall.AdmissionInstallable)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	rec, ok := fx.manager.LookupByJob(job.JobID)
	if !ok || rec.State != StateFailed {
		t.Fatalf("record = %+v ok=%v, want failed", rec, ok)
	}
	if rec.Outcome == nil || rec.Outcome.ReasonCode == nil || *rec.Outcome.ReasonCode != "audit_unavailable" {
		t.Fatalf("outcome = %+v, want audit_unavailable", rec.Outcome)
	}
	reloadManagerOK(t, fx, rec.OperationID)
}

func TestUpdatesInstallCeilingSweep(t *testing.T) {
	fx := newExecutorFixture(t)
	job := updatesTestJob(t, 44, updatesinstall.AdmissionInstallable)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	fx.helper.handler = func(helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateRunning, Phase: "installing"}, nil
	}
	fx.clock.advance(13 * time.Hour)
	fx.exec.PollAll(context.Background())
	rec, ok := fx.manager.Lookup(opID)
	if !ok || rec.State != StateOutcomeUnknown {
		t.Fatalf("after ceiling sweep state = %s ok=%v, want outcome_unknown", rec.State, ok)
	}
	if rec.Outcome == nil || rec.Outcome.ReasonCode == nil || *rec.Outcome.ReasonCode != "execution_timeout" {
		t.Fatalf("outcome = %+v, want execution_timeout", rec.Outcome)
	}
	// The terminal update carries the five-field result
	// with the unresolved item outcome_unknown.
	for _, entry := range fx.manager.entries {
		if entry.OperationID == opID && IsTerminalState(entry.Update.State) {
			parsed, parsedOK := helperipc.ParseUpdatesTerminalResult(entry.Update.Result)
			if !parsedOK || parsed.Items[0].Outcome != "outcome_unknown" {
				t.Fatalf("sweep result = %s", entry.Update.Result)
			}
			return
		}
	}
	t.Fatal("no terminal update queued after sweep")
}
