package operations

// Issue #71 terminate-specific operation-contract tests:
// admission envelope shape, terminal update shape (percent
// null, exact result object), cancellation mapping for a
// process_terminate operation, and agent audit minimisation
// with distinctive sentinel parameter values.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const termContractParams = `{"pid":4242,"process_name":"sshd","started_at":"2026-12-28T09:00:00Z","force":false}`

func termRunningHelper() func(helperipc.OperationRequest) (helperipc.OperationResult, error) {
	return func(helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateRunning, Phase: "signalling"}, nil
	}
}

// TestProcessTerminateAdmissionEnvelope pins the six-field
// admission envelope for process.terminate: exactly
// {schema_version, operation_id, family=process_terminate,
// state=running, execute_at, cancellable=false}, with no
// pid/name/session/force key in the serialised data.
func TestProcessTerminateAdmissionEnvelope(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = termRunningHelper()
	job := makeVerifiedJob(t, "process.terminate", termContractParams, 9101, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	jobRec, ok := fx.store.Get(job.JobID)
	if !ok || jobRec.Result == nil {
		t.Fatalf("job record = %+v ok=%v", jobRec, ok)
	}
	data := envelopeOf(t, jobRec)
	wantKeys := []string{"schema_version", "operation_id", "family", "state", "execute_at", "cancellable"}
	if len(data) != len(wantKeys) {
		t.Fatalf("envelope must have exactly six fields: %v", data)
	}
	for _, key := range wantKeys {
		if _, present := data[key]; !present {
			t.Fatalf("envelope missing %q: %v", key, data)
		}
	}
	for _, forbidden := range []string{"pid", "process_name", "name", "started_at", "session_id", "force"} {
		if _, present := data[forbidden]; present {
			t.Fatalf("envelope leaks parameter key %q: %v", forbidden, data)
		}
	}
	if data["schema_version"] != float64(1) || data["family"] != FamilyProcessTerminate ||
		data["state"] != StateRunning || data["cancellable"] != false ||
		data["execute_at"] != formatTime(testNow) {
		t.Fatalf("envelope = %v", data)
	}
	opID, _ := data["operation_id"].(string)
	if opID == "" || opID != fx.helper.calls[0].OperationID {
		t.Fatalf("operation_id = %q, want the helper-registered id %q", opID, fx.helper.calls[0].OperationID)
	}
	raw := string(jobRec.Result.Data)
	for _, sentinel := range []string{`"pid"`, `"process_name"`, `"session_id"`, `"force"`, "4242", "sshd"} {
		if strings.Contains(raw, sentinel) {
			t.Fatalf("serialised envelope %s contains %s", raw, sentinel)
		}
	}
}

// TestProcessTerminateTerminalUpdateShape pins the terminal
// update for a terminate operation: percent is null on the
// wire and result is exactly {result, reason_code, detail}.
func TestProcessTerminateTerminalUpdateShape(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = termRunningHelper()
	job := makeVerifiedJob(t, "process.terminate", termContractParams, 9102, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	detail := "terminated_graceful"
	fx.helper.handler = func(helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateSucceeded, Phase: "terminal", Detail: &detail}, nil
	}
	fx.clock.advance(6 * time.Second)
	fx.exec.PollAll(context.Background())
	rec, ok := fx.manager.Lookup(opID)
	if !ok || rec.State != StateSucceeded || rec.Percent != nil {
		t.Fatalf("record = %+v ok=%v, want succeeded with null percent", rec, ok)
	}
	raw, err := json.Marshal(fx.manager.buildUpdate(&rec, rec.TerminalSeq()))
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]json.RawMessage
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if got, present := wire["percent"]; !present || string(got) != "null" {
		t.Fatalf("wire percent = %s present=%v, want null (%s)", got, present, raw)
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(wire["result"], &result); err != nil {
		t.Fatal(err)
	}
	if len(result) != 3 {
		t.Fatalf("result must have exactly result/reason_code/detail: %s", wire["result"])
	}
	for _, key := range []string{"result", "reason_code", "detail"} {
		if _, present := result[key]; !present {
			t.Fatalf("result missing %q: %s", key, wire["result"])
		}
	}
	if string(result["result"]) != `"succeeded"` || string(result["reason_code"]) != "null" ||
		string(result["detail"]) != `"terminated_graceful"` {
		t.Fatalf("result = %s, want succeeded/null/terminated_graceful", wire["result"])
	}
	for _, sentinel := range []string{`"pid"`, `"process_name"`, `"session_id"`, `"force"`, "4242", "sshd"} {
		if strings.Contains(string(raw), sentinel) {
			t.Fatalf("terminal update %s contains %s", raw, sentinel)
		}
	}
}

// TestProcessTerminateCancelMapping drives the executor
// cancel mapping layer (the same layer system.reboot_cancel
// uses): a known process_terminate operation is not
// cancellable; an unknown operation id is not found.
func TestProcessTerminateCancelMapping(t *testing.T) {
	fx := newExecutorFixture(t)
	fx.helper.handler = termRunningHelper()
	job := makeVerifiedJob(t, "process.terminate", termContractParams, 9103, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	cancelFor := func(target string, n int) CancelJob {
		vs := makeVerifiedJob(t, "system.reboot_cancel", fmt.Sprintf(`{"operation_id":%q}`, target), n, testNow)
		return cancelJobOf(vs)
	}
	if _, err := fx.exec.CancelScheduledReboot(context.Background(), opID, cancelFor(opID, 9104)); rejection.CodeOf(err) != rejection.CodeOperationNotCancellable {
		t.Fatalf("known terminate cancel err = %v, want operation_not_cancellable", err)
	}
	if _, err := fx.exec.CancelScheduledReboot(context.Background(), seqUUID(999999), cancelFor(seqUUID(999999), 9105)); rejection.CodeOf(err) != rejection.CodeOperationNotFound {
		t.Fatalf("unknown cancel err = %v, want operation_not_found", err)
	}
	// Neither attempt contacted the helper for cancellation
	// or disturbed the running record.
	rec, _ := fx.manager.Lookup(opID)
	if rec.State != StateRunning || rec.Phase != "signalling" {
		t.Fatalf("record after cancel attempts = %+v, want running/signalling", rec)
	}
	for _, call := range fx.helper.calls {
		if call.Operation == helperipc.OperationCancelReboot {
			t.Fatal("cancel mapping presented cancel_reboot to the helper for a terminate operation")
		}
	}
}

// TestProcessTerminateAuditMinimisation uses distinctive
// sentinel parameter values and asserts the agent audit
// entries (operation_admitted and operation_terminal), the
// admission envelope and the terminal update contain none of
// them — only parameter names and the digest are recorded.
func TestProcessTerminateAuditMinimisation(t *testing.T) {
	const params = `{"pid":424242,"process_name":"sentinelproc","started_at":"2026-12-28T09:00:00Z","force":false,"session_id":987654321}`
	sentinels := []string{"sentinelproc", "424242", "2026-12-28T09:00:00Z", "987654321"}
	fx := newExecutorFixture(t)
	fx.helper.handler = termRunningHelper()
	job := makeVerifiedJob(t, "process.terminate", params, 9106, testNow)
	if err := fx.exec.ReceiveOperation(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	opID := fx.helper.calls[0].OperationID
	detail := "terminated_graceful"
	fx.helper.handler = func(helperipc.OperationRequest) (helperipc.OperationResult, error) {
		return helperipc.OperationResult{Status: helperipc.StatusOK, OperationState: StateSucceeded, Phase: "terminal", Detail: &detail}, nil
	}
	fx.clock.advance(6 * time.Second)
	fx.exec.PollAll(context.Background())

	events := fx.audit.snapshot()
	var admitted, terminal *audit.Event
	for i := range events {
		switch events[i].Event {
		case audit.EventOperationAdmitted:
			admitted = &events[i]
		case audit.EventOperationTerminal:
			terminal = &events[i]
		}
	}
	if admitted == nil || terminal == nil {
		t.Fatalf("audit events = %+v, want operation_admitted and operation_terminal", events)
	}
	for _, ev := range []*audit.Event{admitted, terminal} {
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		for _, sentinel := range sentinels {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("%s audit %s leaks sentinel %q", ev.Event, raw, sentinel)
			}
		}
		if ev.ParametersSHA256 != job.ParametersSHA256 {
			t.Fatalf("%s digest = %q, want the job digest %q", ev.Event, ev.ParametersSHA256, job.ParametersSHA256)
		}
		wantNames := map[string]bool{"pid": true, "process_name": true, "started_at": true, "force": true, "session_id": true}
		if len(ev.ParameterNames) != len(wantNames) {
			t.Fatalf("%s parameter names = %v, want names only", ev.Event, ev.ParameterNames)
		}
		for _, name := range ev.ParameterNames {
			if !wantNames[name] {
				t.Fatalf("%s parameter name %q is not a parameter name", ev.Event, name)
			}
		}
	}
	// The status surfaces driven here (admission envelope and
	// terminal update) must not echo the sentinels either.
	jobRec, ok := fx.store.Get(job.JobID)
	if !ok || jobRec.Result == nil {
		t.Fatalf("job record = %+v ok=%v", jobRec, ok)
	}
	if strings.Contains(string(jobRec.Result.Data), "sentinelproc") {
		t.Fatalf("admission envelope echoes a sentinel: %s", jobRec.Result.Data)
	}
	rec, ok := fx.manager.Lookup(opID)
	if !ok {
		t.Fatal("operation record missing")
	}
	rawUpdate, err := json.Marshal(fx.manager.buildUpdate(&rec, rec.TerminalSeq()))
	if err != nil {
		t.Fatal(err)
	}
	for _, sentinel := range sentinels {
		if strings.Contains(string(rawUpdate), sentinel) {
			t.Fatalf("terminal update %s leaks sentinel %q", rawUpdate, sentinel)
		}
	}
}
