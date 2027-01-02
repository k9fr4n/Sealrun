package helper

// Phase-4B helper operation framework tests (issue #69): the
// test-only fake backend proves registration, idempotent
// re-presentation past authorisation expiry, cancel_reboot,
// the window_confirmed due-check, locks, and fail-closed
// production behaviour (no backend, corrupt store). The
// production binary installs no backend; these tests live in
// the helper package only.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func opUUID(n int) string {
	return fmt.Sprintf("c0000000-0000-4000-8000-%012d", n)
}

func startOpsServer(t *testing.T, backend operationBackendFunc, allowOps []string) (*Server, Config, *fakeClock) {
	t.Helper()
	cfg, clock, _, _ := baseTestConfig(t)
	quoted := make([]string, len(allowOps))
	for i, op := range allowOps {
		quoted[i] = fmt.Sprintf("%q", op)
	}
	writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":[%s],"allowed_services":["svc1","svc2"],"allowed_processes":["sshd"]}`,
		testMachineID, strings.Join(quoted, ",")))
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.operationBackend = backend
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	return srv, cfg, clock
}

func opAuthEnvelope(t *testing.T, clock *fakeClock, command, params, authID, jobID, nonceSeed string) []byte {
	t.Helper()
	digest, _, err := operatorauth.ParametersDigest(json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	now := clock.At()
	m := map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  authID,
		"machine_id":        testMachineID,
		"job_id":            jobID,
		"command_id":        command,
		"parameters_sha256": digest,
		"catalogue_version": testCatalogue,
		"issued_at":         now.Add(-30 * time.Second).UTC().Format(time.RFC3339),
		"expires_at":        now.Add(300 * time.Second).UTC().Format(time.RFC3339),
		"nonce":             testNonce(nonceSeed),
		"operator_key_id":   keyIDOf(operatorTestKey()),
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return signEnvelope(t, operatorTestKey(), operatorauth.PayloadType, raw)
}

func opRequest(clock *fakeClock, operation, command, opID, jobID, params string, envelope []byte, executeAt time.Time, windowConfirmed *bool, reqN int) helperipc.OperationRequest {
	digest, _, _ := operatorauth.ParametersDigest(json.RawMessage(params))
	return helperipc.OperationRequest{
		Version:               helperipc.Version,
		RequestID:             opUUID(9000 + reqN),
		Operation:             operation,
		Parameters:            json.RawMessage(params),
		JobID:                 jobID,
		MachineID:             testMachineID,
		CommandID:             command,
		CatalogueVersion:      testCatalogue,
		ParametersSHA256:      digest,
		OperatorAuthorisation: envelope,
		DeadlineAt:            clock.At().Add(20 * time.Second),
		OperationID:           opID,
		ExecuteAt:             executeAt,
		WindowConfirmed:       windowConfirmed,
	}
}

func roundTripOperation(t *testing.T, cfg Config, req helperipc.OperationRequest) *helperipc.OperationResponse {
	t.Helper()
	body, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	conn := dialHelper(t, cfg)
	defer func() { _ = conn.Close() }()
	if err := helperipc.WriteFrame(conn, body); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	type res struct {
		body []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		b, err := helperipc.ReadFrame(conn)
		ch <- res{b, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("read operation response: %v", r.err)
		}
		resp, err := helperipc.DecodeOperationResponse(r.body)
		if err != nil {
			t.Fatalf("decode operation response (%q): %v", r.body, err)
		}
		return resp
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for operation response")
		return nil
	}
}

var _ net.Conn

func TestHelperOperationNoBackendFailsClosed(t *testing.T) {
	srv, cfg, clock := startOpsServer(t, nil, []string{"start_service"})
	params := `{"service_name":"svc1"}`
	env := opAuthEnvelope(t, clock, "service.start", params, opUUID(1), testJobID, "op-nonce-1")
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opUUID(101), testJobID, params, env, clock.At(), nil, 1))
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("resp = %+v, want rejected/helper_rejected", resp)
	}
	if _, found := srv.opsStore.lookup(opUUID(101)); found {
		t.Fatal("no record must be created without a backend")
	}
}

func TestHelperOperationRegisterAndRepresentPastExpiry(t *testing.T) {
	calls := 0
	backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
		calls++
		if calls == 1 {
			pct := 10
			return operationBackendResult{State: "running", Phase: "queued", Percent: &pct}, nil
		}
		pct := 100
		return operationBackendResult{State: "succeeded", Phase: "terminal", Percent: &pct}, nil
	}
	srv, cfg, clock := startOpsServer(t, backend, []string{"start_service"})
	params := `{"service_name":"svc1"}`
	env := opAuthEnvelope(t, clock, "service.start", params, opUUID(2), testJobID, "op-nonce-2")
	opID := opUUID(102)
	executeAt := clock.At()
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, params, env, executeAt, nil, 1))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "running" {
		t.Fatalf("register resp = %+v", resp)
	}
	// Advance past the 900s authorisation validity: the
	// re-presentation (fresh request_id/deadline, same binding
	// and execute_at) must still be served from the record,
	// now terminal.
	clock.Advance(1000 * time.Second)
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, params, env, executeAt, nil, 2))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "succeeded" {
		t.Fatalf("presentation resp = %+v", resp)
	}
	// Differing binding (other service) is helper_rejected.
	env2 := opAuthEnvelope(t, clock, "service.start", `{"service_name":"svc2"}`, opUUID(3), testJobID, "op-nonce-3")
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, `{"service_name":"svc2"}`, env2, executeAt, nil, 3))
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("mismatch resp = %+v, want helper_rejected", resp)
	}
	if rec, _ := srv.opsStore.lookup(opID); rec == nil || rec.State != "succeeded" {
		t.Fatalf("record = %+v", rec)
	}
}

func TestHelperOperationCancelReboot(t *testing.T) {
	backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
		return operationBackendResult{State: "scheduled", Phase: "scheduled"}, nil
	}
	srv, cfg, clock := startOpsServer(t, backend, []string{"schedule_reboot"})
	params := `{"delay_seconds":3600,"reason_code":"operator_request"}`
	env := opAuthEnvelope(t, clock, "system.reboot", params, opUUID(4), testJobID, "op-nonce-4")
	opID := opUUID(104)
	executeAt := clock.At().Add(time.Hour)
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, env, executeAt, nil, 1))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "scheduled" {
		t.Fatalf("schedule resp = %+v", resp)
	}
	// Cancel: no authorisation, parameters exactly {operation_id}.
	cancelParams := fmt.Sprintf(`{"operation_id":%q}`, opID)
	cancelReq := opRequest(clock, helperipc.OperationCancelReboot, "system.reboot_cancel", opID, opUUID(201), cancelParams, nil, executeAt, nil, 2)
	resp = roundTripOperation(t, cfg, cancelReq)
	if resp.Status != helperipc.StatusOK || resp.OperationState != "cancelled" {
		t.Fatalf("cancel resp = %+v", resp)
	}
	if rec, _ := srv.opsStore.lookup(opID); rec == nil || rec.State != "cancelled" {
		t.Fatalf("record = %+v", rec)
	}
	// Cancelling again (no longer scheduled) is rejected.
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationCancelReboot, "system.reboot_cancel", opID, opUUID(202), cancelParams, nil, executeAt, nil, 3))
	if resp.Status != helperipc.StatusRejected {
		t.Fatalf("second cancel resp = %+v, want rejected", resp)
	}
	// Unknown operation likewise.
	unknownParams := fmt.Sprintf(`{"operation_id":%q}`, opUUID(999))
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationCancelReboot, "system.reboot_cancel", opUUID(999), opUUID(203), unknownParams, nil, executeAt, nil, 4))
	if resp.Status != helperipc.StatusRejected {
		t.Fatalf("unknown cancel resp = %+v, want rejected", resp)
	}
}

func TestHelperOperationWindowConfirmedDueCheck(t *testing.T) {
	makeBackend := func() operationBackendFunc {
		calls := 0
		return func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
			calls++
			if calls == 1 {
				return operationBackendResult{State: "scheduled", Phase: "scheduled"}, nil
			}
			pct := 100
			return operationBackendResult{State: "succeeded", Phase: "terminal", Percent: &pct}, nil
		}
	}
	register := func(t *testing.T, cfg Config, clock *fakeClock, opID string, n int) {
		t.Helper()
		params := `{"delay_seconds":600,"reason_code":"operator_request"}`
		env := opAuthEnvelope(t, clock, "system.reboot", params, opUUID(n), testJobID, fmt.Sprintf("win-nonce-%d", n))
		executeAt := clock.At().Add(600 * time.Second)
		resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, env, executeAt, nil, n))
		if resp.Status != helperipc.StatusOK || resp.OperationState != "scheduled" {
			t.Fatalf("register resp = %+v", resp)
		}
	}
	t.Run("confirmed at due succeeds", func(t *testing.T) {
		_, cfg, clock := startOpsServer(t, makeBackend(), []string{"schedule_reboot"})
		opID := opUUID(105)
		register(t, cfg, clock, opID, 5)
		params := `{"delay_seconds":600,"reason_code":"operator_request"}`
		env := opAuthEnvelope(t, clock, "system.reboot", params, opUUID(5), testJobID, "win-nonce-5")
		executeAt := clock.At().Add(600 * time.Second)
		clock.Advance(660 * time.Second) // execute_at + 60s
		yes := true
		resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, env, executeAt, &yes, 15))
		if resp.OperationState != "succeeded" {
			t.Fatalf("confirmed due resp = %+v, want succeeded", resp)
		}
	})
	t.Run("unconfirmed past grace fails window closed", func(t *testing.T) {
		_, cfg, clock := startOpsServer(t, makeBackend(), []string{"schedule_reboot"})
		opID := opUUID(106)
		register(t, cfg, clock, opID, 6)
		params := `{"delay_seconds":600,"reason_code":"operator_request"}`
		env := opAuthEnvelope(t, clock, "system.reboot", params, opUUID(6), testJobID, "win-nonce-6")
		executeAt := clock.At().Add(600 * time.Second)
		clock.Advance(600*time.Second + 301*time.Second)
		resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, env, executeAt, nil, 16))
		if resp.OperationState != "failed" || resp.ReasonCode != rejection.CodeMaintenanceWindowClosed {
			t.Fatalf("unconfirmed resp = %+v, want failed/maintenance_window_closed", resp)
		}
	})
}

func TestHelperOperationLocksAndConcurrency(t *testing.T) {
	backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
		return operationBackendResult{State: "running", Phase: "queued"}, nil
	}
	_, cfg, clock := startOpsServer(t, backend, []string{"start_service", "terminate_process"})
	// First registration holds the svc1 lock.
	params := `{"service_name":"svc1"}`
	env := opAuthEnvelope(t, clock, "service.start", params, opUUID(7), testJobID, "lock-nonce-1")
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opUUID(107), testJobID, params, env, clock.At(), nil, 1))
	if resp.Status != helperipc.StatusOK {
		t.Fatalf("first resp = %+v", resp)
	}
	// Second on the same service (fresh auth/job) is refused.
	env2 := opAuthEnvelope(t, clock, "service.start", params, opUUID(8), opUUID(208), "lock-nonce-2")
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opUUID(108), opUUID(208), params, env2, clock.At(), nil, 2))
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("lock conflict resp = %+v, want helper_rejected", resp)
	}
	// Concurrency cap: three more distinct-service terminations
	// fill the 4 slots (svc1 + 3), the fifth is refused.
	for i := 1; i <= 4; i++ {
		p := fmt.Sprintf(`{"pid":%d,"process_name":"sshd","started_at":"2026-01-01T00:00:00Z","force":false}`, 100+i)
		e := opAuthEnvelope(t, clock, "process.terminate", p, opUUID(300+i), opUUID(400+i), fmt.Sprintf("cap-nonce-%d", i))
		r := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationTerminateProcess, "process.terminate", opUUID(500+i), opUUID(400+i), p, e, clock.At(), nil, 10+i))
		if i <= 3 && r.Status != helperipc.StatusOK {
			t.Fatalf("registration %d resp = %+v, want ok", i, r)
		}
		if i == 4 && r.Status != helperipc.StatusRejected {
			t.Fatalf("fifth concurrent resp = %+v, want rejected", r)
		}
	}
}

func TestHelperOperationCorruptStoreFailsClosed(t *testing.T) {
	cfg, clock, _, dir := baseTestConfig(t)
	_ = dir
	_ = clock
	opsPath := filepath.Join(filepath.Dir(cfg.StatePath), "operations-state.json")
	if err := os.MkdirAll(filepath.Dir(opsPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opsPath, []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(opsPath)
	backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
		return operationBackendResult{State: "running", Phase: "queued"}, nil
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("corrupt operations store must not fail startup: %v", err)
	}
	srv.operationBackend = backend
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()
	defer func() {
		cancel()
		srv.Close()
	}()
	clock2 := clock
	params := `{"service_name":"svc1"}`
	// Allowlist in base config only lists restart_service; the
	// corrupt-store refusal must win regardless (helper_rejected).
	env := opAuthEnvelope(t, clock2, "service.start", params, opUUID(9), testJobID, "corrupt-nonce")
	resp := roundTripOperation(t, cfg, opRequest(clock2, helperipc.OperationStartService, "service.start", opUUID(109), testJobID, params, env, clock2.At(), nil, 1))
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("resp = %+v, want helper_rejected", resp)
	}
	after, _ := os.ReadFile(opsPath)
	if string(after) != string(before) {
		t.Fatal("corrupt operations file must be left untouched")
	}
}

func TestHelperIPCShapesUnchangedForLegacyOps(t *testing.T) {
	// apply_update rejects the new long-operation fields.
	frame := []byte(`{"version":1,"request_id":"c0000000-0000-4000-8000-000000009999","operation":"apply_update","machine_id":"` + testMachineID + `","manifest_payload_sha256":"` + strings.Repeat("a", 64) + `","from_build":1,"to_build":2,"deadline_at":"2026-12-29T10:00:20Z","operation_id":"c0000000-0000-4000-8000-000000009998"}`)
	if _, err := helperipc.DecodeApplyUpdateRequest(frame); err == nil {
		t.Fatal("apply_update with operation_id must be refused")
	}
	// restart_service rejects execute_at.
	restartFrame := []byte(`{"version":1,"request_id":"c0000000-0000-4000-8000-000000009999","operation":"restart_service","parameters":{"service_name":"svc1"},"job_id":"` + testJobID + `","machine_id":"` + testMachineID + `","command_id":"service.restart","catalogue_version":3,"parameters_sha256":"` + strings.Repeat("b", 64) + `","operator_authorisation":{},"deadline_at":"2026-12-29T10:00:20Z","execute_at":"2026-12-29T10:00:00Z"}`)
	if _, err := helperipc.DecodeRequest(restartFrame); err == nil {
		t.Fatal("restart_service with execute_at must be refused")
	}
	// The merged six-field response is not a valid operation
	// response (exact nine fields required).
	six := []byte(`{"version":1,"request_id":"c0000000-0000-4000-8000-000000009999","status":"ok","reason_code":"","audit_id":"c0000000-0000-4000-8000-000000009998","completed_at":"2026-12-29T10:00:20Z"}`)
	if _, err := helperipc.DecodeOperationResponse(six); err == nil {
		t.Fatal("six-field response must not decode as an operation response")
	}
	// And the operation response is not a valid merged response.
	nine, err := (&helperipc.OperationResponse{
		Version: 1, RequestID: opUUID(9999), Status: "ok", AuditID: opUUID(9998),
		CompletedAt:    time.Date(2026, 12, 29, 10, 0, 20, 0, time.UTC),
		OperationState: "running", Phase: "queued",
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := helperipc.DecodeResponse(nine); err == nil {
		t.Fatal("nine-field operation response must not decode as a merged response")
	}
}

func TestHelperOperationPersistBeforeBackend(t *testing.T) {
	t.Run("create failure prevents backend invocation", func(t *testing.T) {
		calls := 0
		backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
			calls++
			return operationBackendResult{State: "running", Phase: "queued"}, nil
		}
		srv, cfg, clock := startOpsServer(t, backend, []string{"start_service"})
		// Fill the store to its 64-record cap directly.
		for i := 0; i < maxOperationRecords; i++ {
			rec := &operationRecord{
				OperationID: opUUID(6000 + i), Operation: "start_service",
				CommandID: "service.start", JobID: opUUID(7000 + i), MachineID: testMachineID,
				CatalogueVersion: testCatalogue, ParametersSHA256: strings.Repeat("a", 64),
				Parameters: []byte(`{"service_name":"svc1"}`),
				ExecuteAt:  formatHelperSeconds(clock.At()), State: "admitted", Phase: "queued",
				RegisteredAt: formatHelperSeconds(clock.At()), UpdatedAt: formatHelperSeconds(clock.At()),
			}
			if err := srv.opsStore.create(rec); err != nil {
				t.Fatalf("seed create %d: %v", i, err)
			}
		}
		params := `{"service_name":"svc1"}`
		env := opAuthEnvelope(t, clock, "service.start", params, opUUID(21), testJobID, "persist-nonce")
		resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opUUID(121), testJobID, params, env, clock.At(), nil, 21))
		if resp.Status == helperipc.StatusOK {
			t.Fatalf("resp = %+v, want refusal on create failure", resp)
		}
		if calls != 0 {
			t.Fatalf("backend invoked %d times; record persistence must precede backend contact", calls)
		}
	})
	t.Run("backend failure leaves persisted failed record", func(t *testing.T) {
		calls := 0
		backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
			calls++
			return operationBackendResult{}, fmt.Errorf("backend exploded")
		}
		srv, cfg, clock := startOpsServer(t, backend, []string{"start_service"})
		params := `{"service_name":"svc1"}`
		env := opAuthEnvelope(t, clock, "service.start", params, opUUID(22), testJobID, "persist-nonce-2")
		opID := opUUID(122)
		executeAt := clock.At()
		resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, params, env, executeAt, nil, 22))
		if resp.Status != helperipc.StatusFailed || resp.OperationState != "failed" {
			t.Fatalf("resp = %+v, want failed", resp)
		}
		rec, found := srv.opsStore.lookup(opID)
		if !found || rec.State != "failed" || rec.Outcome == nil {
			t.Fatalf("persisted record = %+v found=%v", rec, found)
		}
		// Re-presentation serves the persisted failure without
		// invoking the backend again.
		resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, params, env, executeAt, nil, 23))
		if resp.Status != helperipc.StatusFailed || resp.ReasonCode != rejection.CodeExecutionFailed {
			t.Fatalf("re-present resp = %+v", resp)
		}
		if calls != 1 {
			t.Fatalf("backend calls=%d want 1 (no re-execution)", calls)
		}
	})
}

func TestHelperOperationBindingMismatches(t *testing.T) {
	backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
		if rec.Operation == "schedule_reboot" {
			return operationBackendResult{State: "scheduled", Phase: "scheduled"}, nil
		}
		return operationBackendResult{State: "running", Phase: "queued"}, nil
	}
	_, cfg, clock := startOpsServer(t, backend, []string{"start_service", "schedule_reboot"})
	params := `{"service_name":"svc1"}`
	env := opAuthEnvelope(t, clock, "service.start", params, opUUID(31), testJobID, "bind-nonce-1")
	opID := opUUID(131)
	executeAt := clock.At()
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, params, env, executeAt, nil, 31))
	if resp.Status != helperipc.StatusOK {
		t.Fatalf("register resp = %+v", resp)
	}
	// Re-presentation with a different execute_at is refused.
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, params, env, executeAt.Add(time.Second), nil, 32))
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("execute_at mismatch resp = %+v, want helper_rejected", resp)
	}
	// Cancel whose top-level operation_id differs from the
	// parameter target is refused.
	rebootParams := `{"delay_seconds":3600,"reason_code":"operator_request"}`
	renv := opAuthEnvelope(t, clock, "system.reboot", rebootParams, opUUID(32), testJobID, "bind-nonce-2")
	ropID := opUUID(132)
	rexec := clock.At().Add(time.Hour)
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", ropID, testJobID, rebootParams, renv, rexec, nil, 33))
	if resp.Status != helperipc.StatusOK {
		t.Fatalf("schedule resp = %+v", resp)
	}
	cancelParams := fmt.Sprintf(`{"operation_id":%q}`, ropID)
	badCancel := opRequest(clock, helperipc.OperationCancelReboot, "system.reboot_cancel", opUUID(999), opUUID(301), cancelParams, nil, rexec, nil, 34)
	resp = roundTripOperation(t, cfg, badCancel)
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("cancel id mismatch resp = %+v, want helper_rejected", resp)
	}
	// The matching cancel still works.
	goodCancel := opRequest(clock, helperipc.OperationCancelReboot, "system.reboot_cancel", ropID, opUUID(302), cancelParams, nil, rexec, nil, 35)
	resp = roundTripOperation(t, cfg, goodCancel)
	if resp.Status != helperipc.StatusOK || resp.OperationState != "cancelled" {
		t.Fatalf("matching cancel resp = %+v", resp)
	}
}

func TestHelperRefreshDenylistRefusesPersistedRecord(t *testing.T) {
	// The denylisted names are per-GOOS (the compiled lists
	// judge by runtime.GOOS): pick a name denied on the host.
	deniedService := "dbus"
	deniedProcess := "systemd"
	if runtime.GOOS == "windows" {
		deniedService = "rpcss"
		deniedProcess = "svchost.exe"
	}
	cases := []struct {
		name       string
		operation  string
		command    string
		params     string
		deniedName string
		wantDetail string
		phase      string
	}{
		{
			name:       "start_service denylisted service",
			operation:  helperipc.OperationStartService,
			command:    "service.start",
			params:     `{"service_name":"` + deniedService + `"}`,
			deniedName: deniedService,
			wantDetail: "os_authorisation_denied",
			phase:      "queued",
		},
		{
			name:       "terminate_process denylisted process",
			operation:  helperipc.OperationTerminateProcess,
			command:    "process.terminate",
			deniedName: deniedProcess,
			wantDetail: "refused_critical",
			phase:      "signalling",
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
				calls++
				return operationBackendResult{State: "running", Phase: tc.phase}, nil
			}
			// Build the server (not serving) with an allowlist
			// that allows the denylisted name on either host
			// platform: only the compiled denylist may refuse
			// the refresh.
			cfg, clock, _, _ := baseTestConfig(t)
			writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
				`{"version":1,"machine_id":%q,"allowed_operations":["start_service","terminate_process"],"allowed_services":["dbus","rpcss"],"allowed_processes":["systemd","svchost.exe"]}`,
				testMachineID))
			srv, err := NewServer(cfg)
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			t.Cleanup(func() { srv.Close() })
			srv.operationBackend = backend
			params := tc.params
			if tc.operation == helperipc.OperationTerminateProcess {
				params = termPipelineParams(clock, 4242, tc.deniedName, false)
			}
			now := clock.At()
			rec := &operationRecord{
				OperationID: opUUID(8000 + i), Operation: tc.operation,
				CommandID: tc.command, JobID: testJobID, MachineID: testMachineID,
				CatalogueVersion: testCatalogue, ParametersSHA256: strings.Repeat("a", 64),
				Parameters: json.RawMessage(params),
				ExecuteAt:  formatHelperSeconds(now), State: "admitted", Phase: tc.phase,
				RegisteredAt: formatHelperSeconds(now), UpdatedAt: formatHelperSeconds(now),
			}
			if err := srv.opsStore.create(rec); err != nil {
				t.Fatalf("seed record: %v", err)
			}
			base := baseEntry("test-peer", now)
			actx := auditContext{requestID: opUUID(9000 + i), jobID: testJobID, operation: tc.operation, commandID: tc.command, catalogueVer: testCatalogue}
			updated := srv.refreshOperation(base, actx, now, rec, now, now, 4242)
			if calls != 0 {
				t.Fatalf("backend invoked %d times on refresh, want 0 (denylist must win)", calls)
			}
			if updated.State != "failed" || !updated.terminal() {
				t.Fatalf("updated = %+v, want terminal failed", updated)
			}
			if updated.Outcome == nil || updated.Outcome.ReasonCode == nil || *updated.Outcome.ReasonCode != rejection.CodeHelperRejected {
				t.Fatalf("outcome = %+v, want helper_rejected", updated.Outcome)
			}
			if updated.Outcome.Detail == nil || *updated.Outcome.Detail != tc.wantDetail {
				t.Fatalf("detail = %v, want %q", updated.Outcome.Detail, tc.wantDetail)
			}
			stored, found := srv.opsStore.lookup(rec.OperationID)
			if !found || stored.State != "failed" {
				t.Fatalf("stored = %+v found=%v, want persisted failed", stored, found)
			}
		})
	}
}

func TestHelperPurgeOperationRecordsTerminalOnly(t *testing.T) {
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	term := func(id, state string, termAt *string) *operationRecord {
		return &operationRecord{
			OperationID: id, Operation: helperipc.OperationStartService,
			CommandID: "service.start", JobID: testJobID, MachineID: testMachineID,
			CatalogueVersion: testCatalogue, ParametersSHA256: strings.Repeat("a", 64),
			Parameters: json.RawMessage(`{"service_name":"svc1"}`),
			ExecuteAt:  formatHelperSeconds(now), State: state, Phase: "queued",
			RegisteredAt: formatHelperSeconds(now), UpdatedAt: formatHelperSeconds(now),
			TerminalAt: termAt,
		}
	}
	old := formatHelperSeconds(now.Add(-31 * 24 * time.Hour))
	recent := formatHelperSeconds(now.Add(-29 * 24 * time.Hour))
	boundary := formatHelperSeconds(now.Add(-30 * 24 * time.Hour))
	records := []*operationRecord{
		term(opUUID(8101), "succeeded", &old),
		term(opUUID(8102), "failed", &recent),
		term(opUUID(8103), "outcome_unknown", &boundary),
		term(opUUID(8104), "running", &old),
		term(opUUID(8105), "admitted", nil),
	}
	out := purgeOperationRecords(records, now)
	kept := map[string]bool{}
	for _, rec := range out {
		kept[rec.OperationID] = true
	}
	if kept[opUUID(8101)] {
		t.Error("terminal record past 30-day retention must be purged")
	}
	for _, id := range []string{opUUID(8102), opUUID(8103), opUUID(8104), opUUID(8105)} {
		if !kept[id] {
			t.Errorf("record %s must be retained (recent, at-boundary, non-terminal, or no terminal time)", id)
		}
	}
	if len(out) != 4 {
		t.Errorf("kept = %d records, want 4", len(out))
	}
}
