package helper

// Issue #70 helper-direct tests: denylist and allowlist
// negatives against the production dispatcher with fake
// drivers, availability refusals with no record, and the
// reboot cancel/initiation race in both orders. Requests
// are handled one at a time by the helper server, which is
// the serialisation the race relies on.

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func startServiceControlServer(t *testing.T, backend *productionOperationBackend, allowOps []string, services []string) (*Server, Config, *fakeClock) {
	t.Helper()
	cfg, clock, _, _ := baseTestConfig(t)
	quotedOps := make([]string, len(allowOps))
	for i, op := range allowOps {
		quotedOps[i] = fmt.Sprintf("%q", op)
	}
	quotedSvc := make([]string, len(services))
	for i, s := range services {
		quotedSvc[i] = fmt.Sprintf("%q", s)
	}
	writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":[%s],"allowed_services":[%s]}`,
		testMachineID, strings.Join(quotedOps, ","), strings.Join(quotedSvc, ",")))
	cfg.OperationBackend = backend.Backend
	cfg.OperationBackendAvailable = backend.Available
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	return srv, cfg, clock
}

func TestHelperServiceControlDenylistAndAllowlist(t *testing.T) {
	driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopped"}}}
	control := newServiceControlBackend(driver)
	control.nowFn = time.Now
	dispatcher := newProductionOperationBackend(control, &fakeRebootInitiator{kind: rebootOK})
	// The denylist is per-platform (production contract): sealrun
	// is denied on both lists, dbus/systemd-* are Linux-only and
	// RpcSs is Windows-only. Platform cases run only on their
	// GOOS; the shared sealrun case runs everywhere.
	srv, cfg, clock := startServiceControlServer(t, dispatcher,
		[]string{"start_service", "stop_service"}, []string{"svc1", "sealrun", "dbus", "systemd-logind", "RpcSs", "rpcss"})
	cases := []struct {
		name     string
		op       string
		cmd      string
		service  string
		wantCode string
	}{
		{"denylisted sealrun start both platforms", helperipc.OperationStartService, "service.start", "sealrun", rejection.CodeHelperRejected},
		{"non-allowlisted service", helperipc.OperationStartService, "service.start", "other1", rejection.CodeHelperRejected},
	}
	switch runtime.GOOS {
	case "linux":
		cases = append(cases,
			struct {
				name, op, cmd, service, wantCode string
			}{"denylisted dbus start linux", helperipc.OperationStartService, "service.start", "dbus", rejection.CodeHelperRejected},
			struct {
				name, op, cmd, service, wantCode string
			}{"denylisted systemd prefix stop linux", helperipc.OperationStopService, "service.stop", "systemd-logind", rejection.CodeHelperRejected},
		)
	case "windows":
		cases = append(cases,
			struct {
				name, op, cmd, service, wantCode string
			}{"denylisted RpcSs start windows", helperipc.OperationStartService, "service.start", "RpcSs", rejection.CodeHelperRejected},
			struct {
				name, op, cmd, service, wantCode string
			}{"denylisted rpcss lowercase windows", helperipc.OperationStopService, "service.stop", "rpcss", rejection.CodeHelperRejected},
		)
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			controlsBefore := driver.controlCount()
			params := fmt.Sprintf(`{"service_name":%q}`, tc.service)
			env := opAuthEnvelope(t, clock, tc.cmd, params, opUUID(4100+i), testJobID, fmt.Sprintf("deny-%d-%s", i, tc.name))
			opID := opUUID(4200 + i)
			resp := roundTripOperation(t, cfg, opRequest(clock, tc.op, tc.cmd, opID, testJobID, params, env, clock.At(), nil, 4100+i))
			if resp.Status != helperipc.StatusRejected || resp.ReasonCode != tc.wantCode {
				t.Fatalf("resp = %+v, want rejected/%s", resp, tc.wantCode)
			}
			if _, found := srv.opsStore.lookup(opID); found {
				t.Fatal("refused registration must create no record")
			}
			if got := driver.controlCount(); got != controlsBefore {
				t.Fatalf("backend controls = %d, want unchanged %d (refusals must not reach backend)", got, controlsBefore)
			}
		})
	}
	// Allowed service works through the dispatcher.
	params := `{"service_name":"svc1"}`
	env := opAuthEnvelope(t, clock, "service.start", params, opUUID(4301), testJobID, "deny-ok")
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opUUID(4302), testJobID, params, env, clock.At(), nil, 4302))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "running" {
		t.Fatalf("allowed resp = %+v", resp)
	}
}

func TestHelperUnavailableOperationsNoRecord(t *testing.T) {
	driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopped"}}}
	dispatcher := newProductionOperationBackend(newServiceControlBackend(driver), &fakeRebootInitiator{kind: rebootOK})
	srv, cfg, clock := startServiceControlServer(t, dispatcher,
		[]string{"terminate_process", "install_updates"}, []string{"svc1"})
	for i, tc := range []struct{ op, cmd, params string }{
		{helperipc.OperationTerminateProcess, "process.terminate", `{"pid":42}`},
		{helperipc.OperationInstallUpdates, "updates.install", `{}`},
	} {
		env := opAuthEnvelope(t, clock, tc.cmd, tc.params, opUUID(4401+i), opUUID(4410+i), "unavail-"+tc.op)
		opID := opUUID(4402 + i)
		resp := roundTripOperation(t, cfg, opRequest(clock, tc.op, tc.cmd, opID, opUUID(4410+i), tc.params, env, clock.At(), nil, 4402+i))
		if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
			t.Fatalf("%s resp = %+v, want rejected/helper_rejected", tc.op, resp)
		}
		if _, found := srv.opsStore.lookup(opID); found {
			t.Fatalf("%s must create no record while unavailable", tc.op)
		}
	}
}

func TestHelperRebootCancelRaceOrders(t *testing.T) {
	register := func(t *testing.T, cfg Config, clock *fakeClock, opID string, n int) (executeAt time.Time, env []byte) {
		t.Helper()
		params := `{"delay_seconds":600,"reason_code":"operator_request"}`
		env = opAuthEnvelope(t, clock, "system.reboot", params, opUUID(4500+n), testJobID, fmt.Sprintf("race-%d", n))
		executeAt = clock.At().Add(600 * time.Second)
		resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, env, executeAt, nil, 4500+n))
		if resp.Status != helperipc.StatusOK || resp.OperationState != "scheduled" {
			t.Fatalf("register resp = %+v", resp)
		}
		return executeAt, env
	}
	cancelReq := func(clock *fakeClock, opID string, jobN, reqN int) helperipc.OperationRequest {
		params := fmt.Sprintf(`{"operation_id":%q}`, opID)
		return opRequest(clock, helperipc.OperationCancelReboot, "system.reboot_cancel", opID, opUUID(4600+jobN), params, nil, clock.At().Add(600*time.Second), nil, reqN)
	}

	t.Run("cancel first wins initiation never happens", func(t *testing.T) {
		init := &fakeRebootInitiator{kind: rebootOK}
		dispatcher := newProductionOperationBackend(nil, init)
		srv, cfg, clock := startServiceControlServer(t, dispatcher, []string{"schedule_reboot"}, []string{"svc1"})
		opID := opUUID(4701)
		executeAt, regEnv := register(t, cfg, clock, opID, 1)
		resp := roundTripOperation(t, cfg, cancelReq(clock, opID, 1, 1))
		if resp.Status != helperipc.StatusOK || resp.OperationState != "cancelled" {
			t.Fatalf("cancel resp = %+v", resp)
		}
		if resp.Detail == nil || *resp.Detail != "cancelled" {
			t.Fatalf("cancel detail = %v, want cancelled", resp.Detail)
		}
		// Due refresh after cancellation: record is terminal; no initiation.
		clock.Advance(660 * time.Second)
		params := `{"delay_seconds":600,"reason_code":"operator_request"}`
		yes := true
		resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, regEnv, executeAt, &yes, 2))
		if resp.OperationState != "cancelled" {
			t.Fatalf("post-cancel refresh = %+v, want cancelled", resp)
		}
		if init.count() != 0 {
			t.Fatalf("initiations = %d, want 0", init.count())
		}
		if rec, _ := srv.opsStore.lookup(opID); rec == nil || rec.State != "cancelled" {
			t.Fatalf("record = %+v", rec)
		}
	})

	t.Run("initiation first wins cancel refused", func(t *testing.T) {
		init := &fakeRebootInitiator{kind: rebootOK}
		dispatcher := newProductionOperationBackend(nil, init)
		srv, cfg, clock := startServiceControlServer(t, dispatcher, []string{"schedule_reboot"}, []string{"svc1"})
		opID := opUUID(4703)
		executeAt, regEnv := register(t, cfg, clock, opID, 2)
		clock.Advance(660 * time.Second)
		params := `{"delay_seconds":600,"reason_code":"operator_request"}`
		yes := true
		resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, regEnv, executeAt, &yes, 3))
		if resp.OperationState != "running" {
			t.Fatalf("due resp = %+v, want running", resp)
		}
		// Cancel now loses: helper refuses.
		resp = roundTripOperation(t, cfg, cancelReq(clock, opID, 2, 4))
		if resp.Status != helperipc.StatusRejected {
			t.Fatalf("late cancel resp = %+v, want rejected", resp)
		}
		if init.count() != 1 {
			t.Fatalf("initiations = %d, want exactly 1", init.count())
		}
		if rec, _ := srv.opsStore.lookup(opID); rec == nil || rec.State != "running" {
			t.Fatalf("record = %+v, want running (reboot proceeds)", rec)
		}
		// Authorisation attached to a cancel is refused at schema.
		cancelParams := fmt.Sprintf(`{"operation_id":%q}`, opID)
		bad := opRequest(clock, helperipc.OperationCancelReboot, "system.reboot_cancel", opID, opUUID(4705), cancelParams, regEnv, executeAt, nil, 5)
		resp = roundTripOperation(t, cfg, bad)
		if resp.Status != helperipc.StatusRejected {
			t.Fatalf("cancel-with-auth resp = %+v, want rejected", resp)
		}
	})
}

// --- Iteration 3: M1 execute_at bound, M2 refresh allowlist
// re-check, L6 restart serialisation ---

func TestHelperRebootExecuteAtBound(t *testing.T) {
	calls := 0
	backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
		calls++
		return operationBackendResult{State: "scheduled", Phase: "scheduled"}, nil
	}
	srv, cfg, clock := startOpsServer(t, backend, []string{"schedule_reboot"})
	params := `{"delay_seconds":300,"reason_code":"operator_request"}`
	// execute_at = now disagrees with delay 300: refused, no record.
	env := opAuthEnvelope(t, clock, "system.reboot", params, opUUID(4801), testJobID, "m1-now")
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opUUID(4802), testJobID, params, env, clock.At(), nil, 4802))
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("mismatched execute_at resp = %+v, want rejected/helper_rejected", resp)
	}
	if _, found := srv.opsStore.lookup(opUUID(4802)); found {
		t.Fatal("execute_at bound refusal must create no record")
	}
	// execute_at = now+360 is past the +5s tolerance: also refused.
	env2 := opAuthEnvelope(t, clock, "system.reboot", params, opUUID(4803), testJobID, "m1-late")
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opUUID(4804), testJobID, params, env2, clock.At().Add(360*time.Second), nil, 4804))
	if resp.Status != helperipc.StatusRejected {
		t.Fatalf("late execute_at resp = %+v, want rejected", resp)
	}
	if _, found := srv.opsStore.lookup(opUUID(4804)); found {
		t.Fatal("late execute_at refusal must create no record")
	}
	// execute_at = now+300 registers.
	env3 := opAuthEnvelope(t, clock, "system.reboot", params, opUUID(4805), testJobID, "m1-ok")
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opUUID(4806), testJobID, params, env3, clock.At().Add(300*time.Second), nil, 4806))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "scheduled" {
		t.Fatalf("in-window resp = %+v, want scheduled", resp)
	}
	if calls != 1 {
		t.Fatalf("backend calls = %d, want 1 (registration only)", calls)
	}
}

// startTwoPhaseServer starts a helper over cfg with backend
// installed before serving, returning a stop func. Used to
// restart the helper with a tightened allowlist file over the
// same persisted state (no concurrent allowlist mutation).
func startTwoPhaseServer(t *testing.T, cfg Config, backend operationBackendFunc) (*Server, func()) {
	t.Helper()
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	srv.operationBackend = backend
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()
	// Stop must wait for the Serve goroutine to exit before a
	// phase-2 NewServer reuses the same endpoint name: on
	// Windows the listener allows exactly one pipe instance,
	// and the in-flight instance handle is closed by Accept's
	// closed path as Serve unwinds (the pending handle is
	// closed synchronously by listener.Close). Returning
	// before Serve exits races CreateNamedPipe in phase 2
	// with ERROR_PIPE_BUSY. Mirrors startTestServer's
	// lifecycle in fixture_test.go.
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			srv.Close()
			if err := <-serveErr; err != nil {
				t.Errorf("Serve returned %v on shutdown, want nil", err)
			}
		})
	}
	return srv, stop
}

func TestHelperRefreshAllowlistRecheckReboot(t *testing.T) {
	cfg, clock, _, _ := baseTestConfig(t)
	writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":["schedule_reboot"],"allowed_services":["svc1"]}`, testMachineID))
	calls := 0
	backend := func(_ context.Context, rec operationRecord) (operationBackendResult, error) {
		calls++
		if rec.State == "admitted" {
			return operationBackendResult{State: "scheduled", Phase: "scheduled"}, nil
		}
		return operationBackendResult{State: "running", Phase: "awaiting_return"}, nil
	}
	_, stop := startTwoPhaseServer(t, cfg, backend)
	params := `{"delay_seconds":600,"reason_code":"operator_request"}`
	env := opAuthEnvelope(t, clock, "system.reboot", params, opUUID(4901), testJobID, "m2-reboot")
	opID := opUUID(4902)
	executeAt := clock.At().Add(600 * time.Second)
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, env, executeAt, nil, 4902))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "scheduled" {
		t.Fatalf("register resp = %+v", resp)
	}
	stop()
	// Tighten: schedule_reboot removed from the helper allowlist.
	writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":["restart_service"],"allowed_services":["svc1"]}`, testMachineID))
	srv2, stop2 := startTwoPhaseServer(t, cfg, backend)
	defer stop2()
	clock.Advance(660 * time.Second)
	yes := true
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationScheduleReboot, "system.reboot", opID, testJobID, params, env, executeAt, &yes, 4903))
	if resp.Status != helperipc.StatusFailed || resp.ReasonCode != rejection.CodeHelperRejected ||
		resp.Detail == nil || *resp.Detail != "os_authorisation_denied" {
		t.Fatalf("refresh resp = %+v, want failed/helper_rejected/os_authorisation_denied", resp)
	}
	if calls != 1 {
		t.Fatalf("backend calls = %d, want 1 (registration only; initiation never invoked)", calls)
	}
	rec, found := srv2.opsStore.lookup(opID)
	if !found || rec.State != "failed" || rec.Outcome == nil || rec.Outcome.ReasonCode == nil ||
		*rec.Outcome.ReasonCode != rejection.CodeHelperRejected || rec.Outcome.Detail == nil || *rec.Outcome.Detail != "os_authorisation_denied" {
		t.Fatalf("record = %+v found=%v", rec, found)
	}
}

func TestHelperRefreshAllowlistRecheckService(t *testing.T) {
	cfg, clock, _, _ := baseTestConfig(t)
	writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":["start_service"],"allowed_services":["svc1"]}`, testMachineID))
	driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "starting"}, {State: "stopped"}}}
	control := newServiceControlBackend(driver)
	control.nowFn = clock.At
	dispatcher := newProductionOperationBackend(control, &fakeRebootInitiator{kind: rebootOK})
	cfg.OperationBackend = dispatcher.Backend
	cfg.OperationBackendAvailable = dispatcher.Available
	_, stop := startTwoPhaseServer(t, cfg, dispatcher.Backend)
	params := `{"service_name":"svc1"}`
	env := opAuthEnvelope(t, clock, "service.start", params, opUUID(4951), testJobID, "m2-svc")
	opID := opUUID(4952)
	executeAt := clock.At()
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, params, env, executeAt, nil, 4952))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "running" {
		t.Fatalf("register (transitional) resp = %+v, want running/waiting", resp)
	}
	stop()
	// Tighten: svc1 removed from helper allowed_services.
	writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":["start_service"],"allowed_services":["svc2"]}`, testMachineID))
	srv2, stop2 := startTwoPhaseServer(t, cfg, dispatcher.Backend)
	defer stop2()
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opID, testJobID, params, env, executeAt, nil, 4953))
	if resp.Status != helperipc.StatusFailed || resp.ReasonCode != rejection.CodeHelperRejected ||
		resp.Detail == nil || *resp.Detail != "os_authorisation_denied" {
		t.Fatalf("refresh resp = %+v, want failed/helper_rejected/os_authorisation_denied", resp)
	}
	if driver.controlCount() != 0 {
		t.Fatalf("control calls = %d, want 0 (backend never invoked on refresh)", driver.controlCount())
	}
	rec, found := srv2.opsStore.lookup(opID)
	if !found || rec.State != "failed" || rec.Outcome == nil || rec.Outcome.Detail == nil || *rec.Outcome.Detail != "os_authorisation_denied" {
		t.Fatalf("record = %+v found=%v", rec, found)
	}
}

func TestHelperRestartSerialisationAgainstServiceControl(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":["restart_service","start_service"],"allowed_services":["svc1","svc2"]}`, testMachineID))
	driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopped"}}}
	control := newServiceControlBackend(driver)
	control.nowFn = clock.At
	dispatcher := newProductionOperationBackend(control, &fakeRebootInitiator{kind: rebootOK})
	cfg.OperationBackend = dispatcher.Backend
	cfg.OperationBackendAvailable = dispatcher.Available
	_, stop := startTwoPhaseServer(t, cfg, dispatcher.Backend)
	defer stop()

	// Register + dispatch start_service svc1 (record running/dispatching).
	params := `{"service_name":"svc1"}`
	env := opAuthEnvelope(t, clock, "service.start", params, opUUID(4961), testJobID, "l6-start")
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationStartService, "service.start", opUUID(4962), testJobID, params, env, clock.At(), nil, 4962))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "running" {
		t.Fatalf("start resp = %+v, want running/dispatching", resp)
	}
	if driver.controlCount() != 1 {
		t.Fatalf("start controls = %d, want 1", driver.controlCount())
	}

	// Restart same service: refused, restart backend untouched.
	env2 := validEnvelope(t, clock, "svc1", func(m map[string]any) {
		m["authorisation_id"] = testAuthID2
		m["job_id"] = testJobID2
		m["nonce"] = testNonce("l6-restart-svc1")
	})
	req2 := standardRequest(clock, "svc1", env2)
	req2.RequestID = testReqID2
	req2.JobID = testJobID2
	conn := dialHelper(t, cfg)
	resp2 := roundTrip(t, conn, frameOf(t, req2))
	_ = conn.Close()
	if resp2.Status != helperipc.StatusRejected || resp2.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("restart same-service resp = %+v, want rejected/helper_rejected", resp2)
	}
	if controller.callCount() != 0 {
		t.Fatalf("restart backend calls = %d, want 0", controller.callCount())
	}

	// Restart a different allowlisted service proceeds.
	env3 := validEnvelope(t, clock, "svc2", nil)
	req3 := standardRequest(clock, "svc2", env3)
	conn = dialHelper(t, cfg)
	resp3 := roundTrip(t, conn, frameOf(t, req3))
	_ = conn.Close()
	if resp3.Status != helperipc.StatusOK {
		t.Fatalf("restart other-service resp = %+v, want ok", resp3)
	}
	if controller.callCount() != 1 {
		t.Fatalf("restart backend calls = %d, want 1", controller.callCount())
	}
}
