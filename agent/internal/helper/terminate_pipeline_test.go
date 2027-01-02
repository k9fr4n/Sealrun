package helper

// Issue #71 helper pipeline tests: allowed_processes /
// allow_force_terminate matrix, critical-name refusal,
// identity_mismatch crossing the wire, replay code,
// refresh re-check of the new gates, and the audit target
// field carrying the validated process name. The production
// dispatcher serves terminate_process over a fake terminate
// driver; no real process is signalled.

import (
	"context"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func termPipelineParams(clock *fakeClock, pid int64, name string, force bool) string {
	started := clock.At().Add(-time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	return fmt.Sprintf(`{"pid":%d,"process_name":%q,"started_at":%q,"force":%v}`, pid, name, started, force)
}

func startTerminateServer(t *testing.T, driver *fakeTerminateDriver, allowlistJSON string) (*Server, Config, *fakeClock) {
	t.Helper()
	cfg, clock, _, _ := baseTestConfig(t)
	writeAllowlistFile(t, cfg.AllowlistPath, allowlistJSON)
	backend := newTerminateBackend(driver)
	backend.nowFn = clock.At
	backend.selfPID = 777001
	backend.peerPIDFn = func(context.Context) int64 { return 777002 }
	backend.parentOfFn = func(pid int64) (int64, bool) { return 1, true }
	dispatcher := newProductionOperationBackendWithTerminate(nil, nil, backend)
	cfg.OperationBackend = dispatcher.Backend
	cfg.OperationBackendAvailable = dispatcher.Available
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

func terminateAllowlist(processes string, force bool) string {
	forceText := "false"
	if force {
		forceText = "true"
	}
	return fmt.Sprintf(`{"version":1,"machine_id":%q,"allowed_operations":["terminate_process"],"allowed_services":[],"allowed_processes":[%s],"allow_force_terminate":%s}`,
		testMachineID, processes, forceText)
}

func TestHelperTerminateAllowlistMatrix(t *testing.T) {
	// The compiled critical list is per-GOOS (the pipeline
	// and the backend both judge by runtime.GOOS here): a
	// Linux-only name such as systemd is not critical on
	// Windows and would be signalled there, so the critical
	// row must name a process critical on the host platform.
	criticalName := "systemd"
	if runtime.GOOS == "windows" {
		criticalName = "svchost.exe"
	}
	cases := []struct {
		name       string
		allowlist  string
		paramsName string
		force      bool
		wantReject bool
	}{
		{"operation plus name allowed graceful", terminateAllowlist(`"sshd"`, false), "sshd", false, false},
		{"name absent refused", terminateAllowlist(`"other"`, false), "sshd", false, true},
		{"force without gate refused", terminateAllowlist(`"sshd"`, false), "sshd", true, true},
		{"force with gate allowed", terminateAllowlist(`"sshd"`, true), "sshd", true, false},
		{"critical name refused despite allowlist", terminateAllowlist(fmt.Sprintf("%q", criticalName), false), criticalName, false, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			driver := &fakeTerminateDriver{parents: map[int64]int64{}}
			// Identity reads are scripted after the clock is
			// known below; start the server first.
			srv, cfg, clock := startTerminateServer(t, driver, tc.allowlist)
			params := termPipelineParams(clock, 4242, tc.paramsName, tc.force)
			driver.mu.Lock()
			driver.reads = []terminateIdentity{{
				Present: true, Name: tc.paramsName,
				StartedAt: clock.At().Add(-time.Hour).UTC().Truncate(time.Second), StartedKnown: true,
			}}
			driver.mu.Unlock()
			env := opAuthEnvelope(t, clock, "process.terminate", params, opUUID(6000+i), testJobID, fmt.Sprintf("term-mx-%d", i))
			opID := opUUID(6100 + i)
			resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationTerminateProcess, "process.terminate", opID, testJobID, params, env, clock.At(), nil, 7000+i))
			if tc.wantReject {
				if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
					t.Fatalf("resp = %+v, want rejected/helper_rejected", resp)
				}
				if _, found := srv.opsStore.lookup(opID); found {
					t.Fatal("refused registration must create no record")
				}
				if g, f := driver.counts(); g != 0 || f != 0 {
					t.Fatalf("backend signalled on refusal: g=%d f=%d", g, f)
				}
				return
			}
			if resp.Status != helperipc.StatusOK || resp.OperationState != "running" || resp.Phase != "signalling" {
				t.Fatalf("resp = %+v, want ok/running/signalling", resp)
			}
		})
	}
}

func TestHelperTerminateIdentityMismatchCrossesWire(t *testing.T) {
	driver := &fakeTerminateDriver{parents: map[int64]int64{}}
	srv, cfg, clock := startTerminateServer(t, driver, terminateAllowlist(`"sshd"`, false))
	params := termPipelineParams(clock, 4242, "sshd", false)
	driver.mu.Lock()
	// Wrong live name: mismatch before any signal.
	driver.reads = []terminateIdentity{{
		Present: true, Name: "bash",
		StartedAt: clock.At().Add(-time.Hour).UTC().Truncate(time.Second), StartedKnown: true,
	}}
	driver.mu.Unlock()
	env := opAuthEnvelope(t, clock, "process.terminate", params, opUUID(6201), testJobID, "term-mismatch")
	opID := opUUID(6202)
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationTerminateProcess, "process.terminate", opID, testJobID, params, env, clock.At(), nil, 6203))
	if resp.Status != helperipc.StatusFailed || resp.ReasonCode != rejection.CodeProcessIdentityMismatch {
		t.Fatalf("resp = %+v, want failed/process_identity_mismatch", resp)
	}
	if resp.Detail == nil || *resp.Detail != "identity_mismatch" {
		t.Fatalf("detail = %v, want identity_mismatch", resp.Detail)
	}
	if g, f := driver.counts(); g != 0 || f != 0 {
		t.Fatalf("signalled on mismatch: g=%d f=%d", g, f)
	}
	rec, found := srv.opsStore.lookup(opID)
	if !found || rec.State != "failed" || rec.Outcome == nil || rec.Outcome.ReasonCode == nil ||
		*rec.Outcome.ReasonCode != rejection.CodeProcessIdentityMismatch {
		t.Fatalf("record = %+v found=%v", rec, found)
	}
	// Audit target field carries the validated process name.
	entries := readAuditEntries(t, cfg.AuditPath)
	foundName := false
	for _, entry := range entries {
		if entry.ServiceName == "sshd" {
			foundName = true
		}
	}
	if !foundName {
		t.Fatalf("no audit entry carries the process name in the target field: %v", entries)
	}
}

func TestHelperTerminateReplayRefused(t *testing.T) {
	driver := &fakeTerminateDriver{parents: map[int64]int64{}}
	_, cfg, clock := startTerminateServer(t, driver, terminateAllowlist(`"sshd"`, false))
	params := termPipelineParams(clock, 4242, "sshd", false)
	driver.mu.Lock()
	// First registration terminalises failed (wrong live
	// name): its lock releases, but its authorisation stays
	// reserved — the merged replay pin.
	driver.reads = []terminateIdentity{{
		Present: true, Name: "bash",
		StartedAt: clock.At().Add(-time.Hour).UTC().Truncate(time.Second), StartedKnown: true,
	}}
	driver.mu.Unlock()
	env := opAuthEnvelope(t, clock, "process.terminate", params, opUUID(6301), testJobID, "term-replay")
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationTerminateProcess, "process.terminate", opUUID(6302), testJobID, params, env, clock.At(), nil, 6303))
	if resp.Status != helperipc.StatusFailed {
		t.Fatalf("first resp = %+v, want failed (terminal)", resp)
	}
	// Direct-to-helper replay under a fresh operation_id: the
	// same authorisation is already reserved.
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationTerminateProcess, "process.terminate", opUUID(6304), testJobID, params, env, clock.At(), nil, 6305))
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeOperatorAuthorisationReplayed {
		t.Fatalf("replay resp = %+v, want rejected/operator_authorisation_replayed", resp)
	}
	if g, f := driver.counts(); g != 0 || f != 0 {
		t.Fatalf("replay signalled: g=%d f=%d, want nothing signalled", g, f)
	}
}

func TestHelperTerminateRefreshAllowlistRecheck(t *testing.T) {
	cfg, clock, _, _ := baseTestConfig(t)
	writeAllowlistFile(t, cfg.AllowlistPath, terminateAllowlist(`"sshd"`, false))
	driver := &fakeTerminateDriver{parents: map[int64]int64{}}
	params := termPipelineParams(clock, 4242, "sshd", false)
	driver.mu.Lock()
	driver.reads = []terminateIdentity{{
		Present: true, Name: "sshd",
		StartedAt: clock.At().Add(-time.Hour).UTC().Truncate(time.Second), StartedKnown: true,
	}}
	driver.mu.Unlock()
	backend := newTerminateBackend(driver)
	backend.nowFn = clock.At
	backend.selfPID = 777001
	backend.peerPIDFn = func(context.Context) int64 { return 777002 }
	backend.parentOfFn = func(pid int64) (int64, bool) { return 1, true }
	dispatcher := newProductionOperationBackendWithTerminate(nil, nil, backend)
	cfg.OperationBackend = dispatcher.Backend
	cfg.OperationBackendAvailable = dispatcher.Available
	_, stop := startTwoPhaseServer(t, cfg, dispatcher.Backend)
	env := opAuthEnvelope(t, clock, "process.terminate", params, opUUID(6401), testJobID, "term-refresh")
	opID := opUUID(6402)
	executeAt := clock.At()
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationTerminateProcess, "process.terminate", opID, testJobID, params, env, executeAt, nil, 6403))
	if resp.Status != helperipc.StatusOK || resp.OperationState != "running" || resp.Phase != "signalling" {
		t.Fatalf("register resp = %+v, want running/signalling", resp)
	}
	stop()
	// Tighten: sshd removed from allowed_processes.
	writeAllowlistFile(t, cfg.AllowlistPath, terminateAllowlist(`"other"`, false))
	srv2, stop2 := startTwoPhaseServer(t, cfg, dispatcher.Backend)
	defer stop2()
	resp = roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationTerminateProcess, "process.terminate", opID, testJobID, params, env, executeAt, nil, 6404))
	// Terminate refresh tightening stays inside the pinned
	// 8-detail enumeration: refused_critical/helper_rejected,
	// never the service-only os_authorisation_denied detail.
	if resp.Status != helperipc.StatusFailed || resp.ReasonCode != rejection.CodeHelperRejected ||
		resp.Detail == nil || *resp.Detail != "refused_critical" {
		t.Fatalf("refresh resp = %+v, want failed/helper_rejected/refused_critical", resp)
	}
	if g, f := driver.counts(); g != 1 || f != 0 {
		t.Fatalf("signals g=%d f=%d, want the registration graceful only (no re-signal)", g, f)
	}
	rec, found := srv2.opsStore.lookup(opID)
	if !found || rec.State != "failed" {
		t.Fatalf("record = %+v found=%v, want failed terminal", rec, found)
	}
}

func TestHelperTerminateSchemaGate(t *testing.T) {
	_, cfg, clock := startTerminateServer(t, &fakeTerminateDriver{parents: map[int64]int64{}}, terminateAllowlist(`"sshd"`, true))
	// pid 1 fails the strict schema at step 3: helper_rejected
	// with no record.
	params := fmt.Sprintf(`{"pid":1,"process_name":"sshd","started_at":%q,"force":false}`,
		clock.At().Add(-time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339))
	env := opAuthEnvelope(t, clock, "process.terminate", params, opUUID(6501), testJobID, "term-schema")
	resp := roundTripOperation(t, cfg, opRequest(clock, helperipc.OperationTerminateProcess, "process.terminate", opUUID(6502), testJobID, params, env, clock.At(), nil, 6503))
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("resp = %+v, want rejected/helper_rejected at schema", resp)
	}
}
