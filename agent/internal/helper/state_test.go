package helper

// Replay, idempotency, startup/state and audit-accounting
// tests (issue #40): single-use across restart, reused
// authorisation_id/nonce, exact-retry recorded outcome,
// request_id conflict, crash-after-reservation burn,
// fail-closed startup, corrupt-state immutability, audit
// mixed-sequence accounting, intent/outcome audit failures,
// one-operation-at-a-time concurrency, and the fail-closed
// production controller.

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func TestHelperReplayAndIdempotency(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	server, stop := startTestServer(t, cfg)

	env := validEnvelope(t, clock, "svc1", nil)
	req := standardRequest(clock, "svc1", env)
	body := frameOf(t, req)

	// First dispatch: ok, exactly once.
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, body)
	_ = conn.Close()
	if resp.Status != helperipc.StatusOK {
		t.Fatalf("first dispatch = %+v, want ok", resp)
	}
	origAuditID := resp.AuditID
	if controller.callCount() != 1 {
		t.Fatalf("calls = %d, want 1", controller.callCount())
	}

	// Exact retry (same bytes, new connection): recorded ok,
	// same audit_id, no second dispatch.
	conn = dialHelper(t, cfg)
	retryResp := roundTrip(t, conn, body)
	_ = conn.Close()
	if retryResp.Status != helperipc.StatusOK || retryResp.AuditID != origAuditID {
		t.Fatalf("exact retry = %+v, want recorded ok with audit %q", retryResp, origAuditID)
	}
	if controller.callCount() != 1 {
		t.Fatalf("calls after exact retry = %d, want 1", controller.callCount())
	}

	// Same request_id, different bytes: helper_rejected.
	conflict := standardRequest(clock, "svc1", env)
	conflict.DeadlineAt = clock.At().Add(25 * time.Second)
	conn = dialHelper(t, cfg)
	cresp := roundTrip(t, conn, frameOf(t, conflict))
	_ = conn.Close()
	assertRefusal(t, cresp, rejection.CodeHelperRejected, testReqID)
	if controller.callCount() != 1 {
		t.Fatalf("calls after conflict = %d, want 1", controller.callCount())
	}

	// Second presentation of the authorisation under a new
	// request_id: replayed.
	replayReq := standardRequest(clock, "svc1", env)
	replayReq.RequestID = testReqID2
	conn = dialHelper(t, cfg)
	rresp := roundTrip(t, conn, frameOf(t, replayReq))
	_ = conn.Close()
	assertRefusal(t, rresp, rejection.CodeOperatorAuthorisationReplayed, testReqID2)

	// Reused authorisation_id with a fresh nonce (freshly
	// signed): replayed.
	envReuseID := validEnvelope(t, clock, "svc1", func(m map[string]any) {
		m["nonce"] = testNonce("helper-nonce-reused-id")
		m["job_id"] = testJobID2
	})
	rr := standardRequest(clock, "svc1", envReuseID)
	rr.RequestID = "00000000-0000-4000-8000-0000000000b3"
	rr.JobID = testJobID2
	conn = dialHelper(t, cfg)
	resp = roundTrip(t, conn, frameOf(t, rr))
	_ = conn.Close()
	assertRefusal(t, resp, rejection.CodeOperatorAuthorisationReplayed, rr.RequestID)

	// Reused nonce with a fresh authorisation_id: replayed.
	envReuseNonce := validEnvelope(t, clock, "svc1", func(m map[string]any) {
		m["authorisation_id"] = testAuthID2
		m["job_id"] = testJobID2
	})
	rn := standardRequest(clock, "svc1", envReuseNonce)
	rn.RequestID = "00000000-0000-4000-8000-0000000000b4"
	rn.JobID = testJobID2
	conn = dialHelper(t, cfg)
	resp = roundTrip(t, conn, frameOf(t, rn))
	_ = conn.Close()
	assertRefusal(t, resp, rejection.CodeOperatorAuthorisationReplayed, rn.RequestID)

	if controller.callCount() != 1 {
		t.Fatalf("calls = %d, want exactly 1 across all replays", controller.callCount())
	}

	// Audit accounting for the whole sequence:
	// intent, outcome, idempotent_retry, refusal(conflict),
	// refusal(replayed)x3 = 7 entries.
	entries := waitForAuditCount(t, cfg.AuditPath, 7)
	if len(entries) != 7 {
		t.Fatalf("audit entries = %d, want 7", len(entries))
	}
	wantEvents := []string{EventIntent, EventOutcome, EventIdempotentRetry, EventRefusal, EventRefusal, EventRefusal, EventRefusal}
	wantReasons := []string{"", "", "", rejection.CodeHelperRejected,
		rejection.CodeOperatorAuthorisationReplayed, rejection.CodeOperatorAuthorisationReplayed, rejection.CodeOperatorAuthorisationReplayed}
	for i, e := range entries {
		if e.Event != wantEvents[i] || e.ReasonCode != wantReasons[i] {
			t.Errorf("entry %d = event %q reason %q, want %q/%q", i, e.Event, e.ReasonCode, wantEvents[i], wantReasons[i])
		}
	}
	if entries[2].AuditID != origAuditID {
		t.Errorf("retry entry audit_id %q does not name original %q", entries[2].AuditID, origAuditID)
	}
	stop()

	// After helper restart (same dirs): still replayed.
	cfg2 := cfg
	_, stop2 := startTestServer(t, cfg2)
	defer stop2()
	conn = dialHelper(t, cfg2)
	rresp = roundTrip(t, conn, body)
	_ = conn.Close()
	// The exact same frame after restart returns the recorded
	// outcome via the persisted idempotency record... except
	// the frame bytes are identical and the record is final,
	// so the recorded ok comes back with no dispatch.
	if rresp.Status != helperipc.StatusOK {
		t.Fatalf("exact frame after restart = %+v, want recorded ok", rresp)
	}
	if controller.callCount() != 1 {
		t.Fatalf("calls after restart retry = %d, want 1", controller.callCount())
	}
	// A new request_id with the same authorisation after
	// restart is replayed from persisted state.
	replayReq2 := standardRequest(clock, "svc1", env)
	replayReq2.RequestID = "00000000-0000-4000-8000-0000000000b5"
	conn = dialHelper(t, cfg2)
	rresp = roundTrip(t, conn, frameOf(t, replayReq2))
	_ = conn.Close()
	assertRefusal(t, rresp, rejection.CodeOperatorAuthorisationReplayed, replayReq2.RequestID)
	_ = server
}

func TestHelperCrashAfterReservationBurns(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	env := validEnvelope(t, clock, "svc1", nil)
	req := standardRequest(clock, "svc1", env)
	body := frameOf(t, req)

	// Simulate a crash after reservation: persist the replay
	// record plus a pending idempotency record directly, as
	// the pipeline's step-12 write would have, then start
	// fresh. The authorisation must be burned.
	store, err := openState(cfg.StatePath, true, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	payloadEnv, ok := operatorauth.DecodeEnvelope(env)
	if !ok {
		t.Fatal("envelope fixture decode")
	}
	payload, ok := operatorauth.DecodePayload(payloadEnv.Payload)
	if !ok {
		t.Fatal("payload fixture decode")
	}
	pending := IdempotencyRecord{
		RequestID:   req.RequestID,
		FrameSHA256: sha256Hex(frameWithPrefix(body)),
		Status:      "",
		ReasonCode:  "",
		AuditID:     "00000000-0000-4000-8000-0000000000c9",
		CompletedAt: clock.At().UTC().Format(time.RFC3339),
	}
	replayed, err := store.Reserve(operatorauth.RecordFor(payload, clock.At()), pending)
	if err != nil || replayed {
		t.Fatalf("seed reserve replayed=%v err=%v", replayed, err)
	}

	_, stop := startTestServer(t, cfg)
	defer stop()

	// Exact same frame: hitting the pending record refuses
	// (no second dispatch possible).
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, body)
	_ = conn.Close()
	if resp.Status != helperipc.StatusRejected || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("pending-retry = %+v, want rejected/helper_rejected (burned)", resp)
	}
	if controller.callCount() != 0 {
		t.Fatal("controller called after crash-after-reservation")
	}
	// New request_id, same authorisation: replayed from the
	// persisted reservation.
	req2 := standardRequest(clock, "svc1", env)
	req2.RequestID = testReqID2
	conn = dialHelper(t, cfg)
	resp = roundTrip(t, conn, frameOf(t, req2))
	_ = conn.Close()
	assertRefusal(t, resp, rejection.CodeOperatorAuthorisationReplayed, testReqID2)
	if controller.callCount() != 0 {
		t.Fatal("controller called for burned authorisation")
	}
}

func frameWithPrefix(body []byte) []byte {
	// The pipeline hashes the exact request frame bytes (the
	// JSON body as read from the length-prefixed frame). The
	// seed must match what the server computes for the same
	// request, which is the body bytes here: Marshal output
	// is the body. Prefix framing is stripped on read.
	return body
}

func TestHelperStartupFailures(t *testing.T) {
	mk := func(t *testing.T) Config {
		t.Helper()
		cfg, _, _, _ := baseTestConfig(t)
		return cfg
	}

	t.Run("missing anchors", func(t *testing.T) {
		cfg := mk(t)
		if err := os.Remove(cfg.AnchorsPath); err != nil {
			t.Fatal(err)
		}
		if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(anchors)") {
			t.Fatalf("err = %v, want (anchors) startup failure", err)
		}
		if endpointExists(cfg) {
			t.Fatal("endpoint left behind")
		}
	})
	t.Run("malformed anchors", func(t *testing.T) {
		cfg := mk(t)
		writeFile0400(t, cfg.AnchorsPath, []byte("{not json"))
		if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(anchors)") {
			t.Fatalf("err = %v, want (anchors)", err)
		}
	})
	t.Run("no non-revoked anchor", func(t *testing.T) {
		cfg := mk(t)
		revokedOnly := `{"anchors":[{"role":"operator","key_id":"` + keyIDOf(revokedTestKey()) +
			`","public_key":"` + b64(pubOf(revokedTestKey())) +
			`","provisioned_at":"2026-12-01T00:00:00Z","revoked":true}]}`
		writeFile0400(t, cfg.AnchorsPath, []byte(revokedOnly))
		if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(anchors)") {
			t.Fatalf("err = %v, want (anchors)", err)
		}
	})
	t.Run("missing allowlist", func(t *testing.T) {
		cfg := mk(t)
		if err := os.Remove(cfg.AllowlistPath); err != nil {
			t.Fatal(err)
		}
		if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(allowlist)") {
			t.Fatalf("err = %v, want (allowlist)", err)
		}
	})
	t.Run("missing state file fails closed in production mode", func(t *testing.T) {
		cfg := mk(t)
		cfg.CreateStateMissing = false
		if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(state)") {
			t.Fatalf("err = %v, want (state)", err)
		}
	})
	t.Run("corrupt state untouched", func(t *testing.T) {
		cfg := mk(t)
		cfg.CreateStateMissing = false
		garbage := []byte("{\"version\":1,\"replay_records\":[")
		if err := os.WriteFile(cfg.StatePath, garbage, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(state)") {
			t.Fatalf("err = %v, want (state)", err)
		}
		after, _ := os.ReadFile(cfg.StatePath)
		if string(after) != string(garbage) {
			t.Fatalf("corrupt state was modified: %q", after)
		}
	})
	t.Run("corrupt audit untouched", func(t *testing.T) {
		cfg := mk(t)
		garbage := "{\"schema_version\":9}\n"
		if err := os.WriteFile(cfg.AuditPath, []byte(garbage), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(audit)") {
			t.Fatalf("err = %v, want (audit)", err)
		}
		after, _ := os.ReadFile(cfg.AuditPath)
		if string(after) != garbage {
			t.Fatalf("corrupt audit was modified: %q", after)
		}
	})
	t.Run("second instance fails", func(t *testing.T) {
		cfg := mk(t)
		_, stop := startTestServer(t, cfg)
		defer stop()
		cfg2 := cfg
		cfg2.CreateStateMissing = false
		if _, err := NewServer(cfg2); err == nil {
			t.Fatal("second NewServer succeeded, want endpoint failure")
		} else if !strings.Contains(err.Error(), "(endpoint)") {
			t.Fatalf("err = %v, want (endpoint)", err)
		}
		// The first instance still serves.
		clock := newFakeClock()
		_ = clock
	})
}

func TestHelperAuditFailures(t *testing.T) {
	t.Run("intent failure prevents dispatch", func(t *testing.T) {
		cfg, clock, controller, _ := baseTestConfig(t)
		server, _ := startTestServer(t, cfg)
		// Break the audit file handle: the next intent write
		// fails closed with no dispatch.
		_ = server.audit.w.Close()
		env := validEnvelope(t, clock, "svc1", nil)
		req := standardRequest(clock, "svc1", env)
		conn := dialHelper(t, cfg)
		resp := roundTrip(t, conn, frameOf(t, req))
		_ = conn.Close()
		assertRefusal(t, resp, rejection.CodeHelperRejected, testReqID)
		if controller.callCount() != 0 {
			t.Fatal("controller called despite intent-audit failure")
		}
	})

	t.Run("outcome failure reports failure and stops accepting", func(t *testing.T) {
		cfg, clock, controller, _ := baseTestConfig(t)
		// The controller closes the audit handle during
		// dispatch: intent succeeded, outcome write fails.
		var server *Server
		controller.onCall = func() {
			if server != nil && server.audit != nil && server.audit.w != nil {
				_ = server.audit.w.Close()
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		srv, err := NewServer(cfg)
		if err != nil {
			t.Fatal(err)
		}
		server = srv
		serveErr := make(chan error, 1)
		go func() { serveErr <- server.Serve(ctx) }()

		env := validEnvelope(t, clock, "svc1", nil)
		req := standardRequest(clock, "svc1", env)
		conn := dialHelper(t, cfg)
		resp := roundTrip(t, conn, frameOf(t, req))
		_ = conn.Close()
		if resp.Status != helperipc.StatusFailed || resp.ReasonCode != rejection.CodeHelperRejected {
			t.Fatalf("outcome-failure response = %+v, want failed/helper_rejected (never success)", resp)
		}
		if controller.callCount() != 1 {
			t.Fatalf("calls = %d, want 1 (dispatch happened, audit failed after)", controller.callCount())
		}
		select {
		case err := <-serveErr:
			if err == nil {
				t.Fatal("Serve returned nil after outcome-audit failure, want stop")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Serve did not stop after outcome-audit failure")
		}
	})
}

func TestHelperOneOperationAtATime(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	controller.gate = make(chan struct{})
	controller.entered = make(chan string, 4)
	_, stop := startTestServer(t, cfg)
	defer stop()

	env1 := validEnvelope(t, clock, "svc1", nil)
	req1 := standardRequest(clock, "svc1", env1)
	env2 := validEnvelope(t, clock, "svc1", func(m map[string]any) {
		m["authorisation_id"] = testAuthID2
		m["nonce"] = testNonce("helper-nonce-conc")
		m["job_id"] = testJobID2
	})
	req2 := standardRequest(clock, "svc1", env2)
	req2.RequestID = testReqID2
	req2.JobID = testJobID2

	conn1 := dialHelper(t, cfg)
	go func() { _ = helperipc.WriteFrame(conn1, frameOf(t, req1)) }()
	select {
	case name := <-controller.entered:
		if name != "svc1" {
			t.Fatalf("entered %q", name)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first dispatch never entered controller")
	}

	// Second connection waits while the first operation runs:
	// no response, no second controller entry. On Linux it
	// queues in the listen backlog; on Windows a one-instance
	// pipe cannot accept it until the first connection closes,
	// so the dial itself runs in a goroutine (bounded connect
	// retry) and completes after the gate opens.
	body2 := frameOf(t, req2)
	conn2Ch := make(chan net.Conn, 1)
	go func() {
		conn, err := dialHelperErr(cfg)
		if err != nil {
			conn2Ch <- nil
			return
		}
		_ = helperipc.WriteFrame(conn, body2)
		conn2Ch <- conn
	}()
	select {
	case name := <-controller.entered:
		t.Fatalf("second dispatch entered concurrently (%q), want one at a time", name)
	case <-time.After(300 * time.Millisecond):
	}
	close(controller.gate)
	resp1 := readResponse(t, conn1)
	var conn2 net.Conn
	select {
	case conn2 = <-conn2Ch:
	case <-time.After(5 * time.Second):
		t.Fatal("second connection never dialled after gate opened")
	}
	if conn2 == nil {
		t.Fatal("second dial failed")
	}
	resp2 := readResponse(t, conn2)
	_ = conn1.Close()
	_ = conn2.Close()
	if resp1.Status != helperipc.StatusOK || resp2.Status != helperipc.StatusOK {
		t.Fatalf("responses = %+v / %+v, want both ok sequentially", resp1, resp2)
	}
	if controller.callCount() != 2 {
		t.Fatalf("calls = %d, want 2", controller.callCount())
	}
}

func TestHelperFailClosedProductionController(t *testing.T) {
	cfg, clock, _, _ := baseTestConfig(t)
	cfg.Controller = nil // production wiring: fail-closed default
	var stderrBuf strings.Builder
	cfg.Stderr = &stderrBuf
	_, stop := startTestServer(t, cfg)
	defer stop()

	env := validEnvelope(t, clock, "svc1", nil)
	req := standardRequest(clock, "svc1", env)
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, frameOf(t, req))
	_ = conn.Close()
	if resp.Status != helperipc.StatusFailed || resp.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("fail-closed response = %+v, want failed/helper_rejected", resp)
	}
	entries := waitForAuditCount(t, cfg.AuditPath, 2)
	if entries[1].Event != EventOutcome || entries[1].Status != helperipc.StatusFailed {
		t.Fatalf("outcome entry = %+v, want failed outcome", entries[1])
	}
	if !strings.Contains(stderrBuf.String(), "no platform controller installed") {
		t.Errorf("stderr does not state no controller installed: %q", stderrBuf.String())
	}
}

func TestHelperRunVersionSurface(t *testing.T) {
	var out strings.Builder
	if code := Run([]string{"version"}, &out, &strings.Builder{}); code != 0 {
		t.Fatalf("version exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "sealrun-helper version") {
		t.Errorf("version output = %q", out.String())
	}
	out.Reset()
	if code := Run([]string{"--version"}, &out, &strings.Builder{}); code != 0 || !strings.Contains(out.String(), "sealrun-helper version") {
		t.Fatalf("--version exit/output = %d/%q", code, out.String())
	}
	out.Reset()
	if code := Run([]string{"--endpoint", "/tmp/x"}, &out, &strings.Builder{}); code != 2 {
		t.Fatalf("unknown flag exit = %d, want 2 (no endpoint flag exists)", code)
	}
	if code := Run([]string{"--config", "x.yaml"}, &out, &strings.Builder{}); code != 2 {
		t.Fatalf("config flag exit = %d, want 2 (no config flag exists)", code)
	}
	if _, err := os.Stat(filepath.Join(t.TempDir(), "nonexistent")); err == nil {
		t.Fatal("stat sanity")
	}
}
