package helper

// Issue #41: typed backend outcomes map through the helper
// pipeline to the closed IPC reason codes, and the response
// frame remains exactly the #40 six fields (no detail field
// ever crosses the wire). roundTrip decodes with the strict
// DecodeResponse, so a non-emittable code would fail here.

import (
	"fmt"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

func TestHelperBackendOutcomeMapping(t *testing.T) {
	cases := []struct {
		name    string
		outcome RestartOutcome
		status  string
		reason  string
	}{
		{"not found is execution_failed", OutcomeNotFound, "failed", "execution_failed"},
		{"masked is execution_failed", RestartOutcome{Kind: KindMasked, Detail: DetailServiceMasked, PriorState: "inactive"}, "failed", "execution_failed"},
		{"start failed is execution_failed", RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: "inactive"}, "failed", "execution_failed"},
		{"stop failed is execution_failed", RestartOutcome{Kind: KindStopFailed, Detail: DetailServiceStopFailed, PriorState: "running"}, "failed", "execution_failed"},
		{"state timeout is execution_timeout", RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout, PriorState: "running"}, "failed", "execution_timeout"},
		{"os denial is helper_rejected", OutcomeDenied, "failed", "helper_rejected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, clock, controller, _ := baseTestConfig(t)
			controller.outcome = tc.outcome
			_, stop := startTestServer(t, cfg)
			defer stop()
			env := validEnvelope(t, clock, "svc1", nil)
			req := standardRequest(clock, "svc1", env)
			conn := dialHelper(t, cfg)
			resp := roundTrip(t, conn, frameOf(t, req))
			_ = conn.Close()
			if resp.Status != tc.status || resp.ReasonCode != tc.reason {
				t.Fatalf("response = %+v, want %q/%q", resp, tc.status, tc.reason)
			}
			if calls := controller.callsSnapshot(); len(calls) != 1 {
				t.Fatalf("controller calls = %v, want exactly 1 dispatch", calls)
			}
			entries := waitForAuditCount(t, cfg.AuditPath, 2)
			outcomeEntry := entries[1]
			if outcomeEntry.Event != EventOutcome || outcomeEntry.ReasonCode != tc.reason {
				t.Errorf("outcome audit = %+v, want reason %q", outcomeEntry, tc.reason)
			}
		})
	}
}

// TestHelperAllowlistTightenedAfterVerification: a request
// that verified against the first helper instance (svc1
// allowlisted) is refused helper_rejected by a restarted
// helper whose allowlist file was tightened to remove svc1 —
// the helper never trusts the earlier verdict and loads its
// own allowlist at startup. The backend is never called for
// the tightened request.
func TestHelperAllowlistTightenedAfterVerification(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	_, stop := startTestServer(t, cfg)

	env1 := validEnvelope(t, clock, "svc1", nil)
	req1 := standardRequest(clock, "svc1", env1)
	conn := dialHelper(t, cfg)
	resp1 := roundTrip(t, conn, frameOf(t, req1))
	_ = conn.Close()
	if resp1.Status != helperipc.StatusOK {
		t.Fatalf("first dispatch = %+v, want ok", resp1)
	}
	if got := controller.callCount(); got != 1 {
		t.Fatalf("controller calls = %d, want 1", got)
	}
	stop()

	// Tighten the helper's own allowlist: svc1 removed.
	writeAllowlistFile(t, cfg.AllowlistPath, fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":["restart_service"],"allowed_services":["svc2"]}`,
		testMachineID))
	_, stop2 := startTestServer(t, cfg)
	defer stop2()

	env2 := validEnvelope(t, clock, "svc1", func(m map[string]any) {
		m["authorisation_id"] = testAuthID2
		m["job_id"] = testJobID2
		m["nonce"] = testNonce("helper-nonce-two")
	})
	req2 := standardRequest(clock, "svc1", env2)
	req2.RequestID = testReqID2
	req2.JobID = testJobID2
	conn = dialHelper(t, cfg)
	resp2 := roundTrip(t, conn, frameOf(t, req2))
	_ = conn.Close()
	if resp2.Status != helperipc.StatusRejected || resp2.ReasonCode != "helper_rejected" {
		t.Fatalf("tightened-allowlist response = %+v, want rejected/helper_rejected", resp2)
	}
	if got := controller.callCount(); got != 1 {
		t.Errorf("controller calls = %d, want still 1 (backend untouched)", got)
	}
}

func TestHelperResponseFrameHasNoDetailField(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	controller.outcome = RestartOutcome{Kind: KindNotFound, Detail: DetailServiceNotFound, PriorState: "active"}
	_, stop := startTestServer(t, cfg)
	defer stop()
	env := validEnvelope(t, clock, "svc1", nil)
	req := standardRequest(clock, "svc1", env)
	conn := dialHelper(t, cfg)
	defer func() { _ = conn.Close() }()
	if err := helperipc.WriteFrame(conn, frameOf(t, req)); err != nil {
		t.Fatal(err)
	}
	raw, err := helperipc.ReadFrame(conn)
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{`"detail"`, "service_not_found", "active"} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("response frame leaks backend detail %q: %s", banned, raw)
		}
	}
	resp, err := helperipc.DecodeResponse(raw)
	if err != nil {
		t.Fatalf("strict decode: %v", err)
	}
	if resp.ReasonCode != "execution_failed" {
		t.Errorf("reason = %q, want execution_failed", resp.ReasonCode)
	}
}
