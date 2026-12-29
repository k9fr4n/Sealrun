package helper

// Pipeline tests (issue #40 acceptance criteria): valid
// dispatch, peer refusal before parsing, framing table,
// schema/enum/grammar/deadline table, allowlist veto, and
// independent authorisation verification with pinned codes.
// Each negative asserts reason code, audit count/fields,
// response shape and zero controller calls.

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/helperipc"
	"github.com/k9fr4n/sealrun/agent/internal/operatorauth"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

func assertRefusal(t *testing.T, resp *helperipc.Response, wantCode, wantRequestID string) {
	t.Helper()
	if resp.Status != helperipc.StatusRejected {
		t.Fatalf("status = %q, want rejected (resp %+v)", resp.Status, resp)
	}
	if resp.ReasonCode != wantCode {
		t.Fatalf("reason_code = %q, want %q", resp.ReasonCode, wantCode)
	}
	if resp.RequestID != wantRequestID {
		t.Fatalf("request_id echo = %q, want %q", resp.RequestID, wantRequestID)
	}
	if !helperipc.IsUUIDv4(resp.AuditID) {
		t.Fatalf("audit_id %q is not UUIDv4", resp.AuditID)
	}
	if resp.Version != helperipc.Version {
		t.Fatalf("version = %d, want 1", resp.Version)
	}
}

func assertNoIDs(t *testing.T, e AuditEntry) {
	t.Helper()
	if e.JobID != "" || e.AuthorisationID != "" || e.OperatorKeyID != "" || e.ParametersSHA256 != "" {
		t.Errorf("unauthenticated identifiers recorded: %+v", e)
	}
}

func TestHelperValidDispatchExactlyOnceOK(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	_, stop := startTestServer(t, cfg)
	defer stop()

	env := validEnvelope(t, clock, "svc1", nil)
	req := standardRequest(clock, "svc1", env)
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, frameOf(t, req))
	_ = conn.Close()

	if resp.Status != helperipc.StatusOK || resp.ReasonCode != "" {
		t.Fatalf("response = %+v, want ok/empty reason", resp)
	}
	if resp.RequestID != testReqID {
		t.Errorf("request_id echo = %q", resp.RequestID)
	}
	if calls := controller.callsSnapshot(); len(calls) != 1 || calls[0] != "svc1" {
		t.Fatalf("controller calls = %v, want exactly [svc1]", calls)
	}
	entries := waitForAuditCount(t, cfg.AuditPath, 2)
	if len(entries) != 2 {
		t.Fatalf("audit entries = %d, want intent+outcome (2)", len(entries))
	}
	intent, outcome := entries[0], entries[1]
	if intent.Event != EventIntent || outcome.Event != EventOutcome {
		t.Fatalf("events = %q,%q want intent,outcome", intent.Event, outcome.Event)
	}
	if outcome.Status != helperipc.StatusOK || outcome.ReasonCode != "" {
		t.Errorf("outcome status/reason = %q/%q", outcome.Status, outcome.ReasonCode)
	}
	if resp.AuditID != outcome.AuditID {
		t.Errorf("response audit_id %q != outcome audit_id %q", resp.AuditID, outcome.AuditID)
	}
	digest, _ := helperipc.ParametersDigest("svc1")
	for i, e := range entries {
		if e.SchemaVersion != 1 || e.RequestID != testReqID || e.JobID != testJobID ||
			e.Operation != "restart_service" || e.CommandID != "service.restart" ||
			e.ServiceName != "svc1" || e.CatalogueVersion != testCatalogue ||
			e.OperatorKeyID != keyIDOf(operatorTestKey()) || e.AuthorisationID != testAuthID ||
			e.ParametersSHA256 != digest || e.Peer == "" || e.HelperVersion == "" {
			t.Errorf("entry %d fields wrong: %+v", i, e)
		}
	}
	if !strings.HasPrefix(outcome.Peer, "uid:") && !strings.HasPrefix(outcome.Peer, "sid:") {
		t.Errorf("peer = %q, want uid:/sid: identity", outcome.Peer)
	}
}

func TestHelperWrongPeerRefusedBeforeParsing(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	applyPlatformIdentities(t, &cfg, cfgDirOf(cfg), false)
	_, stop := startTestServer(t, cfg)
	defer stop()

	// Even a perfectly valid frame from the wrong peer is
	// refused unread: the connection closes with no response.
	env := validEnvelope(t, clock, "svc1", nil)
	req := standardRequest(clock, "svc1", env)
	conn := dialHelper(t, cfg)
	// The server may close before or during the write on
	// Windows (peer refusal races the client write); either
	// way the assertions below are: no response frame, one
	// refusal audit entry, no dispatch.
	_ = helperipc.WriteFrame(conn, frameOf(t, req))
	if _, err := helperipc.ReadFrame(conn); err == nil {
		t.Fatal("wrong peer received a response frame, want connection closed with no response")
	}
	_ = conn.Close()

	entries := waitForAuditCount(t, cfg.AuditPath, 1)
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want exactly 1 refusal", len(entries))
	}
	e := entries[0]
	if e.Event != EventRefusal || e.ReasonCode != rejection.CodeHelperRejected || e.Status != helperipc.StatusRejected {
		t.Errorf("refusal entry = %+v", e)
	}
	if e.Peer == "" {
		t.Error("refused peer identity not recorded")
	}
	assertNoIDs(t, e)
	if e.RequestID != "" {
		t.Errorf("request_id recorded for unparsed peer frame: %q", e.RequestID)
	}
	if controller.callCount() != 0 {
		t.Errorf("controller called %d times, want 0", controller.callCount())
	}
}

func cfgDirOf(cfg Config) string {
	// The fixture dir's parent relationships are encoded in
	// the config paths; the socket/pipe parent is derived by
	// applyPlatformIdentities from the second argument, which
	// only needs to be a writable temp root. Reuse the state
	// file's grandparent.
	return parentDir(parentDir(cfg.StatePath))
}

func parentDir(p string) string {
	i := strings.LastIndex(p, "/")
	if i < 0 {
		i = strings.LastIndex(p, "\\")
	}
	if i < 0 {
		return p
	}
	return p[:i]
}

func TestHelperFramingRefusals(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	cfg.ReadTimeout = 150 * time.Millisecond
	_, stop := startTestServer(t, cfg)
	defer stop()

	env := validEnvelope(t, clock, "svc1", nil)
	valid := standardRequest(clock, "svc1", env)
	validBody := frameOf(t, valid)

	dial := func(tt *testing.T) net.Conn { return dialHelper(tt, cfg) }
	expectRefusal := func(name string, send func(net.Conn), wantEcho string) {
		t.Run(name, func(t *testing.T) {
			before := len(readAuditEntries(t, cfg.AuditPath))
			conn := dial(t)
			send(conn)
			resp := readResponse(t, conn)
			_ = conn.Close()
			assertRefusal(t, resp, rejection.CodeHelperRejected, wantEcho)
			entries := waitForAuditCount(t, cfg.AuditPath, before+1)
			if len(entries) != before+1 {
				t.Fatalf("audit entries = %d, want exactly %d (one refusal)", len(entries), before+1)
			}
			assertNoIDs(t, entries[before])
			if controller.callCount() != 0 {
				t.Fatalf("controller called, want 0")
			}
		})
	}

	sendPrefix := func(n uint32, rest []byte) func(net.Conn) {
		return func(conn net.Conn) {
			var p [4]byte
			binary.BigEndian.PutUint32(p[:], n)
			_, _ = conn.Write(p[:])
			if len(rest) > 0 {
				_, _ = conn.Write(rest)
			}
		}
	}
	expectRefusal("zero length", sendPrefix(0, nil), helperipc.NilUUIDv4)
	expectRefusal("oversized from prefix", sendPrefix(helperipc.MaxFrame+1, nil), helperipc.NilUUIDv4)
	expectRefusal("trailing bytes in frame", func(conn net.Conn) {
		body := append(append([]byte(nil), validBody...), []byte(" {}")...)
		_ = helperipc.WriteFrame(conn, body)
	}, helperipc.NilUUIDv4)
	expectRefusal("duplicate key", func(conn net.Conn) {
		body := []byte(`{"version":1,"version":1}`)
		_ = helperipc.WriteFrame(conn, body)
	}, helperipc.NilUUIDv4)
	expectRefusal("unknown field", func(conn net.Conn) {
		m := validRequestMapForTest(valid)
		m["extra"] = 1
		body, _ := json.Marshal(m)
		_ = helperipc.WriteFrame(conn, body)
	}, helperipc.NilUUIDv4)
	expectRefusal("null required field", func(conn net.Conn) {
		m := validRequestMapForTest(valid)
		m["job_id"] = nil
		body, _ := json.Marshal(m)
		_ = helperipc.WriteFrame(conn, body)
	}, helperipc.NilUUIDv4)
	expectRefusal("non-integer version", func(conn net.Conn) {
		body := bytes.Replace(validBody, []byte(`"version":1`), []byte(`"version":1.5`), 1)
		_ = helperipc.WriteFrame(conn, body)
	}, helperipc.NilUUIDv4)
	expectRefusal("slow frame past read deadline", func(conn net.Conn) {
		var p [4]byte
		binary.BigEndian.PutUint32(p[:], uint32(len(validBody)))
		_, _ = conn.Write(p[:1]) // dribble one byte, then hold
		time.Sleep(400 * time.Millisecond)
	}, helperipc.NilUUIDv4)

	// Truncated frame: prefix promises more than arrives and
	// the peer vanishes. No response can be delivered; the
	// refusal is audited exactly once.
	t.Run("truncated frame", func(t *testing.T) {
		before := len(readAuditEntries(t, cfg.AuditPath))
		conn := dial(t)
		var p [4]byte
		binary.BigEndian.PutUint32(p[:], 100)
		_, _ = conn.Write(p[:])
		_, _ = conn.Write(validBody[:10])
		_ = conn.Close()
		entries := waitForAuditCount(t, cfg.AuditPath, before+1)
		if len(entries) != before+1 {
			t.Fatalf("audit entries = %d, want %d", len(entries), before+1)
		}
		if controller.callCount() != 0 {
			t.Fatal("controller called on truncated frame")
		}
	})

	// Second request on one connection: the first response
	// closes the connection; no second dispatch happens.
	t.Run("second request on one connection", func(t *testing.T) {
		env2 := validEnvelope(t, clock, "svc1", func(m map[string]any) {
			m["authorisation_id"] = testAuthID2
			m["nonce"] = testNonce("helper-nonce-two")
			m["job_id"] = testJobID2
		})
		req2 := standardRequest(clock, "svc1", env2)
		req2.RequestID = testReqID2
		req2.JobID = testJobID2
		conn := dial(t)
		resp := roundTrip(t, conn, validBody)
		if resp.Status != helperipc.StatusOK {
			t.Fatalf("first response = %+v, want ok", resp)
		}
		_ = helperipc.WriteFrame(conn, frameOf(t, req2)) // may fail: conn closed
		if _, err := helperipc.ReadFrame(conn); err == nil {
			t.Fatal("second response on same connection, want EOF/closed")
		}
		_ = conn.Close()
		if controller.callCount() != 1 {
			t.Fatalf("controller calls = %d, want exactly 1 (no second dispatch)", controller.callCount())
		}
	})
}

func validRequestMapForTest(req helperipc.Request) map[string]any {
	body, err := req.Marshal()
	if err != nil {
		panic(err)
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		panic(err)
	}
	return m
}

func TestHelperSchemaRefusals(t *testing.T) {
	cfg, clock, controller, _ := baseTestConfig(t)
	_, stop := startTestServer(t, cfg)
	defer stop()
	env := validEnvelope(t, clock, "svc1", nil)

	cases := []struct {
		name   string
		mutate func(*helperipc.Request)
	}{
		{"version 2", func(r *helperipc.Request) { r.Version = 2 }},
		{"malformed request_id", func(r *helperipc.Request) { r.RequestID = "nope" }},
		{"non-v4 job_id", func(r *helperipc.Request) { r.JobID = "00000000-0000-1000-8000-000000000001" }},
		{"uppercase machine_id", func(r *helperipc.Request) { r.MachineID = strings.ToUpper(testMachineID) }},
		{"operation apply_update", func(r *helperipc.Request) { r.Operation = "apply_update" }},
		{"operation run_command", func(r *helperipc.Request) { r.Operation = "run_command" }},
		{"command mismatch", func(r *helperipc.Request) { r.CommandID = "service.stop" }},
		{"catalogue zero", func(r *helperipc.Request) { r.CatalogueVersion = 0 }},
		{"digest uppercase", func(r *helperipc.Request) { r.ParametersSHA256 = strings.Repeat("AB", 32) }},
		{"grammar slash", func(r *helperipc.Request) { r.Parameters.ServiceName = "svc/x" }},
		{"grammar backslash", func(r *helperipc.Request) { r.Parameters.ServiceName = `svc\x` }},
		{"grammar colon", func(r *helperipc.Request) { r.Parameters.ServiceName = "svc:x" }},
		{"grammar space", func(r *helperipc.Request) { r.Parameters.ServiceName = "svc x" }},
		{"grammar leading dash", func(r *helperipc.Request) { r.Parameters.ServiceName = "-svc" }},
		{"grammar leading dot", func(r *helperipc.Request) { r.Parameters.ServiceName = ".svc" }},
		{"grammar over-length", func(r *helperipc.Request) { r.Parameters.ServiceName = strings.Repeat("x", 129) }},
		{"grammar empty", func(r *helperipc.Request) { r.Parameters.ServiceName = "" }},
		{"past deadline", func(r *helperipc.Request) { r.DeadlineAt = clock.At().Add(-time.Second) }},
		{"deadline at acceptance", func(r *helperipc.Request) { r.DeadlineAt = clock.At() }},
		{"over-long deadline", func(r *helperipc.Request) { r.DeadlineAt = clock.At().Add(31 * time.Second) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			before := len(readAuditEntries(t, cfg.AuditPath))
			req := standardRequest(clock, "svc1", env)
			tc.mutate(&req)
			echo := req.RequestID
			if !helperipc.IsUUIDv4(echo) {
				echo = helperipc.NilUUIDv4
			}
			conn := dialHelper(t, cfg)
			resp := roundTrip(t, conn, frameOf(t, req))
			_ = conn.Close()
			assertRefusal(t, resp, rejection.CodeHelperRejected, echo)
			entries := waitForAuditCount(t, cfg.AuditPath, before+1)
			if len(entries) != before+1 {
				t.Fatalf("audit entries = %d, want %d", len(entries), before+1)
			}
			assertNoIDs(t, entries[before])
			if controller.callCount() != 0 {
				t.Fatal("controller called on schema refusal")
			}
		})
	}
	// Deadline exactly at acceptance+30s is in bounds (needs a
	// valid envelope; do it as its own positive control with a
	// fresh authorisation).
	t.Run("deadline exactly 30s accepted", func(t *testing.T) {
		env2 := validEnvelope(t, clock, "svc1", func(m map[string]any) {
			m["authorisation_id"] = testAuthID2
			m["nonce"] = testNonce("helper-nonce-boundary")
		})
		req := standardRequest(clock, "svc1", env2)
		req.RequestID = testReqID2
		req.DeadlineAt = clock.At().Add(30 * time.Second)
		conn := dialHelper(t, cfg)
		resp := roundTrip(t, conn, frameOf(t, req))
		_ = conn.Close()
		if resp.Status != helperipc.StatusOK {
			t.Fatalf("boundary deadline response = %+v, want ok", resp)
		}
		if controller.callCount() != 1 {
			t.Fatalf("controller calls = %d, want 1", controller.callCount())
		}
	})
}

func TestHelperAllowlistRefusals(t *testing.T) {
	run := func(t *testing.T, allowlistJSON string, mutate func(*helperipc.Request)) {
		t.Helper()
		cfg, clock, controller, _ := baseTestConfig(t)
		writeAllowlistFile(t, cfg.AllowlistPath, allowlistJSON)
		_, stop := startTestServer(t, cfg)
		defer stop()
		env := validEnvelope(t, clock, "svc1", nil)
		req := standardRequest(clock, "svc1", env)
		if mutate != nil {
			mutate(&req)
		}
		conn := dialHelper(t, cfg)
		resp := roundTrip(t, conn, frameOf(t, req))
		_ = conn.Close()
		assertRefusal(t, resp, rejection.CodeHelperRejected, req.RequestID)
		entries := waitForAuditCount(t, cfg.AuditPath, 1)
		if len(entries) != 1 {
			t.Fatalf("audit entries = %d, want 1 refusal", len(entries))
		}
		if controller.callCount() != 0 {
			t.Fatal("controller called despite allowlist veto (valid authorisation must not override)")
		}
	}

	t.Run("service not listed", func(t *testing.T) {
		run(t, `{"version":1,"machine_id":"`+testMachineID+`","allowed_operations":["restart_service"],"allowed_services":["other"]}`, nil)
	})
	t.Run("operation not listed", func(t *testing.T) {
		run(t, `{"version":1,"machine_id":"`+testMachineID+`","allowed_operations":[],"allowed_services":["svc1"]}`, nil)
	})
	t.Run("machine mismatch", func(t *testing.T) {
		run(t, `{"version":1,"machine_id":"`+testJobID+`","allowed_operations":["restart_service"],"allowed_services":["svc1"]}`, nil)
	})
	t.Run("pinned catalogue mismatch", func(t *testing.T) {
		run(t, `{"version":1,"machine_id":"`+testMachineID+`","allowed_operations":["restart_service"],"allowed_services":["svc1"],"catalogue_version":9}`, nil)
	})
	t.Run("empty allowlist refuses all", func(t *testing.T) {
		run(t, `{"version":1,"machine_id":"`+testMachineID+`","allowed_operations":["restart_service"],"allowed_services":[]}`, nil)
	})
}

func TestHelperAllowlistStartupValidation(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{"wildcard service", `{"version":1,"machine_id":"` + testMachineID + `","allowed_operations":["restart_service"],"allowed_services":["*"]}`},
		{"regex service", `{"version":1,"machine_id":"` + testMachineID + `","allowed_operations":["restart_service"],"allowed_services":["svc.*"]}`},
		{"prefix service", `{"version":1,"machine_id":"` + testMachineID + `","allowed_operations":["restart_service"],"allowed_services":["svc*"]}`},
		{"duplicate service", `{"version":1,"machine_id":"` + testMachineID + `","allowed_operations":["restart_service"],"allowed_services":["svc1","svc1"]}`},
		{"duplicate operation", `{"version":1,"machine_id":"` + testMachineID + `","allowed_operations":["restart_service","restart_service"],"allowed_services":["svc1"]}`},
		{"non-enum operation", `{"version":1,"machine_id":"` + testMachineID + `","allowed_operations":["apply_update"],"allowed_services":["svc1"]}`},
		{"catalogue zero", `{"version":1,"machine_id":"` + testMachineID + `","allowed_operations":["restart_service"],"allowed_services":["svc1"],"catalogue_version":0}`},
		{"version 2", `{"version":2,"machine_id":"` + testMachineID + `","allowed_operations":["restart_service"],"allowed_services":["svc1"]}`},
		{"unknown field", `{"version":1,"machine_id":"` + testMachineID + `","allowed_operations":["restart_service"],"allowed_services":["svc1"],"extra":1}`},
		{"missing machine", `{"version":1,"allowed_operations":["restart_service"],"allowed_services":["svc1"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _, _, _ := baseTestConfig(t)
			writeAllowlistFile(t, cfg.AllowlistPath, tc.content)
			if _, err := NewServer(cfg); err == nil {
				t.Fatal("NewServer accepted invalid allowlist, want startup failure")
			} else if !strings.Contains(err.Error(), "(allowlist)") {
				t.Fatalf("error %q does not name the allowlist check", err)
			}
			if endpointExists(cfg) {
				t.Fatal("endpoint left behind after allowlist startup failure")
			}
		})
	}
}

func TestHelperVerificationRefusals(t *testing.T) {
	cases := []struct {
		name             string
		env              func(t *testing.T, clock *fakeClock) []byte
		mutate           func(r *helperipc.Request)
		allowlistMachine string
		want             string
	}{
		{
			name: "tampered signature",
			env: func(t *testing.T, clock *fakeClock) []byte {
				// Sign with the operator key over a different
				// payload, then attach the real payload:
				// signature no longer matches the PAE.
				realPayload, _ := json.Marshal(authPayloadMap(clock, "svc1"))
				other := authPayloadMap(clock, "svc1")
				other["job_id"] = testJobID2
				otherPayload, _ := json.Marshal(other)
				sig := signEnvelope(t, operatorTestKey(), operatorauth.PayloadType, otherPayload)
				var env map[string]any
				_ = json.Unmarshal(sig, &env)
				env["payload"] = b64(realPayload)
				raw, _ := json.Marshal(env)
				return raw
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "wrong payloadType",
			env: func(t *testing.T, clock *fakeClock) []byte {
				raw, _ := json.Marshal(authPayloadMap(clock, "svc1"))
				return signEnvelope(t, operatorTestKey(), "application/vnd.sealrun.catalogue.v1+json", raw)
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "unknown key",
			env: func(t *testing.T, clock *fakeClock) []byte {
				m := authPayloadMap(clock, "svc1")
				m["operator_key_id"] = keyIDOf(unknownTestKey())
				raw, _ := json.Marshal(m)
				return signEnvelope(t, unknownTestKey(), operatorauth.PayloadType, raw)
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "wrong-role catalogue key",
			env: func(t *testing.T, clock *fakeClock) []byte {
				m := authPayloadMap(clock, "svc1")
				m["operator_key_id"] = keyIDOf(catalogueTestKey())
				raw, _ := json.Marshal(m)
				return signEnvelope(t, catalogueTestKey(), operatorauth.PayloadType, raw)
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "revoked anchor",
			env: func(t *testing.T, clock *fakeClock) []byte {
				m := authPayloadMap(clock, "svc1")
				m["operator_key_id"] = keyIDOf(revokedTestKey())
				raw, _ := json.Marshal(m)
				return signEnvelope(t, revokedTestKey(), operatorauth.PayloadType, raw)
			},
			want: rejection.CodeTrustAnchorRevoked,
		},
		{
			name: "key id inconsistency",
			env: func(t *testing.T, clock *fakeClock) []byte {
				return validEnvelope(t, clock, "svc1", func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(unknownTestKey())
				})
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "binding machine",
			env:  func(t *testing.T, clock *fakeClock) []byte { return validEnvelope(t, clock, "svc1", nil) },
			mutate: func(r *helperipc.Request) {
				r.MachineID = "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6c"
			},
			// The allowlist pins this request machine so the
			// veto passes and the binding check is what fires.
			allowlistMachine: "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6c",
			want:             rejection.CodeOperatorAuthorisationMismatch,
		},
		{
			name: "binding job",
			env:  func(t *testing.T, clock *fakeClock) []byte { return validEnvelope(t, clock, "svc1", nil) },
			mutate: func(r *helperipc.Request) {
				r.JobID = testJobID2
			},
			want: rejection.CodeOperatorAuthorisationMismatch,
		},
		{
			name: "binding command in payload",
			env: func(t *testing.T, clock *fakeClock) []byte {
				return validEnvelope(t, clock, "svc1", func(m map[string]any) {
					m["command_id"] = "service.stop"
				})
			},
			want: rejection.CodeOperatorAuthorisationMismatch,
		},
		{
			name: "binding digest payload of other service",
			env: func(t *testing.T, clock *fakeClock) []byte {
				digest, _ := helperipc.ParametersDigest("svc2")
				return validEnvelope(t, clock, "svc1", func(m map[string]any) {
					m["parameters_sha256"] = digest
				})
			},
			want: rejection.CodeOperatorAuthorisationMismatch,
		},
		{
			name: "binding digest request wrong payload right",
			env:  func(t *testing.T, clock *fakeClock) []byte { return validEnvelope(t, clock, "svc1", nil) },
			mutate: func(r *helperipc.Request) {
				digest, _ := helperipc.ParametersDigest("svc2")
				r.ParametersSHA256 = digest
			},
			want: rejection.CodeOperatorAuthorisationMismatch,
		},
		{
			name: "binding catalogue",
			env:  func(t *testing.T, clock *fakeClock) []byte { return validEnvelope(t, clock, "svc1", nil) },
			mutate: func(r *helperipc.Request) {
				r.CatalogueVersion = 9
			},
			want: rejection.CodeOperatorAuthorisationMismatch,
		},
		{
			name: "expired beyond skew",
			env: func(t *testing.T, clock *fakeClock) []byte {
				return validEnvelope(t, clock, "svc1", func(m map[string]any) {
					now := clock.At()
					// Lifetime 300s, expired 180s ago:
					// past expires_at + 120s skew.
					m["issued_at"] = now.Add(-480 * time.Second).UTC().Format(time.RFC3339)
					m["expires_at"] = now.Add(-180 * time.Second).UTC().Format(time.RFC3339)
				})
			},
			want: rejection.CodeOperatorAuthorisationExpired,
		},
		{
			name: "not yet valid beyond skew",
			env: func(t *testing.T, clock *fakeClock) []byte {
				return validEnvelope(t, clock, "svc1", func(m map[string]any) {
					now := clock.At()
					m["issued_at"] = now.Add(300 * time.Second).UTC().Format(time.RFC3339)
					m["expires_at"] = now.Add(600 * time.Second).UTC().Format(time.RFC3339)
				})
			},
			want: rejection.CodeOperatorAuthorisationExpired,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, clock, controller, _ := baseTestConfig(t)
			if tc.allowlistMachine != "" {
				writeAllowlistFile(t, cfg.AllowlistPath,
					`{"version":1,"machine_id":"`+tc.allowlistMachine+`","allowed_operations":["restart_service"],"allowed_services":["svc1","svc2"]}`)
			}
			_, stop := startTestServer(t, cfg)
			defer stop()
			req := standardRequest(clock, "svc1", tc.env(t, clock))
			if tc.mutate != nil {
				tc.mutate(&req)
			}
			conn := dialHelper(t, cfg)
			resp := roundTrip(t, conn, frameOf(t, req))
			_ = conn.Close()
			assertRefusal(t, resp, tc.want, req.RequestID)
			entries := waitForAuditCount(t, cfg.AuditPath, 1)
			if len(entries) != 1 {
				t.Fatalf("audit entries = %d, want 1 refusal", len(entries))
			}
			assertNoIDs(t, entries[0])
			if controller.callCount() != 0 {
				t.Fatal("controller called on verification refusal")
			}
		})
	}

	// Temporal boundaries: exactly expires+120s and exactly
	// issued-120s are valid; one second beyond each refuses.
	t.Run("temporal boundaries exactly 120s valid", func(t *testing.T) {
		cfg, clock, controller, _ := baseTestConfig(t)
		_, stop := startTestServer(t, cfg)
		defer stop()
		env := validEnvelope(t, clock, "svc1", nil)
		payload := authPayloadMap(clock, "svc1")
		expires, _ := time.Parse(time.RFC3339, payload["expires_at"].(string))
		issued, _ := time.Parse(time.RFC3339, payload["issued_at"].(string))
		// At expires+120 exactly: still valid.
		clock.Advance(expires.Add(120 * time.Second).Sub(clock.At()))
		req := standardRequest(clock, "svc1", env)
		conn := dialHelper(t, cfg)
		resp := roundTrip(t, conn, frameOf(t, req))
		_ = conn.Close()
		if resp.Status != helperipc.StatusOK {
			t.Fatalf("at expires+120s boundary: %+v, want ok", resp)
		}
		// One second past: expired (fresh authorisation).
		clock.Advance(time.Second)
		env2 := validEnvelope(t, clock, "svc1", func(m map[string]any) {
			m["authorisation_id"] = testAuthID2
			m["nonce"] = testNonce("helper-nonce-exp")
			m["issued_at"] = issued.UTC().Format(time.RFC3339)
			m["expires_at"] = expires.UTC().Format(time.RFC3339)
		})
		req2 := standardRequest(clock, "svc1", env2)
		req2.RequestID = testReqID2
		conn = dialHelper(t, cfg)
		resp = roundTrip(t, conn, frameOf(t, req2))
		_ = conn.Close()
		assertRefusal(t, resp, rejection.CodeOperatorAuthorisationExpired, testReqID2)
		if controller.callCount() != 1 {
			t.Fatalf("controller calls = %d, want 1 (boundary ok only)", controller.callCount())
		}
	})
}

func b64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}
