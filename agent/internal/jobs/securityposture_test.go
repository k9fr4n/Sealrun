package jobs

// Issue #65 pipeline tests for security.posture through
// the real poller: sensitive-data gating (refused under
// the default operational ceiling before any collection),
// exact allowlist membership and the read-only
// authorisation mismatch. A recording fake command stands
// in the registry: every refusal asserts zero admissions,
// zero executions at this stage, and exactly one audit
// entry carrying no product strings.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type recordingPostureCommand struct {
	mu  sync.Mutex
	got []json.RawMessage
}

func (c *recordingPostureCommand) ID() string { return "security.posture" }

func (c *recordingPostureCommand) Execute(_ context.Context, params json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, append(json.RawMessage(nil), params...))
	return map[string]any{}, nil
}

func (c *recordingPostureCommand) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

const securityPostureSchema = `{"type":"object","properties":{"include_product_names":{"type":"boolean"}},"required":[],"additional_properties":false}`

const securityPostureCataloguePayload = `{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"security.posture","schema_version":1,"risk":"read-only","data_sensitivity":"sensitive-data","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":65536,"parameters":` + securityPostureSchema + `}]}`

func writePosturePolicy(t *testing.T, e *env, mode, capLevel string, allowed []string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 2\nmode: " + mode + "\nallowed_commands:\n")
	for _, id := range allowed {
		b.WriteString("  - " + id + "\n")
	}
	b.WriteString("limits:\n  max_parallel_jobs: 1\n  default_timeout_seconds: 10\n  max_timeout_seconds: 120\n  max_output_bytes: 1048576\n")
	if capLevel != "" {
		b.WriteString("data:\n  max_sensitivity: " + capLevel + "\n")
	}
	if err := os.WriteFile(e.policyPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupSecurityPosture(t *testing.T, e *env, capLevel string) *recordingPostureCommand {
	t.Helper()
	recorder := &recordingPostureCommand{}
	if err := e.registry.Register(recorder); err != nil {
		t.Fatal(err)
	}
	e.publishPayload(t, []byte(securityPostureCataloguePayload))
	writePosturePolicy(t, e, "read-only", capLevel, []string{"security.posture"})
	return recorder
}

func postureEnvelope(t *testing.T, e *env, params map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "security.posture"
		m["parameters"] = params
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertPostureRefusal(t *testing.T, e *env, recorder *recordingPostureCommand, wantCode string) {
	t.Helper()
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1: %+v", len(events), events)
	}
	if events[0].ReasonCode != wantCode {
		t.Fatalf("audit code = %q, want %q", events[0].ReasonCode, wantCode)
	}
	if recorder.calls() != 0 {
		t.Fatalf("backend executions = %d, want 0 (refused before any collection)", recorder.calls())
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Fatalf("admitted = %d, want 0", len(e.store.admittedJobs()))
	}
}

func TestSecurityPostureGates(t *testing.T) {
	t.Run("default operational ceiling refuses before collection", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSecurityPosture(t, e, "")
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertPostureRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("explicit operational ceiling refuses", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSecurityPosture(t, e, "operational")
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{"include_product_names": true}, nil))
		pollOnceExpect(t, e)
		assertPostureRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("policy v1 refuses outright", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingPostureCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(securityPostureCataloguePayload))
		e.writePolicy(t, "read-only", []string{"security.posture"}, "")
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertPostureRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("sensitive-data ceiling admitted", func(t *testing.T) {
		e := newEnv(t)
		_ = setupSecurityPosture(t, e, "sensitive-data")
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{"include_product_names": false}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
	})
	t.Run("sensitive-data admitted in operate mode", func(t *testing.T) {
		e := newEnv(t)
		_ = setupSecurityPosture(t, e, "sensitive-data")
		writePosturePolicy(t, e, "operate", "sensitive-data", []string{"security.posture"})
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
	})
	t.Run("not policy allowed", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSecurityPosture(t, e, "sensitive-data")
		writePosturePolicy(t, e, "read-only", "sensitive-data", []string{"system.info"})
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertPostureRefusal(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("absent from catalogue", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingPostureCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"test.info","schema_version":1,"risk":"read-only","data_sensitivity":"public-machine","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`))
		writePosturePolicy(t, e, "read-only", "sensitive-data", []string{"security.posture"})
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertPostureRefusal(t, e, recorder, rejection.CodeCommandNotInCatalogue)
	})
	t.Run("check selector smuggling refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSecurityPosture(t, e, "sensitive-data")
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{"check": "firewall"}, nil))
		pollOnceExpect(t, e)
		assertPostureRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("read-only job carrying authorisation refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSecurityPosture(t, e, "sensitive-data")
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, postureEnvelope(t, e, map[string]any{}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertPostureRefusal(t, e, recorder, rejection.CodeOperatorAuthorisationMismatch)
	})
}

func TestSecurityPostureRateLimitBurst(t *testing.T) {
	e := newEnv(t)
	recorder := setupSecurityPosture(t, e, "sensitive-data")
	var envelopes [][]byte
	for n := 1; n <= 6; n++ {
		envelopes = append(envelopes, postureEnvelope(t, e, map[string]any{}, func(m map[string]any) {
			m["job_id"] = jobID(n)
			m["nonce"] = nonceFor(n)
		}))
	}
	e.serveEnvelopes(t, envelopes...)
	pollOnceExpect(t, e)
	if got := len(e.store.admittedJobs()); got != 5 {
		t.Fatalf("admitted = %d, want the burst of 5", got)
	}
	if recorder.calls() != 0 {
		t.Fatalf("backend executions at poll stage = %d, want 0", recorder.calls())
	}
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeCommandRateLimited {
		t.Fatalf("events = %+v, want one command_rate_limited", events)
	}
}
