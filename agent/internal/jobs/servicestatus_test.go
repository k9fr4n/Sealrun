package jobs

// Issue #61 pipeline tests for service.status through the real
// poller: the step-12 grammar branch mirrors service.restart
// (parameters_invalid, before authorisation presence) but no
// sensitive-services allowlist applies to this read-only
// command. A recording fake command stands in the registry
// (execution drains downstream of admission, so the poll
// stage asserts on admission): every refusal asserts zero
// admissions, zero executions at this stage, and exactly one
// audit entry.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type recordingStatusCommand struct {
	mu  sync.Mutex
	got []json.RawMessage
}

func (c *recordingStatusCommand) ID() string { return "service.status" }

func (c *recordingStatusCommand) Execute(_ context.Context, params json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, append(json.RawMessage(nil), params...))
	return map[string]any{}, nil
}

func (c *recordingStatusCommand) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

const serviceStatusCataloguePayload = `{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"service.status","schema_version":1,"risk":"read-only","data_sensitivity":"operational","platforms":["linux","windows"],"max_timeout_seconds":10,"max_output_bytes":16384,"parameters":{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":128}},"required":["service_name"],"additional_properties":false}}]}`

func setupServiceStatus(t *testing.T, e *env) *recordingStatusCommand {
	t.Helper()
	recorder := &recordingStatusCommand{}
	if err := e.registry.Register(recorder); err != nil {
		t.Fatal(err)
	}
	e.publishPayload(t, []byte(serviceStatusCataloguePayload))
	// Read-only mode, exact allowlist, and deliberately no
	// sensitive_services section: the read-only inventory
	// command must not consult it.
	writeServiceRestartPolicy(t, e, "read-only", []string{"service.status"}, nil)
	return recorder
}

func statusJobEnvelope(t *testing.T, e *env, params map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "service.status"
		m["parameters"] = params
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertStatusRejection(t *testing.T, e *env, recorder *recordingStatusCommand, wantCode string) {
	t.Helper()
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1: %+v", len(events), events)
	}
	if events[0].ReasonCode != wantCode {
		t.Fatalf("audit code = %q, want %q", events[0].ReasonCode, wantCode)
	}
	if recorder.calls() != 0 {
		t.Fatalf("backend executions = %d, want 0", recorder.calls())
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Fatalf("admitted = %d, want 0", len(e.store.admittedJobs()))
	}
}

func TestServiceStatusGrammarRefusals(t *testing.T) {
	invalid := []string{"sshd.service", "Print Spooler", "a/b", `a\b`, "-sshd", "", strings.Repeat("x", 129), "é"}
	for _, name := range invalid {
		t.Run(fmt.Sprintf("name %q", name), func(t *testing.T) {
			e := newEnv(t)
			recorder := setupServiceStatus(t, e)
			e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{"service_name": name}, nil))
			pollOnceExpect(t, e)
			assertStatusRejection(t, e, recorder, rejection.CodeParametersInvalid)
			if name != "" {
				assertNoSecrets(t, e, name)
			}
		})
	}
	t.Run("extra parameter", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupServiceStatus(t, e)
		e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{"service_name": "svc-secret-9", "force": true}, nil))
		pollOnceExpect(t, e)
		assertStatusRejection(t, e, recorder, rejection.CodeParametersInvalid)
		assertNoSecrets(t, e, "svc-secret-9")
	})
	t.Run("missing service_name", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupServiceStatus(t, e)
		e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertStatusRejection(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("grammar precedes authorisation presence", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupServiceStatus(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{"service_name": "a/b"}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertStatusRejection(t, e, recorder, rejection.CodeParametersInvalid)
	})
}

func TestServiceStatusValidAndAuthorisationMismatch(t *testing.T) {
	t.Run("valid template instance admitted without sensitive allowlist", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupServiceStatus(t, e)
		e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{"service_name": "worker@3"}, nil))
		pollOnceExpect(t, e)
		_ = recorder
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1", len(e.store.admittedJobs()))
		}
		if events := e.faudit.snapshot(); len(events) != 0 {
			t.Fatalf("audit events = %+v, want none", events)
		}
		assertNoSecrets(t, e, "worker@3")
	})
	t.Run("128 char name admitted", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupServiceStatus(t, e)
		name := strings.Repeat("x", 128)
		e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{"service_name": name}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1", len(e.store.admittedJobs()))
		}
		_ = recorder
		assertNoSecrets(t, e, name)
	})
	t.Run("read-only job carrying authorisation refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupServiceStatus(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{"service_name": "svc-secret-9"}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertStatusRejection(t, e, recorder, rejection.CodeOperatorAuthorisationMismatch)
		assertNoSecrets(t, e, "svc-secret-9")
	})
	t.Run("absent from catalogue refused before backend", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingStatusCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"test.info","schema_version":1,"risk":"read-only","data_sensitivity":"public-machine","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`))
		writeServiceRestartPolicy(t, e, "read-only", []string{"service.status"}, nil)
		e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{"service_name": "svc-secret-9"}, nil))
		pollOnceExpect(t, e)
		assertStatusRejection(t, e, recorder, rejection.CodeCommandNotInCatalogue)
		assertNoSecrets(t, e, "svc-secret-9")
	})
	t.Run("not policy allowed refused before backend", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupServiceStatus(t, e)
		writeServiceRestartPolicy(t, e, "read-only", []string{"test.info"}, nil)
		e.serveEnvelopes(t, statusJobEnvelope(t, e, map[string]any{"service_name": "svc-secret-9"}, nil))
		pollOnceExpect(t, e)
		assertStatusRejection(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
		assertNoSecrets(t, e, "svc-secret-9")
	})
}

func TestServiceStatusRateLimitBurst(t *testing.T) {
	e := newEnv(t)
	recorder := setupServiceStatus(t, e)
	var envelopes [][]byte
	for n := 1; n <= 6; n++ {
		envelopes = append(envelopes, statusJobEnvelope(t, e, map[string]any{"service_name": "sshd"}, func(m map[string]any) {
			m["job_id"] = jobID(n)
			m["nonce"] = nonceFor(n)
		}))
	}
	e.serveEnvelopes(t, envelopes...)
	pollOnceExpect(t, e)
	if got := len(e.store.admittedJobs()); got != 5 {
		t.Fatalf("admitted = %d, want the burst of 5", got)
	}
	// Execution drains downstream of admission; at the poll
	// stage the recorder must still be untouched.
	if recorder.calls() != 0 {
		t.Fatalf("backend executions at poll stage = %d, want 0", recorder.calls())
	}
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeCommandRateLimited {
		t.Fatalf("events = %+v, want one command_rate_limited", events)
	}
	assertNoSecrets(t, e, "sshd")
}
