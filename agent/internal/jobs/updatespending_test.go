package jobs

// Issue #64 pipeline tests for updates.pending through
// the real poller: operational sensitivity (admitted by
// default policy when allowlisted, refused below it), no
// gated fields, exact allowlist membership and the
// read-only authorisation mismatch. A recording fake
// command stands in the registry: every refusal asserts
// zero admissions, zero executions at this stage, and
// exactly one audit entry.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type recordingUpdatesCommand struct {
	mu  sync.Mutex
	got []json.RawMessage
}

func (c *recordingUpdatesCommand) ID() string { return "updates.pending" }

func (c *recordingUpdatesCommand) Execute(_ context.Context, params json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, append(json.RawMessage(nil), params...))
	return map[string]any{}, nil
}

func (c *recordingUpdatesCommand) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

const updatesPendingSchema = `{"type":"object","properties":{"category":{"type":"string","enum":["all","security","critical","other"]},"limit":{"type":"integer","minimum":1,"maximum":500},"cursor":{"type":"string","max_length":512},"include_titles":{"type":"boolean"}},"required":[],"additional_properties":false}`

const updatesPendingCataloguePayload = `{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"updates.pending","schema_version":1,"risk":"read-only","data_sensitivity":"operational","platforms":["linux","windows"],"max_timeout_seconds":60,"max_output_bytes":262144,"parameters":` + updatesPendingSchema + `}]}`

func writeUpdatesPolicy(t *testing.T, e *env, mode, capLevel string, allowed []string) {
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

func setupUpdatesPending(t *testing.T, e *env, capLevel string) *recordingUpdatesCommand {
	t.Helper()
	recorder := &recordingUpdatesCommand{}
	if err := e.registry.Register(recorder); err != nil {
		t.Fatal(err)
	}
	e.publishPayload(t, []byte(updatesPendingCataloguePayload))
	writeUpdatesPolicy(t, e, "read-only", capLevel, []string{"updates.pending"})
	return recorder
}

func updatesEnvelope(t *testing.T, e *env, params map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "updates.pending"
		m["parameters"] = params
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertUpdatesRefusal(t *testing.T, e *env, recorder *recordingUpdatesCommand, wantCode string) {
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

func TestUpdatesPendingGates(t *testing.T) {
	t.Run("default operational cap admitted when allowlisted", func(t *testing.T) {
		e := newEnv(t)
		_ = setupUpdatesPending(t, e, "")
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
	})
	t.Run("policy v1 admitted under operational default", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingUpdatesCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(updatesPendingCataloguePayload))
		// Version 1 policy: defaults put the ceiling at
		// operational, which this command meets exactly.
		e.writePolicy(t, "read-only", []string{"updates.pending"}, "")
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{"include_titles": false}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
		_ = recorder
	})
	t.Run("public-machine ceiling refuses", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupUpdatesPending(t, e, "public-machine")
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertUpdatesRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("not policy allowed", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupUpdatesPending(t, e, "")
		writeUpdatesPolicy(t, e, "read-only", "", []string{"system.info"})
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertUpdatesRefusal(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("absent from catalogue", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingUpdatesCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"test.info","schema_version":1,"risk":"read-only","data_sensitivity":"public-machine","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`))
		writeUpdatesPolicy(t, e, "read-only", "", []string{"updates.pending"})
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertUpdatesRefusal(t, e, recorder, rejection.CodeCommandNotInCatalogue)
	})
	t.Run("smuggled refresh parameter refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupUpdatesPending(t, e, "")
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{"refresh": true, "category": "security"}, nil))
		pollOnceExpect(t, e)
		assertUpdatesRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("bad category refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupUpdatesPending(t, e, "")
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{"category": "Security"}, nil))
		pollOnceExpect(t, e)
		assertUpdatesRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("null cursor refused by schema", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupUpdatesPending(t, e, "")
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{"cursor": nil}, nil))
		pollOnceExpect(t, e)
		assertUpdatesRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("read-only job carrying authorisation refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupUpdatesPending(t, e, "sensitive-data")
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, updatesEnvelope(t, e, map[string]any{}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertUpdatesRefusal(t, e, recorder, rejection.CodeOperatorAuthorisationMismatch)
	})
}

func TestUpdatesPendingRateLimitBurst(t *testing.T) {
	e := newEnv(t)
	recorder := setupUpdatesPending(t, e, "")
	var envelopes [][]byte
	for n := 1; n <= 6; n++ {
		envelopes = append(envelopes, updatesEnvelope(t, e, map[string]any{}, func(m map[string]any) {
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
