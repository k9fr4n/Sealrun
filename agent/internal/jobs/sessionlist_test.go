package jobs

// Issue #66 pipeline tests for session.list through the
// real poller: the sensitive-data cap, the
// allow_session_identity field opt-in (step 12b — a
// requested identity refuses the whole job before any
// session evidence is read), exact allowlist membership
// and the read-only authorisation mismatch. A recording
// fake command stands in the registry: every refusal
// asserts zero admissions, zero executions at this stage,
// and exactly one audit entry.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type recordingSessionCommand struct {
	mu  sync.Mutex
	got []json.RawMessage
}

func (c *recordingSessionCommand) ID() string { return "session.list" }

func (c *recordingSessionCommand) Execute(_ context.Context, params json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, append(json.RawMessage(nil), params...))
	return map[string]any{}, nil
}

func (c *recordingSessionCommand) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

const sessionListSchema = `{"type":"object","properties":{"include_identity":{"type":"boolean"}},"required":[],"additional_properties":false}`

const sessionListCataloguePayload = `{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"session.list","schema_version":1,"risk":"read-only","data_sensitivity":"sensitive-data","platforms":["linux","windows"],"max_timeout_seconds":10,"max_output_bytes":32768,"parameters":` + sessionListSchema + `}]}`

// writeSessionPolicy writes a version 2 policy. cap is
// the data ceiling; identityOptIn is the
// allow_session_identity field opt-in.
func writeSessionPolicy(t *testing.T, e *env, mode, capLevel string, identityOptIn bool, allowed []string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 2\nmode: " + mode + "\nallowed_commands:\n")
	for _, id := range allowed {
		b.WriteString("  - " + id + "\n")
	}
	b.WriteString("limits:\n  max_parallel_jobs: 1\n  default_timeout_seconds: 10\n  max_timeout_seconds: 120\n  max_output_bytes: 1048576\ndata:\n")
	if capLevel != "" {
		b.WriteString("  max_sensitivity: " + capLevel + "\n")
	}
	fmt.Fprintf(&b, "  allow_session_identity: %t\n", identityOptIn)
	if err := os.WriteFile(e.policyPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupSessionList(t *testing.T, e *env, capLevel string, identityOptIn bool) *recordingSessionCommand {
	t.Helper()
	recorder := &recordingSessionCommand{}
	if err := e.registry.Register(recorder); err != nil {
		t.Fatal(err)
	}
	e.publishPayload(t, []byte(sessionListCataloguePayload))
	writeSessionPolicy(t, e, "read-only", capLevel, identityOptIn, []string{"session.list"})
	return recorder
}

func sessionListEnvelope(t *testing.T, e *env, params map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "session.list"
		m["parameters"] = params
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertSessionRefusal(t *testing.T, e *env, recorder *recordingSessionCommand, wantCode string) {
	t.Helper()
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1: %+v", len(events), events)
	}
	if events[0].ReasonCode != wantCode {
		t.Fatalf("audit code = %q, want %q", events[0].ReasonCode, wantCode)
	}
	if recorder.calls() != 0 {
		t.Fatalf("backend executions = %d, want 0 (refused before any session read)", recorder.calls())
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Fatalf("admitted = %d, want 0", len(e.store.admittedJobs()))
	}
}

// The identity opt-in matrix: requested flag against the
// policy opt-in, with the sensitive-data cap in place. A
// refused identity request refuses the whole job.
func TestSessionListIdentityOptInMatrix(t *testing.T) {
	for _, req := range []bool{false, true} {
		for _, pol := range []bool{false, true} {
			t.Run(fmt.Sprintf("req=%t/pol=%t", req, pol), func(t *testing.T) {
				e := newEnv(t)
				recorder := setupSessionList(t, e, "sensitive-data", pol)
				params := map[string]any{}
				if req {
					params["include_identity"] = true
				}
				e.serveEnvelopes(t, sessionListEnvelope(t, e, params, nil))
				pollOnceExpect(t, e)
				if !req || pol {
					if len(e.store.admittedJobs()) != 1 {
						t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
					}
				} else {
					assertSessionRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
				}
			})
		}
	}
}

func TestSessionListDataCapRefusals(t *testing.T) {
	t.Run("default operational ceiling refuses before collection", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSessionList(t, e, "", true)
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertSessionRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("explicit operational ceiling refuses even with identity opt-in", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSessionList(t, e, "operational", true)
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{"include_identity": true}, nil))
		pollOnceExpect(t, e)
		assertSessionRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("policy v1 refuses outright", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingSessionCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(sessionListCataloguePayload))
		e.writePolicy(t, "read-only", []string{"session.list"}, "")
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertSessionRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("operate mode with cap admitted", func(t *testing.T) {
		e := newEnv(t)
		_ = setupSessionList(t, e, "sensitive-data", false)
		writeSessionPolicy(t, e, "operate", "sensitive-data", false, []string{"session.list"})
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
	})
}

func TestSessionListPipelineRefusals(t *testing.T) {
	t.Run("not policy allowed", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSessionList(t, e, "sensitive-data", true)
		writeSessionPolicy(t, e, "read-only", "sensitive-data", true, []string{"system.info"})
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertSessionRefusal(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("absent from catalogue", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingSessionCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"test.info","schema_version":1,"risk":"read-only","data_sensitivity":"public-machine","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`))
		writeSessionPolicy(t, e, "read-only", "sensitive-data", true, []string{"session.list"})
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertSessionRefusal(t, e, recorder, rejection.CodeCommandNotInCatalogue)
	})
	t.Run("bad parameters refused before opt-in gate", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSessionList(t, e, "sensitive-data", false)
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{"include_identity": "yes"}, nil))
		pollOnceExpect(t, e)
		assertSessionRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("identity selector smuggling refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSessionList(t, e, "sensitive-data", true)
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{"user": "alice"}, nil))
		pollOnceExpect(t, e)
		assertSessionRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("read-only job carrying authorisation refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSessionList(t, e, "sensitive-data", true)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, sessionListEnvelope(t, e, map[string]any{}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertSessionRefusal(t, e, recorder, rejection.CodeOperatorAuthorisationMismatch)
	})
}

func TestSessionListRateLimitBurst(t *testing.T) {
	e := newEnv(t)
	recorder := setupSessionList(t, e, "sensitive-data", false)
	var envelopes [][]byte
	for n := 1; n <= 6; n++ {
		envelopes = append(envelopes, sessionListEnvelope(t, e, map[string]any{}, func(m map[string]any) {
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
