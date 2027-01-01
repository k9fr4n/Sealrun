package jobs

// Issue #67 pipeline tests for logs.query through the
// real poller: the sensitive-data ceiling, the local
// source allowlist (checked before any collection), the
// double message opt-in, schema strictness including the
// null cursor, the read-only authorisation mismatch and
// the burst rate limit. A recording fake command stands
// in the registry: every refusal asserts zero admissions,
// zero executions and exactly one audit entry.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type recordingLogsCommand struct {
	mu  sync.Mutex
	got []json.RawMessage
}

func (c *recordingLogsCommand) ID() string { return "logs.query" }

func (c *recordingLogsCommand) Execute(_ context.Context, params json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, append(json.RawMessage(nil), params...))
	return map[string]any{}, nil
}

func (c *recordingLogsCommand) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

const logsSchema = `{"type":"object","properties":{"source":{"type":"string","enum":["system","security","application","auth","journal"]},"window_seconds":{"type":"integer","minimum":60,"maximum":86400},"min_level":{"type":"string","enum":["debug","info","warning","error","critical"]},"limit":{"type":"integer","minimum":1,"maximum":200},"cursor":{"type":"string","max_length":512},"include_message":{"type":"boolean"}},"required":[],"additional_properties":false}`

const logsCataloguePayload = `{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"logs.query","schema_version":1,"risk":"read-only","data_sensitivity":"sensitive-data","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":131072,"parameters":` + logsSchema + `}]}`

func writeLogsPolicy(t *testing.T, e *env, mode, capLevel string, allowMessages bool, sources []string, allowed []string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 2\nmode: " + mode + "\nallowed_commands:\n")
	for _, id := range allowed {
		b.WriteString("  - " + id + "\n")
	}
	b.WriteString("limits:\n  max_parallel_jobs: 1\n  default_timeout_seconds: 10\n  max_timeout_seconds: 120\n  max_output_bytes: 1048576\n")
	if capLevel != "" || allowMessages {
		b.WriteString("data:\n")
		if capLevel != "" {
			b.WriteString("  max_sensitivity: " + capLevel + "\n")
		}
		if allowMessages {
			b.WriteString("  allow_log_messages: true\n")
		}
	}
	if sources != nil {
		b.WriteString("logs:\n  allowed_sources:\n")
		for _, source := range sources {
			b.WriteString("    - " + source + "\n")
		}
	}
	if err := os.WriteFile(e.policyPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupLogs(t *testing.T, e *env, capLevel string, allowMessages bool, sources []string) *recordingLogsCommand {
	t.Helper()
	recorder := &recordingLogsCommand{}
	if err := e.registry.Register(recorder); err != nil {
		t.Fatal(err)
	}
	e.publishPayload(t, []byte(logsCataloguePayload))
	writeLogsPolicy(t, e, "read-only", capLevel, allowMessages, sources, []string{"logs.query"})
	return recorder
}

func logsEnvelope(t *testing.T, e *env, params map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "logs.query"
		m["parameters"] = params
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertLogsRefusal(t *testing.T, e *env, recorder *recordingLogsCommand, wantCode string) {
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

func assertLogsAdmitted(t *testing.T, e *env) {
	t.Helper()
	if len(e.store.admittedJobs()) != 1 {
		t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
	}
}

func TestLogsQueryGates(t *testing.T) {
	t.Run("default operational ceiling refuses metadata too", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("operational ceiling refuses", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "operational", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"source": "system"}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("policy v1 refuses outright", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingLogsCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(logsCataloguePayload))
		e.writePolicy(t, "read-only", []string{"logs.query"}, "")
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("sensitive ceiling admits default system source", func(t *testing.T) {
		e := newEnv(t)
		setupLogs(t, e, "sensitive-data", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertLogsAdmitted(t, e)
	})
	t.Run("security source refused by default allowlist", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "sensitive-data", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"source": "security"}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("journal source refused by default allowlist", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "sensitive-data", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"source": "journal"}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("opted-in security source admitted", func(t *testing.T) {
		e := newEnv(t)
		setupLogs(t, e, "sensitive-data", false, []string{"system", "security"})
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"source": "security"}, nil))
		pollOnceExpect(t, e)
		assertLogsAdmitted(t, e)
	})
	t.Run("messages without opt-in refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "sensitive-data", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"include_message": true}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("messages with both opt-ins admitted", func(t *testing.T) {
		e := newEnv(t)
		setupLogs(t, e, "sensitive-data", true, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"include_message": true}, nil))
		pollOnceExpect(t, e)
		assertLogsAdmitted(t, e)
	})
	t.Run("messages opt-in without ceiling refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "operational", true, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"include_message": true}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("not policy allowed", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "sensitive-data", false, nil)
		writeLogsPolicy(t, e, "read-only", "sensitive-data", false, nil, []string{"system.info"})
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("operate mode admits", func(t *testing.T) {
		e := newEnv(t)
		setupLogs(t, e, "sensitive-data", false, nil)
		writeLogsPolicy(t, e, "operate", "sensitive-data", false, nil, []string{"logs.query"})
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertLogsAdmitted(t, e)
	})
	t.Run("path-shaped source refused by schema", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "sensitive-data", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"source": "/var/log/syslog"}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("null cursor refused by schema", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "sensitive-data", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"cursor": nil}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("out of bounds window refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "sensitive-data", false, nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{"window_seconds": 59}, nil))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("read-only job carrying authorisation refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupLogs(t, e, "sensitive-data", true, nil)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, logsEnvelope(t, e, map[string]any{}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertLogsRefusal(t, e, recorder, rejection.CodeOperatorAuthorisationMismatch)
	})
}

func TestLogsQueryRateLimitBurst(t *testing.T) {
	e := newEnv(t)
	recorder := setupLogs(t, e, "sensitive-data", false, nil)
	var envelopes [][]byte
	for n := 1; n <= 6; n++ {
		envelopes = append(envelopes, logsEnvelope(t, e, map[string]any{}, func(m map[string]any) {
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
