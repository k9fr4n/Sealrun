package jobs

// Issue #62 pipeline tests for process.list through the
// real poller: the sensitive-data cap (step 11c), the two
// field opt-ins (step 12b), exact allowlist membership and
// the read-only authorisation mismatch. A recording fake
// command stands in the registry: every refusal asserts
// zero admissions, zero executions at this stage (the
// pipeline refuses before any backend read), and exactly
// one audit entry.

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

type recordingProcessCommand struct {
	mu  sync.Mutex
	got []json.RawMessage
}

func (c *recordingProcessCommand) ID() string { return "process.list" }

func (c *recordingProcessCommand) Execute(_ context.Context, params json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, append(json.RawMessage(nil), params...))
	return map[string]any{}, nil
}

func (c *recordingProcessCommand) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

const processListSchema = `{"type":"object","properties":{"limit":{"type":"integer","minimum":1,"maximum":500},"cursor":{"type":"string","max_length":512},"sort":{"type":"string","enum":["pid","memory_desc","cpu_desc"]},"include_owner":{"type":"boolean"},"include_command_line":{"type":"boolean"}},"required":[],"additional_properties":false}`

const processListCataloguePayload = `{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"process.list","schema_version":1,"risk":"read-only","data_sensitivity":"sensitive-data","platforms":["linux","windows"],"max_timeout_seconds":15,"max_output_bytes":131072,"parameters":` + processListSchema + `}]}`

// writeProcessPolicy writes a version 2 policy. cap is the
// data ceiling; ownerOptIn/cmdOptIn are the field opt-ins.
func writeProcessPolicy(t *testing.T, e *env, mode, capLevel string, ownerOptIn, cmdOptIn bool, allowed []string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 2\nmode: " + mode + "\nallowed_commands:\n")
	for _, id := range allowed {
		b.WriteString("  - " + id + "\n")
	}
	b.WriteString("limits:\n  max_parallel_jobs: 1\n  default_timeout_seconds: 10\n  max_timeout_seconds: 20\n  max_output_bytes: 1048576\ndata:\n")
	if capLevel != "" {
		b.WriteString("  max_sensitivity: " + capLevel + "\n")
	}
	fmt.Fprintf(&b, "  allow_process_owner: %t\n  allow_process_command_line: %t\n", ownerOptIn, cmdOptIn)
	if err := os.WriteFile(e.policyPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupProcessList(t *testing.T, e *env, capLevel string, ownerOptIn, cmdOptIn bool) *recordingProcessCommand {
	t.Helper()
	recorder := &recordingProcessCommand{}
	if err := e.registry.Register(recorder); err != nil {
		t.Fatal(err)
	}
	e.publishPayload(t, []byte(processListCataloguePayload))
	writeProcessPolicy(t, e, "read-only", capLevel, ownerOptIn, cmdOptIn, []string{"process.list"})
	return recorder
}

func processListEnvelope(t *testing.T, e *env, params map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "process.list"
		m["parameters"] = params
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertProcessRefusal(t *testing.T, e *env, recorder *recordingProcessCommand, wantCode string) {
	t.Helper()
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1: %+v", len(events), events)
	}
	if events[0].ReasonCode != wantCode {
		t.Fatalf("audit code = %q, want %q", events[0].ReasonCode, wantCode)
	}
	if recorder.calls() != 0 {
		t.Fatalf("backend executions = %d, want 0 (refused before any backend read)", recorder.calls())
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Fatalf("admitted = %d, want 0", len(e.store.admittedJobs()))
	}
}

// The full 4x4 opt-in matrix: requested flags against
// policy opt-ins, with the sensitive-data cap in place.
func TestProcessListOptInMatrix(t *testing.T) {
	for _, req := range []struct {
		name         string
		owner, cmdln bool
	}{
		{"neither", false, false},
		{"owner", true, false},
		{"command_line", false, true},
		{"both", true, true},
	} {
		for _, pol := range []struct {
			name         string
			owner, cmdln bool
		}{
			{"neither", false, false},
			{"owner", true, false},
			{"command_line", false, true},
			{"both", true, true},
		} {
			t.Run(fmt.Sprintf("req=%s/pol=%s", req.name, pol.name), func(t *testing.T) {
				e := newEnv(t)
				recorder := setupProcessList(t, e, "sensitive-data", pol.owner, pol.cmdln)
				params := map[string]any{}
				if req.owner {
					params["include_owner"] = true
				}
				if req.cmdln {
					params["include_command_line"] = true
				}
				e.serveEnvelopes(t, processListEnvelope(t, e, params, nil))
				pollOnceExpect(t, e)
				allowed := (!req.owner || pol.owner) && (!req.cmdln || pol.cmdln)
				if allowed {
					if len(e.store.admittedJobs()) != 1 {
						t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
					}
					if events := e.faudit.snapshot(); len(events) != 0 {
						t.Fatalf("audit events = %+v, want none", events)
					}
				} else {
					assertProcessRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
				}
			})
		}
	}
}

func TestProcessListDataCapRefusals(t *testing.T) {
	cases := []struct {
		name string
		cap  string
	}{
		{"default operational cap", ""},
		{"explicit operational cap", "operational"},
		{"public-machine cap", "public-machine"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			recorder := setupProcessList(t, e, tc.cap, true, true)
			e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{}, nil))
			pollOnceExpect(t, e)
			assertProcessRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
		})
	}
	t.Run("policy v1 refuses outright", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingProcessCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(processListCataloguePayload))
		// Version 1 policy: defaults put the data cap at
		// operational, below this command's sensitivity.
		e.writePolicy(t, "read-only", []string{"process.list"}, "")
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertProcessRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("operate mode with cap admitted", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupProcessList(t, e, "sensitive-data", false, false)
		writeProcessPolicy(t, e, "operate", "sensitive-data", false, false, []string{"process.list"})
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
		_ = recorder
	})
}

func TestProcessListPipelineRefusals(t *testing.T) {
	t.Run("not policy allowed", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupProcessList(t, e, "sensitive-data", true, true)
		writeProcessPolicy(t, e, "read-only", "sensitive-data", true, true, []string{"system.info"})
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertProcessRefusal(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("absent from catalogue", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingProcessCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"test.info","schema_version":1,"risk":"read-only","data_sensitivity":"public-machine","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`))
		writeProcessPolicy(t, e, "read-only", "sensitive-data", true, true, []string{"process.list"})
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertProcessRefusal(t, e, recorder, rejection.CodeCommandNotInCatalogue)
	})
	t.Run("bad parameters refused before opt-in gate", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupProcessList(t, e, "sensitive-data", false, false)
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{"limit": 0, "include_owner": true}, nil))
		pollOnceExpect(t, e)
		assertProcessRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("read-only job carrying authorisation refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupProcessList(t, e, "sensitive-data", true, true)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertProcessRefusal(t, e, recorder, rejection.CodeOperatorAuthorisationMismatch)
	})
	t.Run("null cursor refused by schema", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupProcessList(t, e, "sensitive-data", true, true)
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{"cursor": nil}, nil))
		pollOnceExpect(t, e)
		assertProcessRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
}

func TestProcessListRateLimitBurst(t *testing.T) {
	e := newEnv(t)
	recorder := setupProcessList(t, e, "sensitive-data", false, false)
	var envelopes [][]byte
	for n := 1; n <= 6; n++ {
		envelopes = append(envelopes, processListEnvelope(t, e, map[string]any{}, func(m map[string]any) {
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

// TestProcessListPipelineOrderPolicyBeforeSchema is the
// double-gate row: a job failing both the step-11 policy
// gate and step-12 parameter schema returns the earlier
// pinned step-11 code and executes nothing.
func TestProcessListPipelineOrderPolicyBeforeSchema(t *testing.T) {
	t.Run("command not allowed beats invalid parameters", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupProcessList(t, e, "sensitive-data", true, true)
		writeProcessPolicy(t, e, "read-only", "sensitive-data", true, true, []string{"system.info"})
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{"limit": 0}, nil))
		pollOnceExpect(t, e)
		assertProcessRefusal(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("data cap beats invalid parameters", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupProcessList(t, e, "operational", true, true)
		e.serveEnvelopes(t, processListEnvelope(t, e, map[string]any{"limit": 0}, nil))
		pollOnceExpect(t, e)
		assertProcessRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
}
