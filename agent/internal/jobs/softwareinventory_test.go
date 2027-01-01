package jobs

// Issue #63 pipeline tests for software.inventory through
// the real poller: the sensitive-data cap, the install-path
// opt-in gate, exact allowlist membership and the read-only
// authorisation mismatch. A recording fake command stands
// in the registry: every refusal asserts zero admissions,
// zero executions at this stage (the pipeline refuses
// before any backend read, paths included), and exactly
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

type recordingSoftwareCommand struct {
	mu  sync.Mutex
	got []json.RawMessage
}

func (c *recordingSoftwareCommand) ID() string { return "software.inventory" }

func (c *recordingSoftwareCommand) Execute(_ context.Context, params json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, append(json.RawMessage(nil), params...))
	return map[string]any{}, nil
}

func (c *recordingSoftwareCommand) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

const softwareInventorySchema = `{"type":"object","properties":{"source":{"type":"string","enum":["all","windows_registry","debian","rpm"]},"limit":{"type":"integer","minimum":1,"maximum":500},"cursor":{"type":"string","max_length":512},"include_install_paths":{"type":"boolean"}},"required":[],"additional_properties":false}`

const softwareInventoryCataloguePayload = `{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"software.inventory","schema_version":1,"risk":"read-only","data_sensitivity":"sensitive-data","platforms":["linux","windows"],"max_timeout_seconds":60,"max_output_bytes":262144,"parameters":` + softwareInventorySchema + `}]}`

func writeSoftwarePolicy(t *testing.T, e *env, mode, capLevel string, pathsOptIn bool, allowed []string) {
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
	fmt.Fprintf(&b, "  allow_install_paths: %t\n", pathsOptIn)
	if err := os.WriteFile(e.policyPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setupSoftwareInventory(t *testing.T, e *env, capLevel string, pathsOptIn bool) *recordingSoftwareCommand {
	t.Helper()
	recorder := &recordingSoftwareCommand{}
	if err := e.registry.Register(recorder); err != nil {
		t.Fatal(err)
	}
	e.publishPayload(t, []byte(softwareInventoryCataloguePayload))
	writeSoftwarePolicy(t, e, "read-only", capLevel, pathsOptIn, []string{"software.inventory"})
	return recorder
}

func softwareEnvelope(t *testing.T, e *env, params map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "software.inventory"
		m["parameters"] = params
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertSoftwareRefusal(t *testing.T, e *env, recorder *recordingSoftwareCommand, wantCode string) {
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

func TestSoftwareInventoryGates(t *testing.T) {
	t.Run("default operational cap refuses", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSoftwareInventory(t, e, "", true)
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("operational cap refuses even with path opt-in", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSoftwareInventory(t, e, "operational", true)
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{"include_install_paths": true}, nil))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("policy v1 refuses outright", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingSoftwareCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(softwareInventoryCataloguePayload))
		e.writePolicy(t, "read-only", []string{"software.inventory"}, "")
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("install paths without opt-in refused before backend", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSoftwareInventory(t, e, "sensitive-data", false)
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{"include_install_paths": true}, nil))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("install paths with opt-in admitted", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSoftwareInventory(t, e, "sensitive-data", true)
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{"include_install_paths": true, "source": "debian"}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
		_ = recorder
	})
	t.Run("base inventory admitted in operate mode", func(t *testing.T) {
		e := newEnv(t)
		_ = setupSoftwareInventory(t, e, "sensitive-data", false)
		writeSoftwarePolicy(t, e, "operate", "sensitive-data", false, []string{"software.inventory"})
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
	})
	t.Run("not policy allowed", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSoftwareInventory(t, e, "sensitive-data", true)
		writeSoftwarePolicy(t, e, "read-only", "sensitive-data", true, []string{"system.info"})
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("absent from catalogue", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingSoftwareCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"test.info","schema_version":1,"risk":"read-only","data_sensitivity":"public-machine","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`))
		writeSoftwarePolicy(t, e, "read-only", "sensitive-data", true, []string{"software.inventory"})
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodeCommandNotInCatalogue)
	})
	t.Run("bad parameters refused before path gate", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSoftwareInventory(t, e, "sensitive-data", false)
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{"source": "store", "include_install_paths": true}, nil))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("null cursor refused by schema", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSoftwareInventory(t, e, "sensitive-data", true)
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{"cursor": nil}, nil))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("read-only job carrying authorisation refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupSoftwareInventory(t, e, "sensitive-data", true)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, softwareEnvelope(t, e, map[string]any{}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertSoftwareRefusal(t, e, recorder, rejection.CodeOperatorAuthorisationMismatch)
	})
}

func TestSoftwareInventoryRateLimitBurst(t *testing.T) {
	e := newEnv(t)
	recorder := setupSoftwareInventory(t, e, "sensitive-data", false)
	var envelopes [][]byte
	for n := 1; n <= 6; n++ {
		envelopes = append(envelopes, softwareEnvelope(t, e, map[string]any{}, func(m map[string]any) {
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
