package jobs

// Issue #66 pipeline tests for certificates.inventory
// through the real poller: sensitive-data gating (refused
// under the default operational ceiling before any
// collection), exact allowlist membership, the store
// selector schema and the read-only authorisation
// mismatch. A recording fake command stands in the
// registry: every refusal asserts zero admissions, zero
// executions at this stage, and exactly one audit entry.

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type recordingCertificatesCommand struct {
	mu  sync.Mutex
	got []json.RawMessage
}

func (c *recordingCertificatesCommand) ID() string { return "certificates.inventory" }

func (c *recordingCertificatesCommand) Execute(_ context.Context, params json.RawMessage) (any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, append(json.RawMessage(nil), params...))
	return map[string]any{}, nil
}

func (c *recordingCertificatesCommand) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.got)
}

const certificatesSchema = `{"type":"object","properties":{"store":{"type":"string","enum":["machine","trust","system","all"]},"expiring_within_days":{"type":"integer","minimum":0,"maximum":3650},"limit":{"type":"integer","minimum":1,"maximum":500},"cursor":{"type":"string","max_length":512}},"required":[],"additional_properties":false}`

const certificatesCataloguePayload = `{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"certificates.inventory","schema_version":1,"risk":"read-only","data_sensitivity":"sensitive-data","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":131072,"parameters":` + certificatesSchema + `}]}`

func writeCertificatesPolicy(t *testing.T, e *env, mode, capLevel string, allowed []string) {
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

func setupCertificates(t *testing.T, e *env, capLevel string) *recordingCertificatesCommand {
	t.Helper()
	recorder := &recordingCertificatesCommand{}
	if err := e.registry.Register(recorder); err != nil {
		t.Fatal(err)
	}
	e.publishPayload(t, []byte(certificatesCataloguePayload))
	writeCertificatesPolicy(t, e, "read-only", capLevel, []string{"certificates.inventory"})
	return recorder
}

func certificatesEnvelope(t *testing.T, e *env, params map[string]any, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "certificates.inventory"
		m["parameters"] = params
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertCertificatesRefusal(t *testing.T, e *env, recorder *recordingCertificatesCommand, wantCode string) {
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

func TestCertificatesInventoryGates(t *testing.T) {
	t.Run("default operational ceiling refuses before collection", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupCertificates(t, e, "")
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("explicit operational ceiling refuses", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupCertificates(t, e, "operational")
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{"store": "all"}, nil))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("policy v1 refuses outright", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingCertificatesCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(certificatesCataloguePayload))
		e.writePolicy(t, "read-only", []string{"certificates.inventory"}, "")
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodePolicyDataNotAllowed)
	})
	t.Run("sensitive-data ceiling admitted", func(t *testing.T) {
		e := newEnv(t)
		_ = setupCertificates(t, e, "sensitive-data")
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{"store": "all", "expiring_within_days": 30}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
	})
	t.Run("sensitive-data admitted in operate mode", func(t *testing.T) {
		e := newEnv(t)
		_ = setupCertificates(t, e, "sensitive-data")
		writeCertificatesPolicy(t, e, "operate", "sensitive-data", []string{"certificates.inventory"})
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admitted = %d, want 1 (events %+v)", len(e.store.admittedJobs()), e.faudit.snapshot())
		}
	})
	t.Run("not policy allowed", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupCertificates(t, e, "sensitive-data")
		writeCertificatesPolicy(t, e, "read-only", "sensitive-data", []string{"system.info"})
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("absent from catalogue", func(t *testing.T) {
		e := newEnv(t)
		recorder := &recordingCertificatesCommand{}
		if err := e.registry.Register(recorder); err != nil {
			t.Fatal(err)
		}
		e.publishPayload(t, []byte(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"test.info","schema_version":1,"risk":"read-only","data_sensitivity":"public-machine","platforms":["linux","windows"],"max_timeout_seconds":30,"max_output_bytes":16384,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`))
		writeCertificatesPolicy(t, e, "read-only", "sensitive-data", []string{"certificates.inventory"})
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{}, nil))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodeCommandNotInCatalogue)
	})
	t.Run("store path smuggling refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupCertificates(t, e, "sensitive-data")
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{"path": "/etc/ssl"}, nil))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("unknown store enum refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupCertificates(t, e, "sensitive-data")
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{"store": "user"}, nil))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("null cursor refused by schema", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupCertificates(t, e, "sensitive-data")
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{"cursor": nil}, nil))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodeParametersInvalid)
	})
	t.Run("read-only job carrying authorisation refused", func(t *testing.T) {
		e := newEnv(t)
		recorder := setupCertificates(t, e, "sensitive-data")
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, certificatesEnvelope(t, e, map[string]any{}, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertCertificatesRefusal(t, e, recorder, rejection.CodeOperatorAuthorisationMismatch)
	})
}

func TestCertificatesInventoryRateLimitBurst(t *testing.T) {
	e := newEnv(t)
	recorder := setupCertificates(t, e, "sensitive-data")
	var envelopes [][]byte
	for n := 1; n <= 6; n++ {
		envelopes = append(envelopes, certificatesEnvelope(t, e, map[string]any{}, func(m map[string]any) {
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
