package runner

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// TestStandaloneLongCommandRefused proves the phase-4B
// standalone rule: a long-operation command is refused
// operation_channel_unavailable after the catalogue and policy
// load gates, audited once, and never executed. Since issue
// #70 service.start is a production contract with a family,
// so the production registry drives this test directly.
func TestStandaloneLongCommandRefused(t *testing.T) {
	f := newFixture(t)
	f.writeTrustValid(t)
	schema := `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":128}},"required":["service_name"],"additional_properties":false}`
	payload := []byte(fmt.Sprintf(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"service.start","platforms":["linux","windows"],"risk":"sensitive","max_timeout_seconds":120,"parameters":%s,"schema_version":1,"data_sensitivity":"operational","max_output_bytes":16384}]}`,
		schema))
	if err := os.WriteFile(f.cataloguePath, signEnvelope(t, f.priv, payload), 0o644); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, "version: 3\nmode: operate\nallowed_commands: [service.start]\n")
	fake := &fakeCommand{id: "service.start", data: map[string]any{}}
	reg := registryWith(t, fake)
	cfg := f.config(reg, `{"service_name":"svc1"}`)
	cfg.Contracts = catalogue.ProductionContracts()
	r := New(cfg)
	res := r.Run(context.Background(), "service.start")
	_ = r.Close()
	assertEnvelope(t, res, "rejected", 3, rejection.CodeOperationChannelUnavailable)
	assertNotExecuted(t, fake)
	entries := readAuditEntries(t, f.auditPath())
	found := false
	for _, ev := range entries {
		if ev.ReasonCode == rejection.CodeOperationChannelUnavailable && ev.CommandID == "service.start" {
			found = true
		}
	}
	if !found {
		t.Fatalf("audit entries %v, want one operation_channel_unavailable rejection", entries)
	}
}

// TestStandaloneRebootCancelRefused proves the issue #70
// standalone rule for the operate cancel command: refused
// operation_channel_unavailable after policy load, never
// executed (operation state is a managed-mode contract).
func TestStandaloneRebootCancelRefused(t *testing.T) {
	f := newFixture(t)
	f.writeTrustValid(t)
	schema := `{"type":"object","properties":{"operation_id":{"type":"string","min_length":1,"max_length":36}},"required":["operation_id"],"additional_properties":false}`
	payload := []byte(fmt.Sprintf(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"system.reboot_cancel","platforms":["linux","windows"],"risk":"operate","max_timeout_seconds":30,"parameters":%s,"schema_version":1,"data_sensitivity":"operational","max_output_bytes":16384}]}`,
		schema))
	if err := os.WriteFile(f.cataloguePath, signEnvelope(t, f.priv, payload), 0o644); err != nil {
		t.Fatal(err)
	}
	f.writePolicy(t, "version: 3\nmode: operate\nallowed_commands: [system.reboot_cancel]\n")
	fake := &fakeCommand{id: "system.reboot_cancel", data: map[string]any{}}
	reg := registryWith(t, fake)
	cfg := f.config(reg, `{"operation_id":"11111111-1111-4111-8111-111111111111"}`)
	cfg.Contracts = catalogue.ProductionContracts()
	r := New(cfg)
	res := r.Run(context.Background(), "system.reboot_cancel")
	_ = r.Close()
	assertEnvelope(t, res, "rejected", 3, rejection.CodeOperationChannelUnavailable)
	assertNotExecuted(t, fake)
}

// TestRunJobExecuteErrorCodeMapping pins the runner mapping
// the cancel command relies on (issue #70): an Execute error
// carrying a pinned code becomes a completed failed outcome
// (exit 1) with that code preserved in job mode — running is
// already durable there, so a rejected record (which requires
// null started_at) is impossible after execution starts;
// standalone mode maps the same errors to failed(exit 1)
// except parameters_invalid, which is rejected(exit 3).
func TestRunJobExecuteErrorCodeMapping(t *testing.T) {
	for _, code := range []string{rejection.CodeOperationNotFound, rejection.CodeOperationNotCancellable, rejection.CodeExecutionFailed} {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", err: rejection.New(code, "test outcome")}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
		assertEnvelope(t, out.Result, "failed", 1, code)
		if out.Event != "execution" {
			t.Errorf("%s: event = %q, want execution", code, out.Event)
		}
	}
}
