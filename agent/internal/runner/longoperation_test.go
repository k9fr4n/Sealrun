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
// standalone rule: a long-operation command (injected contract
// with an operation family) is refused
// operation_channel_unavailable after the catalogue and policy
// load gates, audited once, and never executed. Production
// contracts carry no family, so this is generic machinery
// proven with the pinned future contracts.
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
	contracts, err := catalogue.NewContracts(catalogue.FutureContracts()...)
	if err != nil {
		t.Fatal(err)
	}
	cfg := f.config(reg, `{"service_name":"svc1"}`)
	cfg.Contracts = contracts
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
