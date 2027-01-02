package catalogue

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

type futureVectorRow struct {
	ID                  string   `json:"id"`
	SchemaVersion       int      `json:"schema_version"`
	Risk                string   `json:"risk"`
	DataSensitivity     string   `json:"data_sensitivity"`
	Platforms           []string `json:"platforms"`
	HelperOperation     string   `json:"helper_operation"`
	OperationFamily     *string  `json:"operation_family"`
	TimeoutSeconds      int      `json:"timeout_seconds"`
	OutputCapBytes      int      `json:"output_cap_bytes"`
	RateIntervalSeconds int      `json:"rate_interval_seconds"`
	RateBurst           int      `json:"rate_burst"`
}

// TestFutureContractsVectors executes the operations-vectors
// registry rows (issue #70: four rows are now production
// entries; issue #71: process.terminate joined them; issue
// #72: updates.install joined them, none remains future)
// and proves every row matches the production registry and
// every invariant holds (burst 1 sensitive, burst 5
// operate, the single reboot_cancel helper exception with
// no family).
func TestFutureContractsVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/operations-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Registry []futureVectorRow `json:"registry"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("vectors: %v", err)
	}
	if len(file.Registry) != 6 {
		t.Fatalf("registry rows = %d, want 6", len(file.Registry))
	}
	future := FutureContracts()
	if len(future) != 0 {
		t.Fatalf("FutureContracts = %d, want 0 (all production)", len(future))
	}
	byID := map[string]Contract{}
	for _, c := range future {
		byID[c.ID] = c
	}
	for _, row := range file.Registry {
		c, inFuture := byID[row.ID]
		if !inFuture {
			// Production rows (issue #70): check against the
			// production registry instead.
			pc, present := ProductionContracts().Lookup(row.ID)
			if !present {
				t.Fatalf("registry row %s is in neither FutureContracts nor production", row.ID)
			}
			c = pc
		}
		family := ""
		if row.OperationFamily != nil {
			family = *row.OperationFamily
		}
		if c.SchemaVersion != row.SchemaVersion || c.Risk != row.Risk ||
			c.DataSensitivity != row.DataSensitivity || !slices.Equal(c.Platforms, row.Platforms) ||
			c.HelperOperation != row.HelperOperation || c.OperationFamily != family ||
			c.TimeoutCapSeconds != row.TimeoutSeconds || c.OutputCapBytes != row.OutputCapBytes ||
			c.RateIntervalSeconds != row.RateIntervalSeconds || c.RateBurst != row.RateBurst {
			t.Errorf("%s: contract %+v disagrees with vector row %+v", row.ID, c, row)
		}
		if inFuture {
			if _, present := ProductionContracts().Lookup(row.ID); present {
				t.Errorf("%s must not be in the production registry (still future)", row.ID)
			}
		}
	}
	if _, err := NewContracts(future...); err != nil {
		t.Fatalf("remaining pinned entries must validate as a set: %v", err)
	}
}

func TestContractBurstAndFamilyInvariants(t *testing.T) {
	base := func() Contract {
		return Contract{
			ID: "test.write", SchemaVersion: 1, Risk: RiskSensitive,
			DataSensitivity: SensitivityOperational, Platforms: []string{"linux"},
			TimeoutCapSeconds: 30, OutputCapBytes: 16384, RateIntervalSeconds: 60, RateBurst: 1,
			Parameters: Schema{Type: "object", Properties: map[string]Property{}, Required: []string{}},
		}
	}
	cases := []struct {
		name   string
		mutate func(*Contract)
	}{
		{"sensitive burst 5", func(c *Contract) { c.RateBurst = 5 }},
		{"sensitive burst 0", func(c *Contract) { c.RateBurst = 0 }},
		{"family unknown", func(c *Contract) {
			c.OperationFamily = "deploy"
			c.HelperOperation = "start_service"
		}},
		{"family without helper", func(c *Contract) { c.OperationFamily = OperationFamilyServiceControl }},
		{"family on read-only", func(c *Contract) {
			c.Risk = RiskReadOnly
			c.RateBurst = 5
			c.OperationFamily = OperationFamilyServiceControl
			c.HelperOperation = "start_service"
		}},
	}
	for _, tc := range cases {
		c := base()
		tc.mutate(&c)
		if _, err := NewContracts(c); err == nil {
			t.Errorf("%s: want validation failure", tc.name)
		}
	}
	// The single pinned exception: system.reboot_cancel is
	// operate with a helper operation and no family; any other
	// operate-with-helper entry fails.
	c := base()
	c.ID = RebootCancelCommandID
	c.Risk = RiskOperate
	c.RateBurst = 5
	c.HelperOperation = RebootCancelHelperOperation
	if _, err := NewContracts(c); err != nil {
		t.Fatalf("reboot_cancel exception must validate: %v", err)
	}
	c2 := c
	c2.ID = "system.other_cancel"
	if _, err := NewContracts(c2); err == nil {
		t.Fatal("operate with helper outside the exception must fail")
	}
	c3 := c
	c3.OperationFamily = OperationFamilySystemReboot
	if _, err := NewContracts(c3); err == nil {
		t.Fatal("reboot_cancel with a family must fail")
	}
	// Production invariants (issues #70/#71): sensitive burst
	// 1, non-sensitive burst 5; only the four long-operation
	// commands carry a family, reboot_cancel carries none.
	for _, id := range ProductionContracts().IDs() {
		contract, _ := ProductionContracts().Lookup(id)
		switch id {
		case "service.start", "service.stop":
			if contract.OperationFamily != OperationFamilyServiceControl {
				t.Errorf("%s: family = %q, want service_control", id, contract.OperationFamily)
			}
		case "system.reboot":
			if contract.OperationFamily != OperationFamilySystemReboot {
				t.Errorf("%s: family = %q, want system_reboot", id, contract.OperationFamily)
			}
		case "process.terminate":
			if contract.OperationFamily != OperationFamilyProcessTerminate {
				t.Errorf("%s: family = %q, want process_terminate", id, contract.OperationFamily)
			}
		case "updates.install":
			if contract.OperationFamily != OperationFamilyUpdatesInstall {
				t.Errorf("%s: family = %q, want updates_install", id, contract.OperationFamily)
			}
		default:
			if contract.OperationFamily != "" {
				t.Errorf("%s: production contract must have no family", id)
			}
		}
		want := 5
		if contract.Risk == RiskSensitive {
			want = 1
		}
		if contract.RateBurst != want {
			t.Errorf("%s: burst = %d, want %d", id, contract.RateBurst, want)
		}
	}
}
