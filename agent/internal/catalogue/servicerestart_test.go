package catalogue

// Issue #41: the exact service.restart catalogue declaration.
// Every divergence is catalogue_invalid at acceptance; the
// exact declaration verifies.

import (
	"testing"

	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

const serviceRestartSchemaRaw = `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":128}},"required":["service_name"],"additional_properties":false}`

func serviceRestartCommandRaw(platforms, risk, timeout, schema string) string {
	return cmdWith(`"service.restart"`, platforms, risk, timeout, schema)
}

func exactServiceRestartRaw() string {
	return serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", serviceRestartSchemaRaw)
}

func TestServiceRestartExactDeclarationAccepted(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"exact", exactServiceRestartRaw()},
		{"timeout at cap 120", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "120", serviceRestartSchemaRaw)},
		{"platform order swapped", serviceRestartCommandRaw(`["windows","linux"]`, `"sensitive"`, "30", serviceRestartSchemaRaw)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := payloadWithCommands(1, "2026-01-01T00:00:00Z", "["+tc.raw+"]")
			cat, err := Verify(signedEnvelope(payload), defaultTrust(t))
			if err != nil {
				t.Fatalf("exact declaration rejected: %v", err)
			}
			cmd, ok := cat.Lookup("service.restart")
			if !ok || cmd.Risk != "sensitive" {
				t.Fatalf("lookup = %+v ok=%v", cmd, ok)
			}
			if !ValidServiceRestartDeclaration(cmd) {
				t.Error("predicate false for accepted exact declaration")
			}
		})
	}
}

func TestServiceRestartDivergencesRejectedAtAcceptance(t *testing.T) {
	wider := `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":128},"force":{"type":"boolean"}},"required":["service_name"],"additional_properties":false}`
	optional := `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":128}},"required":[],"additional_properties":false}`
	noBounds := `{"type":"object","properties":{"service_name":{"type":"string"}},"required":["service_name"],"additional_properties":false}`
	longMax := `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":129}},"required":["service_name"],"additional_properties":false}`
	shortMax := `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":64}},"required":["service_name"],"additional_properties":false}`
	noMin := `{"type":"object","properties":{"service_name":{"type":"string","max_length":128}},"required":["service_name"],"additional_properties":false}`
	integerName := `{"type":"object","properties":{"service_name":{"type":"integer"}},"required":["service_name"],"additional_properties":false}`
	enumName := `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":128,"enum":["sshd"]}},"required":["service_name"],"additional_properties":false}`
	cases := []struct {
		name string
		raw  string
	}{
		{"read-only risk", serviceRestartCommandRaw(`["linux","windows"]`, `"read-only"`, "30", serviceRestartSchemaRaw)},
		{"missing windows", serviceRestartCommandRaw(`["linux"]`, `"sensitive"`, "30", serviceRestartSchemaRaw)},
		{"missing linux", serviceRestartCommandRaw(`["windows"]`, `"sensitive"`, "30", serviceRestartSchemaRaw)},
		{"extra darwin platform", serviceRestartCommandRaw(`["linux","windows","darwin"]`, `"sensitive"`, "30", serviceRestartSchemaRaw)},
		{"timeout above cap", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "121", serviceRestartSchemaRaw)},
		{"timeout far above cap", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "3600", serviceRestartSchemaRaw)},
		{"timeout zero", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "0", serviceRestartSchemaRaw)},
		{"extra property", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", wider)},
		{"optional service_name", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", optional)},
		{"no length bounds", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", noBounds)},
		{"max_length 129", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", longMax)},
		{"max_length 64", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", shortMax)},
		{"missing min_length", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", noMin)},
		{"integer service_name", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", integerName)},
		{"enum-narrowed service_name", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", enumName)},
		{"empty schema", serviceRestartCommandRaw(`["linux","windows"]`, `"sensitive"`, "30", emptySchemaRaw)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload := payloadWithCommands(1, "2026-01-01T00:00:00Z", "["+tc.raw+"]")
			cat, err := Verify(signedEnvelope(payload), defaultTrust(t))
			assertRejected(t, cat, err, rejection.CodeCatalogueInvalid)
		})
	}
}

func TestServiceRestartDeclarationPredicateOtherCommandsUnaffected(t *testing.T) {
	// The predicate constrains only service.restart: other
	// commands keep their existing declaration freedom.
	cmd := Command{ID: "system.info", Risk: "read-only", Platforms: []string{"linux"}, MaxTimeoutSeconds: 3600}
	if !ValidServiceRestartDeclaration(cmd) {
		t.Error("predicate constrained a non-service.restart command")
	}
	exact := Command{
		ID: "service.restart", Risk: "sensitive",
		Platforms: []string{"linux", "windows"}, MaxTimeoutSeconds: 30,
		Parameters: Schema{
			Type: "object",
			Properties: map[string]Property{
				"service_name": {Type: "string", MinLength: intPtr(1), MaxLength: intPtr(128)},
			},
			Required:             []string{"service_name"},
			AdditionalProperties: false,
		},
	}
	if !ValidServiceRestartDeclaration(exact) {
		t.Error("hand-built exact declaration rejected by predicate")
	}
	exact.MaxTimeoutSeconds = 121
	if ValidServiceRestartDeclaration(exact) {
		t.Error("timeout 121 accepted by predicate")
	}
}
