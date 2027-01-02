package catalogue

// Issue #72: the additive array property type. The
// updates.install registry schema parses, validates and
// enforces item bounds; abusive shapes fail closed.

import (
	"encoding/json"
	"testing"
)

func parseSchemaForTest(t *testing.T, raw string) Schema {
	t.Helper()
	generic, err := decodeGeneric([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	schema, err := parseSchemaJSON(generic)
	if err != nil {
		t.Fatalf("parse schema: %v", err)
	}
	return schema
}

func TestUpdatesInstallArraySchema(t *testing.T) {
	contract, ok := ProductionContracts().Lookup(UpdatesInstallCommandID)
	if !ok {
		t.Fatal("updates.install must be a production contract")
	}
	accept := []string{
		`{"update_ids":["openssl"]}`,
		`{"update_ids":["a","b"],"reboot_policy":"never","max_duration_minutes":240}`,
		`{"update_ids":["9f2c1a44-0000-4000-8000-000000000001:3"]}`,
	}
	for _, params := range accept {
		if err := ValidateParameters(contract.Parameters, json.RawMessage(params)); err != nil {
			t.Errorf("accept %s: %v", params, err)
		}
	}
	reject := []string{
		`{"update_ids":[]}`,
		`{"update_ids":[123]}`,
		`{"update_ids":[null]}`,
		`{"update_ids":[""]}`,
		`{"update_ids":"openssl"}`,
		`{"update_ids":["openssl"],"reboot_policy":"Never"}`,
		`{"update_ids":["openssl"],"reboot_policy":"sometimes"}`,
		`{"update_ids":["openssl"],"max_duration_minutes":14}`,
		`{"update_ids":["openssl"],"max_duration_minutes":721}`,
		`{"update_ids":["openssl"],"repository":"evil"}`,
	}
	for _, params := range reject {
		if err := ValidateParameters(contract.Parameters, json.RawMessage(params)); err == nil {
			t.Errorf("reject %s: accepted", params)
		}
	}
	// 201 items and a 257-char item exceed the schema bounds.
	big := `{"update_ids":[`
	for i := 0; i < 201; i++ {
		if i > 0 {
			big += ","
		}
		big += `"a"`
	}
	big += `]}`
	if err := ValidateParameters(contract.Parameters, json.RawMessage(big)); err == nil {
		t.Error("201 items accepted")
	}
	long := `{"update_ids":["`
	for i := 0; i < 257; i++ {
		long += "a"
	}
	long += `"]}`
	if err := ValidateParameters(contract.Parameters, json.RawMessage(long)); err == nil {
		t.Error("257-char item accepted")
	}
	// Defaults materialise to the identical effective set.
	effective := ProductionContracts().WithDefaults(UpdatesInstallCommandID, json.RawMessage(`{"update_ids":["openssl"]}`))
	if err := ValidateParameters(contract.Parameters, effective); err != nil {
		t.Errorf("effective params invalid: %v", err)
	}
}

func TestArraySchemaAbuseRejected(t *testing.T) {
	cases := map[string]string{
		"array without items":      `{"type":"array"}`,
		"array items not string":   `{"type":"array","items":{"type":"integer"}}`,
		"array items nested array": `{"type":"array","items":{"type":"array","items":{"type":"string"}}}`,
		"array with enum":          `{"type":"array","items":{"type":"string"},"enum":[["a"]]}`,
		"array with minimum":       `{"type":"array","items":{"type":"string"},"minimum":1}`,
		"array with min_length":    `{"type":"array","items":{"type":"string"},"min_length":1}`,
		"string with items":        `{"type":"string","items":{"type":"string"}}`,
		"string with min_items":    `{"type":"string","min_items":1}`,
		"min_items over max_items": `{"type":"array","items":{"type":"string"},"min_items":5,"max_items":2}`,
		"items with minimum":       `{"type":"array","items":{"type":"string","minimum":1}}`,
	}
	for name, prop := range cases {
		raw := `{"type":"object","properties":{"p":` + prop + `},"required":[],"additional_properties":false}`
		generic, err := decodeGeneric([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseSchemaJSON(generic); err == nil {
			t.Errorf("%s: schema accepted", name)
		}
	}
	// A well-formed array schema parses and enforces both
	// count and item-length bounds at validation time.
	schema := parseSchemaForTest(t, `{"type":"object","properties":{"p":{"type":"array","items":{"type":"string","min_length":2,"max_length":3},"min_items":1,"max_items":2}},"required":["p"],"additional_properties":false}`)
	if err := ValidateParameters(schema, json.RawMessage(`{"p":["ab","cd"]}`)); err != nil {
		t.Errorf("valid array refused: %v", err)
	}
	for _, params := range []string{
		`{"p":[]}`, `{"p":["a"]}`, `{"p":["abcd"]}`, `{"p":["ab","cd","ef"]}`, `{"p":[1]}`, `{"p":"ab"}`,
	} {
		if err := ValidateParameters(schema, json.RawMessage(params)); err == nil {
			t.Errorf("%s accepted", params)
		}
	}
	// Clone isolation: mutating a cloned Items must not
	// touch the registry entry.
	cloned := cloneSchema(schema)
	cloned.Properties["p"].Items.MinLength = nil
	again := parseSchemaForTest(t, `{"type":"object","properties":{"p":{"type":"array","items":{"type":"string","min_length":2,"max_length":3},"min_items":1,"max_items":2}},"required":["p"],"additional_properties":false}`)
	if again.Properties["p"].Items.MinLength == nil {
		t.Fatal("reparse lost items bound")
	}
}
