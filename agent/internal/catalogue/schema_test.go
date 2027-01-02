package catalogue

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func floatPtr(f float64) *float64 { return &f }
func intPtr(i int) *int           { return &i }

func fullSchema() Schema {
	return Schema{
		Type: "object",
		Properties: map[string]Property{
			"name":  {Type: "string", MinLength: intPtr(2), MaxLength: intPtr(4), Enum: []json.RawMessage{json.RawMessage(`"ab"`), json.RawMessage(`"éé"`), json.RawMessage(`"abc"`)}},
			"count": {Type: "integer", Minimum: floatPtr(0), Maximum: floatPtr(10)},
			"ratio": {Type: "number", Minimum: floatPtr(0.5), Maximum: floatPtr(2.5), Enum: []json.RawMessage{json.RawMessage(`1.0`), json.RawMessage(`2`)}},
			"score": {Type: "number", Minimum: floatPtr(0.5), Maximum: floatPtr(2.5)},
			"flag":  {Type: "boolean"},
			"any":   {Type: "string"},
		},
		Required:             []string{"name", "count"},
		AdditionalProperties: false,
	}
}

func TestValidateParametersPositives(t *testing.T) {
	schema := fullSchema()
	tests := []struct {
		name   string
		params string
	}{
		{"required only, optional omitted", `{"name":"ab","count":5}`},
		{"all types at inclusive bounds", `{"name":"éé","count":0,"ratio":1,"score":0.5,"flag":true,"any":"x"}`},
		{"upper bounds inclusive", `{"name":"abc","count":10,"ratio":2,"score":2.5,"flag":false}`},
		{"number enum numeric equality 1 vs 1.0", `{"name":"ab","count":1,"ratio":1}`},
		{"number enum exact 2", `{"name":"ab","count":1,"ratio":2.0}`},
		{"string length counted in code points: 2 multibyte chars ok", `{"name":"éé","count":1}`},
		{"integer negative zero?", `{"name":"ab","count":0}`},
		{"empty-ish optional string without constraints", `{"name":"ab","count":1,"any":""}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateParameters(schema, json.RawMessage(tc.params)); err != nil {
				t.Errorf("ValidateParameters(%s) = %v, want nil", tc.params, err)
			}
		})
	}
	// Empty schema (system.info): {} accepted.
	empty := Schema{Type: "object", Properties: map[string]Property{}, Required: []string{}, AdditionalProperties: false}
	if err := ValidateParameters(empty, json.RawMessage(`{}`)); err != nil {
		t.Errorf("empty schema {}: %v", err)
	}
	if err := ValidateParameters(empty, json.RawMessage("  { }\n")); err != nil {
		t.Errorf("empty schema whitespace {}: %v", err)
	}
}

func TestValidateParametersNegatives(t *testing.T) {
	schema := fullSchema()
	big := `{"name":"ab","count":1,"any":"` + strings.Repeat("x", 70000) + `"}`
	tests := []struct {
		name   string
		params string
	}{
		// Row 18
		{"not an object array", `[]`},
		{"not an object scalar", `42`},
		{"not an object string", `"x"`},
		{"null document", `null`},
		{"empty input", ``},
		{"duplicate key", `{"name":"ab","name":"ab","count":1}`},
		{"trailing data", `{"name":"ab","count":1} {}`},
		{"trailing garbage", `{"name":"ab","count":1} x`},
		{"over 64KiB", big},
		{"missing required name", `{"count":1}`},
		{"missing required count", `{"name":"ab"}`},
		{"unknown property", `{"name":"ab","count":1,"surprise":true}`},
		{"null value for required property", `{"name":null,"count":1}`},
		{"null value for optional property", `{"name":"ab","count":1,"flag":null}`},
		{"nested object value for string", `{"name":{"x":1},"count":1}`},
		{"array value for integer", `{"name":"ab","count":[1]}`},
		// Row 19
		{"1.0 for integer", `{"name":"ab","count":1.0}`},
		{"1e2 for integer", `{"name":"ab","count":1e2}`},
		{"string for integer", `{"name":"ab","count":"1"}`},
		{"bool for integer", `{"name":"ab","count":true}`},
		{"integer overflow int64", `{"name":"ab","count":9223372036854775808}`},
		{"1e999 for number", `{"name":"ab","count":1,"ratio":1e999}`},
		{"1e-999 underflow for number", `{"name":"ab","count":1,"ratio":1e-999}`},
		{"string for number", `{"name":"ab","count":1,"ratio":"1"}`},
		{"string below min_length multibyte", `{"name":"é","count":1}`},
		{"string above max_length multibyte", `{"name":"ééééé","count":1}`},
		{"string below min_length ascii", `{"name":"a","count":1}`},
		{"number below minimum", `{"name":"ab","count":1,"ratio":0.4}`},
		{"number above maximum", `{"name":"ab","count":1,"ratio":2.6}`},
		{"integer below minimum", `{"name":"ab","count":-1}`},
		{"integer above maximum", `{"name":"ab","count":11}`},
		{"value not in string enum", `{"name":"xy","count":1}`},
		{"value not in number enum", `{"name":"ab","count":1,"ratio":1.5}`},
		{"1 for boolean", `{"name":"ab","count":1,"flag":1}`},
		{"string for boolean", `{"name":"ab","count":1,"flag":"true"}`},
		{"number for string", `{"name":7,"count":1}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateParameters(schema, json.RawMessage(tc.params))
			if err == nil {
				t.Fatalf("ValidateParameters(%s) accepted, want parameters_invalid", tc.params)
			}
			if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
				t.Errorf("code = %q, want %q (err %v)", got, rejection.CodeParametersInvalid, err)
			}
			// Messages name the property but never echo values: the
			// string bounds cases must not contain the offending value.
			if strings.Contains(err.Error(), "ééééé") {
				t.Errorf("error echoes parameter value: %v", err)
			}
		})
	}
}

func TestValidateParametersHandBuiltInvalidSchemas(t *testing.T) {
	base := func() Schema {
		return Schema{
			Type: "object",
			Properties: map[string]Property{
				"p": {Type: "string"},
			},
			Required:             []string{},
			AdditionalProperties: false,
		}
	}
	tests := []struct {
		name   string
		schema Schema
	}{
		{"wrong type", func() Schema { s := base(); s.Type = "array"; return s }()},
		{"empty type", Schema{Properties: map[string]Property{}, AdditionalProperties: false}},
		{"additional_properties true", func() Schema { s := base(); s.AdditionalProperties = true; return s }()},
		{"unknown property type", func() Schema { s := base(); s.Properties["p"] = Property{Type: "object"}; return s }()},
		{"empty property type", func() Schema { s := base(); s.Properties["p"] = Property{}; return s }()},
		{"minimum greater than maximum", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "integer", Minimum: floatPtr(10), Maximum: floatPtr(5)}
			return s
		}()},
		{"min_length greater than max_length", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "string", MinLength: intPtr(5), MaxLength: intPtr(2)}
			return s
		}()},
		{"minimum on string property", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "string", Minimum: floatPtr(1)}
			return s
		}()},
		{"min_length on integer property", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "integer", MinLength: intPtr(1)}
			return s
		}()},
		{"enum on boolean", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "boolean", Enum: []json.RawMessage{json.RawMessage(`true`)}}
			return s
		}()},
		{"empty enum", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "string", Enum: []json.RawMessage{}}
			return s
		}()},
		{"duplicated enum", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "string", Enum: []json.RawMessage{json.RawMessage(`"a"`), json.RawMessage(`"a"`)}}
			return s
		}()},
		{"enum violating bounds", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "integer", Minimum: floatPtr(5), Enum: []json.RawMessage{json.RawMessage(`3`)}}
			return s
		}()},
		{"required undeclared", func() Schema { s := base(); s.Required = []string{"nope"}; return s }()},
		{"required duplicated", func() Schema { s := base(); s.Required = []string{"p", "p"}; return s }()},
		{"invalid property name", func() Schema {
			s := base()
			s.Properties = map[string]Property{"Bad-Name": {Type: "string"}}
			return s
		}()},
		{"non-finite bound", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "number", Minimum: floatPtr(math.Inf(1))}
			return s
		}()},
		{"NaN bound", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "number", Minimum: floatPtr(math.NaN())}
			return s
		}()},
		{"fractional integer bound", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "integer", Minimum: floatPtr(1.5)}
			return s
		}()},
		{"length bound out of range", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "string", MinLength: intPtr(70000)}
			return s
		}()},
		{"enum raw wrong type", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "integer", Enum: []json.RawMessage{json.RawMessage(`"x"`)}}
			return s
		}()},
		{"enum raw not json", func() Schema {
			s := base()
			s.Properties["p"] = Property{Type: "string", Enum: []json.RawMessage{json.RawMessage(`nope`)}}
			return s
		}()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateParameters(tc.schema, json.RawMessage(`{"p":"x"}`))
			if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
				t.Errorf("code = %q, want %q (err %v)", got, rejection.CodeParametersInvalid, err)
			}
		})
	}
}

func TestValidateParametersDepthLimit(t *testing.T) {
	schema := fullSchema()
	// A nested value deeper than 16 must fail parameters_invalid, not
	// panic (it is also a type mismatch, but depth is checked first).
	deep := `{"name":"ab","count":1,"any":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}`
	err := ValidateParameters(schema, json.RawMessage(deep))
	if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
		t.Errorf("deep params code = %q, want parameters_invalid (err %v)", got, err)
	}
	// BOM and invalid UTF-8 params.
	withBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"name":"ab","count":1}`)...)
	if err := ValidateParameters(schema, withBOM); rejection.CodeOf(err) != rejection.CodeParametersInvalid {
		t.Errorf("BOM params code = %q", rejection.CodeOf(err))
	}
}

func TestValidateParametersArrayItemEnum(t *testing.T) {
	schema := Schema{
		Type: "object",
		Properties: map[string]Property{
			"tags": {
				Type: "array",
				Items: &Property{
					Type: "string",
					Enum: []json.RawMessage{json.RawMessage(`"a"`), json.RawMessage(`"b"`)},
				},
			},
		},
		Required:             []string{"tags"},
		AdditionalProperties: false,
	}
	if err := ValidateParameters(schema, json.RawMessage(`{"tags":["a","b"]}`)); err != nil {
		t.Errorf("allowed enum items rejected: %v", err)
	}
	err := ValidateParameters(schema, json.RawMessage(`{"tags":["a","c"]}`))
	if err == nil {
		t.Fatal("array item outside items.enum accepted, want parameters_invalid")
	}
	if got := rejection.CodeOf(err); got != rejection.CodeParametersInvalid {
		t.Errorf("code = %q, want %q", got, rejection.CodeParametersInvalid)
	}
	if strings.Contains(err.Error(), `"c"`) || strings.Contains(err.Error(), "c]") {
		t.Errorf("error echoes item value: %v", err)
	}
}
