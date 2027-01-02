// Parameter-schema subset and parameter validation.
//
// This is not full JSON Schema: a closed, flat subset sufficient for
// typed native commands, with no $ref, no formats, no patterns, and no
// nested objects or arrays in v0.1. A schema object has exactly the keys
// type ("object"), properties, required, and additional_properties
// (exactly false). Property schemas declare one of string, integer,
// number or boolean, with strictly applicable constraints only.
package catalogue

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strconv"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	maxProperties    = 64
	maxRequired      = 64
	maxEnumValues    = 64
	maxLengthBound   = 65536
	maxParamsBytes   = 64 << 10 // 64 KiB
	maxParamsDepth   = 16
	maxAbsBoundFloat = 9007199254740992.0 // 2^53
)

// Schema is the declared parameter schema of one catalogue command.
type Schema struct {
	Type                 string // always "object" in v0.1
	Properties           map[string]Property
	Required             []string
	AdditionalProperties bool // always false in v0.1
}

// Property is one declared parameter property.
type Property struct {
	Type      string            // string | integer | number | boolean | array
	Enum      []json.RawMessage // nil when undeclared
	Minimum   *float64          // inclusive; integer/number only
	Maximum   *float64          // inclusive; integer/number only
	MinLength *int              // in code points; string only
	MaxLength *int              // in code points; string only
	// Items, MinItems and MaxItems apply only to array
	// properties (additive schema-language extension of issue
	// #72, catalogue format_version stays 2): Items is the
	// string-typed item property, MinItems/MaxItems bound the
	// item count. enum/minimum/maximum/min_length/max_length
	// never apply to an array property itself.
	Items    *Property
	MinItems *int
	MaxItems *int
}

// isPropertyName reports whether s matches ^[a-z][a-z0-9_]{0,63}$.
func isPropertyName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// parseSchemaJSON parses and fully validates one parameter-schema object
// from its generic decoded form. Plain errors are returned; the caller
// wraps them with catalogue_invalid.
func parseSchemaJSON(v any) (Schema, error) {
	obj, ok := asObject(v)
	if !ok {
		return Schema{}, fmt.Errorf("parameters schema is not an object")
	}
	keys := keySet("type", "properties", "required", "additional_properties")
	if err := checkObjectKeys(obj, keys, keys); err != nil {
		return Schema{}, fmt.Errorf("parameters schema: %v", err)
	}
	typ, ok := asString(obj["type"])
	if !ok {
		return Schema{}, fmt.Errorf("parameters schema type is not a string")
	}
	if typ != "object" {
		return Schema{}, fmt.Errorf("parameters schema type %q is not \"object\"", typ)
	}
	additional, ok := obj["additional_properties"].(bool)
	if !ok {
		return Schema{}, fmt.Errorf("additional_properties is not a boolean")
	}
	if additional {
		return Schema{}, fmt.Errorf("additional_properties must be false in v0.1")
	}
	propsObj, ok := asObject(obj["properties"])
	if !ok {
		return Schema{}, fmt.Errorf("properties is not an object")
	}
	if len(propsObj) > maxProperties {
		return Schema{}, fmt.Errorf("properties has %d entries, max %d", len(propsObj), maxProperties)
	}
	properties := make(map[string]Property, len(propsObj))
	for name, rawProp := range propsObj {
		if !isPropertyName(name) {
			return Schema{}, fmt.Errorf("invalid property name %q", name)
		}
		prop, err := parsePropertyJSON(rawProp)
		if err != nil {
			return Schema{}, fmt.Errorf("property %q: %v", name, err)
		}
		properties[name] = prop
	}
	reqArr, ok := asArray(obj["required"])
	if !ok {
		return Schema{}, fmt.Errorf("required is not an array")
	}
	if len(reqArr) > maxRequired {
		return Schema{}, fmt.Errorf("required has %d entries, max %d", len(reqArr), maxRequired)
	}
	required := make([]string, 0, len(reqArr))
	seen := make(map[string]struct{}, len(reqArr))
	for _, elem := range reqArr {
		name, ok := asString(elem)
		if !ok {
			return Schema{}, fmt.Errorf("required entry is not a string")
		}
		if _, dup := seen[name]; dup {
			return Schema{}, fmt.Errorf("required entry %q is duplicated", name)
		}
		seen[name] = struct{}{}
		if _, declared := properties[name]; !declared {
			return Schema{}, fmt.Errorf("required entry %q is not a declared property", name)
		}
		required = append(required, name)
	}
	schema := Schema{
		Type:                 "object",
		Properties:           properties,
		Required:             required,
		AdditionalProperties: false,
	}
	if err := validateSchema(schema); err != nil {
		return Schema{}, err
	}
	return schema, nil
}

// parsePropertyJSON parses one property schema from its generic decoded
// form. Applicability is strict: an inapplicable constraint is an error,
// not ignored.
func parsePropertyJSON(v any) (Property, error) {
	obj, ok := asObject(v)
	if !ok {
		return Property{}, fmt.Errorf("property schema is not an object")
	}
	allowed := keySet("type", "enum", "minimum", "maximum", "min_length", "max_length", "items", "min_items", "max_items")
	requiredKeys := keySet("type")
	if err := checkObjectKeys(obj, allowed, requiredKeys); err != nil {
		return Property{}, err
	}
	typ, ok := asString(obj["type"])
	if !ok {
		return Property{}, fmt.Errorf("type is not a string")
	}
	switch typ {
	case "string", "integer", "number", "boolean", "array":
	default:
		return Property{}, fmt.Errorf("type %q is not supported", typ)
	}
	prop := Property{Type: typ}
	_, hasMinimum := obj["minimum"]
	_, hasMaximum := obj["maximum"]
	_, hasMinLength := obj["min_length"]
	_, hasMaxLength := obj["max_length"]
	_, hasEnum := obj["enum"]
	_, hasItems := obj["items"]
	_, hasMinItems := obj["min_items"]
	_, hasMaxItems := obj["max_items"]
	if (hasMinimum || hasMaximum) && typ != "integer" && typ != "number" {
		return Property{}, fmt.Errorf("minimum/maximum apply only to integer and number properties")
	}
	if (hasMinLength || hasMaxLength) && typ != "string" {
		return Property{}, fmt.Errorf("min_length/max_length apply only to string properties")
	}
	if hasEnum && (typ == "boolean" || typ == "array") {
		return Property{}, fmt.Errorf("enum does not apply to boolean or array properties")
	}
	if typ == "array" {
		if !hasItems {
			return Property{}, fmt.Errorf("array property requires an items schema")
		}
	} else if hasItems || hasMinItems || hasMaxItems {
		return Property{}, fmt.Errorf("items/min_items/max_items apply only to array properties")
	}
	if hasItems {
		itemProp, err := parsePropertyJSON(obj["items"])
		if err != nil {
			return Property{}, fmt.Errorf("items: %v", err)
		}
		if itemProp.Type != "string" {
			return Property{}, fmt.Errorf("items type must be string")
		}
		prop.Items = &itemProp
	}
	if hasMinItems {
		bound, err := parseLengthBound(obj["min_items"])
		if err != nil {
			return Property{}, fmt.Errorf("min_items: %v", err)
		}
		prop.MinItems = &bound
	}
	if hasMaxItems {
		bound, err := parseLengthBound(obj["max_items"])
		if err != nil {
			return Property{}, fmt.Errorf("max_items: %v", err)
		}
		prop.MaxItems = &bound
	}
	if hasMinimum {
		bound, err := parseNumberBound(obj["minimum"], typ)
		if err != nil {
			return Property{}, fmt.Errorf("minimum: %v", err)
		}
		prop.Minimum = &bound
	}
	if hasMaximum {
		bound, err := parseNumberBound(obj["maximum"], typ)
		if err != nil {
			return Property{}, fmt.Errorf("maximum: %v", err)
		}
		prop.Maximum = &bound
	}
	if hasMinLength {
		length, err := parseLengthBound(obj["min_length"])
		if err != nil {
			return Property{}, fmt.Errorf("min_length: %v", err)
		}
		prop.MinLength = &length
	}
	if hasMaxLength {
		length, err := parseLengthBound(obj["max_length"])
		if err != nil {
			return Property{}, fmt.Errorf("max_length: %v", err)
		}
		prop.MaxLength = &length
	}
	if hasEnum {
		enumArr, ok := asArray(obj["enum"])
		if !ok {
			return Property{}, fmt.Errorf("enum is not an array")
		}
		if len(enumArr) == 0 {
			return Property{}, fmt.Errorf("enum must not be empty")
		}
		if len(enumArr) > maxEnumValues {
			return Property{}, fmt.Errorf("enum has %d values, max %d", len(enumArr), maxEnumValues)
		}
		enum := make([]json.RawMessage, 0, len(enumArr))
		for _, elem := range enumArr {
			raw, err := marshalGeneric(elem)
			if err != nil {
				return Property{}, fmt.Errorf("enum value: %v", err)
			}
			enum = append(enum, raw)
		}
		prop.Enum = enum
	}
	if err := validateProperty(prop); err != nil {
		return Property{}, err
	}
	return prop, nil
}

func parseNumberBound(v any, propType string) (float64, error) {
	n, ok := asNumber(v)
	if !ok {
		return 0, fmt.Errorf("bound is not a JSON number")
	}
	if propType == "integer" && !isIntegerSyntax(n.String()) {
		return 0, fmt.Errorf("bound %s is not a plain integer", n.String())
	}
	// Compare the exact decimal literal against 2^53 with big.Float:
	// float64 rounding alone would accept 9007199254740993 (= 2^53+1),
	// which rounds down to exactly 2^53.
	exact, _, err := big.ParseFloat(n.String(), 10, 512, big.ToNearestEven)
	if err != nil {
		return 0, fmt.Errorf("bound %s is not a finite number", n.String())
	}
	limit := big.NewFloat(maxAbsBoundFloat)
	if new(big.Float).Abs(exact).Cmp(limit) > 0 {
		return 0, fmt.Errorf("bound %s exceeds 2^53", n.String())
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, fmt.Errorf("bound %s is not a finite number", n.String())
	}
	if math.Abs(f) > maxAbsBoundFloat {
		return 0, fmt.Errorf("bound %s exceeds 2^53", n.String())
	}
	return f, nil
}

func parseLengthBound(v any) (int, error) {
	parsed, err := integerValue(v)
	if err != nil {
		return 0, err
	}
	if parsed < 0 || parsed > maxLengthBound {
		return 0, fmt.Errorf("length bound %d is outside 0..%d", parsed, maxLengthBound)
	}
	return int(parsed), nil
}

// marshalGeneric preserves a decoded scalar as raw JSON (numbers keep
// their exact literal form; strings are quoted without HTML escaping).
func marshalGeneric(v any) (json.RawMessage, error) {
	switch value := v.(type) {
	case json.Number:
		return json.RawMessage(value.String()), nil
	case string:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(value); err != nil {
			return nil, err
		}
		return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
	default:
		raw, err := json.Marshal(v)
		return raw, err
	}
}

// validateSchema checks a hand-built or parsed Schema struct. It fails
// closed on any inconsistency; callers wrap the plain error.
func validateSchema(schema Schema) error {
	if schema.Type != "object" {
		return fmt.Errorf("schema type %q is not \"object\"", schema.Type)
	}
	if schema.AdditionalProperties {
		return fmt.Errorf("additional_properties must be false in v0.1")
	}
	if len(schema.Properties) > maxProperties {
		return fmt.Errorf("schema has %d properties, max %d", len(schema.Properties), maxProperties)
	}
	if len(schema.Required) > maxRequired {
		return fmt.Errorf("schema required has %d entries, max %d", len(schema.Required), maxRequired)
	}
	names := make([]string, 0, len(schema.Properties))
	for name := range schema.Properties {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !isPropertyName(name) {
			return fmt.Errorf("invalid property name %q", name)
		}
		if err := validateProperty(schema.Properties[name]); err != nil {
			return fmt.Errorf("property %q: %v", name, err)
		}
	}
	seen := make(map[string]struct{}, len(schema.Required))
	for _, name := range schema.Required {
		if _, dup := seen[name]; dup {
			return fmt.Errorf("required entry %q is duplicated", name)
		}
		seen[name] = struct{}{}
		if _, declared := schema.Properties[name]; !declared {
			return fmt.Errorf("required entry %q is not a declared property", name)
		}
	}
	return nil
}

func validateProperty(prop Property) error {
	switch prop.Type {
	case "string", "integer", "number", "boolean", "array":
	default:
		return fmt.Errorf("type %q is not supported", prop.Type)
	}
	if (prop.Minimum != nil || prop.Maximum != nil) && prop.Type != "integer" && prop.Type != "number" {
		return fmt.Errorf("minimum/maximum apply only to integer and number properties")
	}
	if (prop.MinLength != nil || prop.MaxLength != nil) && prop.Type != "string" {
		return fmt.Errorf("min_length/max_length apply only to string properties")
	}
	if prop.Type == "array" {
		if prop.Enum != nil {
			return fmt.Errorf("enum does not apply to array properties")
		}
		if prop.Items == nil {
			return fmt.Errorf("array property requires an items schema")
		}
		if prop.Items.Type != "string" {
			return fmt.Errorf("items type must be string")
		}
		if err := validateProperty(*prop.Items); err != nil {
			return fmt.Errorf("items: %v", err)
		}
		for _, count := range []*int{prop.MinItems, prop.MaxItems} {
			if count == nil {
				continue
			}
			if *count < 0 || *count > maxLengthBound {
				return fmt.Errorf("item count bound %d is outside 0..%d", *count, maxLengthBound)
			}
		}
		if prop.MinItems != nil && prop.MaxItems != nil && *prop.MinItems > *prop.MaxItems {
			return fmt.Errorf("min_items is greater than max_items")
		}
	} else if prop.Items != nil || prop.MinItems != nil || prop.MaxItems != nil {
		return fmt.Errorf("items/min_items/max_items apply only to array properties")
	}
	for _, bound := range []*float64{prop.Minimum, prop.Maximum} {
		if bound == nil {
			continue
		}
		if math.IsNaN(*bound) || math.IsInf(*bound, 0) {
			return fmt.Errorf("bound is not finite")
		}
		if math.Abs(*bound) > maxAbsBoundFloat {
			return fmt.Errorf("bound exceeds 2^53")
		}
		if prop.Type == "integer" && math.Trunc(*bound) != *bound {
			return fmt.Errorf("integer bound is not integral")
		}
	}
	if prop.Minimum != nil && prop.Maximum != nil && *prop.Minimum > *prop.Maximum {
		return fmt.Errorf("minimum is greater than maximum")
	}
	for _, length := range []*int{prop.MinLength, prop.MaxLength} {
		if length == nil {
			continue
		}
		if *length < 0 || *length > maxLengthBound {
			return fmt.Errorf("length bound %d is outside 0..%d", *length, maxLengthBound)
		}
	}
	if prop.MinLength != nil && prop.MaxLength != nil && *prop.MinLength > *prop.MaxLength {
		return fmt.Errorf("min_length is greater than max_length")
	}
	if prop.Enum != nil {
		if prop.Type == "boolean" {
			return fmt.Errorf("enum does not apply to boolean properties")
		}
		if len(prop.Enum) == 0 {
			return fmt.Errorf("enum must not be empty")
		}
		if len(prop.Enum) > maxEnumValues {
			return fmt.Errorf("enum has %d values, max %d", len(prop.Enum), maxEnumValues)
		}
		parsed := make([]typedValue, 0, len(prop.Enum))
		for _, raw := range prop.Enum {
			value, err := parseEnumRaw(raw, prop.Type)
			if err != nil {
				return err
			}
			if err := checkValueConstraints(prop, value); err != nil {
				return err
			}
			for _, previous := range parsed {
				if typedEqual(prop.Type, previous, value) {
					return fmt.Errorf("enum contains a duplicated value")
				}
			}
			parsed = append(parsed, value)
		}
	}
	return nil
}

// typedValue is a parameter or enum value parsed per its declared type.
type typedValue struct {
	str     string
	strs    []string
	intVal  int64
	floatV  float64
	boolVal bool
}

// parseTypedValue parses v per the declared property type, exactly: no
// coercion. Integers require plain integer syntax within int64; numbers
// require a finite float64 (overflow and underflow are errors); strings
// and booleans require the matching JSON type.
func parseTypedValue(propType string, v any) (typedValue, error) {
	switch propType {
	case "string":
		s, ok := asString(v)
		if !ok {
			return typedValue{}, fmt.Errorf("expected a JSON string")
		}
		return typedValue{str: s}, nil
	case "integer":
		parsed, err := integerValue(v)
		if err != nil {
			return typedValue{}, err
		}
		return typedValue{intVal: parsed, floatV: float64(parsed)}, nil
	case "number":
		n, ok := asNumber(v)
		if !ok {
			return typedValue{}, fmt.Errorf("expected a JSON number")
		}
		f, err := strconv.ParseFloat(n.String(), 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return typedValue{}, fmt.Errorf("number %s is not a finite float64", n.String())
		}
		return typedValue{floatV: f}, nil
	case "boolean":
		b, ok := v.(bool)
		if !ok {
			return typedValue{}, fmt.Errorf("expected a JSON boolean")
		}
		return typedValue{boolVal: b}, nil
	case "array":
		arr, ok := asArray(v)
		if !ok {
			return typedValue{}, fmt.Errorf("expected a JSON array")
		}
		strs := make([]string, 0, len(arr))
		for _, elem := range arr {
			s, ok := asString(elem)
			if !ok {
				return typedValue{}, fmt.Errorf("array item is not a JSON string")
			}
			strs = append(strs, s)
		}
		return typedValue{strs: strs}, nil
	default:
		return typedValue{}, fmt.Errorf("unsupported property type %q", propType)
	}
}

func parseEnumRaw(raw json.RawMessage, propType string) (typedValue, error) {
	if len(raw) == 0 {
		return typedValue{}, fmt.Errorf("enum value is empty")
	}
	if err := scanJSON(raw, maxJSONDepth); err != nil {
		return typedValue{}, fmt.Errorf("enum value: %v", err)
	}
	generic, err := decodeGeneric(raw)
	if err != nil {
		return typedValue{}, fmt.Errorf("enum value: %v", err)
	}
	value, err := parseTypedValue(propType, generic)
	if err != nil {
		return typedValue{}, fmt.Errorf("enum value does not match type %s: %v", propType, err)
	}
	return value, nil
}

func checkValueConstraints(prop Property, value typedValue) error {
	switch prop.Type {
	case "integer":
		f := float64(value.intVal)
		if prop.Minimum != nil && f < *prop.Minimum {
			return fmt.Errorf("value is below minimum")
		}
		if prop.Maximum != nil && f > *prop.Maximum {
			return fmt.Errorf("value is above maximum")
		}
	case "number":
		if prop.Minimum != nil && value.floatV < *prop.Minimum {
			return fmt.Errorf("value is below minimum")
		}
		if prop.Maximum != nil && value.floatV > *prop.Maximum {
			return fmt.Errorf("value is above maximum")
		}
	case "string":
		length := utf8.RuneCountInString(value.str)
		if prop.MinLength != nil && length < *prop.MinLength {
			return fmt.Errorf("string is shorter than min_length")
		}
		if prop.MaxLength != nil && length > *prop.MaxLength {
			return fmt.Errorf("string is longer than max_length")
		}
	case "array":
		if prop.Items == nil {
			return fmt.Errorf("array property has no items schema")
		}
		if prop.MinItems != nil && len(value.strs) < *prop.MinItems {
			return fmt.Errorf("array has fewer than min_items items")
		}
		if prop.MaxItems != nil && len(value.strs) > *prop.MaxItems {
			return fmt.Errorf("array has more than max_items items")
		}
		for _, item := range value.strs {
			if err := checkValueConstraints(*prop.Items, typedValue{str: item}); err != nil {
				return fmt.Errorf("array item: %v", err)
			}
			if prop.Items.Enum != nil && !enumContains(*prop.Items, typedValue{str: item}) {
				return fmt.Errorf("array item is not in enum")
			}
		}
	}
	return nil
}

func typedEqual(propType string, a, b typedValue) bool {
	switch propType {
	case "string":
		return a.str == b.str
	case "integer":
		return a.intVal == b.intVal
	case "number":
		return a.floatV == b.floatV
	case "boolean":
		return a.boolVal == b.boolVal
	default:
		return false
	}
}

func enumContains(prop Property, value typedValue) bool {
	for _, raw := range prop.Enum {
		candidate, err := parseEnumRaw(raw, prop.Type)
		if err != nil {
			continue // validateSchema has already rejected bad enum raws
		}
		if typedEqual(prop.Type, candidate, value) {
			return true
		}
	}
	return false
}

// ValidateParameters validates params against schema. Every failure is a
// rejection error with code parameters_invalid; success returns nil. It
// never mutates params, never applies defaults or coercion, and its
// messages name the property but never echo its value. A hand-built
// invalid schema also fails closed with parameters_invalid.
func ValidateParameters(schema Schema, params json.RawMessage) error {
	invalid := func(format string, args ...any) error {
		return rejection.New(rejection.CodeParametersInvalid, format, args...)
	}
	if err := validateSchema(schema); err != nil {
		return invalid("invalid schema: %v", err)
	}
	if len(params) > maxParamsBytes {
		return invalid("parameters exceed %d bytes", maxParamsBytes)
	}
	if err := scanJSON(params, maxParamsDepth); err != nil {
		return invalid("parameters: %v", err)
	}
	generic, err := decodeGeneric(params)
	if err != nil {
		return invalid("parameters: %v", err)
	}
	obj, ok := asObject(generic)
	if !ok {
		return invalid("parameters are not a JSON object")
	}
	for _, name := range schema.Required {
		if _, present := obj[name]; !present {
			return invalid("required property %q is missing", name)
		}
	}
	for name, rawValue := range obj {
		prop, declared := schema.Properties[name]
		if !declared {
			return invalid("unknown property %q", name)
		}
		if rawValue == nil {
			return invalid("property %q is null", name)
		}
		value, err := parseTypedValue(prop.Type, rawValue)
		if err != nil {
			return invalid("property %q: %v", name, err)
		}
		if err := checkValueConstraints(prop, value); err != nil {
			return invalid("property %q: %v", name, err)
		}
		if prop.Enum != nil && !enumContains(prop, value) {
			return invalid("property %q is not in the enum", name)
		}
	}
	return nil
}
