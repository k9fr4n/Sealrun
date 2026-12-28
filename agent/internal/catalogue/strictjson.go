// Strict JSON helpers shared by every JSON document parsed here
// (envelope, payload, state file, parameter values).
//
// One strictness regime applies: valid UTF-8 with no byte-order mark,
// exactly one JSON value, duplicate object keys rejected at any depth,
// maximum nesting depth enforced, and (in the semantic layer built on
// these helpers) exact-case allowlisted object keys, no nulls, and plain
// integer syntax for integer fields. Helpers return plain errors; callers
// wrap them in typed rejection errors with the pinned reason code.
package catalogue

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"unicode/utf8"
)

const maxJSONDepth = 32

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// scanJSON validates data as exactly one JSON value: no BOM, valid UTF-8,
// no duplicate keys anywhere, nesting depth at most maxDepth, and no
// trailing data after the first value.
func scanJSON(data []byte, maxDepth int) error {
	if len(data) == 0 {
		return fmt.Errorf("empty JSON input")
	}
	if bytes.HasPrefix(data, utf8BOM) {
		return fmt.Errorf("JSON input starts with a byte-order mark")
	}
	if !utf8.Valid(data) {
		return fmt.Errorf("JSON input is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanValue(dec, 0, maxDepth); err != nil {
		return err
	}
	// Exactly one value: the next token must be EOF (trailing JSON
	// whitespace is consumed by the decoder and yields EOF).
	tok, err := dec.Token()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return fmt.Errorf("trailing data after JSON value: %v", err)
	}
	return fmt.Errorf("trailing data after JSON value: %v", tok)
}

func scanValue(dec *json.Decoder, depth, maxDepth int) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON: %v", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		// String, json.Number, bool, or nil (null): a scalar leaf.
		return nil
	}
	nextDepth := depth + 1
	if nextDepth > maxDepth {
		return fmt.Errorf("JSON nesting depth exceeds %d", maxDepth)
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return fmt.Errorf("invalid JSON object key: %v", err)
			}
			key, ok := ktok.(string)
			if !ok {
				return fmt.Errorf("JSON object key is not a string")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = struct{}{}
			if err := scanValue(dec, nextDepth, maxDepth); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("invalid JSON object: %v", err)
		}
		return nil
	case '[':
		for dec.More() {
			if err := scanValue(dec, nextDepth, maxDepth); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("invalid JSON array: %v", err)
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", string(delim))
	}
}

// decodeGeneric decodes data (already validated by scanJSON) into generic
// values: map[string]any, []any, string, bool, json.Number, or nil.
func decodeGeneric(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

// containsNull reports whether v contains a JSON null anywhere.
func containsNull(v any) bool {
	switch value := v.(type) {
	case nil:
		return true
	case map[string]any:
		for _, elem := range value {
			if containsNull(elem) {
				return true
			}
		}
	case []any:
		for _, elem := range value {
			if containsNull(elem) {
				return true
			}
		}
	}
	return false
}

// checkObjectKeys enforces the exact key allowlist for an object: every
// key present must be allowed, and every required key must be present.
// Keys are exact-case strings from the raw document, never struct fields.
func checkObjectKeys(obj map[string]any, allowed, required map[string]struct{}) error {
	for key := range obj {
		if _, ok := allowed[key]; !ok {
			return fmt.Errorf("unknown field %q", key)
		}
	}
	for key := range required {
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("missing required field %q", key)
		}
	}
	return nil
}

func keySet(keys ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		set[k] = struct{}{}
	}
	return set
}

func asObject(v any) (map[string]any, bool) {
	obj, ok := v.(map[string]any)
	return obj, ok
}

func asArray(v any) ([]any, bool) {
	arr, ok := v.([]any)
	return arr, ok
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asNumber(v any) (json.Number, bool) {
	n, ok := v.(json.Number)
	return n, ok
}

// isIntegerSyntax reports whether s is plain integer syntax
// -?(0|[1-9][0-9]*): no fraction, no exponent, no leading zeros, no sign
// other than a single leading minus.
func isIntegerSyntax(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		i = 1
		if len(s) == 1 {
			return false
		}
	}
	switch s[i] {
	case '0':
		return i+1 == len(s)
	default:
		if s[i] < '1' || s[i] > '9' {
			return false
		}
		for ; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}
}

// integerValue extracts an integer field: json.Number in integer syntax
// fitting int64. Anything else is an error.
func integerValue(v any) (int64, error) {
	n, ok := asNumber(v)
	if !ok {
		return 0, fmt.Errorf("expected a JSON integer")
	}
	if !isIntegerSyntax(n.String()) {
		return 0, fmt.Errorf("number %s is not a plain integer", n.String())
	}
	parsed, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("integer %s is out of range", n.String())
	}
	return parsed, nil
}

// uint64Value extracts an unsigned integer field: integer syntax that
// parses as a uint64 (negatives and overflow are errors).
func uint64Value(v any) (uint64, error) {
	n, ok := asNumber(v)
	if !ok {
		return 0, fmt.Errorf("expected a JSON integer")
	}
	if !isIntegerSyntax(n.String()) {
		return 0, fmt.Errorf("number %s is not a plain integer", n.String())
	}
	parsed, err := strconv.ParseUint(n.String(), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("integer %s is out of range", n.String())
	}
	return parsed, nil
}

// canonicalBase64 decodes s as canonical standard base64 (RFC 4648
// section 4, with padding): decoding then re-encoding must reproduce s
// byte for byte. This rejects URL-safe alphabets, missing padding,
// embedded whitespace or newlines, and non-canonical trailing bits.
func canonicalBase64(s string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("invalid base64")
	}
	if base64.StdEncoding.EncodeToString(decoded) != s {
		return nil, fmt.Errorf("base64 is not in canonical form")
	}
	return decoded, nil
}
