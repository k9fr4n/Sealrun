// Strict JSON helpers for queue records, envelopes, payloads and
// acknowledgements: valid UTF-8 with no byte-order mark, exactly
// one JSON value, duplicate object keys rejected, nesting depth
// bounded, exact-case allowlisted object keys, raw values preserved
// byte-for-byte. They mirror the sibling packages' strict decoders
// without importing them.
package results

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

const maxJSONDepth = 32

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// scanJSONStrict validates data as exactly one JSON value: no BOM,
// valid UTF-8, no duplicate keys anywhere, nesting depth at most
// maxJSONDepth, and no trailing data after the first value.
func scanJSONStrict(data []byte) error {
	if len(data) == 0 {
		return errors.New("empty JSON input")
	}
	if bytes.HasPrefix(data, utf8BOM) {
		return errors.New("JSON input starts with a byte-order mark")
	}
	if !utf8.Valid(data) {
		return errors.New("JSON input is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanValueStrict(dec, 0); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing data after JSON value")
		}
		return err
	}
	return nil
}

func scanValueStrict(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if depth+1 > maxJSONDepth {
		return errors.New("JSON nesting too deep")
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if seen[key] {
				return errors.New("duplicate JSON object key")
			}
			seen[key] = true
			if err := scanValueStrict(dec, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			if err := scanValueStrict(dec, depth+1); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}

// objectFields strictly decodes data as one JSON object whose keys
// are a subset of allowed, preserving each value's raw bytes.
func objectFields(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		return nil, false
	}
	for name := range fields {
		if !allowed[name] {
			return nil, false
		}
	}
	return fields, true
}

// strictString decodes raw as a JSON string exactly (no numbers,
// booleans or null).
func strictString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// splitRawArray decodes raw as a JSON array of raw elements.
func splitRawArray(raw json.RawMessage) ([]json.RawMessage, bool) {
	var elems []json.RawMessage
	if err := json.Unmarshal(raw, &elems); err != nil || elems == nil {
		return nil, false
	}
	return elems, true
}

func decTrailing(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return invalidState("value has trailing data")
	}
	return nil
}
