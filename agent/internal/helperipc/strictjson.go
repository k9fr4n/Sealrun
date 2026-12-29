// Strict JSON helpers for helper IPC frames, mirroring the
// discipline of the catalogue, jobs and operatorauth packages:
// valid UTF-8 with no byte-order mark, exactly one JSON value,
// duplicate object keys rejected at any depth, exact-case
// allowlisted object keys, raw values preserved byte-for-byte,
// and plain integer syntax for integer fields.
package helperipc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const maxJSONDepth = 32

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// scanJSON validates data as exactly one JSON value: no BOM,
// valid UTF-8, no duplicate keys anywhere, nesting depth at
// most maxJSONDepth, and no trailing data after the first
// value.
func scanJSON(data []byte) error {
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
	if err := scanValue(dec, 0); err != nil {
		return err
	}
	tok, err := dec.Token()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return fmt.Errorf("trailing data after JSON value: %v", err)
	}
	return fmt.Errorf("trailing data after JSON value: %v", tok)
}

func scanValue(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("invalid JSON: %v", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	nextDepth := depth + 1
	if nextDepth > maxJSONDepth {
		return fmt.Errorf("JSON nesting depth exceeds %d", maxJSONDepth)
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
			if err := scanValue(dec, nextDepth); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("invalid JSON object: %v", err)
		}
		return nil
	case '[':
		for dec.More() {
			if err := scanValue(dec, nextDepth); err != nil {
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

// objectFields walks data as one JSON object and returns its
// raw field values keyed by name. Duplicate keys and any key
// outside allowed are rejected at this level; callers run
// scanJSON first for depth-wide duplicate rejection.
func objectFields(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		start := int(dec.InputOffset())
		for start < len(data) && (data[start] == ' ' || data[start] == '\t' || data[start] == '\r' || data[start] == '\n' || data[start] == ':') {
			start++
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		end := int(dec.InputOffset())
		if start < 0 || end < start || end > len(data) {
			return nil, false
		}
		out[key] = json.RawMessage(append([]byte(nil), data[start:end]...))
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}

// strictStringField reports whether raw is a JSON string and
// returns its decoded value. Numbers, booleans and null reject.
// A decoded string containing NUL rejects.
func strictStringField(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	if strings.ContainsRune(s, '\x00') {
		return "", false
	}
	return s, true
}

// isPlainIntegerSyntax reports whether s matches
// ^-?(0|[1-9][0-9]*)$.
func isPlainIntegerSyntax(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		i = 1
	}
	if s[i] == '0' {
		return len(s) == i+1
	}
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

// strictInt64Field parses raw as a plain-syntax JSON integer.
func strictInt64Field(raw json.RawMessage) (int64, bool) {
	text := strings.TrimSpace(string(raw))
	if !isPlainIntegerSyntax(text) {
		return 0, false
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// strictUint64Field parses raw as a plain-syntax JSON unsigned
// integer. Floats, exponent forms, quoted numbers, negatives
// and null reject.
func strictUint64Field(raw json.RawMessage) (uint64, bool) {
	text := strings.TrimSpace(string(raw))
	if !isPlainIntegerSyntax(text) || strings.HasPrefix(text, "-") {
		return 0, false
	}
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// parseStrictUTC parses an RFC 3339 UTC timestamp: Z suffix
// required (uppercase), offsets rejected.
func parseStrictUTC(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}
