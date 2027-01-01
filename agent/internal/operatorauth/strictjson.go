// Strict JSON helpers for operator-authorisation envelopes,
// payloads, the anchor store and the replay store.
//
// One strictness regime applies, mirroring the catalogue and jobs
// helpers: valid UTF-8 with no byte-order mark, exactly one JSON
// value, duplicate object keys rejected at any depth, nesting
// depth bounded, exact-case allowlisted object keys, raw values
// preserved byte-for-byte, and plain integer syntax for integer
// fields. Callers wrap failures in the pinned reason code.
package operatorauth

import (
	"bytes"
	"encoding/base64"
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

// scanJSON validates data as exactly one JSON value: no BOM, valid
// UTF-8, no duplicate keys anywhere, nesting depth at most
// maxJSONDepth, and no trailing data after the first value.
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

// objectFields walks data as one JSON object and returns its raw
// field values keyed by name. Duplicate keys and any key outside
// allowed are rejected at this level; callers that need duplicate
// rejection at every depth run scanJSON first. Values are the
// exact source byte slices of each value (surrounding whitespace
// excluded).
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

// splitRawArray splits raw (exactly one JSON array, nothing before
// or after) into the exact raw bytes of each element, in order. A
// non-array value rejects.
func splitRawArray(raw []byte) ([][]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return nil, false
	}
	var out [][]byte
	for dec.More() {
		var elem json.RawMessage
		if err := dec.Decode(&elem); err != nil {
			return nil, false
		}
		out = append(out, append([]byte(nil), elem...))
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != ']' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	if out == nil {
		out = [][]byte{}
	}
	return out, true
}

// strictStringField reports whether raw is a JSON string and
// returns its decoded value. Numbers, booleans and null reject.
func strictStringField(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

// strictBoolField reports whether raw is exactly true or false.
func strictBoolField(raw json.RawMessage) (bool, bool) {
	switch strings.TrimSpace(string(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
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

// strictUint64Field parses raw as a plain-syntax JSON unsigned
// integer. Floats, exponent forms, quoted numbers, negatives and
// null reject.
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

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

func isUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// isCommandID reports whether s matches
// ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$ and is at most 64 chars.
func isCommandID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	segments := strings.Split(s, ".")
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments {
		if segment == "" {
			return false
		}
		if segment[0] < 'a' || segment[0] > 'z' {
			return false
		}
		for i := 1; i < len(segment); i++ {
			c := segment[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
				return false
			}
		}
	}
	return true
}

// canonicalBase64 decodes s as canonical standard base64 with
// padding: decode-then-re-encode must reproduce s byte for byte.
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
