// Canonical effective parameters and their digest (pinned in
// docs/operator-authorisation.md).
//
// Effective parameters are the job parameters after catalogue
// schema validation. The phase-2 catalogue schema subset declares
// no default values (a "default" property key is rejected at
// catalogue validation), so the effective set is exactly the
// validated parameter object as presented: an omitted optional
// property with no default stays absent, and every present
// property is part of the effective set. There is therefore no
// default-application step to diverge between operator, agent
// and helper; the canonicalisation below is applied to the
// validated object bytes.
//
// Canonical serialisation is a pinned JSON subset: object keys
// sorted lexicographically by Unicode code point (byte order of
// UTF-8, which is code-point order), no whitespace anywhere,
// arrays in declared order, strings as UTF-8 JSON with escapes
// only for quote, backslash and control characters (\b, \f, \n,
// \r, \t, otherwise \u00xx with lowercase hex), booleans and null
// as literals, integers in decimal with no leading zeros and no
// negative zero. Non-integer numbers (fraction or exponent forms)
// have no canonical form here and are an error: for sensitive
// commands they are refused as parameters_invalid before any
// authorisation check, and a catalogue schema admitting a
// non-integer number for a sensitive command is rejected at
// catalogue validation.
package operatorauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// CanonicalParameters returns the pinned canonical serialisation
// of raw, which must be exactly one strict JSON value. Duplicate
// object keys, malformed JSON and non-integer numbers are errors.
// The result contains parameter values; callers must never log it.
func CanonicalParameters(raw json.RawMessage) ([]byte, error) {
	if err := scanJSON(raw); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ParametersDigest returns the lowercase hex SHA-256 of the
// canonical parameters and the canonical bytes themselves.
func ParametersDigest(raw json.RawMessage) (string, []byte, error) {
	canonical, err := CanonicalParameters(raw)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), canonical, nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch value := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if value {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		text := value.String()
		if !isPlainIntegerSyntax(text) {
			return fmt.Errorf("non-integer number has no canonical form")
		}
		if text == "-0" {
			text = "0"
		}
		buf.WriteString(text)
	case string:
		writeCanonicalString(buf, value)
	case []any:
		buf.WriteByte('[')
		for i, elem := range value {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, key)
			buf.WriteByte(':')
			if err := writeCanonical(buf, value[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value type %T", v)
	}
	return nil
}

// writeCanonicalString writes s as a JSON string with escapes
// only for quote, backslash and control characters. Other bytes,
// including all non-ASCII UTF-8, are emitted raw.
func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, c)
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
}
