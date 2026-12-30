// Package auditchain is the shared hash-chain engine behind
// the agent audit log (agent/internal/audit) and the helper
// audit log (agent/internal/helper). It owns the pinned
// canonical entry bytes, the SHA-256 hash chain construction,
// strict per-line parsing, signed checkpoints over the DSSE
// PAE, the streaming verifier, the chain writer (genesis,
// migration, rotation checkpoints, head anchor, tail check),
// and the signed export bundle. The two schemas differ only in
// field sets and semantic shape rules, carried by Schema.
//
// This package is a leaf shared by the agent and helper
// binaries on purpose: the helper's import-graph proof forbids
// it from importing the agent audit package, and the agent
// purity proof forbids the agent from importing the helper
// package. It imports only the standard library and paths.
package auditchain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// Pinned constructions (audit-log protection, schema v2).
const (
	// HashDomain separates audit entry hashes from every other
	// hash over similar bytes.
	HashDomain = "sealrun-audit-entry-v2\n"
	// LegacyBindingDomain binds a migration checkpoint to the
	// exact legacy tail found at migration time.
	LegacyBindingDomain = "sealrun-audit-v1-tail-v1\n"
	// PayloadTypeCheckpoint is the DSSE payload type for
	// checkpoint signatures: the standard PAE construction
	// with a new payload type string, no second profile.
	PayloadTypeCheckpoint = "application/vnd.sealrun.audit-checkpoint.v1+json"
	// PayloadTypeExport is the DSSE payload type for export
	// bundle manifests.
	PayloadTypeExport = "application/vnd.sealrun.audit-export.v1+json"
	// MaxLineBytes caps one stored line for the verifier's
	// streaming buffer.
	MaxLineBytes = 1 << 20
	// ZeroHash is the genesis prev_hash / empty head hash.
	ZeroHash = "0000000000000000000000000000000000000000000000000000000000000000"
	// SchemaVersion is the current audit schema version.
	SchemaVersion = 2
	// LegacySchemaVersion is the pre-chain schema version.
	LegacySchemaVersion = 1
)

// Checkpoint kinds, carried in command_id.
const (
	CheckpointGenesis   = "audit.checkpoint.genesis"
	CheckpointMigration = "audit.checkpoint.migration"
	CheckpointRotation  = "audit.checkpoint.rotation"
	CheckpointStartup   = "audit.checkpoint.startup"
)

// Kind is the pinned JSON kind of one schema field.
type Kind int

const (
	KindInt Kind = iota
	KindUint
	KindString
	KindStringList
)

// Field is one pinned schema field in stored order.
type Field struct {
	Name string
	Kind Kind
}

// Schema describes one audit log format (agent or helper) for
// the shared engine: the version-2 field order (entry_hash
// last, checkpoint_signature second-last), the legacy
// field order, the checkpoint signer field, the version field
// named in the checkpoint signature payload, and the semantic
// shape rules. Construct with AgentSchema or HelperSchema;
// do not copy a Schema after construction.
type Schema struct {
	Name                  string
	Fields                []Field
	LegacyFields          []Field
	SignerField           string
	VersionField          string
	EnrolmentSuccessEvent string // "" when unsigned checkpoints are never allowed
	Validate              func(e *Entry, legacy bool) bool
	CheckpointBase        func(kind, ts, version, signerFP string, newID func() string) map[string]any
	index                 map[string]Kind
}

// Entry is one parsed audit entry: keys in stored order and
// typed values (int64, uint64, string, []string) by field.
type Entry struct {
	Keys   []string
	Values map[string]any
}

// Str returns the string value of a field, or "".
func (e *Entry) Str(name string) string {
	if e == nil {
		return ""
	}
	if v, ok := e.Values[name].(string); ok {
		return v
	}
	return ""
}

// Uint returns the uint64 value of a field, or 0.
func (e *Entry) Uint(name string) uint64 {
	if e == nil {
		return 0
	}
	switch v := e.Values[name].(type) {
	case uint64:
		return v
	case int64:
		if v >= 0 {
			return uint64(v)
		}
	}
	return 0
}

// Int returns the int64 value of a field, or 0.
func (e *Entry) Int(name string) int64 {
	if e == nil {
		return 0
	}
	switch v := e.Values[name].(type) {
	case int64:
		return v
	case uint64:
		if v <= uint64(1)<<63-1 {
			return int64(v)
		}
	}
	return 0
}

// StrList returns the string-list value of a field, or nil.
func (e *Entry) StrList(name string) []string {
	if e == nil {
		return nil
	}
	if v, ok := e.Values[name].([]string); ok {
		return v
	}
	return nil
}

// Has reports whether the field is present.
func (e *Entry) Has(name string) bool {
	return e != nil && e.Values != nil && func() bool { _, ok := e.Values[name]; return ok }()
}

func buildIndex(sch *Schema) {
	sch.index = make(map[string]Kind, len(sch.Fields)+len(sch.LegacyFields))
	for _, f := range sch.LegacyFields {
		sch.index[f.Name] = f.Kind
	}
	for _, f := range sch.Fields {
		sch.index[f.Name] = f.Kind
	}
}

// EscapeJSONString renders s as a canonical JSON string token:
// `"` and `\` backslash-escaped, control characters below
// U+0020 as \u00xx with lowercase hex, no short forms, no HTML
// escaping; every other byte emitted as raw UTF-8.
func EscapeJSONString(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 0x20:
			b.WriteString(`\u00`)
			const hexd = "0123456789abcdef"
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&0x0f])
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func encodeValue(v any) string {
	switch t := v.(type) {
	case string:
		return EscapeJSONString(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case int:
		return strconv.FormatInt(int64(t), 10)
	case uint64:
		return strconv.FormatUint(t, 10)
	case uint32:
		return strconv.FormatUint(uint64(t), 10)
	case []string:
		var b strings.Builder
		b.WriteByte('[')
		for i, s := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(EscapeJSONString(s))
		}
		b.WriteByte(']')
		return b.String()
	default:
		return EscapeJSONString(fmt.Sprint(t))
	}
}

// CanonicalBytes serialises fields 1..n-1 (all but entry_hash)
// in pinned order. With blankSig the checkpoint_signature
// field is forced to "" (the hash preimage form); otherwise
// the value in vals is used (the stored-line form).
func CanonicalBytes(sch *Schema, vals map[string]any, blankSig bool) []byte {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, f := range sch.Fields[:len(sch.Fields)-1] {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(EscapeJSONString(f.Name))
		b.WriteByte(':')
		if blankSig && f.Name == "checkpoint_signature" {
			b.WriteString(`""`)
			continue
		}
		b.WriteString(encodeValue(vals[f.Name]))
	}
	b.WriteByte('}')
	return b.Bytes()
}

// StoredLine renders the full stored form (without trailing
// LF): the canonical bytes carrying the real
// checkpoint_signature, with entry_hash inserted last.
func StoredLine(sch *Schema, vals map[string]any) []byte {
	b := CanonicalBytes(sch, vals, false)
	b = b[:len(b)-1] // drop '}'; CanonicalBytes always ends with it
	b = append(b, ',')
	b = append(b, EscapeJSONString("entry_hash")...)
	b = append(b, ':')
	b = append(b, encodeValue(vals["entry_hash"])...)
	b = append(b, '}')
	return b
}

// EntryHashHex computes the pinned entry hash: SHA-256 over
// domain || raw prev_hash bytes || canonical entry bytes.
func EntryHashHex(prevHashHex string, canonical []byte) string {
	prev, err := hex.DecodeString(prevHashHex)
	h := sha256.New()
	io.WriteString(h, HashDomain)
	if err == nil {
		h.Write(prev)
	}
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil))
}

// BindingHash computes the migration checkpoint prev_hash:
// SHA-256 over domain || count_decimal || "\n" || last legacy
// line bytes (exact stored bytes without LF; empty when the
// legacy log is empty).
func BindingHash(count int, lastLine []byte) string {
	h := sha256.New()
	io.WriteString(h, LegacyBindingDomain)
	io.WriteString(h, strconv.Itoa(count))
	io.WriteString(h, "\n")
	h.Write(lastLine)
	return hex.EncodeToString(h.Sum(nil))
}

// PAE builds the standard DSSE Pre-Auth-Encoding:
// "DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload.
func PAE(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len("DSSEv1 ")+len(strconv.Itoa(len(payloadType)))+1+len(payloadType)+1+len(strconv.Itoa(len(payload)))+1+len(payload))
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	out = append(out, payload...)
	return out
}

// CheckpointKindSuffix maps a checkpoint command_id to its
// kind suffix, reporting false for non-checkpoint values.
func CheckpointKindSuffix(commandID string) (string, bool) {
	switch commandID {
	case CheckpointGenesis:
		return "genesis", true
	case CheckpointMigration:
		return "migration", true
	case CheckpointRotation:
		return "rotation", true
	case CheckpointStartup:
		return "startup", true
	}
	return "", false
}

// CheckpointPayload builds the pinned signed payload object
// {"checkpoint_kind":…,"seq":…,"prev_hash":…,"entry_hash":…,
// "ts":…,"<versionField>":…} in exactly that order with the
// canonical serialisation rules.
func CheckpointPayload(versionField, kind string, seq uint64, prevHash, entryHash, ts, version string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"checkpoint_kind":`)
	b.WriteString(EscapeJSONString(kind))
	b.WriteString(`,"seq":`)
	b.WriteString(strconv.FormatUint(seq, 10))
	b.WriteString(`,"prev_hash":`)
	b.WriteString(EscapeJSONString(prevHash))
	b.WriteString(`,"entry_hash":`)
	b.WriteString(EscapeJSONString(entryHash))
	b.WriteString(`,"ts":`)
	b.WriteString(EscapeJSONString(ts))
	b.WriteByte(',')
	b.WriteString(EscapeJSONString(versionField))
	b.WriteByte(':')
	b.WriteString(EscapeJSONString(version))
	b.WriteByte('}')
	return b.Bytes()
}

// SignCheckpoint signs the checkpoint payload with the DSSE
// PAE under PayloadTypeCheckpoint and returns lowercase hex.
func SignCheckpoint(priv ed25519.PrivateKey, versionField, kind string, seq uint64, prevHash, entryHash, ts, version string) string {
	payload := CheckpointPayload(versionField, kind, seq, prevHash, entryHash, ts, version)
	sig := ed25519.Sign(priv, PAE(PayloadTypeCheckpoint, payload))
	return hex.EncodeToString(sig)
}

// VerifyCheckpointSignature checks a stored lowercase-hex
// signature against pub.
func VerifyCheckpointSignature(pub ed25519.PublicKey, versionField, kind string, seq uint64, prevHash, entryHash, ts, version, sigHex string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	payload := CheckpointPayload(versionField, kind, seq, prevHash, entryHash, ts, version)
	return ed25519.Verify(pub, PAE(PayloadTypeCheckpoint, payload), sig)
}

// Fingerprint returns the lowercase hex SHA-256 of a raw
// public key (the signer_key_id form).
func Fingerprint(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// IsLowerHex64 reports the 64-lowercase-hex form.
func IsLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// IsLowerHex128 reports the 128-lowercase-hex form.
func IsLowerHex128(s string) bool {
	if len(s) != 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// FormatPublicKey renders pub in the canonical public-key
// form: standard base64 with padding (44 characters) of the
// raw 32-byte key followed by a single LF.
func FormatPublicKey(pub ed25519.PublicKey) ([]byte, bool) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, false
	}
	out := make([]byte, 0, 45)
	out = append(out, base64.StdEncoding.EncodeToString(pub)...)
	out = append(out, '\n')
	return out, true
}

// ParsePublicKey parses exactly the canonical public-key form.
func ParsePublicKey(data []byte) (ed25519.PublicKey, bool) {
	if len(data) != 45 || data[44] != '\n' {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(string(data[:44]))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(decoded) != string(data[:44]) {
		return nil, false
	}
	return ed25519.PublicKey(append([]byte(nil), decoded...)), true
}

// ParseLine strictly parses one stored line (without LF) into
// typed values using the schema's field-kind registry. It
// rejects duplicate keys, trailing data, non-canonical number
// forms (exponent, leading zeros, plus sign), and type
// mismatches. Byte-level deviations that remain valid JSON
// (whitespace, escape choices) parse here and are caught by
// the verifier's canonical byte comparison.
func ParseLine(sch *Schema, line []byte) (*Entry, bool) {
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, false
	}
	e := &Entry{Values: map[string]any{}}
	seen := map[string]bool{}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := ktok.(string)
		if !ok || seen[key] {
			return nil, false
		}
		seen[key] = true
		kind, known := sch.index[key]
		if !known {
			return nil, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		v, ok := decodeValue(kind, raw)
		if !ok {
			return nil, false
		}
		e.Keys = append(e.Keys, key)
		e.Values[key] = v
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return e, true
}

func decodeValue(kind Kind, raw json.RawMessage) (any, bool) {
	text := strings.TrimSpace(string(raw))
	switch kind {
	case KindString:
		if len(text) < 2 || text[0] != '"' {
			return nil, false
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, false
		}
		return s, true
	case KindInt:
		if !isDecimalText(text, true) {
			return nil, false
		}
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return nil, false
		}
		return n, true
	case KindUint:
		if !isDecimalText(text, false) {
			return nil, false
		}
		n, err := strconv.ParseUint(text, 10, 64)
		if err != nil {
			return nil, false
		}
		return n, true
	case KindStringList:
		dec := json.NewDecoder(bytes.NewReader(raw))
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		if d, ok := tok.(json.Delim); !ok || d != '[' {
			return nil, false
		}
		out := []string{}
		for dec.More() {
			var elem json.RawMessage
			if err := dec.Decode(&elem); err != nil {
				return nil, false
			}
			et := strings.TrimSpace(string(elem))
			if len(et) < 2 || et[0] != '"' {
				return nil, false
			}
			var s string
			if err := json.Unmarshal(elem, &s); err != nil {
				return nil, false
			}
			out = append(out, s)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return out, true
	}
	return nil, false
}

// isDecimalText reports plain decimal syntax: optional minus
// (when allowed), then "0" or a non-zero-leading digit run.
func isDecimalText(text string, allowMinus bool) bool {
	if text == "" {
		return false
	}
	i := 0
	if text[0] == '-' {
		if !allowMinus {
			return false
		}
		i = 1
		if len(text) == 1 {
			return false
		}
	}
	if text[i] == '0' {
		return len(text) == i+1
	}
	for ; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return false
		}
	}
	return true
}

func keysEqual(got []string, want []Field) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i].Name {
			return false
		}
	}
	return true
}

func parseTS(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// isUUIDv4Text reports the canonical lowercase UUIDv4 form.
func isUUIDv4Text(s string) bool {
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
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}
