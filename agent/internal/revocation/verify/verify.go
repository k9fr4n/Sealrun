// Package verify is the pure revocation-list verification
// subpackage (issue #45 amendment D): DSSE envelope and
// payload strict decoding, entry-shape validation, canonical
// serial handling and revoked-set queries. It imports only
// the standard library and the rejection codes — no
// filesystem, no network, no transport — so the privileged
// helper can import it without importing the agent, and both
// sides verify lists identically. The agent's revocation
// package is built on this subpackage.
//
// key_id derivation (amendment A, sibling f amendment B):
// the lowercase hex SHA-256 of the raw 32-byte Ed25519 public
// key for the four key roles; for ca, the lowercase hex
// SHA-256 of the signer certificate DER. No
// SubjectPublicKeyInfo hashing exists anywhere.
package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// PayloadType is the pinned DSSE payloadType for every role's
// revocation list.
const PayloadType = "application/vnd.sealrun.revocations.v1+json"

// Caps (amendment M): a maximal entry serialises to 287 bytes
// of strict JSON, so 512 entries always fit the 256 KiB
// envelope cap and five maximal envelopes fit the 1 MiB
// courier response cap.
const (
	MaxEnvelopeBytes    = 256 << 10
	MaxEntries          = 512
	MaxEmergencyEntries = 1000
	// ClockSkew is the phase 2 allowance reused for issued_at
	// validation at acceptance. It never extends staleness.
	ClockSkew = 120 * time.Second
)

// The five revocation roles, exactly as pinned.
const (
	RoleCA         = "ca"
	RoleCatalogue  = "catalogue"
	RoleOperator   = "operator"
	RoleJobSigning = "job-signing"
	RoleUpdate     = "update"
)

// Roles lists every role in heartbeat/report order (mirrors
// trustanchor.Roles; duplicated here so this package stays
// importable by the helper without the catalogue graph).
var Roles = []string{RoleCatalogue, RoleJobSigning, RoleOperator, RoleUpdate, RoleCA}

// IsRole reports whether role is one of the five pinned names.
func IsRole(role string) bool {
	for _, r := range Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Entry is one revocation entry, exactly the pinned fields.
type Entry struct {
	KeyID             string `json:"key_id"`
	CertificateSerial string `json:"certificate_serial"`
	MachineID         string `json:"machine_id"`
	Reason            string `json:"reason"`
	RevokedAt         string `json:"revoked_at"`
}

// Envelope is a strictly decoded DSSE envelope shell. The
// payload bytes are the exact base64-decoded payload; no
// payload semantics have been examined yet.
type Envelope struct {
	PayloadType string
	Payload     []byte
	KeyID       string
	Signature   []byte
}

var (
	envelopeFields  = map[string]bool{"payloadType": true, "payload": true, "signatures": true}
	signatureFields = map[string]bool{"keyid": true, "sig": true}
	payloadFields   = map[string]bool{"format_version": true, "root_role": true, "signer_key_id": true, "list_version": true, "issued_at": true, "next_update": true, "entries": true}
	entryFields     = map[string]bool{"key_id": true, "certificate_serial": true, "machine_id": true, "reason": true, "revoked_at": true}
	emergencyFields = map[string]bool{"format_version": true, "entries": true}
	emergencyEntryF = map[string]bool{"root_role": true, "key_id": true, "certificate_serial": true, "machine_id": true, "reason": true, "revoked_at": true}
	validReasons    = map[string]bool{"key_compromise": true, "superseded": true, "cessation_of_operation": true, "privilege_withdrawn": true, "unspecified": true}
	errInvalid      = fmt.Errorf("revocation: invalid")
)

// DecodeEnvelope strictly decodes one DSSE envelope shell:
// size cap, exact payloadType, exactly one signature,
// canonical base64, 64-lowercase-hex keyid. It examines no
// payload semantics.
func DecodeEnvelope(raw []byte) (*Envelope, bool) {
	if len(raw) == 0 || len(raw) > MaxEnvelopeBytes || !utf8.Valid(raw) {
		return nil, false
	}
	fields, ok := strictObjectMap(raw, envelopeFields)
	if !ok || len(fields) != len(envelopeFields) {
		return nil, false
	}
	payloadType, ok := strictString(fields["payloadType"])
	if !ok || payloadType != PayloadType {
		return nil, false
	}
	payloadText, ok := strictString(fields["payload"])
	if !ok {
		return nil, false
	}
	payload, ok := canonicalStdBase64(payloadText)
	if !ok || len(payload) == 0 {
		return nil, false
	}
	var sigs []json.RawMessage
	if err := json.Unmarshal(fields["signatures"], &sigs); err != nil || len(sigs) != 1 {
		return nil, false
	}
	sigFields, ok := strictObjectMap(sigs[0], signatureFields)
	if !ok || len(sigFields) != len(signatureFields) {
		return nil, false
	}
	keyID, ok := strictString(sigFields["keyid"])
	if !ok || !isLowerHex64(keyID) {
		return nil, false
	}
	sigText, ok := strictString(sigFields["sig"])
	if !ok {
		return nil, false
	}
	sig, ok := canonicalStdBase64(sigText)
	if !ok || len(sig) != ed25519.SignatureSize {
		return nil, false
	}
	return &Envelope{PayloadType: payloadType, Payload: payload, KeyID: keyID, Signature: sig}, true
}

// Verify reports whether the envelope signature verifies
// with pub over the DSSE PAE.
func (e *Envelope) Verify(pub ed25519.PublicKey) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(pub, PAE(e.PayloadType, e.Payload), e.Signature)
}

// PAE builds the DSSE pre-authentication encoding.
func PAE(payloadType string, payload []byte) []byte {
	var out []byte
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

// PayloadSHA256 is the pinned payload hash of an accepted
// list: lowercase hex SHA-256 of the exact decoded DSSE
// payload bytes (amendment C).
func PayloadSHA256(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// Payload is a strictly decoded revocation-list payload.
type Payload struct {
	FormatVersion int
	RootRole      string
	SignerKeyID   string
	ListVersion   uint64
	IssuedAt      time.Time
	NextUpdate    time.Time
	Entries       []Entry
}

// DecodePayload strictly decodes the payload structure:
// exact field set, format_version 1, valid role,
// 64-lowercase-hex signer_key_id, plain-integer version,
// second-precision UTC timestamps and the exact entry field
// set with string values. Semantic rules (window, skew,
// entry shapes, sorting, duplicates, cap) are
// ValidateSemantics, run after the signer-revoked check.
func DecodePayload(payload []byte) (*Payload, error) {
	if !utf8.Valid(payload) {
		return nil, errInvalid
	}
	fields, ok := strictObjectMap(payload, payloadFields)
	if !ok || len(fields) != len(payloadFields) {
		return nil, errInvalid
	}
	fvText := strings.TrimSpace(string(fields["format_version"]))
	fv, err := strconv.Atoi(fvText)
	if err != nil || fv != 1 || !isPlainInt(fvText) {
		return nil, errInvalid
	}
	role, ok := strictString(fields["root_role"])
	if !ok || !IsRole(role) {
		return nil, errInvalid
	}
	signer, ok := strictString(fields["signer_key_id"])
	if !ok || !isLowerHex64(signer) {
		return nil, errInvalid
	}
	version, ok := strictUint(fields["list_version"])
	if !ok {
		return nil, errInvalid
	}
	issuedText, ok := strictString(fields["issued_at"])
	if !ok {
		return nil, errInvalid
	}
	issued, ok := parseSecondUTC(issuedText)
	if !ok {
		return nil, errInvalid
	}
	nextText, ok := strictString(fields["next_update"])
	if !ok {
		return nil, errInvalid
	}
	next, ok := parseSecondUTC(nextText)
	if !ok {
		return nil, errInvalid
	}
	var rawEntries []json.RawMessage
	if err := json.Unmarshal(fields["entries"], &rawEntries); err != nil || rawEntries == nil {
		return nil, errInvalid
	}
	entries := make([]Entry, 0, len(rawEntries))
	for _, rawEntry := range rawEntries {
		e, ok := decodeEntry(rawEntry, false)
		if !ok {
			return nil, errInvalid
		}
		entries = append(entries, e)
	}
	return &Payload{
		FormatVersion: fv, RootRole: role, SignerKeyID: signer,
		ListVersion: version, IssuedAt: issued, NextUpdate: next,
		Entries: entries,
	}, nil
}

func decodeEntry(raw json.RawMessage, emergency bool) (Entry, bool) {
	fieldsMap := entryFields
	if emergency {
		fieldsMap = emergencyEntryF
	}
	fields, ok := strictObjectMap(raw, fieldsMap)
	if !ok || len(fields) != len(fieldsMap) {
		return Entry{}, false
	}
	get := func(name string) (string, bool) { return strictString(fields[name]) }
	e := Entry{}
	var ok1 bool
	if e.KeyID, ok1 = get("key_id"); !ok1 {
		return Entry{}, false
	}
	if e.CertificateSerial, ok1 = get("certificate_serial"); !ok1 {
		return Entry{}, false
	}
	if e.MachineID, ok1 = get("machine_id"); !ok1 {
		return Entry{}, false
	}
	if e.Reason, ok1 = get("reason"); !ok1 {
		return Entry{}, false
	}
	if e.RevokedAt, ok1 = get("revoked_at"); !ok1 {
		return Entry{}, false
	}
	return e, true
}

// ValidateSemantics applies the pinned semantic rules at
// acceptance (phase 2 step 7): version at least 1, freshness
// window within 24 hours, issued_at not more than the skew
// allowance in the future, the 512-entry cap, entry shapes,
// byte-wise sorting, no duplicates and no entry naming the
// signer.
func (p *Payload) ValidateSemantics(now time.Time) error {
	if p.ListVersion < 1 {
		return errInvalid
	}
	if !p.NextUpdate.After(p.IssuedAt) || p.NextUpdate.After(p.IssuedAt.Add(24*time.Hour)) {
		return errInvalid
	}
	if p.IssuedAt.After(now.Add(ClockSkew)) {
		return errInvalid
	}
	if len(p.Entries) > MaxEntries {
		return errInvalid
	}
	seen := map[string]bool{}
	for i, e := range p.Entries {
		if err := validateEntryShape(p.RootRole, e, p.IssuedAt, true); err != nil {
			return err
		}
		if e.KeyID != "" && e.KeyID == p.SignerKeyID {
			return errInvalid
		}
		id := entryIdentity(p.RootRole, e)
		if seen[id] {
			return errInvalid
		}
		seen[id] = true
		if i > 0 {
			prev := p.Entries[i-1]
			if entryLess(e, prev) || entryIdentity(p.RootRole, e) == entryIdentity(p.RootRole, prev) {
				return errInvalid
			}
		}
	}
	return nil
}

func entryIdentity(role string, e Entry) string {
	if role == RoleCA {
		return e.CertificateSerial + "\x00" + e.MachineID
	}
	return e.KeyID
}

func entryLess(a, b Entry) bool {
	if a.KeyID != b.KeyID {
		return a.KeyID < b.KeyID
	}
	if a.CertificateSerial != b.CertificateSerial {
		return a.CertificateSerial < b.CertificateSerial
	}
	return a.MachineID < b.MachineID
}

// validateEntryShape applies the exhaustive per-role shape
// rules. When checkRevokedAtAgainstIssued is false (emergency
// entries, which carry no list issued_at), revoked_at is
// still required to parse as RFC 3339 UTC.
func validateEntryShape(role string, e Entry, issuedAt time.Time, checkRevokedAtAgainstIssued bool) error {
	if !validReasons[e.Reason] {
		return errInvalid
	}
	if _, ok := parseUTC(e.RevokedAt); !ok {
		return errInvalid
	}
	if checkRevokedAtAgainstIssued {
		rt, _ := parseUTC(e.RevokedAt)
		if rt.After(issuedAt.Add(ClockSkew)) {
			return errInvalid
		}
	}
	if role == RoleCA {
		if !isCanonicalSerial(e.CertificateSerial) {
			return errInvalid
		}
		if e.KeyID != "" && !isLowerHex64(e.KeyID) {
			return errInvalid
		}
		if e.MachineID != "" && !isUUIDv4(e.MachineID) {
			return errInvalid
		}
		return nil
	}
	// The four key-role lists.
	if !isLowerHex64(e.KeyID) {
		return errInvalid
	}
	if e.CertificateSerial != "" || e.MachineID != "" {
		return errInvalid
	}
	return nil
}

// CanonicalSerial canonicalises a certificate serial as the
// lowercase hex of its minimal big-endian byte representation
// (amendment A): no leading zero byte, serial zero is exactly
// "00".
func CanonicalSerial(serialBytes []byte) string {
	b := serialBytes
	for len(b) > 0 && b[0] == 0 {
		b = b[1:]
	}
	if len(b) == 0 {
		return "00"
	}
	return hex.EncodeToString(b)
}

// CanonicalSerialInt canonicalises a big-integer serial.
func CanonicalSerialInt(n *big.Int) string {
	if n == nil {
		return "00"
	}
	return CanonicalSerial(n.Bytes())
}

func isCanonicalSerial(s string) bool {
	if len(s) < 2 || len(s) > 64 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	if len(s) > 2 && s[:2] == "00" {
		return false
	}
	return true
}

// EntrySet is the revoked-set query surface over one role's
// entries (signed list or emergency entries for that role).
type EntrySet struct {
	keys  map[string]bool
	certs map[string]bool
}

// NewEntrySet builds a query set from validated entries.
func NewEntrySet(entries []Entry) EntrySet {
	s := EntrySet{keys: map[string]bool{}, certs: map[string]bool{}}
	for _, e := range entries {
		if e.KeyID != "" {
			s.keys[e.KeyID] = true
		}
		if e.CertificateSerial != "" {
			s.certs[e.CertificateSerial+"\x00"+e.MachineID] = true
		}
	}
	return s
}

// KeyRevoked reports whether keyID is named by an entry.
func (s EntrySet) KeyRevoked(keyID string) bool { return s.keys[keyID] }

// OwnCertRevoked reports whether the exact (serial,
// machine_id) pair is named — the own-certificate rule.
func (s EntrySet) OwnCertRevoked(serialCanon, machineID string) bool {
	return s.certs[serialCanon+"\x00"+machineID]
}

// ServerCertRevoked reports whether a server-certificate
// entry (serial with empty machine_id) names the serial.
func (s EntrySet) ServerCertRevoked(serialCanon string) bool {
	return s.certs[serialCanon+"\x00"]
}

// Empty reports whether the set names nothing.
func (s EntrySet) Empty() bool { return len(s.keys) == 0 && len(s.certs) == 0 }

// EmergencyEntry is one validated emergency-file entry.
type EmergencyEntry struct {
	RootRole string
	Entry    Entry
}

// ParseEmergency strictly parses the emergency file body:
// exactly {format_version: 1, entries: [...]}, at most 1000
// entries, per-role shape rules, no duplicate identity
// within a role. Sorting is not required.
func ParseEmergency(data []byte) ([]EmergencyEntry, error) {
	if len(data) == 0 || !utf8.Valid(data) {
		return nil, errInvalid
	}
	fields, ok := strictObjectMap(data, emergencyFields)
	if !ok || len(fields) != len(emergencyFields) {
		return nil, errInvalid
	}
	fvText := strings.TrimSpace(string(fields["format_version"]))
	fv, err := strconv.Atoi(fvText)
	if err != nil || fv != 1 || !isPlainInt(fvText) {
		return nil, errInvalid
	}
	var rawEntries []json.RawMessage
	if err := json.Unmarshal(fields["entries"], &rawEntries); err != nil || rawEntries == nil {
		return nil, errInvalid
	}
	if len(rawEntries) > MaxEmergencyEntries {
		return nil, errInvalid
	}
	out := make([]EmergencyEntry, 0, len(rawEntries))
	seen := map[string]bool{}
	for _, rawEntry := range rawEntries {
		ef, ok := strictObjectMap(rawEntry, emergencyEntryF)
		if !ok || len(ef) != len(emergencyEntryF) {
			return nil, errInvalid
		}
		role, ok := strictString(ef["root_role"])
		if !ok || !IsRole(role) {
			return nil, errInvalid
		}
		e, ok := decodeEntry(rawEntry, true)
		if !ok {
			return nil, errInvalid
		}
		if err := validateEntryShape(role, e, time.Time{}, false); err != nil {
			return nil, err
		}
		id := role + "\x00" + entryIdentity(role, e)
		if seen[id] {
			return nil, errInvalid
		}
		seen[id] = true
		out = append(out, EmergencyEntry{RootRole: role, Entry: e})
	}
	return out, nil
}

// EmergencyEntrySet builds the query set for one role from
// emergency entries (other roles are ignored by the caller).
func EmergencyEntrySet(entries []EmergencyEntry, role string) EntrySet {
	var es []Entry
	for _, ee := range entries {
		if ee.RootRole == role {
			es = append(es, ee.Entry)
		}
	}
	return NewEntrySet(es)
}

// --- strict JSON helpers (local copies; per-package strict
// decoders by codebase design) ---

func strictObjectMap(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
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
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		out[key] = raw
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

func strictString(raw json.RawMessage) (string, bool) {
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

func strictUint(raw json.RawMessage) (uint64, bool) {
	text := strings.TrimSpace(string(raw))
	if !isPlainUint(text) {
		return 0, false
	}
	n, err := strconv.ParseUint(text, 10, 64)
	return n, err == nil
}

func isPlainInt(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		s = s[1:]
	}
	return isPlainUint(s)
}

func isPlainUint(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	return true
}

func canonicalStdBase64(s string) ([]byte, bool) {
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(decoded) != s {
		return nil, false
	}
	return decoded, true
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

func parseUTC(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// parseSecondUTC enforces the pinned second-precision form:
// exactly YYYY-MM-DDTHH:MM:SSZ.
func parseSecondUTC(s string) (time.Time, bool) {
	if len(s) != 20 || !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02T15:04:05Z", s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func isUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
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
