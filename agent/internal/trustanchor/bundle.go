// Trust-bundle DSSE envelopes and acceptance (issue #44):
// payload shape, same-role signer verification, monotonic
// bundle_version anti-rollback, bounded overlap and
// removal, and no resurrection. The server is a courier:
// every acceptance rule here is evaluated against locally
// held trust only.
package trustanchor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// BundlePayloadType is the pinned DSSE payloadType for
// every role's trust bundle.
const BundlePayloadType = "application/vnd.sealrun.trust-bundle.v1+json"

const (
	maxBundleEnvelopeBytes = 256 << 10
	maxBundlePayloadBytes  = 128 << 10
	maxBundleEntries       = 2
)

// Rejection is an acceptance refusal carrying the pinned
// audit reason code for the role. SignerKeyID is the
// envelope signer keyid when the envelope decoded far
// enough to know it ("" otherwise), for audit correlation.
type Rejection struct {
	Code        string
	SignerKeyID string
	Msg         string
}

func (r *Rejection) Error() string { return r.Code + ": " + r.Msg }

// Result is a successful acceptance outcome.
type Result struct {
	Accepted      bool
	Idempotent    bool
	BundleVersion uint64
	SignerKeyID   string
}

// invalidCode maps structural bundle defects per role.
func invalidCode(role string) string {
	switch role {
	case RoleCatalogue:
		return "catalogue_invalid"
	case RoleJobSigning:
		return "job_invalid"
	case RoleOperator:
		return "operator_authorisation_invalid"
	case RoleUpdate:
		return "update_invalid"
	default:
		return "server_untrusted"
	}
}

// unknownCode maps unknown/expired/retired signers and
// temporally invalid bundles per role.
func unknownCode(role string) string {
	switch role {
	case RoleCatalogue:
		return "catalogue_unknown_key"
	case RoleJobSigning:
		return "job_unknown_key"
	case RoleOperator:
		return "operator_authorisation_unknown_key"
	case RoleUpdate:
		return "update_invalid"
	default:
		return "server_untrusted"
	}
}

// sigCode maps signature-verification failures per role.
func sigCode(role string) string {
	switch role {
	case RoleCatalogue:
		return "catalogue_signature_invalid"
	case RoleJobSigning:
		return "job_signature_invalid"
	case RoleOperator:
		return "operator_authorisation_invalid"
	case RoleUpdate:
		return "update_invalid"
	default:
		return "server_untrusted"
	}
}

const revokedCode = "trust_anchor_revoked"

type bundleEnvelope struct {
	payloadType string
	payload     []byte
	keyID       string
	sig         []byte
}

type bundlePayload struct {
	Role          string
	BundleVersion uint64
	IssuedAt      time.Time
	ExpiresAt     time.Time
	Entries       []Entry
	Active        Entry
	Retiring      *Entry
}

func (p *bundlePayload) contains(keyID string) bool {
	for _, e := range p.Entries {
		if e.KeyID == keyID {
			return true
		}
	}
	return false
}

// payloadEntries returns the payload's entries (already
// validated by decode). It exists so Effective can rebuild
// the set from a stored bundle without trusting file bytes
// beyond the state-pinned hash.
func payloadEntries(p *bundlePayload) ([]Entry, error) {
	if p == nil {
		return nil, fmt.Errorf("trustanchor: nil bundle payload")
	}
	return p.Entries, nil
}

var (
	envelopeFields  = map[string]bool{"payloadType": true, "payload": true, "signatures": true}
	signatureFields = map[string]bool{"keyid": true, "sig": true}
	payloadFields   = map[string]bool{
		"protocol_version": true,
		"role":             true,
		"bundle_version":   true,
		"issued_at":        true,
		"expires_at":       true,
		"keys":             true,
	}
	entryFields = map[string]bool{
		"key_id":          true,
		"public_key":      true,
		"certificate_pem": true,
		"not_before":      true,
		"not_after":       true,
		"status":          true,
		"retire_after":    true,
	}
)

// decodeBundleEnvelope strictly decodes one DSSE trust
// bundle envelope and its payload. Any defect is a plain
// error; Accept maps it to the role's invalid code.
func decodeBundleEnvelope(data []byte) (*bundleEnvelope, *bundlePayload, error) {
	if len(data) == 0 || len(data) > maxBundleEnvelopeBytes || !utf8.Valid(data) {
		return nil, nil, fmt.Errorf("envelope size or encoding invalid")
	}
	fields, ok := strictObjectMap(data, envelopeFields)
	if !ok || len(fields) != len(envelopeFields) {
		return nil, nil, fmt.Errorf("envelope fields invalid")
	}
	payloadType, ok := strictString(fields["payloadType"])
	if !ok || payloadType != BundlePayloadType {
		return nil, nil, fmt.Errorf("envelope payloadType unsupported")
	}
	payloadText, ok := strictString(fields["payload"])
	if !ok {
		return nil, nil, fmt.Errorf("envelope payload is not a string")
	}
	payload, ok := canonicalStdBase64(payloadText)
	if !ok || len(payload) == 0 || len(payload) > maxBundlePayloadBytes {
		return nil, nil, fmt.Errorf("envelope payload encoding invalid")
	}
	var sigs []json.RawMessage
	if err := json.Unmarshal(fields["signatures"], &sigs); err != nil || len(sigs) != 1 {
		return nil, nil, fmt.Errorf("envelope signatures invalid")
	}
	sigFields, ok := strictObjectMap(sigs[0], signatureFields)
	if !ok || len(sigFields) != len(signatureFields) {
		return nil, nil, fmt.Errorf("envelope signature fields invalid")
	}
	keyID, ok := strictString(sigFields["keyid"])
	if !ok || !isLowerHex64(keyID) {
		return nil, nil, fmt.Errorf("envelope keyid malformed")
	}
	sigText, ok := strictString(sigFields["sig"])
	if !ok {
		return nil, nil, fmt.Errorf("envelope sig is not a string")
	}
	sig, ok := canonicalStdBase64(sigText)
	if !ok || len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("envelope sig encoding invalid")
	}
	env := &bundleEnvelope{payloadType: payloadType, payload: payload, keyID: keyID, sig: sig}
	parsed, err := decodeBundlePayload(payload)
	if err != nil {
		return nil, nil, err
	}
	return env, parsed, nil
}

func decodeBundlePayload(payload []byte) (*bundlePayload, error) {
	if !utf8.Valid(payload) {
		return nil, fmt.Errorf("payload is not utf8")
	}
	fields, ok := strictObjectMap(payload, payloadFields)
	if !ok || len(fields) != len(payloadFields) {
		return nil, fmt.Errorf("payload fields invalid")
	}
	protocolVersion, ok := strictString(fields["protocol_version"])
	if !ok || protocolVersion != "1" {
		return nil, fmt.Errorf("payload protocol_version invalid")
	}
	role, ok := strictString(fields["role"])
	if !ok || !IsRole(role) {
		return nil, fmt.Errorf("payload role invalid")
	}
	version, ok := strictUint(fields["bundle_version"])
	if !ok || version < 1 {
		return nil, fmt.Errorf("payload bundle_version invalid")
	}
	issuedText, ok := strictString(fields["issued_at"])
	if !ok {
		return nil, fmt.Errorf("payload issued_at invalid")
	}
	issuedAt, ok := parseUTC(issuedText)
	if !ok {
		return nil, fmt.Errorf("payload issued_at invalid")
	}
	expiresText, ok := strictString(fields["expires_at"])
	if !ok {
		return nil, fmt.Errorf("payload expires_at invalid")
	}
	expiresAt, ok := parseUTC(expiresText)
	if !ok || !expiresAt.After(issuedAt) || expiresAt.After(issuedAt.Add(180*24*time.Hour)) {
		return nil, fmt.Errorf("payload expires_at invalid")
	}
	var rawEntries []json.RawMessage
	if err := json.Unmarshal(fields["keys"], &rawEntries); err != nil {
		return nil, fmt.Errorf("payload keys invalid")
	}
	if len(rawEntries) == 0 || len(rawEntries) > maxBundleEntries {
		return nil, fmt.Errorf("payload keys count invalid")
	}
	out := &bundlePayload{Role: role, BundleVersion: version, IssuedAt: issuedAt, ExpiresAt: expiresAt}
	seen := map[string]bool{}
	activeCount := 0
	for _, rawEntry := range rawEntries {
		entry, err := decodeBundleEntry(rawEntry, role)
		if err != nil {
			return nil, err
		}
		if seen[entry.KeyID] {
			return nil, fmt.Errorf("payload duplicate key_id")
		}
		seen[entry.KeyID] = true
		out.Entries = append(out.Entries, entry)
		if entry.Retiring() {
			if out.Retiring != nil {
				return nil, fmt.Errorf("payload has two retiring entries")
			}
			retiring := entry
			out.Retiring = &retiring
		} else {
			activeCount++
			out.Active = entry
		}
	}
	if activeCount != 1 {
		return nil, fmt.Errorf("payload must have exactly one active entry")
	}
	return out, nil
}

func decodeBundleEntry(raw json.RawMessage, role string) (Entry, error) {
	fields, ok := strictObjectMap(raw, entryFields)
	if !ok {
		return Entry{}, fmt.Errorf("entry fields invalid")
	}
	for _, name := range []string{"key_id", "not_before", "not_after", "status"} {
		if _, present := fields[name]; !present {
			return Entry{}, fmt.Errorf("entry missing %s", name)
		}
	}
	keyID, ok := strictString(fields["key_id"])
	if !ok || !isLowerHex64(keyID) {
		return Entry{}, fmt.Errorf("entry key_id malformed")
	}
	notBeforeText, ok := strictString(fields["not_before"])
	if !ok {
		return Entry{}, fmt.Errorf("entry not_before invalid")
	}
	notBefore, ok := parseUTC(notBeforeText)
	if !ok {
		return Entry{}, fmt.Errorf("entry not_before invalid")
	}
	notAfterText, ok := strictString(fields["not_after"])
	if !ok {
		return Entry{}, fmt.Errorf("entry not_after invalid")
	}
	notAfter, ok := parseUTC(notAfterText)
	if !ok || !notBefore.Before(notAfter) || notAfter.After(notBefore.AddDate(2, 0, 0)) {
		return Entry{}, fmt.Errorf("entry window invalid")
	}
	status, ok := strictString(fields["status"])
	if !ok || (status != "active" && status != "retiring") {
		return Entry{}, fmt.Errorf("entry status invalid")
	}
	entry := Entry{
		KeyID:     keyID,
		NotBefore: notBefore,
		NotAfter:  notAfter,
		HasWindow: true,
		Status:    status,
	}
	_, hasRetireAfter := fields["retire_after"]
	if status == "retiring" {
		if !hasRetireAfter {
			return Entry{}, fmt.Errorf("retiring entry requires retire_after")
		}
		retireText, ok := strictString(fields["retire_after"])
		if !ok {
			return Entry{}, fmt.Errorf("entry retire_after invalid")
		}
		retireAfter, ok := parseUTC(retireText)
		if !ok {
			return Entry{}, fmt.Errorf("entry retire_after invalid")
		}
		entry.RetireAfter = &retireAfter
	} else if hasRetireAfter {
		return Entry{}, fmt.Errorf("active entry forbids retire_after")
	}
	_, hasPublicKey := fields["public_key"]
	_, hasCertificate := fields["certificate_pem"]
	if role == RoleCA {
		if hasPublicKey || !hasCertificate {
			return Entry{}, fmt.Errorf("ca entry must carry certificate_pem only")
		}
		certText, ok := strictString(fields["certificate_pem"])
		if !ok {
			return Entry{}, fmt.Errorf("ca entry certificate_pem invalid")
		}
		certs, ok := parseCertificatesStrict([]byte(certText), 1)
		if !ok || len(certs) != 1 {
			return Entry{}, fmt.Errorf("ca entry certificate invalid")
		}
		cert := certs[0]
		if !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return Entry{}, fmt.Errorf("ca entry is not a CA certificate")
		}
		if _, isEd := cert.PublicKey.(ed25519.PublicKey); !isEd {
			return Entry{}, fmt.Errorf("ca entry key is not Ed25519")
		}
		if !bytes.Equal(cert.RawSubject, cert.RawIssuer) || cert.CheckSignatureFrom(cert) != nil {
			return Entry{}, fmt.Errorf("ca entry is not self-signed")
		}
		if DERKeyID(cert) != keyID {
			return Entry{}, fmt.Errorf("ca entry key_id mismatch")
		}
		entry.Certificate = cert
		return entry, nil
	}
	if hasCertificate || !hasPublicKey {
		return Entry{}, fmt.Errorf("entry must carry public_key only")
	}
	pubText, ok := strictString(fields["public_key"])
	if !ok {
		return Entry{}, fmt.Errorf("entry public_key invalid")
	}
	pub, ok := canonicalStdBase64(pubText)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return Entry{}, fmt.Errorf("entry public_key invalid")
	}
	if RawKeyID(ed25519.PublicKey(pub)) != keyID {
		return Entry{}, fmt.Errorf("entry key_id mismatch")
	}
	entry.PublicKey = ed25519.PublicKey(pub)
	return entry, nil
}

// Accept evaluates one fetched bundle envelope for role
// against the currently trusted set (bootstrap when no
// bundle is accepted yet) in the pinned order, then stores
// it atomically together with the advanced high-water
// mark. bootstrap is the caller's version-0 set for the
// role; acceptance replaces the whole effective set.
func (s Store) Accept(role string, envelopeBytes []byte, bootstrap EffectiveSet, now time.Time) (Result, *Rejection) {
	signerKeyID := ""
	reject := func(code, msg string) (Result, *Rejection) {
		return Result{}, &Rejection{Code: code, SignerKeyID: signerKeyID, Msg: msg}
	}
	if !IsRole(role) {
		return reject("server_untrusted", "unknown trust role")
	}
	env, payload, err := decodeBundleEnvelope(envelopeBytes)
	if err != nil {
		return reject(invalidCode(role), "bundle envelope invalid")
	}
	signerKeyID = env.keyID
	if payload.Role != role {
		return reject(invalidCode(role), "bundle role does not match its stream")
	}
	state, err := s.loadState()
	if err != nil {
		return reject(unknownCode(role), "rotation state is corrupt")
	}
	rs := state.Roles[role]
	current, err := s.Effective(role, bootstrap)
	if err != nil {
		return reject(unknownCode(role), "rotation state is corrupt")
	}
	// Signer must be currently trusted for this role and
	// the DSSE signature must verify. A bundle can never
	// create the first anchor: an empty current set has no
	// usable signer by construction.
	signer, ok := current.UsableSigner(env.keyID, now)
	if !ok {
		return reject(unknownCode(role), "bundle signer is not currently trusted")
	}
	signerPub := signer.PublicKey
	if signer.Certificate != nil {
		pub, isEd := signer.Certificate.PublicKey.(ed25519.PublicKey)
		if !isEd {
			return reject(sigCode(role), "bundle signer key is not Ed25519")
		}
		signerPub = pub
	}
	if len(signerPub) != ed25519.PublicKeySize || !ed25519.Verify(signerPub, pae(env.payloadType, env.payload), env.sig) {
		return reject(sigCode(role), "bundle signature invalid")
	}
	// Monotonic version with byte-identical idempotent
	// re-fetch.
	envelopeHash := sha256HexBytes(envelopeBytes)
	var highWater uint64
	if rs != nil {
		highWater = rs.BundleVersion
		if payload.BundleVersion == highWater {
			if envelopeHash == rs.EnvelopeSHA256 {
				return Result{Accepted: true, Idempotent: true, BundleVersion: highWater, SignerKeyID: env.keyID}, nil
			}
			return reject(revokedCode, "bundle version equal but envelope differs")
		}
	}
	if payload.BundleVersion < highWater {
		return reject(revokedCode, "bundle version rollback")
	}
	// Bundle temporal validity.
	if payload.IssuedAt.After(now.Add(300 * time.Second)) {
		return reject(unknownCode(role), "bundle issued_at is too far in the future")
	}
	if !payload.ExpiresAt.After(now) {
		return reject(unknownCode(role), "bundle is expired")
	}
	if now.Before(payload.Active.NotBefore) || now.After(payload.Active.NotAfter) {
		return reject(unknownCode(role), "active key window does not cover now")
	}
	// Resurrection of a removed key stays rejected (checked
	// before retiring-entry validation so a removed key
	// named as retiring reports trust_anchor_revoked).
	if rs != nil {
		for _, e := range payload.Entries {
			for _, removed := range rs.RemovedKeyIDs {
				if e.KeyID == removed {
					return reject(revokedCode, "removed key reintroduced")
				}
			}
		}
	}
	// Retiring entry: must have been trusted, must not
	// already be retiring, retire_after exactly issued+30d.
	if payload.Retiring != nil {
		prev, trusted := current.Lookup(payload.Retiring.KeyID)
		if !trusted {
			return reject(invalidCode(role), "retiring key was never trusted")
		}
		if prev.Retiring() && (rs == nil || rs.RetiringKeyID == nil || *rs.RetiringKeyID != payload.Retiring.KeyID) {
			return reject(invalidCode(role), "key is already retiring")
		}
		// Re-listing the same retiring key continues the
		// overlap; the stale bound below decides.
		want := payload.IssuedAt.Add(30 * 24 * time.Hour)
		if payload.Retiring.RetireAfter == nil || !payload.Retiring.RetireAfter.Equal(want) {
			return reject(revokedCode, "retire_after is not exactly issued_at plus 30 days")
		}
	}
	// Removal timing and stale overlap against the
	// previously accepted bundle.
	if rs != nil && rs.RetiringKeyID != nil {
		prevRetiring := *rs.RetiringKeyID
		if !payload.contains(prevRetiring) {
			if rs.RetireAfter != nil {
				if retireAfter, ok := parseUTC(*rs.RetireAfter); ok && now.Before(retireAfter) {
					return reject(revokedCode, "removal bundle before retire_after")
				}
			}
		} else if rs.RetiringSince != nil {
			if since, ok := parseUTC(*rs.RetiringSince); ok && now.After(since.Add(90*24*time.Hour)) {
				return reject(revokedCode, "overlap beyond 90 days is stale")
			}
		}
	}
	// Removed set: keys of the previous bundle set that
	// this bundle drops. Bootstrap keys dropped by the
	// first bundle are standby keys (amendment F), not
	// removals, and are never recorded here.
	removed := []string{}
	if rs != nil {
		removed = append(removed, rs.RemovedKeyIDs...)
		for _, e := range current.Entries() {
			if !payload.contains(e.KeyID) {
				removed = append(removed, e.KeyID)
			}
		}
	}
	// Store bundle file, then advance state atomically.
	if err := writeFileAtomicSync(s.TrustDir(), BundleFileName(role), envelopeBytes); err != nil {
		return reject(unknownCode(role), "bundle could not be persisted")
	}
	newState := &roleState{
		BundleVersion:  payload.BundleVersion,
		EnvelopeSHA256: envelopeHash,
		ActiveKeyID:    payload.Active.KeyID,
		RemovedKeyIDs:  sortedUniqueStrings(removed),
		LastIssuedAt:   formatUTC(payload.IssuedAt),
	}
	if payload.Retiring != nil {
		retiringID := payload.Retiring.KeyID
		newState.RetiringKeyID = &retiringID
		retireText := formatUTC(*payload.Retiring.RetireAfter)
		newState.RetireAfter = &retireText
		since := formatUTC(payload.IssuedAt)
		if rs != nil && rs.RetiringKeyID != nil && *rs.RetiringKeyID == retiringID && rs.RetiringSince != nil {
			since = *rs.RetiringSince
		}
		newState.RetiringSince = &since
	}
	state.Roles[role] = newState
	stateBytes, err := json.Marshal(state)
	if err != nil {
		return reject(unknownCode(role), "rotation state could not be encoded")
	}
	stateBytes = append(stateBytes, '\n')
	if err := writeFileAtomicSync(s.TrustDir(), StateFileName, stateBytes); err != nil {
		return reject(unknownCode(role), "rotation state could not be persisted")
	}
	return Result{Accepted: true, BundleVersion: payload.BundleVersion, SignerKeyID: env.keyID}, nil
}

func pae(payloadType string, payload []byte) []byte {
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

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// --- strict JSON helpers (local copies; the codebase
// keeps per-package strict decoders by design) ---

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
	if text == "" {
		return 0, false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, false
		}
	}
	if len(text) > 1 && text[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(text, 10, 64)
	return n, err == nil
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

// parseCertificatesStrict parses data as 0..maxBlocks PEM
// CERTIFICATE blocks with nothing but whitespace between.
func parseCertificatesStrict(data []byte, maxBlocks int) ([]*x509.Certificate, bool) {
	var certs []*x509.Certificate
	rest := data
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			return certs, true
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, false
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		certs = append(certs, cert)
		if len(certs) > maxBlocks {
			return nil, false
		}
	}
}
