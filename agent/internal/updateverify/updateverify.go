// Package updateverify is the pure signed-update manifest
// verification leaf (amendments A–J): DSSE envelope and payload
// strict decoding, signature verification against update-root
// anchors, revocation decisions supplied by the caller, schema
// and bounds, version/build encoding, anti-downgrade and
// compatibility checks, artefact URL rules, the manual approval
// file and the revocation-mirror file shape. It imports only
// the standard library plus buildinfo and rejection: no
// filesystem beyond guarded regular-file reads for hashing and
// approval loading, no network, no shell, no transport, no
// catalogue, no config. Both the agent update coordinator and
// the privileged helper consume it, so both sides verify a
// manifest identically; the helper's independence comes from
// running the same pure checks over its own trust material.
//
// Trust is the update-root signature, the artefact hashes and
// the monotonic build — never the transport, never the server.
package updateverify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// PayloadType is the pinned DSSE payloadType for signed updates.
const PayloadType = "application/vnd.sealrun.update.v1+json"

// Caps and pinned bounds.
const (
	MaxEnvelopeBytes  = 256 << 10
	MaxPayloadBytes   = 256 << 10
	MaxArtefactBytes  = 134217728 // 128 MiB
	MaxArtefacts      = 8
	MaxValidityWindow = 90 * 24 * time.Hour
	// ClockSkew is the merged 120 s allowance for manifest times.
	ClockSkew = 120 * time.Second
)

// AnchorState classifies a signer keyid against one side's
// update-root anchor set.
type AnchorState int

const (
	// AnchorUnknown: no provisioned anchor carries this keyid.
	AnchorUnknown AnchorState = iota
	// AnchorUsable: provisioned, not revoked, inside its window
	// (a retiring anchor still inside its overlap is usable).
	AnchorUsable
	// AnchorRevoked: known but revoked by record flag, or a
	// retiring anchor past its retire-after instant.
	AnchorRevoked
)

// AnchorLookup resolves a signer keyid to its public key and
// classification in one side's update anchor set.
type AnchorLookup func(keyID string) (ed25519.PublicKey, AnchorState)

// RevocationDecision is the caller's revocation answer for one
// signer key. On the agent it comes from the merged
// revocation store query with no grace for the update role; on
// the helper from the mirrored list plus the emergency file
// with the same semantics. Stale always refuses.
type RevocationDecision struct {
	Revoked bool
	Stale   bool
}

// RevocationQuery answers revocation state for a signer keyid.
type RevocationQuery func(keyID string, now time.Time) RevocationDecision

// RawKeyID is the pinned keyid derivation: lowercase hex
// SHA-256 of the raw 32-byte Ed25519 public key.
func RawKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// PayloadSHA256 hashes exact DSSE payload bytes.
func PayloadSHA256(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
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

// Artefact is one downloadable binary reference inside a
// manifest platform entry.
type Artefact struct {
	SHA256    string
	SizeBytes int64
	URL       string // relative reference, amendment G rules
}

// ArtefactEntry is one (os, arch) pair of the release.
type ArtefactEntry struct {
	OS     string
	Arch   string
	Agent  Artefact
	Helper Artefact
}

// Payload is a strictly decoded update-manifest payload.
type Payload struct {
	ProtocolVersion     string
	Version             string
	BuildNumber         uint64
	IssuedAt            time.Time
	ExpiresAt           time.Time
	MinCatalogueVersion uint64
	MinProtocolVersion  string
	Artefacts           []ArtefactEntry
}

// Manifest is a signature-verified update manifest.
type Manifest struct {
	Payload       Payload
	PayloadBytes  []byte
	PayloadSHA256 string
	SignerKeyID   string
	EnvelopeKeyID string
}

// EntryFor returns the artefact entry for one (os, arch) pair.
func (m *Manifest) EntryFor(goos, goarch string) (*ArtefactEntry, bool) {
	if m == nil {
		return nil, false
	}
	for i := range m.Payload.Artefacts {
		e := m.Payload.Artefacts[i]
		if e.OS == goos && e.Arch == goarch {
			return &m.Payload.Artefacts[i], true
		}
	}
	return nil, false
}

func invalid(format string, args ...any) *rejection.Error {
	return rejection.New(rejection.CodeUpdateInvalid, format, args...)
}

func revokedErr(format string, args ...any) *rejection.Error {
	return rejection.New(rejection.CodeTrustAnchorRevoked, format, args...)
}

var (
	envelopeFields  = map[string]bool{"payloadType": true, "payload": true, "signatures": true}
	signatureFields = map[string]bool{"keyid": true, "sig": true}
	payloadFields   = map[string]bool{
		"protocol_version": true, "version": true, "build_number": true,
		"issued_at": true, "expires_at": true,
		"min_catalogue_version": true, "min_protocol_version": true,
		"artefacts": true,
	}
	entryFields    = map[string]bool{"os": true, "arch": true, "agent": true, "helper": true}
	artefactFields = map[string]bool{"sha256": true, "size_bytes": true, "url": true}
	validOS        = map[string]bool{"linux": true, "windows": true}
	validArch      = map[string]bool{"amd64": true, "arm64": true}
)

// Verify runs pinned verification steps 1–5 over one manifest
// envelope: shape and payloadType, exactly one signature
// resolving to a usable update-root anchor whose keyid is the
// SHA-256 of its raw key, revocation (revoked beats stale,
// stale refuses), strict payload schema with bounds and
// version/build encoding equality, and the issued/expiry
// window against now with the merged skew allowance.
func Verify(envelope []byte, lookup AnchorLookup, revoke RevocationQuery, now time.Time) (*Manifest, *rejection.Error) {
	if lookup == nil || revoke == nil {
		return nil, invalid("verification inputs are incomplete")
	}
	payloadBytes, keyID, sig, rerr := decodeEnvelope(envelope)
	if rerr != nil {
		return nil, rerr
	}
	pub, state := lookup(keyID)
	switch state {
	case AnchorUnknown:
		return nil, invalid("manifest signer is not a provisioned update anchor")
	case AnchorRevoked:
		return nil, revokedErr("manifest signer anchor is revoked")
	case AnchorUsable:
	default:
		return nil, invalid("manifest signer classification is invalid")
	}
	if len(pub) != ed25519.PublicKeySize || RawKeyID(pub) != keyID {
		return nil, invalid("manifest signer key does not match its keyid")
	}
	if !ed25519.Verify(pub, PAE(PayloadType, payloadBytes), sig) {
		return nil, invalid("manifest signature does not verify")
	}
	dec := revoke(keyID, now)
	if dec.Revoked {
		return nil, revokedErr("manifest signer is revoked")
	}
	if dec.Stale {
		return nil, invalid("update revocation state is stale")
	}
	payload, rerr := DecodePayload(payloadBytes)
	if rerr != nil {
		return nil, rerr
	}
	// Step 5: temporal validity with the merged skew allowance.
	if now.Add(ClockSkew).Before(payload.IssuedAt) {
		return nil, invalid("manifest is not yet valid")
	}
	if now.Add(-ClockSkew).After(payload.ExpiresAt) {
		return nil, invalid("manifest is expired")
	}
	return &Manifest{
		Payload:       *payload,
		PayloadBytes:  payloadBytes,
		PayloadSHA256: PayloadSHA256(payloadBytes),
		SignerKeyID:   keyID,
		EnvelopeKeyID: keyID,
	}, nil
}

// CheckAntiDowngrade runs pinned step 6: the manifest build must
// be strictly greater than the persisted high-water mark and
// must not equal the recorded failed build.
func (m *Manifest) CheckAntiDowngrade(highWater, failedBuild uint64) *rejection.Error {
	if m == nil {
		return invalid("manifest is missing")
	}
	if m.Payload.BuildNumber <= highWater {
		return invalid("manifest build does not exceed the high-water mark")
	}
	if failedBuild != 0 && m.Payload.BuildNumber == failedBuild {
		return invalid("manifest build is the recorded failed build")
	}
	return nil
}

// CheckCompatibility runs pinned step 8: min_catalogue_version
// against the locally verified catalogue version (the protocol
// minimum is enforced in the schema: exactly "1").
func (m *Manifest) CheckCompatibility(catalogueVersion uint64) *rejection.Error {
	if m == nil {
		return invalid("manifest is missing")
	}
	if catalogueVersion < m.Payload.MinCatalogueVersion {
		return invalid("local catalogue version is below the manifest minimum")
	}
	return nil
}

func decodeEnvelope(raw []byte) (payload []byte, keyID string, sig []byte, rerr *rejection.Error) {
	if len(raw) == 0 || len(raw) > MaxEnvelopeBytes || !utf8.Valid(raw) {
		return nil, "", nil, invalid("manifest envelope is empty or oversize")
	}
	fields, ok := strictObject(raw, envelopeFields)
	if !ok || len(fields) != len(envelopeFields) {
		return nil, "", nil, invalid("manifest envelope shape is invalid")
	}
	payloadType, ok := strictString(fields["payloadType"])
	if !ok || payloadType != PayloadType {
		return nil, "", nil, invalid("manifest payloadType is not the update type")
	}
	payloadText, ok := strictString(fields["payload"])
	if !ok {
		return nil, "", nil, invalid("manifest payload is invalid")
	}
	payload, ok = canonicalStdBase64(payloadText)
	if !ok || len(payload) == 0 || len(payload) > MaxPayloadBytes {
		return nil, "", nil, invalid("manifest payload encoding is invalid")
	}
	var sigs []json.RawMessage
	if err := json.Unmarshal(fields["signatures"], &sigs); err != nil || len(sigs) != 1 {
		return nil, "", nil, invalid("manifest must carry exactly one signature")
	}
	sigFields, ok := strictObject(sigs[0], signatureFields)
	if !ok || len(sigFields) != len(signatureFields) {
		return nil, "", nil, invalid("manifest signature shape is invalid")
	}
	keyID, ok = strictString(sigFields["keyid"])
	if !ok || !IsLowerHex64(keyID) {
		return nil, "", nil, invalid("manifest signer keyid is invalid")
	}
	sigText, ok := strictString(sigFields["sig"])
	if !ok {
		return nil, "", nil, invalid("manifest signature encoding is invalid")
	}
	sig, ok = canonicalStdBase64(sigText)
	if !ok || len(sig) != ed25519.SignatureSize {
		return nil, "", nil, invalid("manifest signature length is invalid")
	}
	return payload, keyID, sig, nil
}

// DecodePayload strictly decodes and validates the manifest
// payload schema (pinned step 4). Temporal validity is step 5
// in Verify.
func DecodePayload(data []byte) (*Payload, *rejection.Error) {
	if len(data) == 0 || len(data) > MaxPayloadBytes || !utf8.Valid(data) {
		return nil, invalid("manifest payload is empty or oversize")
	}
	fields, ok := strictObject(data, payloadFields)
	if !ok || len(fields) != len(payloadFields) {
		return nil, invalid("manifest payload shape is invalid")
	}
	proto, ok := strictString(fields["protocol_version"])
	if !ok || proto != "1" {
		return nil, invalid("manifest protocol_version is not 1")
	}
	version, ok := strictString(fields["version"])
	if !ok {
		return nil, invalid("manifest version is invalid")
	}
	encoded, formOK := buildinfo.EncodeVersionBuild(version)
	if !formOK {
		return nil, invalid("manifest version grammar is invalid")
	}
	build, ok := strictUintInRange(fields["build_number"], 1, buildinfo.MaxBuildNumber)
	if !ok {
		return nil, invalid("manifest build_number is out of bounds")
	}
	if build != encoded {
		return nil, invalid("manifest build_number does not encode its version")
	}
	issuedText, ok1 := strictString(fields["issued_at"])
	expiresText, ok2 := strictString(fields["expires_at"])
	if !ok1 || !ok2 {
		return nil, invalid("manifest validity times are invalid")
	}
	issued, ok1 := parseStrictUTC(issuedText)
	expires, ok2 := parseStrictUTC(expiresText)
	if !ok1 || !ok2 {
		return nil, invalid("manifest validity times are invalid")
	}
	if !expires.After(issued) || expires.Sub(issued) > MaxValidityWindow {
		return nil, invalid("manifest validity window is invalid")
	}
	minCat, ok := strictUintInRange(fields["min_catalogue_version"], 0, ^uint64(0))
	if !ok {
		return nil, invalid("manifest min_catalogue_version is invalid")
	}
	minProto, ok := strictString(fields["min_protocol_version"])
	if !ok || minProto != "1" {
		return nil, invalid("manifest min_protocol_version is not 1")
	}
	artefacts, rerr := decodeArtefacts(fields["artefacts"])
	if rerr != nil {
		return nil, rerr
	}
	return &Payload{
		ProtocolVersion:     proto,
		Version:             version,
		BuildNumber:         build,
		IssuedAt:            issued,
		ExpiresAt:           expires,
		MinCatalogueVersion: minCat,
		MinProtocolVersion:  minProto,
		Artefacts:           artefacts,
	}, nil
}

func decodeArtefacts(raw json.RawMessage) ([]ArtefactEntry, *rejection.Error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var items []json.RawMessage
	tok, err := dec.Token()
	if err != nil {
		return nil, invalid("manifest artefacts are invalid")
	}
	if d, isDelim := tok.(json.Delim); !isDelim || d != '[' {
		return nil, invalid("manifest artefacts are invalid")
	}
	for dec.More() {
		var item json.RawMessage
		if err := dec.Decode(&item); err != nil {
			return nil, invalid("manifest artefacts are invalid")
		}
		items = append(items, item)
	}
	if _, err := dec.Token(); err != nil {
		return nil, invalid("manifest artefacts are invalid")
	}
	if len(items) == 0 || len(items) > MaxArtefacts {
		return nil, invalid("manifest artefact count is out of bounds")
	}
	seen := map[string]bool{}
	out := make([]ArtefactEntry, 0, len(items))
	for _, item := range items {
		fields, ok := strictObject(item, entryFields)
		if !ok || len(fields) != len(entryFields) {
			return nil, invalid("manifest artefact entry shape is invalid")
		}
		osName, ok1 := strictString(fields["os"])
		arch, ok2 := strictString(fields["arch"])
		if !ok1 || !validOS[osName] || !ok2 || !validArch[arch] {
			return nil, invalid("manifest artefact platform is invalid")
		}
		key := osName + "/" + arch
		if seen[key] {
			return nil, invalid("manifest artefact platform is duplicated")
		}
		seen[key] = true
		agent, rerr := decodeArtefact(fields["agent"])
		if rerr != nil {
			return nil, rerr
		}
		helper, rerr := decodeArtefact(fields["helper"])
		if rerr != nil {
			return nil, rerr
		}
		out = append(out, ArtefactEntry{OS: osName, Arch: arch, Agent: agent, Helper: helper})
	}
	return out, nil
}

func decodeArtefact(raw json.RawMessage) (Artefact, *rejection.Error) {
	fields, ok := strictObject(raw, artefactFields)
	if !ok || len(fields) != len(artefactFields) {
		return Artefact{}, invalid("manifest artefact shape is invalid")
	}
	sha, ok := strictString(fields["sha256"])
	if !ok || !IsLowerHex64(sha) {
		return Artefact{}, invalid("manifest artefact sha256 is invalid")
	}
	size, ok := strictUintInRange(fields["size_bytes"], 1, MaxArtefactBytes)
	if !ok {
		return Artefact{}, invalid("manifest artefact size_bytes is out of bounds")
	}
	urlText, ok := strictString(fields["url"])
	if !ok || !ValidArtefactURL(urlText) {
		return Artefact{}, invalid("manifest artefact url is invalid")
	}
	return Artefact{SHA256: sha, SizeBytes: int64(size), URL: urlText}, nil
}

// HashFileBytes hashes one guarded regular file (pinned step
// 9): symlinks and non-regular files are refused, size is
// checked against the manifest declaration, and the SHA-256 is
// computed over the exact bytes.
func HashFileBytes(path string) (size int64, sha256Hex string, err error) {
	info, lerr := os.Lstat(path)
	if lerr != nil {
		return 0, "", lerr
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return 0, "", fmt.Errorf("updateverify: %s is not a regular file", path)
	}
	f, oerr := os.Open(path)
	if oerr != nil {
		return 0, "", oerr
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, cerr := io.Copy(h, f)
	if cerr != nil {
		return 0, "", cerr
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyPairFiles runs pinned step 9 for one platform entry:
// both staged files must match declared size and SHA-256
// exactly, or the pair is rejected whole.
func (e *ArtefactEntry) VerifyPairFiles(agentPath, helperPath string) *rejection.Error {
	if e == nil {
		return invalid("manifest artefact entry is missing")
	}
	for _, pair := range []struct {
		path string
		art  Artefact
	}{{agentPath, e.Agent}, {helperPath, e.Helper}} {
		size, sum, err := HashFileBytes(pair.path)
		if err != nil {
			return invalid("staged artefact cannot be read")
		}
		if size != pair.art.SizeBytes || sum != pair.art.SHA256 {
			return invalid("staged artefact size or hash mismatch")
		}
	}
	return nil
}

// IsLowerHex64 reports whether s is 64 lowercase hex characters.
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

func canonicalStdBase64(s string) ([]byte, bool) {
	if s == "" {
		return nil, false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// parseStrictUTC parses an RFC 3339 UTC timestamp requiring the
// trailing Z form (no numeric offset), as merged elsewhere.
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

// strictObject decodes data as one JSON object with duplicate
// and unknown key rejection and trailing-data rejection.
func strictObject(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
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

// strictUintInRange parses a plain-syntax JSON unsigned integer
// (-?(0|[1-9][0-9]*), non-negative here) within [lo, hi].
func strictUintInRange(raw json.RawMessage, lo, hi uint64) (uint64, bool) {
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
	if err != nil || n < lo || n > hi {
		return 0, false
	}
	return n, true
}
