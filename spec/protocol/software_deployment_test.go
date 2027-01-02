// Test-only validator for the design-only software-deployment
// contracts (issue #73). It executes the pinned conformance
// vectors under testdata/conformance/software-deployment-manifest-v1/
// in the order frozen in section 8b of README.md. It is test-only
// code in package protocol_test: it imports no agent package,
// ships in no binary, and no product parser exists. Reuses the
// strict decoding, envelope, PAE and time helpers from
// conformance_test.go in this package.
package protocol_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	sdManifestPayloadType   = "application/vnd.sealrun.package-manifest.v1+json"
	sdKeySetPayloadType     = "application/vnd.sealrun.deployment-key-set.v1+json"
	sdRevocationPayloadType = "application/vnd.sealrun.deployment-revocation.v1+json"
	sdRescuePayloadType     = "application/vnd.sealrun.rollback-rescue.v1+json"
	sdMaxPayloadBytes       = 65536
)

var (
	sdIDRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)
	sdSecondTimeRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
)

type sdExpected struct {
	Outcome string `json:"outcome"`
	Rule    string `json:"rule,omitempty"`
}

type sdVector struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Kind        string          `json:"kind"`
	Expected    sdExpected      `json:"expected"`
	Context     json.RawMessage `json:"context"`
	Envelope    json.RawMessage `json:"envelope"`
}

type sdTestKey struct {
	Name            string `json:"name"`
	SeedLabel       string `json:"seed_label"`
	PublicKeyBase64 string `json:"public_key_base64"`
	KeyID           string `json:"keyid"`
}

type sdFile struct {
	Description string      `json:"description"`
	TestKeys    []sdTestKey `json:"test_keys"`
	Vectors     []sdVector  `json:"vectors"`
}

type sdManifestContext struct {
	Now                          string          `json:"now"`
	AgentVersion                 string          `json:"agent_version"`
	Platform                     string          `json:"platform"`
	Arch                         string          `json:"arch"`
	PinnedRootPublicKeyBase64    string          `json:"pinned_root_public_key_base64"`
	PinnedRootKeyID              string          `json:"pinned_root_keyid"`
	KeySet                       json.RawMessage `json:"key_set"`
	Revocation                   json.RawMessage `json:"revocation"`
	PriorKeySetVersion           int64           `json:"prior_key_set_version"`
	PriorKeySetPayloadSHA256     string          `json:"prior_key_set_payload_sha256"`
	PriorRevocationVersion       int64           `json:"prior_revocation_version"`
	PriorRevocationPayloadSHA256 string          `json:"prior_revocation_payload_sha256"`
	KeySetAcceptedAt             string          `json:"key_set_accepted_at"`
	RevocationAcceptedAt         string          `json:"revocation_accepted_at"`
	RecordedVersionCode          int64           `json:"recorded_version_code"`
}

type sdKeySetContext struct {
	Now                       string `json:"now"`
	PinnedRootPublicKeyBase64 string `json:"pinned_root_public_key_base64"`
	PinnedRootKeyID           string `json:"pinned_root_keyid"`
	PriorKeySetVersion        int64  `json:"prior_key_set_version"`
	PriorKeySetPayloadSHA256  string `json:"prior_key_set_payload_sha256"`
	KeySetAcceptedAt          string `json:"key_set_accepted_at"`
}

type sdRevocationContext struct {
	Now                          string `json:"now"`
	PinnedRootPublicKeyBase64    string `json:"pinned_root_public_key_base64"`
	PinnedRootKeyID              string `json:"pinned_root_keyid"`
	PriorRevocationVersion       int64  `json:"prior_revocation_version"`
	PriorRevocationPayloadSHA256 string `json:"prior_revocation_payload_sha256"`
	RevocationAcceptedAt         string `json:"revocation_accepted_at"`
}

type sdRescueContext struct {
	Now                       string   `json:"now"`
	MachineID                 string   `json:"machine_id"`
	PinnedRootPublicKeyBase64 string   `json:"pinned_root_public_key_base64"`
	PinnedRootKeyID           string   `json:"pinned_root_keyid"`
	PriorNonces               []string `json:"prior_nonces"`
}

func sdLoadFile(t *testing.T, rel string) sdFile {
	t.Helper()
	raw := readFile(t, rel)
	if _, err := strictDecode(raw); err != nil {
		t.Fatalf("%s: strict decode: %v", rel, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var f sdFile
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		t.Fatalf("%s: trailing data after top-level value", rel)
	}
	if len(f.TestKeys) == 0 {
		t.Fatalf("%s: no test keys", rel)
	}
	for _, k := range f.TestKeys {
		seed := sha256.Sum256([]byte(k.SeedLabel))
		priv := ed25519.NewKeyFromSeed(seed[:])
		pub := priv.Public().(ed25519.PublicKey)
		if base64.StdEncoding.EncodeToString(pub) != k.PublicKeyBase64 {
			t.Fatalf("%s: test key %q public_key_base64 does not match its seed label", rel, k.Name)
		}
		sum := sha256.Sum256(pub)
		if hexEncode(sum[:]) != k.KeyID {
			t.Fatalf("%s: test key %q keyid does not match its public key", rel, k.Name)
		}
	}
	return f
}

func sdDecodeContext(raw json.RawMessage, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return fmt.Errorf("trailing data in context")
	}
	return nil
}

func sdTime(s string) (time.Time, bool) {
	if !sdSecondTimeRe.MatchString(s) {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

func sdRootPub(b64 string) (ed25519.PublicKey, error) {
	b, ok := canonicalB64Decode(b64)
	if !ok || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("pinned root public key is not canonical 32-byte base64")
	}
	return ed25519.PublicKey(b), nil
}

// sdEnvelopePartsClassified decodes one DSSE envelope like
// envelopePartsOf, but distinguishes a malformed envelope
// shape (shapeRule) from non-canonical base64 in payload or
// signature (invalid_encoding), so each first-failure rule is
// reachable by a vector.
func sdEnvelopePartsClassified(raw json.RawMessage, shapeRule string) (envelopeParts, string) {
	v, err := strictDecode(raw)
	if err != nil {
		return envelopeParts{}, shapeRule
	}
	env, ok := v.(map[string]any)
	if !ok || len(env) != 3 {
		return envelopeParts{}, shapeRule
	}
	pt, _ := env["payloadType"].(string)
	pl, _ := env["payload"].(string)
	sigs, _ := env["signatures"].([]any)
	if pt == "" || pl == "" || len(sigs) != 1 {
		return envelopeParts{}, shapeRule
	}
	s0, ok := sigs[0].(map[string]any)
	if !ok || len(s0) != 2 {
		return envelopeParts{}, shapeRule
	}
	kid, _ := s0["keyid"].(string)
	sigStr, _ := s0["sig"].(string)
	if kid == "" || sigStr == "" {
		return envelopeParts{}, shapeRule
	}
	payload, ok1 := canonicalB64Decode(pl)
	sig, ok2 := canonicalB64Decode(sigStr)
	if !ok1 || !ok2 {
		return envelopeParts{}, "invalid_encoding"
	}
	return envelopeParts{payloadType: pt, payload: payload, keyid: kid, sig: sig}, ""
}

func sdStrictPayload(payload []byte) (map[string]any, string) {
	v, err := strictDecode(payload)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate") {
			return nil, "duplicate_field"
		}
		return nil, "invalid_encoding"
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, "invalid_encoding"
	}
	return m, ""
}

func sdExactFields(m map[string]any, required []string) string {
	set := make(map[string]bool, len(required))
	for _, f := range required {
		set[f] = true
	}
	for k := range m {
		if !set[k] {
			return "unknown_field"
		}
	}
	for _, f := range required {
		if _, present := m[f]; !present {
			return "missing_field"
		}
	}
	return ""
}

func sdStringField(m map[string]any, field string) (string, bool) {
	s, ok := m[field].(string)
	return s, ok
}

func sdPlainInt(m map[string]any, field string) (int64, bool) {
	n, ok := m[field].(json.Number)
	if !ok || !plainIntRe.MatchString(n.String()) {
		return 0, false
	}
	v, err := n.Int64()
	return v, err == nil
}

func sdPrintable(s string, minLen, maxLen int) bool {
	if !utf8.ValidString(s) {
		return false
	}
	if n := utf8.RuneCountInString(s); n < minLen || n > maxLen {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func sdParseVersionTriple(s string) ([3]int64, bool) {
	var out [3]int64
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if p == "" || (len(p) > 1 && p[0] == '0') {
			return out, false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return out, false
			}
		}
		v, err := strconv.ParseInt(p, 10, 64)
		if err != nil || v < 0 || v > 99999 {
			return out, false
		}
		out[i] = v
	}
	return out, true
}

func sdVersionGreater(a, b [3]int64) bool {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

type sdKeyEntry struct {
	pub       ed25519.PublicKey
	notBefore time.Time
	notAfter  time.Time
}

type sdRevEntry struct {
	kind  string
	value string
}

// sdVerifyKeySet runs the pinned deployment key-set verification:
// envelope, payloadType, size, pinned-root keyid and signature,
// schema exact fields and grammars, monotone version with
// byte-identical idempotent equality (phase-3 trust-bundle
// precedent, agent/internal/trustanchor/bundle.go:446-461, with
// the comparison hash taken over the decoded payload),
// issued_at skew, expiry and accepted-age freshness.
// Rule "" means accept.
func sdVerifyKeySet(raw json.RawMessage, now time.Time, rootPub ed25519.PublicKey, rootKID string, prior int64, priorPayloadSHA256 string, acceptedAt time.Time) (map[string]sdKeyEntry, string, error) {
	parts, rule := sdEnvelopePartsClassified(raw, "keyset_invalid")
	if rule != "" {
		return nil, rule, nil
	}
	if parts.payloadType != sdKeySetPayloadType {
		return nil, "wrong_payload_type", nil
	}
	if len(parts.payload) > sdMaxPayloadBytes {
		return nil, "payload_oversized", nil
	}
	if parts.keyid != rootKID {
		return nil, "keyset_not_root_signed", nil
	}
	if !ed25519.Verify(rootPub, pae(parts.payloadType, parts.payload), parts.sig) {
		return nil, "keyset_bad_signature", nil
	}
	payload, rule := sdStrictPayload(parts.payload)
	if rule != "" {
		return nil, rule, nil
	}
	if rule := sdExactFields(payload, []string{"protocol_version", "key_set_version", "issued_at", "expires_at", "keys"}); rule != "" {
		return nil, rule, nil
	}
	if pv, ok := sdStringField(payload, "protocol_version"); !ok || pv != "1" {
		return nil, "grammar_protocol_version", nil
	}
	version, ok := sdPlainInt(payload, "key_set_version")
	if !ok || version < 1 {
		return nil, "grammar_key_set_version", nil
	}
	issuedStr, ok1 := sdStringField(payload, "issued_at")
	expiresStr, ok2 := sdStringField(payload, "expires_at")
	issued, okI := sdTime(issuedStr)
	expires, okE := sdTime(expiresStr)
	if !ok1 || !okI {
		return nil, "grammar_issued_at", nil
	}
	if !ok2 || !okE {
		return nil, "grammar_expires_at", nil
	}
	if !expires.After(issued) || expires.Sub(issued) > 180*24*time.Hour {
		return nil, "keyset_expiry_window", nil
	}
	keysAny, ok := payload["keys"].([]any)
	if !ok || len(keysAny) < 1 || len(keysAny) > 4 {
		return nil, "grammar_keys", nil
	}
	entries := make(map[string]sdKeyEntry)
	var kids []string
	for _, item := range keysAny {
		entry, isMap := item.(map[string]any)
		if !isMap {
			return nil, "grammar_keys", nil
		}
		if rule := sdExactFields(entry, []string{"key_id", "public_key", "not_before", "not_after"}); rule != "" {
			return nil, rule, nil
		}
		kid, ok1 := sdStringField(entry, "key_id")
		pubB64, ok2 := sdStringField(entry, "public_key")
		nbStr, ok3 := sdStringField(entry, "not_before")
		naStr, ok4 := sdStringField(entry, "not_after")
		if !ok1 || !hex64Re.MatchString(kid) {
			return nil, "grammar_key_id", nil
		}
		pubBytes, pubOK := canonicalB64Decode(pubB64)
		if !ok2 || !pubOK || len(pubBytes) != ed25519.PublicKeySize {
			return nil, "grammar_public_key", nil
		}
		sum := sha256.Sum256(pubBytes)
		if hexEncode(sum[:]) != kid {
			return nil, "grammar_key_id", nil
		}
		if _, dup := entries[kid]; dup {
			return nil, "grammar_keys", nil
		}
		notBefore, okNB := sdTime(nbStr)
		notAfter, okNA := sdTime(naStr)
		if !ok3 || !okNB {
			return nil, "grammar_not_before", nil
		}
		if !ok4 || !okNA {
			return nil, "grammar_not_after", nil
		}
		if !notAfter.After(notBefore) || notAfter.After(notBefore.AddDate(2, 0, 0)) {
			return nil, "grammar_keys", nil
		}
		entries[kid] = sdKeyEntry{pub: ed25519.PublicKey(pubBytes), notBefore: notBefore, notAfter: notAfter}
		kids = append(kids, kid)
	}
	if !slices.IsSorted(kids) {
		return nil, "grammar_keys", nil
	}
	if version < prior {
		return nil, "keyset_rollback", nil
	}
	if version == prior {
		payloadSum := sha256.Sum256(parts.payload)
		if priorPayloadSHA256 == "" || hexEncode(payloadSum[:]) != priorPayloadSHA256 {
			return nil, "keyset_rollback", nil
		}
		// Byte-identical equal version: idempotent pass of the
		// version step (freshness below still applies).
	}
	if issued.After(now.Add(300 * time.Second)) {
		return nil, "keyset_issued_in_future", nil
	}
	if !expires.After(now) {
		return nil, "stale_keyset", nil
	}
	if now.Sub(acceptedAt) > 7*24*time.Hour {
		return nil, "stale_keyset", nil
	}
	return entries, "", nil
}

var sdRevReasons = map[string]bool{
	"key_compromise": true, "superseded": true, "cessation_of_operation": true,
	"privilege_withdrawn": true, "unspecified": true,
}

// sdVerifyRevocation runs the pinned deployment revocation
// verification, mirroring phase-3 ValidateSemantics order
// (agent/internal/revocation/verify/verify.go:297-331):
// envelope, payloadType, size, pinned-root keyid and
// signature, schema, 24h window, issued_at skew (ClockSkew
// 120s, verify.go:48), 512 cap before entries, per-entry
// grammars incl. revoked_at and signer-self-entry ban,
// sorting/duplicates, monotone version with byte-identical
// idempotent equality (revocation/accept.go:182-198),
// freshness. Rule "" means accept.
func sdVerifyRevocation(raw json.RawMessage, now time.Time, rootPub ed25519.PublicKey, rootKID string, prior int64, priorPayloadSHA256 string, acceptedAt time.Time) ([]sdRevEntry, string, error) {
	parts, rule := sdEnvelopePartsClassified(raw, "revocation_invalid")
	if rule != "" {
		return nil, rule, nil
	}
	if parts.payloadType != sdRevocationPayloadType {
		return nil, "wrong_payload_type", nil
	}
	if len(parts.payload) > sdMaxPayloadBytes {
		return nil, "payload_oversized", nil
	}
	if parts.keyid != rootKID {
		return nil, "revocation_not_root_signed", nil
	}
	if !ed25519.Verify(rootPub, pae(parts.payloadType, parts.payload), parts.sig) {
		return nil, "revocation_bad_signature", nil
	}
	payload, rule := sdStrictPayload(parts.payload)
	if rule != "" {
		return nil, rule, nil
	}
	if rule := sdExactFields(payload, []string{"protocol_version", "list_version", "issued_at", "next_update", "entries"}); rule != "" {
		return nil, rule, nil
	}
	if pv, ok := sdStringField(payload, "protocol_version"); !ok || pv != "1" {
		return nil, "grammar_protocol_version", nil
	}
	version, ok := sdPlainInt(payload, "list_version")
	if !ok || version < 1 {
		return nil, "grammar_list_version", nil
	}
	issuedStr, ok1 := sdStringField(payload, "issued_at")
	nextStr, ok2 := sdStringField(payload, "next_update")
	issued, okI := sdTime(issuedStr)
	next, okN := sdTime(nextStr)
	if !ok1 || !okI {
		return nil, "grammar_issued_at", nil
	}
	if !ok2 || !okN {
		return nil, "grammar_next_update", nil
	}
	if !next.After(issued) || next.Sub(issued) > 24*time.Hour {
		return nil, "revocation_window", nil
	}
	if issued.After(now.Add(120 * time.Second)) {
		return nil, "revocation_issued_in_future", nil
	}
	entriesAny, ok := payload["entries"].([]any)
	if !ok || len(entriesAny) > 512 {
		return nil, "grammar_entries", nil
	}
	var entries []sdRevEntry
	for _, item := range entriesAny {
		entry, isMap := item.(map[string]any)
		if !isMap {
			return nil, "grammar_entries", nil
		}
		if rule := sdExactFields(entry, []string{"kind", "value", "reason", "revoked_at"}); rule != "" {
			return nil, rule, nil
		}
		kind, ok1 := sdStringField(entry, "kind")
		value, ok2 := sdStringField(entry, "value")
		reason, ok3 := sdStringField(entry, "reason")
		revokedStr, ok4 := sdStringField(entry, "revoked_at")
		if !ok1 || (kind != "signing_key" && kind != "manifest") {
			return nil, "grammar_kind", nil
		}
		if !ok2 || !hex64Re.MatchString(value) {
			return nil, "grammar_value", nil
		}
		if !ok3 || !sdRevReasons[reason] {
			return nil, "grammar_reason", nil
		}
		revokedAt, okT := sdTime(revokedStr)
		if !ok4 || !okT {
			return nil, "grammar_revoked_at", nil
		}
		if revokedAt.After(issued.Add(120 * time.Second)) {
			return nil, "grammar_revoked_at", nil
		}
		if kind == "signing_key" && value == rootKID {
			return nil, "signer_self_entry", nil
		}
		entries = append(entries, sdRevEntry{kind: kind, value: value})
	}
	for i := 1; i < len(entries); i++ {
		prev, cur := entries[i-1], entries[i]
		if prev.kind == cur.kind && prev.value == cur.value {
			return nil, "duplicate_entry", nil
		}
		if prev.kind > cur.kind || (prev.kind == cur.kind && prev.value > cur.value) {
			return nil, "entries_unsorted", nil
		}
	}
	if version < prior {
		return nil, "revocation_rollback", nil
	}
	if version == prior {
		payloadSum := sha256.Sum256(parts.payload)
		if priorPayloadSHA256 == "" || hexEncode(payloadSum[:]) != priorPayloadSHA256 {
			return nil, "revocation_rollback", nil
		}
		// Byte-identical equal version: idempotent pass of the
		// version step (freshness below still applies), as in
		// revocation/accept.go:189-194.
	}
	if now.After(next) {
		return nil, "stale_revocation", nil
	}
	if now.Sub(acceptedAt) > 7*24*time.Hour {
		return nil, "stale_revocation", nil
	}
	return entries, "", nil
}

var sdManifestFields = []string{
	"product_id", "publisher_id", "version_code", "display_version", "platform",
	"arch", "installer_type", "artifact_sha256", "artifact_size", "source_id",
	"silent_profile_id", "detection", "uninstall_profile_id", "min_agent_version",
	"issued_at", "expires_at", "supersedes",
}

// sdManifestRule runs the pinned manifest verification order and
// returns "" on accept or the first-failure rule label.
func sdManifestRule(v sdVector) (string, error) {
	var ctx sdManifestContext
	if err := sdDecodeContext(v.Context, &ctx); err != nil {
		return "", fmt.Errorf("vector %s: context: %w", v.Name, err)
	}
	now, ok := sdTime(ctx.Now)
	if !ok {
		return "", fmt.Errorf("vector %s: bad context now", v.Name)
	}
	keyAccepted, ok1 := sdTime(ctx.KeySetAcceptedAt)
	revAccepted, ok2 := sdTime(ctx.RevocationAcceptedAt)
	if !ok1 || !ok2 {
		return "", fmt.Errorf("vector %s: bad context accepted_at", v.Name)
	}
	rootPub, err := sdRootPub(ctx.PinnedRootPublicKeyBase64)
	if err != nil {
		return "", fmt.Errorf("vector %s: %w", v.Name, err)
	}
	parts, envRule := sdEnvelopePartsClassified(v.Envelope, "envelope_invalid")
	if envRule != "" {
		return envRule, nil
	}
	if parts.payloadType != sdManifestPayloadType {
		return "wrong_payload_type", nil
	}
	if len(parts.payload) > sdMaxPayloadBytes {
		return "payload_oversized", nil
	}
	keys, rule, err := sdVerifyKeySet(ctx.KeySet, now, rootPub, ctx.PinnedRootKeyID, ctx.PriorKeySetVersion, ctx.PriorKeySetPayloadSHA256, keyAccepted)
	if err != nil || rule != "" {
		return rule, err
	}
	signer, known := keys[parts.keyid]
	if !known {
		return "unknown_signing_key", nil
	}
	// Key window covers the manifest issued_at (lenient read for
	// the window check only; strict decoding happens below at
	// its pinned position, after signature verification).
	var issuedPeek struct {
		IssuedAt string `json:"issued_at"`
	}
	if err := json.Unmarshal(parts.payload, &issuedPeek); err == nil && issuedPeek.IssuedAt != "" {
		if issuedAt, okT := sdTime(issuedPeek.IssuedAt); okT {
			if issuedAt.Before(signer.notBefore) || issuedAt.After(signer.notAfter) {
				return "signing_key_window", nil
			}
		}
	}
	revEntries, rule, err := sdVerifyRevocation(ctx.Revocation, now, rootPub, ctx.PinnedRootKeyID, ctx.PriorRevocationVersion, ctx.PriorRevocationPayloadSHA256, revAccepted)
	if err != nil || rule != "" {
		return rule, err
	}
	for _, e := range revEntries {
		if e.kind == "signing_key" && e.value == parts.keyid {
			return "revoked_signing_key", nil
		}
	}
	sum := sha256.Sum256(parts.payload)
	for _, e := range revEntries {
		if e.kind == "manifest" && e.value == hexEncode(sum[:]) {
			return "revoked_manifest_hash", nil
		}
	}
	if !ed25519.Verify(signer.pub, pae(parts.payloadType, parts.payload), parts.sig) {
		return "bad_signature", nil
	}
	payload, rule := sdStrictPayload(parts.payload)
	if rule != "" {
		return rule, nil
	}
	if rule := sdExactFields(payload, sdManifestFields); rule != "" {
		return rule, nil
	}
	// Grammars and bounds, in field order.
	productID, ok := sdStringField(payload, "product_id")
	if !ok || !sdIDRe.MatchString(productID) {
		return "grammar_product_id", nil
	}
	publisherID, ok := sdStringField(payload, "publisher_id")
	if !ok || !sdIDRe.MatchString(publisherID) {
		return "grammar_publisher_id", nil
	}
	versionCode, ok := sdPlainInt(payload, "version_code")
	if !ok || versionCode < 1 {
		return "grammar_version_code", nil
	}
	displayVersion, ok := sdStringField(payload, "display_version")
	if !ok || !sdPrintable(displayVersion, 1, 128) {
		return "grammar_display_version", nil
	}
	platform, ok := sdStringField(payload, "platform")
	if !ok || (platform != "windows" && platform != "linux") {
		return "grammar_platform", nil
	}
	arch, ok := sdStringField(payload, "arch")
	if !ok || (arch != "amd64" && arch != "arm64" && arch != "all") {
		return "grammar_arch", nil
	}
	installer, ok := sdStringField(payload, "installer_type")
	if !ok || (installer != "msi" && installer != "deb" && installer != "rpm") {
		return "grammar_installer_type", nil
	}
	artifactSHA, ok := sdStringField(payload, "artifact_sha256")
	if !ok || !hex64Re.MatchString(artifactSHA) {
		return "grammar_artifact_sha256", nil
	}
	artifactSize, ok := sdPlainInt(payload, "artifact_size")
	if !ok || artifactSize < 1 || artifactSize > 2147483648 {
		return "grammar_artifact_size", nil
	}
	sourceID, ok := sdStringField(payload, "source_id")
	if !ok || !sdIDRe.MatchString(sourceID) {
		return "grammar_source_id", nil
	}
	silentID, ok := sdStringField(payload, "silent_profile_id")
	if !ok || !sdIDRe.MatchString(silentID) {
		return "grammar_silent_profile_id", nil
	}
	detMap, isMap := payload["detection"].(map[string]any)
	if !isMap {
		return "grammar_detection", nil
	}
	if rule := sdExactFields(detMap, []string{"inventory_source", "name", "publisher", "architecture", "version_match"}); rule != "" {
		return rule, nil
	}
	invSource, ok := sdStringField(detMap, "inventory_source")
	if !ok || (invSource != "windows_registry" && invSource != "debian" && invSource != "rpm") {
		return "grammar_detection_inventory_source", nil
	}
	detName, ok := sdStringField(detMap, "name")
	if !ok || !sdPrintable(detName, 1, 256) {
		return "grammar_detection_name", nil
	}
	detPublisherIsNull, detPublisherOK := false, true
	if raw := detMap["publisher"]; raw == nil {
		detPublisherIsNull = true
	} else if s, isStr := raw.(string); isStr && sdPrintable(s, 1, 256) {
		// Present and grammar-valid; only nullness matters below.
	} else {
		detPublisherOK = false
	}
	if !detPublisherOK {
		return "grammar_detection_publisher", nil
	}
	detArch, detArchIsNull, detArchOK := "", false, true
	if raw := detMap["architecture"]; raw == nil {
		detArchIsNull = true
	} else if s, isStr := raw.(string); isStr && (s == "x86" || s == "x86_64" || s == "arm64") {
		detArch = s
	} else {
		detArchOK = false
	}
	if !detArchOK {
		return "grammar_detection_architecture", nil
	}
	versionMatch, ok := sdStringField(detMap, "version_match")
	if !ok || !sdPrintable(versionMatch, 1, 64) {
		return "grammar_detection_version_match", nil
	}
	if raw := payload["uninstall_profile_id"]; raw != nil {
		s, isStr := raw.(string)
		if !isStr || !sdIDRe.MatchString(s) {
			return "grammar_uninstall_profile_id", nil
		}
	}
	minAgentStr, ok := sdStringField(payload, "min_agent_version")
	minAgent, minOK := sdParseVersionTriple(minAgentStr)
	if !ok || !minOK {
		return "grammar_min_agent_version", nil
	}
	issuedStr, ok1 := sdStringField(payload, "issued_at")
	expiresStr, ok2 := sdStringField(payload, "expires_at")
	issued, okI := sdTime(issuedStr)
	expires, okE := sdTime(expiresStr)
	if !ok1 || !okI {
		return "grammar_issued_at", nil
	}
	if !ok2 || !okE {
		return "grammar_expires_at", nil
	}
	var supersedes *int64
	if raw := payload["supersedes"]; raw != nil {
		sv, okS := sdPlainInt(payload, "supersedes")
		if !okS || sv < 1 {
			return "grammar_supersedes", nil
		}
		supersedes = &sv
	}
	// Coupling.
	if (installer == "msi" && platform != "windows") || (installer != "msi" && platform != "linux") {
		return "installer_platform_coupling", nil
	}
	if arch == "all" && !(platform == "linux" && (installer == "deb" || installer == "rpm")) {
		return "arch_all_coupling", nil
	}
	if supersedes != nil && *supersedes >= versionCode {
		return "supersedes_not_below", nil
	}
	if !expires.After(issued) || expires.Sub(issued) > 90*24*time.Hour {
		return "expiry_window", nil
	}
	switch invSource {
	case "windows_registry":
		if platform != "windows" {
			return "detection_coupling_source_platform", nil
		}
	case "debian":
		if installer != "deb" {
			return "detection_coupling_source_platform", nil
		}
	case "rpm":
		if installer != "rpm" {
			return "detection_coupling_source_platform", nil
		}
	}
	if invSource == "windows_registry" && detPublisherIsNull {
		return "detection_coupling_publisher", nil
	}
	if invSource == "debian" && !detPublisherIsNull {
		return "detection_coupling_publisher", nil
	}
	wantArch, wantNull := "", false
	switch arch {
	case "amd64":
		wantArch = "x86_64"
	case "arm64":
		wantArch = "arm64"
	case "all":
		wantNull = true
	}
	if wantNull {
		if !detArchIsNull {
			return "detection_coupling_architecture", nil
		}
	} else if detArchIsNull || detArch != wantArch {
		return "detection_coupling_architecture", nil
	}
	if versionMatch != "exact_display_version" {
		return "detection_coupling_version_match", nil
	}
	// Temporal validity against the vector now (no skew).
	if now.Before(issued) {
		return "manifest_not_yet_valid", nil
	}
	if now.After(expires) {
		return "manifest_expired", nil
	}
	agentVersion, agentOK := sdParseVersionTriple(ctx.AgentVersion)
	if !agentOK {
		return "", fmt.Errorf("vector %s: bad context agent_version", v.Name)
	}
	if sdVersionGreater(minAgent, agentVersion) {
		return "min_agent_above_agent", nil
	}
	if platform != ctx.Platform {
		return "platform_mismatch", nil
	}
	if arch != "all" && arch != ctx.Arch {
		return "arch_mismatch", nil
	}
	if versionCode < ctx.RecordedVersionCode {
		return "anti_rollback_refused", nil
	}
	return "", nil
}

func sdKeySetRule(v sdVector) (string, error) {
	var ctx sdKeySetContext
	if err := sdDecodeContext(v.Context, &ctx); err != nil {
		return "", fmt.Errorf("vector %s: context: %w", v.Name, err)
	}
	now, ok := sdTime(ctx.Now)
	accepted, okA := sdTime(ctx.KeySetAcceptedAt)
	if !ok || !okA {
		return "", fmt.Errorf("vector %s: bad context time", v.Name)
	}
	rootPub, err := sdRootPub(ctx.PinnedRootPublicKeyBase64)
	if err != nil {
		return "", fmt.Errorf("vector %s: %w", v.Name, err)
	}
	_, rule, err := sdVerifyKeySet(v.Envelope, now, rootPub, ctx.PinnedRootKeyID, ctx.PriorKeySetVersion, ctx.PriorKeySetPayloadSHA256, accepted)
	return rule, err
}

func sdRevocationRule(v sdVector) (string, error) {
	var ctx sdRevocationContext
	if err := sdDecodeContext(v.Context, &ctx); err != nil {
		return "", fmt.Errorf("vector %s: context: %w", v.Name, err)
	}
	now, ok := sdTime(ctx.Now)
	accepted, okA := sdTime(ctx.RevocationAcceptedAt)
	if !ok || !okA {
		return "", fmt.Errorf("vector %s: bad context time", v.Name)
	}
	rootPub, err := sdRootPub(ctx.PinnedRootPublicKeyBase64)
	if err != nil {
		return "", fmt.Errorf("vector %s: %w", v.Name, err)
	}
	_, rule, err := sdVerifyRevocation(v.Envelope, now, rootPub, ctx.PinnedRootKeyID, ctx.PriorRevocationVersion, ctx.PriorRevocationPayloadSHA256, accepted)
	return rule, err
}

func sdRescueRule(v sdVector) (string, error) {
	var ctx sdRescueContext
	if err := sdDecodeContext(v.Context, &ctx); err != nil {
		return "", fmt.Errorf("vector %s: context: %w", v.Name, err)
	}
	now, ok := sdTime(ctx.Now)
	if !ok {
		return "", fmt.Errorf("vector %s: bad context now", v.Name)
	}
	rootPub, err := sdRootPub(ctx.PinnedRootPublicKeyBase64)
	if err != nil {
		return "", fmt.Errorf("vector %s: %w", v.Name, err)
	}
	parts, envRule := sdEnvelopePartsClassified(v.Envelope, "envelope_invalid")
	if envRule != "" {
		return envRule, nil
	}
	if parts.payloadType != sdRescuePayloadType {
		return "wrong_payload_type", nil
	}
	if len(parts.payload) > sdMaxPayloadBytes {
		return "payload_oversized", nil
	}
	if parts.keyid != ctx.PinnedRootKeyID {
		return "rescue_not_root_signed", nil
	}
	if !ed25519.Verify(rootPub, pae(parts.payloadType, parts.payload), parts.sig) {
		return "rescue_bad_signature", nil
	}
	payload, rule := sdStrictPayload(parts.payload)
	if rule != "" {
		return rule, nil
	}
	if rule := sdExactFields(payload, []string{"protocol_version", "product_id", "from_version_code", "to_version_code", "manifest_sha256", "machine_scope", "issued_at", "expires_at", "nonce"}); rule != "" {
		return rule, nil
	}
	if pv, ok := sdStringField(payload, "protocol_version"); !ok || pv != "1" {
		return "grammar_protocol_version", nil
	}
	productID, ok := sdStringField(payload, "product_id")
	if !ok || !sdIDRe.MatchString(productID) {
		return "grammar_product_id", nil
	}
	fromCode, ok := sdPlainInt(payload, "from_version_code")
	if !ok || fromCode < 1 {
		return "grammar_from_version_code", nil
	}
	toCode, ok := sdPlainInt(payload, "to_version_code")
	if !ok || toCode < 1 {
		return "grammar_to_version_code", nil
	}
	manifestSHA, ok := sdStringField(payload, "manifest_sha256")
	if !ok || !hex64Re.MatchString(manifestSHA) {
		return "grammar_manifest_sha256", nil
	}
	issuedStr, ok1 := sdStringField(payload, "issued_at")
	expiresStr, ok2 := sdStringField(payload, "expires_at")
	issued, okI := sdTime(issuedStr)
	expires, okE := sdTime(expiresStr)
	if !ok1 || !okI {
		return "grammar_issued_at", nil
	}
	if !ok2 || !okE {
		return "grammar_expires_at", nil
	}
	nonceStr, ok := sdStringField(payload, "nonce")
	nonceBytes, nonceOK := canonicalB64Decode(nonceStr)
	if !ok || !nonceOK || len(nonceBytes) != 32 {
		return "grammar_nonce", nil
	}
	if toCode >= fromCode {
		return "rescue_version_order", nil
	}
	if !expires.After(issued) {
		return "rescue_expiry_window", nil
	}
	if expires.Sub(issued) > 24*time.Hour {
		return "rescue_expiry_over_24h", nil
	}
	if now.Before(issued) {
		return "rescue_not_yet_valid", nil
	}
	if now.After(expires) {
		return "rescue_expired", nil
	}
	scopeMap, isMap := payload["machine_scope"].(map[string]any)
	if !isMap {
		return "grammar_machine_scope", nil
	}
	kind, ok := sdStringField(scopeMap, "kind")
	if !ok {
		return "grammar_machine_scope", nil
	}
	if kind == "wildcard" || kind == "all" || kind == "*" {
		return "rescue_wildcard_scope", nil
	}
	var scopeIDs []string
	switch kind {
	case "machine":
		if rule := sdExactFields(scopeMap, []string{"kind", "machine_id"}); rule != "" {
			return rule, nil
		}
		mid, ok := sdStringField(scopeMap, "machine_id")
		if ok && strings.Contains(mid, "*") {
			return "rescue_wildcard_scope", nil
		}
		if !ok || !uuidv4Re.MatchString(mid) {
			return "grammar_machine_id", nil
		}
		scopeIDs = []string{mid}
	case "list":
		if rule := sdExactFields(scopeMap, []string{"kind", "machine_ids"}); rule != "" {
			return rule, nil
		}
		arr, isArr := scopeMap["machine_ids"].([]any)
		if !isArr || len(arr) < 1 || len(arr) > 256 {
			return "grammar_machine_ids", nil
		}
		seen := make(map[string]bool)
		for _, item := range arr {
			s, isStr := item.(string)
			if isStr && strings.Contains(s, "*") {
				return "rescue_wildcard_scope", nil
			}
			if !isStr || !uuidv4Re.MatchString(s) || seen[s] {
				return "grammar_machine_ids", nil
			}
			seen[s] = true
			scopeIDs = append(scopeIDs, s)
		}
	default:
		return "grammar_machine_scope", nil
	}
	if !slices.Contains(scopeIDs, ctx.MachineID) {
		return "rescue_wrong_machine", nil
	}
	if slices.Contains(ctx.PriorNonces, nonceStr) {
		return "rescue_replayed_nonce", nil
	}
	return "", nil
}

const sdVectorDir = "../../testdata/conformance/software-deployment-manifest-v1/"

// TestSoftwareDeploymentManifestVectors executes the design-only
// software-deployment vectors pinned in section 8b: every vector
// must produce exactly its expected outcome and first-failure
// rule, and the README verdict table must name exactly the
// vector set across all four files.
func TestSoftwareDeploymentManifestVectors(t *testing.T) {
	files := []struct {
		rel  string
		proc func(sdVector) (string, error)
	}{
		{sdVectorDir + "manifests.json", sdManifestRule},
		{sdVectorDir + "key-sets.json", sdKeySetRule},
		{sdVectorDir + "revocations.json", sdRevocationRule},
		{sdVectorDir + "rescues.json", sdRescueRule},
	}
	expected := make(map[string]sdExpected)
	for _, f := range files {
		file := sdLoadFile(t, f.rel)
		if len(file.Vectors) == 0 {
			t.Fatalf("%s: no vectors", f.rel)
		}
		for _, v := range file.Vectors {
			if v.Name == "" {
				t.Fatalf("%s: vector with empty name", f.rel)
			}
			if _, dup := expected[v.Name]; dup {
				t.Fatalf("%s: duplicate vector name %q", f.rel, v.Name)
			}
			expected[v.Name] = v.Expected
			switch v.Kind {
			case "valid":
				if v.Expected.Outcome != "accept" || v.Expected.Rule != "" {
					t.Fatalf("%s/%s: valid kind must expect accept with no rule", f.rel, v.Name)
				}
			case "invalid":
				if v.Expected.Outcome != "reject" || v.Expected.Rule == "" {
					t.Fatalf("%s/%s: invalid kind must expect reject with a rule", f.rel, v.Name)
				}
			default:
				t.Fatalf("%s/%s: kind %q", f.rel, v.Name, v.Kind)
			}
			rule, err := f.proc(v)
			if err != nil {
				t.Fatalf("%s/%s: harness error: %v", f.rel, v.Name, err)
			}
			switch v.Expected.Outcome {
			case "accept":
				if rule != "" {
					t.Errorf("%s/%s: expected accept, got reject %q", f.rel, v.Name, rule)
				}
			case "reject":
				if rule != v.Expected.Rule {
					t.Errorf("%s/%s: expected reject %q, got %q", f.rel, v.Name, v.Expected.Rule, rule)
				}
			}
		}
	}
	// README verdict table must name exactly the vector set,
	// with matching outcome and rule per vector.
	readme := string(readFile(t, sdVectorDir+"README.md"))
	table := make(map[string][2]string)
	for _, line := range strings.Split(readme, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) < 4 {
			t.Fatalf("README verdict row malformed: %q", line)
		}
		name := strings.Trim(strings.TrimSpace(cells[1]), "`")
		table[name] = [2]string{strings.TrimSpace(cells[2]), strings.TrimSpace(cells[3])}
	}
	for name, want := range expected {
		got, present := table[name]
		if !present {
			t.Errorf("README verdict table missing vector %q", name)
			continue
		}
		if got[0] != want.Outcome {
			t.Errorf("README %s: outcome %q, want %q", name, got[0], want.Outcome)
		}
		wantRule := want.Rule
		if want.Outcome == "accept" {
			wantRule = "accept"
		}
		if got[1] != wantRule {
			t.Errorf("README %s: rule %q, want %q", name, got[1], wantRule)
		}
	}
	for name := range table {
		if _, known := expected[name]; !known {
			t.Errorf("README verdict table names unknown vector %q", name)
		}
	}
}
