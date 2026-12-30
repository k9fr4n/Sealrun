package verify

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func testKey(seed string) ed25519.PrivateKey {
	s := sha256.Sum256([]byte(seed))
	return ed25519.NewKeyFromSeed(s[:])
}

func keyIDOf(priv ed25519.PrivateKey) string {
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func signEnvelope(t *testing.T, payloadType string, payload []byte, priv ed25519.PrivateKey) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, PAE(payloadType, payload))
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]any{
			{"keyid": keyIDOf(priv), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func entryJSON(keyID, serial, machine, reason, revokedAt string) map[string]any {
	return map[string]any{
		"key_id": keyID, "certificate_serial": serial, "machine_id": machine,
		"reason": reason, "revoked_at": revokedAt,
	}
}

func listPayload(t *testing.T, role, signer string, mutate func(map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"format_version": 1,
		"root_role":      role,
		"signer_key_id":  signer,
		"list_version":   1,
		"issued_at":      "2026-12-29T10:00:00Z",
		"next_update":    "2026-12-30T10:00:00Z",
		"entries":        []any{},
	}
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestEnvelopeStrictDecode(t *testing.T) {
	priv := testKey("op")
	raw := signEnvelope(t, PayloadType, []byte(`{}`), priv)
	env, ok := DecodeEnvelope(raw)
	if !ok {
		t.Fatalf("valid envelope rejected")
	}
	if !env.Verify(priv.Public().(ed25519.PublicKey)) {
		t.Fatalf("signature does not verify")
	}
	// Wrong payloadType.
	if _, ok := DecodeEnvelope(signEnvelope(t, "application/vnd.sealrun.catalogue.v1+json", []byte(`{}`), priv)); ok {
		t.Errorf("wrong payloadType accepted")
	}
	// Tampered signature.
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	sigs := m["signatures"].([]any)
	sigs[0].(map[string]any)["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	tampered, _ := json.Marshal(m)
	env2, _ := DecodeEnvelope(tampered)
	if env2.Verify(priv.Public().(ed25519.PublicKey)) {
		t.Errorf("tampered signature verified")
	}
	// Oversize.
	if _, ok := DecodeEnvelope(bytesOfByte('a', MaxEnvelopeBytes+1)); ok {
		t.Errorf("oversize envelope accepted")
	}
}

func bytesOfByte(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

func TestPayloadStrictDecode(t *testing.T) {
	signer := strings.Repeat("a", 64)
	if _, err := DecodePayload(listPayload(t, "catalogue", signer, nil)); err != nil {
		t.Fatalf("valid payload rejected: %v", err)
	}
	cases := map[string]func(map[string]any){
		"unknown field":      func(m map[string]any) { m["extra"] = 1 },
		"format_version 2":   func(m map[string]any) { m["format_version"] = 2 },
		"bad role":           func(m map[string]any) { m["root_role"] = "bogus" },
		"short signer":       func(m map[string]any) { m["signer_key_id"] = "abc" },
		"version string":     func(m map[string]any) { m["list_version"] = "1" },
		"issued with offset": func(m map[string]any) { m["issued_at"] = "2026-12-29T10:00:00+01:00" },
		"entry unknown field": func(m map[string]any) {
			m["entries"] = []any{map[string]any{"key_id": signer, "certificate_serial": "", "machine_id": "", "reason": "unspecified", "revoked_at": "2026-12-29T09:00:00Z", "extra": 1}}
		},
		"entry missing field": func(m map[string]any) {
			m["entries"] = []any{map[string]any{"key_id": signer, "certificate_serial": "", "machine_id": "", "reason": "unspecified"}}
		},
	}
	for name, mutate := range cases {
		if _, err := DecodePayload(listPayload(t, "catalogue", signer, mutate)); err == nil {
			t.Errorf("%s: payload accepted", name)
		}
	}
}

func TestSemanticsWindowAndSkew(t *testing.T) {
	signer := strings.Repeat("a", 64)
	mk := func(mutate func(map[string]any)) *Payload {
		p, err := DecodePayload(listPayload(t, "catalogue", signer, mutate))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		return p
	}
	if err := mk(nil).ValidateSemantics(testNow); err != nil {
		t.Fatalf("valid semantics rejected: %v", err)
	}
	if err := mk(func(m map[string]any) { m["next_update"] = "2026-12-30T10:00:01Z" }).ValidateSemantics(testNow); err == nil {
		t.Errorf("window >24h accepted")
	}
	if err := mk(func(m map[string]any) { m["next_update"] = "2026-12-29T10:00:00Z" }).ValidateSemantics(testNow); err == nil {
		t.Errorf("next_update == issued_at accepted")
	}
	// issued_at 121s in the future at validation time.
	future := mk(func(m map[string]any) {
		m["issued_at"] = "2026-12-29T12:02:01Z"
		m["next_update"] = "2026-12-30T12:02:01Z"
	})
	if err := future.ValidateSemantics(testNow); err == nil {
		t.Errorf("issued_at >120s future accepted")
	}
	// exactly 120s future is allowed.
	atSkew := mk(func(m map[string]any) {
		m["issued_at"] = "2026-12-29T12:02:00Z"
		m["next_update"] = "2026-12-30T12:02:00Z"
	})
	if err := atSkew.ValidateSemantics(testNow); err != nil {
		t.Errorf("issued_at exactly 120s future rejected: %v", err)
	}
	if err := mk(func(m map[string]any) { m["list_version"] = 0 }).ValidateSemantics(testNow); err == nil {
		t.Errorf("list_version 0 accepted")
	}
}

func TestEntryShapeMatrix(t *testing.T) {
	signer := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	machine := "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
	revokedAt := "2026-12-29T09:00:00Z"
	cases := []struct {
		name    string
		role    string
		entry   map[string]any
		wantErr bool
	}{
		{"key ok", "catalogue", entryJSON(other, "", "", "key_compromise", revokedAt), false},
		{"key with serial", "catalogue", entryJSON(other, "ab12", "", "unspecified", revokedAt), true},
		{"key empty id", "catalogue", entryJSON("", "", "", "unspecified", revokedAt), true},
		{"key uppercase id", "catalogue", entryJSON(strings.ToUpper(other), "", "", "unspecified", revokedAt), true},
		{"key bad reason", "catalogue", entryJSON(other, "", "", "lost_it", revokedAt), true},
		{"key signer named", "catalogue", entryJSON(signer, "", "", "unspecified", revokedAt), true},
		{"key revoked_at after issued+skew", "catalogue", entryJSON(other, "", "", "unspecified", "2026-12-29T11:00:00Z"), true},
		{"ca serial ok", "ca", entryJSON("", "ab12", "", "superseded", revokedAt), false},
		{"ca serial+machine+key", "ca", entryJSON(other, "ab12", machine, "unspecified", revokedAt), false},
		{"ca leading zero serial", "ca", entryJSON("", "00ab", "", "unspecified", revokedAt), true},
		{"ca zero serial", "ca", entryJSON("", "00", "", "unspecified", revokedAt), false},
		{"ca odd serial", "ca", entryJSON("", "abc", "", "unspecified", revokedAt), true},
		{"ca uppercase serial", "ca", entryJSON("", "AB12", "", "unspecified", revokedAt), true},
		{"ca empty serial", "ca", entryJSON("", "", "", "unspecified", revokedAt), true},
		{"ca bad machine", "ca", entryJSON("", "ab12", "not-a-uuid", "unspecified", revokedAt), true},
		{"ca 0x serial", "ca", entryJSON("", "0xab12", "", "unspecified", revokedAt), true},
	}
	for _, tc := range cases {
		p, err := DecodePayload(listPayload(t, tc.role, signer, func(m map[string]any) {
			m["entries"] = []any{tc.entry}
		}))
		if err != nil {
			t.Fatalf("%s: decode: %v", tc.name, err)
		}
		err = p.ValidateSemantics(testNow)
		if tc.wantErr && err == nil {
			t.Errorf("%s: accepted, want rejection", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: rejected (%v), want accept", tc.name, err)
		}
	}
}

func TestSortingAndDuplicates(t *testing.T) {
	signer := strings.Repeat("a", 64)
	k1 := strings.Repeat("1", 64)
	k2 := strings.Repeat("2", 64)
	at := "2026-12-29T09:00:00Z"
	mk := func(entries []any) *Payload {
		p, err := DecodePayload(listPayload(t, "catalogue", signer, func(m map[string]any) { m["entries"] = entries }))
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		return p
	}
	sorted := mk([]any{entryJSON(k1, "", "", "unspecified", at), entryJSON(k2, "", "", "unspecified", at)})
	if err := sorted.ValidateSemantics(testNow); err != nil {
		t.Errorf("sorted rejected: %v", err)
	}
	unsorted := mk([]any{entryJSON(k2, "", "", "unspecified", at), entryJSON(k1, "", "", "unspecified", at)})
	if err := unsorted.ValidateSemantics(testNow); err == nil {
		t.Errorf("unsorted accepted")
	}
	dup := mk([]any{entryJSON(k1, "", "", "unspecified", at), entryJSON(k1, "", "", "key_compromise", at)})
	if err := dup.ValidateSemantics(testNow); err == nil {
		t.Errorf("duplicate accepted")
	}
}

func TestEntryCapAndMaximalEnvelopeFits(t *testing.T) {
	signer := strings.Repeat("a", 64)
	// 513 entries: semantic cap rejection.
	entries := make([]any, 0, 513)
	for i := 0; i < 513; i++ {
		entries = append(entries, entryJSON(fmt.Sprintf("%064x", i+1), "", "", "unspecified", "2026-12-29T09:00:00Z"))
	}
	p, err := DecodePayload(listPayload(t, "catalogue", signer, func(m map[string]any) { m["entries"] = entries }))
	if err != nil {
		t.Fatalf("decode 513: %v", err)
	}
	if err := p.ValidateSemantics(testNow); err == nil {
		t.Fatalf("513 entries accepted, want cap rejection")
	}
	// Maximal 512-entry ca list: longest reason, 64-hex serials,
	// UUID machine ids — the signed envelope must fit 256 KiB.
	maxEntries := make([]any, 0, 512)
	for i := 0; i < 512; i++ {
		serial := fmt.Sprintf("1%063x", i)
		maxEntries = append(maxEntries, entryJSON("", serial, "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b", "cessation_of_operation", "2026-12-29T09:00:00Z"))
	}
	payloadRaw := listPayload(t, "ca", signer, func(m map[string]any) { m["entries"] = maxEntries })
	p2, err := DecodePayload(payloadRaw)
	if err != nil {
		t.Fatalf("decode maximal: %v", err)
	}
	if err := p2.ValidateSemantics(testNow); err != nil {
		t.Fatalf("maximal semantics rejected: %v", err)
	}
	env := signEnvelope(t, PayloadType, payloadRaw, testKey("ca-signer"))
	if len(env) > MaxEnvelopeBytes {
		t.Fatalf("maximal envelope = %d bytes > %d cap", len(env), MaxEnvelopeBytes)
	}
	if _, ok := DecodeEnvelope(env); !ok {
		t.Fatalf("maximal envelope does not decode")
	}
}

func TestCanonicalSerial(t *testing.T) {
	if got := CanonicalSerial([]byte{0x00, 0x00, 0x01, 0x00}); got != "0100" {
		t.Errorf("leading zeros: got %q want 0100", got)
	}
	if got := CanonicalSerial([]byte{}); got != "00" {
		t.Errorf("empty: got %q want 00", got)
	}
	if got := CanonicalSerial([]byte{0, 0}); got != "00" {
		t.Errorf("zero bytes: got %q want 00", got)
	}
	n := new(big.Int).SetBytes([]byte{0xab, 0xcd})
	if got := CanonicalSerialInt(n); got != "abcd" {
		t.Errorf("bigint: got %q want abcd", got)
	}
	if got := CanonicalSerialInt(big.NewInt(0)); got != "00" {
		t.Errorf("bigint zero: got %q want 00", got)
	}
}

func TestEntrySetQueries(t *testing.T) {
	k := strings.Repeat("c", 64)
	set := NewEntrySet([]Entry{
		{KeyID: k},
		{CertificateSerial: "ab12", MachineID: "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"},
		{CertificateSerial: "cd34"},
	})
	if !set.KeyRevoked(k) || set.KeyRevoked(strings.Repeat("d", 64)) {
		t.Errorf("key query wrong")
	}
	if !set.OwnCertRevoked("ab12", "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b") {
		t.Errorf("own cert pair not matched")
	}
	if set.OwnCertRevoked("ab12", "") {
		t.Errorf("own cert matched empty machine id")
	}
	if !set.ServerCertRevoked("cd34") || set.ServerCertRevoked("ab12") {
		t.Errorf("server cert query wrong")
	}
}

func TestEmergencyParse(t *testing.T) {
	k := strings.Repeat("c", 64)
	valid := []byte(`{"format_version":1,"entries":[{"root_role":"operator","key_id":"` + k + `","certificate_serial":"","machine_id":"","reason":"key_compromise","revoked_at":"2026-12-29T09:00:00Z"}]}`)
	entries, err := ParseEmergency(valid)
	if err != nil || len(entries) != 1 {
		t.Fatalf("valid emergency rejected: %v", err)
	}
	if !EmergencyEntrySet(entries, "operator").KeyRevoked(k) {
		t.Errorf("emergency set does not enforce")
	}
	if EmergencyEntrySet(entries, "catalogue").KeyRevoked(k) {
		t.Errorf("emergency leaked across roles")
	}
	bad := map[string]string{
		"dup within role": `{"format_version":1,"entries":[{"root_role":"operator","key_id":"` + k + `","certificate_serial":"","machine_id":"","reason":"key_compromise","revoked_at":"2026-12-29T09:00:00Z"},{"root_role":"operator","key_id":"` + k + `","certificate_serial":"","machine_id":"","reason":"unspecified","revoked_at":"2026-12-29T09:00:00Z"}]}`,
		"unknown field":   `{"format_version":1,"entries":[],"extra":1}`,
		"bad role":        `{"format_version":1,"entries":[{"root_role":"bogus","key_id":"` + k + `","certificate_serial":"","machine_id":"","reason":"key_compromise","revoked_at":"2026-12-29T09:00:00Z"}]}`,
		"version 2":       `{"format_version":2,"entries":[]}`,
	}
	for name, body := range bad {
		if _, err := ParseEmergency([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Same key under two roles is not a duplicate.
	twoRoles := []byte(`{"format_version":1,"entries":[{"root_role":"operator","key_id":"` + k + `","certificate_serial":"","machine_id":"","reason":"key_compromise","revoked_at":"2026-12-29T09:00:00Z"},{"root_role":"update","key_id":"` + k + `","certificate_serial":"","machine_id":"","reason":"key_compromise","revoked_at":"2026-12-29T09:00:00Z"}]}`)
	if _, err := ParseEmergency(twoRoles); err != nil {
		t.Errorf("same key two roles rejected: %v", err)
	}
	// 1001 entries exceed the emergency cap.
	var sb strings.Builder
	sb.WriteString(`{"format_version":1,"entries":[`)
	for i := 0; i < 1001; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"root_role":"operator","key_id":%q,"certificate_serial":"","machine_id":"","reason":"unspecified","revoked_at":"2026-12-29T09:00:00Z"}`, fmt.Sprintf("%064x", i+1))
	}
	sb.WriteString(`]}`)
	if _, err := ParseEmergency([]byte(sb.String())); err == nil {
		t.Errorf("1001 emergency entries accepted")
	}
}
