package catalogue

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// TestKnownAnswerExample pins the worked example end to end:
// seed -> public key -> keyid -> PAE -> signature must reproduce the
// independent (OpenSSL) values pinned in the specification exactly.
func TestKnownAnswerExample(t *testing.T) {
	seed := sha256.Sum256([]byte("sealrun-test-only-catalogue-key-v1"))
	if got, want := hex.EncodeToString(seed[:]), "7622cf680c8cebafb28aa119a2b20c92ce2ec2216cfa5d9e14770720a19d703b"; got != want {
		t.Fatalf("seed = %s, want %s", got, want)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := publicKey(priv)
	if got, want := hex.EncodeToString(pub), "e1d9decf170747888e1ebf2193e79d7b75db94ef5aa2b0c044d5db8a3d7bd74a"; got != want {
		t.Fatalf("public key hex = %s, want %s", got, want)
	}
	if got, want := base64.StdEncoding.EncodeToString(pub), "4dnezxcHR4iOHr8hk+ede3XblO9aorDARNXbij1710o="; got != want {
		t.Fatalf("public key base64 = %s, want %s", got, want)
	}
	if got, want := KeyID(pub), "31f018a19c9a71e8cd8489d18f461c321aad72592615854805cd00f231b9fee9"; got != want {
		t.Fatalf("keyid = %s, want %s", got, want)
	}
	payload := []byte(pinnedPayloadV2)
	if len(payload) != 268 {
		t.Fatalf("payload length = %d, want 268", len(payload))
	}
	sum := sha256.Sum256(payload)
	if got, want := hex.EncodeToString(sum[:]), "06475bdf1b6fc34ab337bc14d97d70e435a97b9a579c53a72d9e0ae3d2c34a7e"; got != want {
		t.Fatalf("payload sha256 = %s, want %s", got, want)
	}
	encodedPAE := pae(PayloadType, payload)
	if len(encodedPAE) != 324 {
		t.Fatalf("PAE length = %d, want 324", len(encodedPAE))
	}
	wantPrefix := "DSSEv1 41 application/vnd.sealrun.catalogue.v1+json 268 "
	if !bytes.HasPrefix(encodedPAE, []byte(wantPrefix)) {
		t.Fatalf("PAE prefix = %q, want %q", encodedPAE[:len(wantPrefix)], wantPrefix)
	}
	if !bytes.HasSuffix(encodedPAE, payload) {
		t.Fatal("PAE does not end with the exact payload bytes")
	}
	sig := ed25519.Sign(priv, encodedPAE)
	if got, want := base64.StdEncoding.EncodeToString(sig), "uffseejTFe9j5iOiltqnuCL1OkilZYnqLUOqv/86LzI7cdKBPO4sUx1AFL8UawrBzV0y7bj0I3vFO4TW/zihBA=="; got != want {
		t.Fatalf("signature = %s, want %s", got, want)
	}
	// PAE over a different payload uses its exact decimal length.
	short := pae("application/vnd.sealrun.catalogue.v1+json", []byte(`{}`))
	if !bytes.HasPrefix(short, []byte("DSSEv1 41 application/vnd.sealrun.catalogue.v1+json 2 ")) {
		t.Fatalf("short PAE prefix = %q", short[:52])
	}
	if len(PayloadType) != 41 {
		t.Fatalf("payloadType length = %d, want 41", len(PayloadType))
	}
}

func TestVerifyKnownAnswerEnvelope(t *testing.T) {
	trust := defaultTrust(t)
	cat, err := Verify(signedEnvelope([]byte(pinnedPayloadV2)), trust)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if cat.FormatVersion != 1 || cat.Version != 2 {
		t.Errorf("format/version = %d/%d, want 1/2", cat.FormatVersion, cat.Version)
	}
	if cat.SignerKeyID != "31f018a19c9a71e8cd8489d18f461c321aad72592615854805cd00f231b9fee9" {
		t.Errorf("signer keyid = %s", cat.SignerKeyID)
	}
	if cat.PayloadSHA256 != "06475bdf1b6fc34ab337bc14d97d70e435a97b9a579c53a72d9e0ae3d2c34a7e" {
		t.Errorf("payload sha = %s", cat.PayloadSHA256)
	}
	if len(cat.Commands) != 1 || cat.Commands[0].ID != "system.info" {
		t.Fatalf("commands = %+v", cat.Commands)
	}
	// Verify is pure and deterministic: same inputs, same result.
	cat2, err := Verify(signedEnvelope([]byte(pinnedPayloadV2)), trust)
	if err != nil || cat2.Version != 2 || cat2.PayloadSHA256 != cat.PayloadSHA256 {
		t.Errorf("second Verify = %+v, %v", cat2, err)
	}
}

func TestVerifyValidSeveralCommands(t *testing.T) {
	schemaAllTypes := `{"type":"object","properties":{"name":{"type":"string","min_length":1,"max_length":8,"enum":["a","b"]},"count":{"type":"integer","minimum":0,"maximum":10},"ratio":{"type":"number","minimum":0.5,"maximum":2.5},"flag":{"type":"boolean"}},"required":["name","count"],"additional_properties":false}`
	commands := "[" + joinParts(
		`{"id":"host.facts","platforms":["linux","windows","darwin"],"risk":"read-only","max_timeout_seconds":30,"parameters":`+emptySchemaRaw+`}`,
		`{"id":"disk.list","platforms":["linux"],"risk":"read-only","max_timeout_seconds":3600,"parameters":`+schemaAllTypes+`}`,
		`{"id":"net.check2","platforms":["darwin"],"risk":"read-only","max_timeout_seconds":1,"parameters":`+emptySchemaRaw+`}`,
	) + "]"
	payload := payloadWithCommands(7, "2026-06-01T12:00:00.123456Z", commands)
	cat, err := Verify(signedEnvelope(payload), defaultTrust(t))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if cat.Version != 7 || len(cat.Commands) != 3 {
		t.Fatalf("catalogue = %+v", cat)
	}
	cmd, ok := cat.Lookup("disk.list")
	if !ok {
		t.Fatal("Lookup(disk.list) missed")
	}
	// disk.list is read-only here: the all-types schema carries a
	// "number" property, which a sensitive schema may not admit
	// (see TestVerifySensitiveNumberSchemaRejected).
	if cmd.Risk != "read-only" || cmd.MaxTimeoutSeconds != 3600 {
		t.Errorf("disk.list = %+v", cmd)
	}
	if len(cmd.Parameters.Properties) != 4 {
		t.Errorf("disk.list parameters = %+v", cmd.Parameters)
	}
	if _, ok := cat.Lookup("missing.cmd"); ok {
		t.Error("Lookup(missing.cmd) hit")
	}
	var nilCat *Catalogue
	if _, ok := nilCat.Lookup("system.info"); ok {
		t.Error("nil Lookup hit")
	}
	// The parsed schema is directly usable by ValidateParameters.
	if err := ValidateParameters(cmd.Parameters, json.RawMessage(`{"name":"a","count":10,"ratio":2.5,"flag":true}`)); err != nil {
		t.Errorf("ValidateParameters on parsed schema: %v", err)
	}
}

// TestVerifySensitiveNumberSchemaRejected pins the phase-3 rule:
// a sensitive command whose parameter schema admits a non-integer
// number (a "number" property) is catalogue_invalid at catalogue
// validation, however valid the signature. The same schema under
// a read-only command verifies (covered by
// TestVerifyValidSeveralCommands).
func TestVerifySensitiveNumberSchemaRejected(t *testing.T) {
	trust := defaultTrust(t)
	schemaAllTypes := `{"type":"object","properties":{"name":{"type":"string"},"ratio":{"type":"number"}},"required":["name"],"additional_properties":false}`
	commands := "[" + cmdWith(`"disk.wipe"`, `["linux"]`, `"sensitive"`, "30", schemaAllTypes) + "]"
	payload := payloadWithCommands(7, "2026-06-01T12:00:00Z", commands)
	cat, err := Verify(signedEnvelope(payload), trust)
	assertRejected(t, cat, err, rejection.CodeCatalogueInvalid)
}

func joinParts(parts ...string) string { return strings.Join(parts, ",") }

func TestVerifyEmptyAndDarwinOnly(t *testing.T) {
	trust := defaultTrust(t)
	cat, err := Verify(signedEnvelope(payloadWithCommands(3, "2026-01-01T00:00:00Z", "[]")), trust)
	if err != nil {
		t.Fatalf("empty commands: %v", err)
	}
	if len(cat.Commands) != 0 {
		t.Errorf("commands = %+v, want empty (kill-switch)", cat.Commands)
	}
	darwinCmd := fmt.Sprintf(`{"id":"darwin.only","platforms":["darwin"],"risk":"read-only","max_timeout_seconds":5,"parameters":%s}`, emptySchemaRaw)
	cat, err = Verify(signedEnvelope(payloadWithCommands(4, "2026-01-01T00:00:00Z", "["+darwinCmd+"]")), trust)
	if err != nil {
		t.Fatalf("darwin-only: %v", err)
	}
	if _, ok := cat.Lookup("darwin.only"); !ok {
		t.Error("darwin.only not found")
	}
}

func TestVerifyFutureIssuedAtAccepted(t *testing.T) {
	// Row 24: issued_at is never compared to the local clock in v0.1.
	cat, err := Verify(signedEnvelope([]byte(rawPayload("1", "9", `"2999-01-01T00:00:00Z"`, validCommandsRaw()))), defaultTrust(t))
	if err != nil {
		t.Fatalf("future issued_at rejected: %v", err)
	}
	if cat.Version != 9 {
		t.Errorf("version = %d", cat.Version)
	}
}

// --- Envelope-level negatives (rows 2-7) and signature negatives (row 10) ---

func TestEnvelopeNegatives(t *testing.T) {
	trust := defaultTrust(t)
	validPayload := []byte(pinnedPayloadV2)
	validEnv := signedEnvelope(validPayload)

	mutate := func(fn func(map[string]any)) []byte {
		m := envelopeMap(t, validEnv)
		fn(m)
		return marshalMap(t, m)
	}
	sigOf := func(m map[string]any) map[string]any {
		return m["signatures"].([]any)[0].(map[string]any)
	}

	tests := []struct {
		name string
		env  []byte
	}{
		{"not json", []byte("hello")},
		{"json array", []byte(`[]`)},
		{"json string", []byte(`"x"`)},
		{"empty input", []byte{}},
		{"trailing second value", append(append([]byte{}, validEnv...), []byte(` {}`)...)},
		{"trailing garbage", append(append([]byte{}, validEnv...), []byte(` xyz`)...)},
		{"BOM", append([]byte{0xEF, 0xBB, 0xBF}, validEnv...)},
		{"invalid utf8 in string", func() []byte {
			b := append([]byte{}, validEnv...)
			b[10] = 0xFF
			return b
		}()},
		{"unknown top-level key", mutate(func(m map[string]any) { m["extra"] = 1 })},
		{"missing payload", mutate(func(m map[string]any) { delete(m, "payload") })},
		{"missing payloadType", mutate(func(m map[string]any) { delete(m, "payloadType") })},
		{"missing signatures", mutate(func(m map[string]any) { delete(m, "signatures") })},
		{"wrong-case key PayloadType", mutate(func(m map[string]any) { m["PayloadType"] = m["payloadType"]; delete(m, "payloadType") })},
		{"payloadType wrong value", mutate(func(m map[string]any) { m["payloadType"] = "application/json" })},
		{"payloadType wrong case", mutate(func(m map[string]any) { m["payloadType"] = "Application/Vnd.Sealrun.Catalogue.V1+Json" })},
		{"payloadType v2", mutate(func(m map[string]any) { m["payloadType"] = "application/vnd.sealrun.catalogue.v2+json" })},
		{"payloadType null", mutate(func(m map[string]any) { m["payloadType"] = nil })},
		{"payload null", mutate(func(m map[string]any) { m["payload"] = nil })},
		{"payload number", mutate(func(m map[string]any) { m["payload"] = 42 })},
		{"zero signatures", mutate(func(m map[string]any) { m["signatures"] = []any{} })},
		{"two signatures", mutate(func(m map[string]any) {
			m["signatures"] = []any{m["signatures"].([]any)[0], m["signatures"].([]any)[0]}
		})},
		{"signature entry not object", mutate(func(m map[string]any) { m["signatures"] = []any{"x"} })},
		{"signature entry extra key", mutate(func(m map[string]any) {
			s := sigOf(m)
			s["alg"] = "ed25519"
		})},
		{"signature entry missing sig", mutate(func(m map[string]any) { delete(sigOf(m), "sig") })},
		{"keyid uppercase", mutate(func(m map[string]any) {
			s := sigOf(m)
			s["keyid"] = strings.ToUpper(s["keyid"].(string))
		})},
		{"keyid short", mutate(func(m map[string]any) { sigOf(m)["keyid"] = "abc123" })},
		{"keyid non-hex", mutate(func(m map[string]any) { sigOf(m)["keyid"] = strings.Repeat("g", 64) })},
		{"keyid null", mutate(func(m map[string]any) { sigOf(m)["keyid"] = nil })},
		{"sig 63 bytes", mutate(func(m map[string]any) {
			sigOf(m)["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 63))
		})},
		{"sig 65 bytes", mutate(func(m map[string]any) {
			sigOf(m)["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 65))
		})},
		{"sig malformed base64", mutate(func(m map[string]any) { sigOf(m)["sig"] = "!!not-base64!!" })},
		{"sig missing padding", mutate(func(m map[string]any) {
			s := sigOf(m)["sig"].(string)
			sigOf(m)["sig"] = strings.TrimRight(s, "=")
		})},
		{"payload empty string", mutate(func(m map[string]any) { m["payload"] = "" })},
		{"payload url-safe alphabet", mutate(func(m map[string]any) {
			p := m["payload"].(string)
			// Force a '-' into the string: StdEncoding must reject it.
			m["payload"] = "-" + p[1:]
		})},
		{"payload missing padding", mutate(func(m map[string]any) {
			m["payload"] = strings.TrimRight(m["payload"].(string), "=")
		})},
		{"payload embedded newline", mutate(func(m map[string]any) {
			p := m["payload"].(string)
			m["payload"] = p[:8] + "\n" + p[8:]
		})},
		{"payload embedded space", mutate(func(m map[string]any) {
			p := m["payload"].(string)
			m["payload"] = p[:8] + " " + p[8:]
		})},
		{"payload non-canonical trailing bits", mutate(func(m map[string]any) {
			// 'B' (000001) vs 'A' (000000): low bits beyond the data are
			// non-canonical for a 1-byte remainder quantum. Use a payload
			// whose encoding ends in one '=' and flip a trailing-bit char.
			p := base64.StdEncoding.EncodeToString([]byte{0xFF})
			if !strings.HasSuffix(p, "=") {
				t.Skip("fixture has no padding")
			}
			// "/w==" is canonical for 0xFF; "/x==" decodes to same byte
			// with non-zero unused bits.
			m["payload"] = "/x=="
		})},
		{"signatures not array", mutate(func(m map[string]any) { m["signatures"] = "x" })},
		{"duplicate payload key", func() []byte {
			env := envelopeMap(t, validEnv)
			raw, _ := json.Marshal(env)
			// Rebuild raw JSON with a duplicated payload key, same value.
			var buf bytes.Buffer
			buf.WriteString(`{"payloadType":`)
			pt, _ := json.Marshal(env["payloadType"])
			buf.Write(pt)
			buf.WriteString(`,"payload":`)
			pl, _ := json.Marshal(env["payload"])
			buf.Write(pl)
			buf.WriteString(`,"payload":`)
			buf.Write(pl)
			buf.WriteString(`,"signatures":`)
			sigs, _ := json.Marshal(env["signatures"])
			buf.Write(sigs)
			buf.WriteString(`}`)
			_ = raw
			return buf.Bytes()
		}()},
		{"envelope too large with trailing spaces", append(append([]byte{}, validEnv...), bytes.Repeat([]byte(" "), (1<<20)+1-len(validEnv))...)},
		{"payload over 512KiB", func() []byte {
			big := bytes.Repeat([]byte("a"), (512<<10)+1)
			return signedEnvelope(big)
		}()},
		{"deeply nested envelope value", mutate(func(m map[string]any) {
			v := any("x")
			for i := 0; i < 40; i++ {
				v = []any{v}
			}
			m["payload"] = v
		})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cat, err := Verify(tc.env, trust)
			assertRejected(t, cat, err, rejection.CodeCatalogueInvalid)
		})
	}
}

func TestSignatureNegatives(t *testing.T) {
	trust := defaultTrust(t)
	validPayload := []byte(pinnedPayloadV2)
	validEnv := signedEnvelope(validPayload)

	// Payload byte flipped after signing (version 2 -> 3), signature unchanged.
	flippedPayload := bytes.Replace(validPayload, []byte(`"version":2`), []byte(`"version":3`), 1)
	envFlipped := func() []byte {
		m := envelopeMap(t, validEnv)
		m["payload"] = base64.StdEncoding.EncodeToString(flippedPayload)
		return marshalMap(t, m)
	}()
	// Signature byte flipped, payload unchanged.
	envBadSig := func() []byte {
		m := envelopeMap(t, validEnv)
		sigObj := m["signatures"].([]any)[0].(map[string]any)
		sigBytes, _ := base64.StdEncoding.DecodeString(sigObj["sig"].(string))
		sigBytes[0] ^= 0xFF
		sigObj["sig"] = base64.StdEncoding.EncodeToString(sigBytes)
		return marshalMap(t, m)
	}()
	// Payload re-serialised with different whitespace, same JSON meaning,
	// old signature: the signature covers the exact bytes, so it fails.
	pretty := func() []byte {
		var buf bytes.Buffer
		if err := json.Indent(&buf, validPayload, "", "  "); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}()
	envReserialised := func() []byte {
		m := envelopeMap(t, validEnv)
		m["payload"] = base64.StdEncoding.EncodeToString(pretty)
		return marshalMap(t, m)
	}()
	// Wrong payloadType signed correctly over that wrong type: only the
	// type pin rejects it (row 5 / vector 11).
	envWrongTypeSigned := signEnvelopeBytes(catalogueTestKey(), "application/vnd.sealrun.catalogue.v2+json", validPayload)

	tests := []struct {
		name string
		env  []byte
		want string
	}{
		{"payload flipped", envFlipped, rejection.CodeCatalogueSignatureInvalid},
		{"signature flipped", envBadSig, rejection.CodeCatalogueSignatureInvalid},
		{"payload reserialised", envReserialised, rejection.CodeCatalogueSignatureInvalid},
		{"wrong payloadType signed", envWrongTypeSigned, rejection.CodeCatalogueInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cat, err := Verify(tc.env, trust)
			assertRejected(t, cat, err, tc.want)
		})
	}
}

func TestCheckOrderUnknownKeyBeforeSignature(t *testing.T) {
	// Row 25: tampered payload AND unknown key -> catalogue_unknown_key.
	trust := defaultTrust(t)
	envUnknown := signEnvelopeBytes(unknownTestKey(), PayloadType, []byte(pinnedPayloadV2))
	m := envelopeMap(t, envUnknown)
	tampered := bytes.Replace([]byte(pinnedPayloadV2), []byte(`"version":2`), []byte(`"version":3`), 1)
	m["payload"] = base64.StdEncoding.EncodeToString(tampered)
	cat, err := Verify(marshalMap(t, m), trust)
	assertRejected(t, cat, err, rejection.CodeCatalogueUnknownKey)

	// Row 8: nil store, and store without the signing key.
	cat, err = Verify(signedEnvelope([]byte(pinnedPayloadV2)), nil)
	assertRejected(t, cat, err, rejection.CodeCatalogueUnknownKey)
	otherTrust := loadTrust(t, publicKey(testKeyFromLabel("sealrun-test-only-other-key-v1")))
	cat, err = Verify(signedEnvelope([]byte(pinnedPayloadV2)), otherTrust)
	assertRejected(t, cat, err, rejection.CodeCatalogueUnknownKey)
	// Unknown key, payload valid: still unknown key (vector 5 shape).
	cat, err = Verify(envUnknown, trust)
	assertRejected(t, cat, err, rejection.CodeCatalogueUnknownKey)
}

func TestCheckOrderSignatureBeforePayloadParsing(t *testing.T) {
	// Row 26: tampered payload that is also invalid JSON -> signature error.
	// Sign the valid payload, then replace payload bytes with invalid JSON.
	trust := defaultTrust(t)
	m := envelopeMap(t, signedEnvelope([]byte(pinnedPayloadV2)))
	m["payload"] = base64.StdEncoding.EncodeToString([]byte(`{not json`))
	cat, err := Verify(marshalMap(t, m), trust)
	assertRejected(t, cat, err, rejection.CodeCatalogueSignatureInvalid)
}

// --- Payload-level negatives (rows 11-17), all correctly signed ---

func TestPayloadNegatives(t *testing.T) {
	trust := defaultTrust(t)
	issued := `"2026-01-01T00:00:00Z"`
	goodCmd := systemInfoCommandRaw

	// 257 commands.
	many := make([]string, 257)
	for i := range many {
		many[i] = fmt.Sprintf(`{"id":"cmd%d.x","platforms":["linux"],"risk":"read-only","max_timeout_seconds":1,"parameters":%s}`, i, emptySchemaRaw)
	}
	// Over-64-char command id (65 chars, valid grammar otherwise).
	longID := strings.Repeat("a", 63) + ".b" // 65 chars

	tests := []struct {
		name    string
		payload string
	}{
		// Row 11
		{"unknown top-level expires_at", fmt.Sprintf(`{"format_version":1,"version":2,"issued_at":%s,"commands":[],"expires_at":"2027-01-01T00:00:00Z"}`, issued)},
		{"command script field", rawPayload("1", "2", issued, `[{"id":"system.info","platforms":["linux"],"risk":"read-only","max_timeout_seconds":30,"parameters":`+emptySchemaRaw+`,"script":"rm -rf /"}]`)},
		{"command shell field", rawPayload("1", "2", issued, `[{"id":"system.info","platforms":["linux"],"risk":"read-only","max_timeout_seconds":30,"parameters":`+emptySchemaRaw+`,"shell":"pwsh"}]`)},
		{"command command_line field", rawPayload("1", "2", issued, `[{"id":"system.info","platforms":["linux"],"risk":"read-only","max_timeout_seconds":30,"parameters":`+emptySchemaRaw+`,"command_line":"x"}]`)},
		{"nested unknown in schema", rawPayload("1", "2", issued, `[{"id":"system.info","platforms":["linux"],"risk":"read-only","max_timeout_seconds":30,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false,"pattern":"x"}}]`)},
		{"nested unknown in property schema", rawPayload("1", "2", issued, `[{"id":"system.info","platforms":["linux"],"risk":"read-only","max_timeout_seconds":30,"parameters":{"type":"object","properties":{"p":{"type":"string","format":"date"}},"required":[],"additional_properties":false}}]`)},
		{"duplicate key inside command", rawPayload("1", "2", issued, `[{"id":"system.info","id":"system.info","platforms":["linux"],"risk":"read-only","max_timeout_seconds":30,"parameters":`+emptySchemaRaw+`}]`)},
		{"commands null", rawPayload("1", "2", issued, `null`)},
		{"payload not object", `[]`},
		{"payload trailing data", pinnedPayloadV2 + ` {}`},
		{"payload BOM", "\ufeff" + pinnedPayloadV2},
		{"missing version field", fmt.Sprintf(`{"format_version":1,"issued_at":%s,"commands":[]}`, issued)},
		{"missing commands field", fmt.Sprintf(`{"format_version":1,"version":2,"issued_at":%s}`, issued)},
		// Row 12
		{"format_version 3", rawPayload("3", "2", issued, "[]")},
		{"format_version string", rawPayload(`"1"`, "2", issued, "[]")},
		{"format_version 1.0", rawPayload("1.0", "2", issued, "[]")},
		{"version 0", rawPayload("1", "0", issued, "[]")},
		{"version -1", rawPayload("1", "-1", issued, "[]")},
		{"version 2.0", rawPayload("1", "2.0", issued, "[]")},
		{"version 2e0", rawPayload("1", "2e0", issued, "[]")},
		{"version +2 invalid json number", rawPayload("1", "+2", issued, "[]")},
		{"version leading zero", rawPayload("1", "02", issued, "[]")},
		{"version string", rawPayload("1", `"2"`, issued, "[]")},
		{"version null", rawPayload("1", "null", issued, "[]")},
		{"version overflow", rawPayload("1", "18446744073709551616", issued, "[]")},
		// Row 13
		{"issued_at offset", rawPayload("1", "2", `"2026-01-01T00:00:00+01:00"`, "[]")},
		{"issued_at not a date", rawPayload("1", "2", `"not-a-date"`, "[]")},
		{"issued_at null", rawPayload("1", "2", `null`, "[]")},
		{"issued_at invalid day", rawPayload("1", "2", `"2026-02-30T00:00:00Z"`, "[]")},
		{"issued_at date only", rawPayload("1", "2", `"2026-01-01"`, "[]")},
		{"issued_at lowercase z", rawPayload("1", "2", `"2026-01-01T00:00:00z"`, "[]")},
		// Row 14
		{"257 commands", rawPayload("1", "2", issued, "["+joinComma(many)+"]")},
		{"duplicate command ids", rawPayload("1", "2", issued, "["+goodCmd+","+goodCmd+"]")},
		{"id single segment", rawPayload("1", "2", issued, "["+cmdWith(`"info"`, `["linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"id capitalised", rawPayload("1", "2", issued, "["+cmdWith(`"System.info"`, `["linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"id underscore", rawPayload("1", "2", issued, "["+cmdWith(`"system_info"`, `["linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"id double dot", rawPayload("1", "2", issued, "["+cmdWith(`"system..info"`, `["linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"id digit segment", rawPayload("1", "2", issued, "["+cmdWith(`"system.2fa"`, `["linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"id trailing dot", rawPayload("1", "2", issued, "["+cmdWith(`"system.info."`, `["linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"id over 64 chars", rawPayload("1", "2", issued, "["+cmdWith(fmt.Sprintf("%q", longID), `["linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"id empty", rawPayload("1", "2", issued, "["+cmdWith(`""`, `["linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		// Row 15
		{"platforms empty", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `[]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"platforms duplicate", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux","linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"platforms unknown", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["freebsd"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"platforms four entries", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux","windows","darwin","linux"]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"platforms null entry", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `[null]`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"platforms not array", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `"linux"`, `"read-only"`, "30", emptySchemaRaw)+"]")},
		{"risk readonly", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `"readonly"`, "30", emptySchemaRaw)+"]")},
		{"risk high", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `"high"`, "30", emptySchemaRaw)+"]")},
		{"risk null", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `null`, "30", emptySchemaRaw)+"]")},
		{"timeout 0", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `"read-only"`, "0", emptySchemaRaw)+"]")},
		{"timeout 3601", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `"read-only"`, "3601", emptySchemaRaw)+"]")},
		{"timeout 30.0", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `"read-only"`, "30.0", emptySchemaRaw)+"]")},
		{"timeout string", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `"read-only"`, `"30"`, emptySchemaRaw)+"]")},
		{"timeout negative", rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `"read-only"`, "-5", emptySchemaRaw)+"]")},
		{"command missing parameters", rawPayload("1", "2", issued, `[{"id":"system.info","platforms":["linux"],"risk":"read-only","max_timeout_seconds":30}]`)},
		{"command not object", rawPayload("1", "2", issued, `["x"]`)},
		{"command null", rawPayload("1", "2", issued, `[null]`)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cat, err := Verify(signedEnvelope([]byte(tc.payload)), trust)
			assertRejected(t, cat, err, rejection.CodeCatalogueInvalid)
		})
	}
}

// schemaPayload wraps a parameters schema snippet in a valid command.
func schemaPayload(params string) string {
	issued := `"2026-01-01T00:00:00Z"`
	return rawPayload("1", "2", issued, "["+cmdWith(`"system.info"`, `["linux"]`, `"read-only"`, "30", params)+"]")
}

func TestSchemaNegatives(t *testing.T) {
	trust := defaultTrust(t)
	schema := func(props, required, additional string) string {
		return fmt.Sprintf(`{"type":"object","properties":%s,"required":%s,"additional_properties":%s}`, props, required, additional)
	}
	prop := func(inner string) string { return `{"p":{` + inner + `}}` }

	tests := []struct {
		name   string
		schema string
	}{
		// Row 16
		{"schema type array", `{"type":"array","properties":{},"required":[],"additional_properties":false}`},
		{"additional_properties true", schema(`{}`, `[]`, `true`)},
		{"additional_properties missing", `{"type":"object","properties":{},"required":[]}`},
		{"additional_properties string", schema(`{}`, `[]`, `"false"`)},
		{"schema missing type", `{"properties":{},"required":[],"additional_properties":false}`},
		{"schema missing properties", `{"type":"object","required":[],"additional_properties":false}`},
		{"schema missing required", `{"type":"object","properties":{},"additional_properties":false}`},
		{"property name Max-Count", schema(`{"Max-Count":{"type":"string"}}`, `[]`, `false`)},
		{"property name uppercase", schema(`{"Name":{"type":"string"}}`, `[]`, `false`)},
		{"property name leading digit", schema(`{"1abc":{"type":"string"}}`, `[]`, `false`)},
		{"required undeclared", schema(`{}`, `["p"]`, `false`)},
		{"required duplicated", schema(prop(`"type":"string"`), `["p","p"]`, `false`)},
		{"required not array", schema(`{}`, `"p"`, `false`)},
		{"required null entry", schema(prop(`"type":"string"`), `[null]`, `false`)},
		{"properties not object", schema(`[]`, `[]`, `false`)},
		{"65 properties", func() string {
			props := make([]string, 65)
			for i := range props {
				props[i] = fmt.Sprintf(`"p%d":{"type":"string"}`, i)
			}
			return schema("{"+joinComma(props)+"}", `[]`, `false`)
		}()},
		// Row 17
		{"property type object", schema(prop(`"type":"object"`), `[]`, `false`)},
		{"property type array", schema(prop(`"type":"array"`), `[]`, `false`)},
		{"property missing type", schema(prop(``), `[]`, `false`)},
		{"minimum on string", schema(prop(`"type":"string","minimum":1`), `[]`, `false`)},
		{"maximum on boolean", schema(prop(`"type":"boolean","maximum":1`), `[]`, `false`)},
		{"min_length on integer", schema(prop(`"type":"integer","min_length":1`), `[]`, `false`)},
		{"max_length on number", schema(prop(`"type":"number","max_length":1`), `[]`, `false`)},
		{"minimum greater than maximum", schema(prop(`"type":"integer","minimum":10,"maximum":5`), `[]`, `false`)},
		{"minimum greater than maximum number", schema(prop(`"type":"number","minimum":2.5,"maximum":0.5`), `[]`, `false`)},
		{"min_length greater than max_length", schema(prop(`"type":"string","min_length":5,"max_length":2`), `[]`, `false`)},
		{"min_length negative", schema(prop(`"type":"string","min_length":-1`), `[]`, `false`)},
		{"min_length over 65536", schema(prop(`"type":"string","min_length":65537`), `[]`, `false`)},
		{"min_length fractional", schema(prop(`"type":"string","min_length":1.5`), `[]`, `false`)},
		{"empty enum", schema(prop(`"type":"string","enum":[]`), `[]`, `false`)},
		{"duplicated enum strings", schema(prop(`"type":"string","enum":["a","a"]`), `[]`, `false`)},
		{"duplicated enum numbers numeric equality", schema(prop(`"type":"number","enum":[1,1.0]`), `[]`, `false`)},
		{"duplicated enum integers", schema(prop(`"type":"integer","enum":[1,1]`), `[]`, `false`)},
		{"enum value violating minimum", schema(prop(`"type":"integer","minimum":5,"enum":[3]`), `[]`, `false`)},
		{"enum value violating maximum", schema(prop(`"type":"number","maximum":1.5,"enum":[2]`), `[]`, `false`)},
		{"enum value violating min_length", schema(prop(`"type":"string","min_length":3,"enum":["ab"]`), `[]`, `false`)},
		{"enum value violating max_length", schema(prop(`"type":"string","max_length":1,"enum":["ab"]`), `[]`, `false`)},
		{"enum on boolean", schema(prop(`"type":"boolean","enum":[true]`), `[]`, `false`)},
		{"enum wrong type string for integer", schema(prop(`"type":"integer","enum":["1"]`), `[]`, `false`)},
		{"enum fractional for integer", schema(prop(`"type":"integer","enum":[1.5]`), `[]`, `false`)},
		{"enum boolean for string", schema(prop(`"type":"string","enum":[true]`), `[]`, `false`)},
		{"enum not array", schema(prop(`"type":"string","enum":"a"`), `[]`, `false`)},
		{"integer minimum fractional", schema(prop(`"type":"integer","minimum":1.5`), `[]`, `false`)},
		{"integer minimum exponent", schema(prop(`"type":"integer","minimum":1e2`), `[]`, `false`)},
		{"minimum over 2^53", schema(prop(`"type":"number","minimum":9007199254740993`), `[]`, `false`)},
		{"minimum string", schema(prop(`"type":"number","minimum":"1"`), `[]`, `false`)},
		{"property schema null", schema(`{"p":null}`, `[]`, `false`)},
		{"property unknown constraint key", schema(prop(`"type":"string","pattern":"^a"`), `[]`, `false`)},
		{"property default key unsupported", schema(prop(`"type":"string","default":"x"`), `[]`, `false`)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cat, err := Verify(signedEnvelope([]byte(schemaPayload(tc.schema))), trust)
			assertRejected(t, cat, err, rejection.CodeCatalogueInvalid)
		})
	}
}

func TestReadEnvelopeFile(t *testing.T) {
	valid := signedEnvelope([]byte(pinnedPayloadV2))
	trust := defaultTrust(t)

	t.Run("valid file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "catalogue.json")
		writeFileBytes(t, path, valid, 0o644)
		data, err := ReadEnvelopeFile(path)
		if err != nil {
			t.Fatalf("ReadEnvelopeFile: %v", err)
		}
		if !bytes.Equal(data, valid) {
			t.Errorf("read bytes differ")
		}
		cat, err := Verify(data, trust)
		if err != nil || cat.Version != 2 {
			t.Errorf("Verify(read) = %+v, %v", cat, err)
		}
	})
	t.Run("missing is catalogue_missing", func(t *testing.T) {
		_, err := ReadEnvelopeFile(filepath.Join(t.TempDir(), "nope.json"))
		if got := rejection.CodeOf(err); got != rejection.CodeCatalogueMissing {
			t.Fatalf("code = %q, want %q (err %v)", got, rejection.CodeCatalogueMissing, err)
		}
	})
	t.Run("directory is catalogue_invalid", func(t *testing.T) {
		_, err := ReadEnvelopeFile(t.TempDir())
		if got := rejection.CodeOf(err); got != rejection.CodeCatalogueInvalid {
			t.Fatalf("code = %q, want catalogue_invalid (err %v)", got, err)
		}
	})
	t.Run("over 1MiB is catalogue_invalid", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "catalogue.json")
		writeFileBytes(t, path, bytes.Repeat([]byte("x"), (1<<20)+1), 0o644)
		_, err := ReadEnvelopeFile(path)
		if got := rejection.CodeOf(err); got != rejection.CodeCatalogueInvalid {
			t.Fatalf("code = %q, want catalogue_invalid (err %v)", got, err)
		}
	})
	t.Run("empty path is catalogue_invalid", func(t *testing.T) {
		_, err := ReadEnvelopeFile("")
		if got := rejection.CodeOf(err); got != rejection.CodeCatalogueInvalid {
			t.Fatalf("code = %q (err %v)", got, err)
		}
	})
}

// --- strictjson direct unit tests (plan step 4) ---

func TestIsIntegerSyntax(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"0", true}, {"-0", true}, {"1", true}, {"-1", true}, {"30", true}, {"-3600", true},
		{"", false}, {"-", false}, {"+30", false}, {"030", false}, {"00", false}, {"-01", false},
		{"30.0", false}, {"3e1", false}, {"1e2", false}, {" 30", false}, {"30 ", false}, {"abc", false}, {"--1", false},
	}
	for _, tc := range tests {
		if got := isIntegerSyntax(tc.in); got != tc.want {
			t.Errorf("isIntegerSyntax(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestCanonicalBase64(t *testing.T) {
	valid := []string{"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg=="}
	for _, s := range valid {
		if _, err := canonicalBase64(s); err != nil {
			t.Errorf("canonicalBase64(%q) error: %v", s, err)
		}
	}
	invalid := []string{"Zg", "Zg=\n", "Z g==", "Zm9v\n", "-w==", "_w==", "Zh==", "Zg===", "===="}
	for _, s := range invalid {
		if _, err := canonicalBase64(s); err == nil {
			t.Errorf("canonicalBase64(%q) succeeded, want error", s)
		}
	}
}

func TestScanJSON(t *testing.T) {
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"object", `{"a":1}`, true},
		{"whitespace around", "  {\"a\":1}\n", true},
		{"nested", `{"a":[1,{"b":true}]}`, true},
		{"duplicate key", `{"a":1,"a":2}`, false},
		{"duplicate nested key", `{"a":{"b":1,"b":2}}`, false},
		{"trailing value", `{"a":1} {}`, false},
		{"trailing garbage", `{"a":1} x`, false},
		{"empty", ``, false},
		{"only whitespace", "  ", false},
		{"unclosed", `{"a":`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := scanJSON([]byte(tc.in), maxJSONDepth)
			if tc.ok && err != nil {
				t.Errorf("scanJSON(%q) error: %v", tc.in, err)
			}
			if !tc.ok && err == nil {
				t.Errorf("scanJSON(%q) succeeded, want error", tc.in)
			}
		})
	}
	// Depth limit.
	deep := strings.Repeat("[", 33) + strings.Repeat("]", 33)
	if err := scanJSON([]byte(deep), 32); err == nil {
		t.Error("depth 33 accepted with max 32")
	}
	shallow := strings.Repeat("[", 32) + strings.Repeat("]", 32)
	if err := scanJSON([]byte(shallow), 32); err != nil {
		t.Errorf("depth 32 rejected: %v", err)
	}
	// BOM and invalid UTF-8.
	if err := scanJSON(append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{}`)...), 32); err == nil {
		t.Error("BOM accepted")
	}
	if err := scanJSON([]byte{'{', '"', 0xFF, '"', '}'}, 32); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
}
