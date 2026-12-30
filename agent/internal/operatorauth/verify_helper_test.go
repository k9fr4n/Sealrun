package operatorauth

// Helper-entry verification tests (issue #40): VerifyHelper
// shares the steps 14-19 core with Verify (same codes, same
// order) minus job-window containment, which the privileged
// helper cannot know. Agent-side Verify must be unchanged:
// a payload that fails containment still fails Verify and
// passes VerifyHelper; every other pinned code matches.

import (
	"testing"
	"time"
)

func helperBinding() HelperBinding {
	return HelperBinding{
		MachineID:        testMachineID,
		JobID:            testJobID,
		CommandID:        "test.write",
		ParametersSHA256: testParamsDigest(),
		CatalogueVersion: 7,
	}
}

func TestVerifyHelperValidWithoutJobWindow(t *testing.T) {
	raw := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, nil))
	verified, failure := VerifyHelper(raw, testAnchors(), helperBinding(), testNow)
	if failure != nil {
		t.Fatalf("VerifyHelper failure = %+v, want success", failure)
	}
	if verified.Payload.AuthorisationID != testAuthID || verified.KeyID != keyIDOf(operatorTestKey()) {
		t.Errorf("verified = %+v", verified.Payload)
	}
}

func TestVerifyHelperSkipsContainmentButVerifyKeepsIt(t *testing.T) {
	// Payload issued 30s before testNow with a 330s lifetime.
	// A job window starting after payload.issued_at+120s skew
	// fails agent containment (mismatch) but must pass the
	// helper, which has no job window.
	raw := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, nil))
	binding := testBinding()
	binding.JobIssuedAt = testNow.Add(300 * time.Second) // containment violated
	if _, failure := Verify(raw, testAnchors(), binding, testNow); failure == nil || failure.Code != codeMismatch {
		t.Fatalf("Verify containment failure = %+v, want mismatch", failure)
	}
	if _, failure := VerifyHelper(raw, testAnchors(), helperBinding(), testNow); failure != nil {
		t.Fatalf("VerifyHelper = %+v, want success without containment", failure)
	}
	// Job expires_at earlier than payload expires_at likewise.
	binding = testBinding()
	binding.JobExpiresAt = testNow.Add(60 * time.Second)
	if _, failure := Verify(raw, testAnchors(), binding, testNow); failure == nil || failure.Code != codeMismatch {
		t.Fatalf("Verify expiry containment failure = %+v, want mismatch", failure)
	}
	if _, failure := VerifyHelper(raw, testAnchors(), helperBinding(), testNow); failure != nil {
		t.Fatalf("VerifyHelper = %+v, want success without containment", failure)
	}
}

func TestVerifyHelperCodeParity(t *testing.T) {
	// Unknown key: signed by a key with no operator anchor.
	raw := signEnvelope(t, unknownTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["operator_key_id"] = keyIDOf(unknownTestKey())
	}))
	if _, f := VerifyHelper(raw, testAnchors(), helperBinding(), testNow); f == nil || f.Code != codeUnknownKey {
		t.Errorf("unknown key = %+v, want %s", f, codeUnknownKey)
	}
	// Revoked anchor with a valid signature: trust_anchor_revoked
	// (amendment J: after signature verification).
	raw = signEnvelope(t, revokedTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["operator_key_id"] = keyIDOf(revokedTestKey())
	}))
	if _, f := VerifyHelper(raw, testAnchors(), helperBinding(), testNow); f == nil || f.Code != codeTrustAnchorRevoked {
		t.Errorf("revoked = %+v, want %s", f, codeTrustAnchorRevoked)
	}
	// Wrong payloadType.
	raw = signEnvelope(t, operatorTestKey(), "application/vnd.sealrun.catalogue.v1+json", payloadBytes(t, nil))
	if _, f := VerifyHelper(raw, testAnchors(), helperBinding(), testNow); f == nil || f.Code != codeInvalid {
		t.Errorf("wrong payloadType = %+v, want %s", f, codeInvalid)
	}
	// operator_key_id inconsistency is invalid, not mismatch.
	raw = signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["operator_key_id"] = keyIDOf(operator2TestKey())
	}))
	if _, f := VerifyHelper(raw, testAnchors(), helperBinding(), testNow); f == nil || f.Code != codeInvalid {
		t.Errorf("key id inconsistency = %+v, want %s", f, codeInvalid)
	}
	// Binding mismatches.
	for name, mutate := range map[string]func(b *HelperBinding){
		"machine":   func(b *HelperBinding) { b.MachineID = testMachineID2() },
		"job":       func(b *HelperBinding) { b.JobID = testJobID2 },
		"command":   func(b *HelperBinding) { b.CommandID = "test.other" },
		"digest":    func(b *HelperBinding) { b.ParametersSHA256 = testParamsDigest2() },
		"catalogue": func(b *HelperBinding) { b.CatalogueVersion = 8 },
	} {
		raw := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, nil))
		b := helperBinding()
		mutate(&b)
		if _, f := VerifyHelper(raw, testAnchors(), b, testNow); f == nil || f.Code != codeMismatch {
			t.Errorf("binding %s = %+v, want %s", name, f, codeMismatch)
		}
	}
	// Expired and not-yet-valid, with exact +/-120s boundaries
	// valid (pinned behaviour shared with Verify).
	raw = signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, nil))
	env, ok := DecodeEnvelope(raw)
	if !ok {
		t.Fatal("envelope decode failed in fixture")
	}
	payload, ok := DecodePayload(env.Payload)
	if !ok {
		t.Fatal("payload decode failed in fixture")
	}
	if _, f := VerifyHelper(raw, testAnchors(), helperBinding(), payload.ExpiresAt.Add(ClockSkew)); f != nil {
		t.Errorf("at expires+120s boundary = %+v, want valid", f)
	}
	if _, f := VerifyHelper(raw, testAnchors(), helperBinding(), payload.ExpiresAt.Add(ClockSkew).Add(time.Second)); f == nil || f.Code != codeExpired {
		t.Errorf("past expires+120s = %+v, want %s", f, codeExpired)
	}
	if _, f := VerifyHelper(raw, testAnchors(), helperBinding(), payload.IssuedAt.Add(-ClockSkew)); f != nil {
		t.Errorf("at issued-120s boundary = %+v, want valid", f)
	}
	if _, f := VerifyHelper(raw, testAnchors(), helperBinding(), payload.IssuedAt.Add(-ClockSkew).Add(-time.Second)); f == nil || f.Code != codeExpired {
		t.Errorf("before issued-120s = %+v, want %s", f, codeExpired)
	}
}

func testMachineID2() string { return "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6c" }
func testParamsDigest2() string {
	return "0000000000000000000000000000000000000000000000000000000000000000"
}
