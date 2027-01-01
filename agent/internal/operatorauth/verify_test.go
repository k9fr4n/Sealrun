package operatorauth

// Verification pipeline tests (steps 14-21) for the operator
// authorisation verifier, including the mandatory negative
// table. Every case asserts the pinned reason code and that the
// replay store recorded nothing unless the case is the valid
// one (which reserves exactly once).

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func validEnvelope(t *testing.T) []byte {
	t.Helper()
	return signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, nil))
}

func expectFailure(t *testing.T, failure *Failure, wantCode string) {
	t.Helper()
	if failure == nil {
		t.Fatalf("verified, want failure %q", wantCode)
	}
	if failure.Code != wantCode {
		t.Fatalf("failure code = %q, want %q (detail %q)", failure.Code, wantCode, failure.Detail)
	}
}

func TestVerifyValidReservesOnceAndReplayIndexes(t *testing.T) {
	replay := openTestReplay(t)
	raw := validEnvelope(t)
	verified, failure := VerifyAndReserve(raw, testAnchors(), replay, testBinding(), testNow)
	if failure != nil {
		t.Fatalf("valid authorisation failed: %+v", failure)
	}
	if verified.Payload.AuthorisationID != testAuthID || verified.KeyID != keyIDOf(operatorTestKey()) {
		t.Errorf("verified = %+v", verified.Payload)
	}
	if replay.Count() != 1 {
		t.Fatalf("replay records = %d, want 1", replay.Count())
	}
	// Same authorisation again: replayed.
	_, failure = VerifyAndReserve(raw, testAnchors(), replay, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationReplayed)
	// Same authorisation_id, different nonce: replayed.
	raw2 := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["nonce"] = testNonce("nonce-two")
	}))
	_, failure = VerifyAndReserve(raw2, testAnchors(), replay, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationReplayed)
	// Same nonce under a different authorisation_id: replayed.
	raw3 := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["authorisation_id"] = testAuthID2
	}))
	_, failure = VerifyAndReserve(raw3, testAnchors(), replay, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationReplayed)
	if replay.Count() != 1 {
		t.Errorf("replay records after replays = %d, want still 1", replay.Count())
	}
}

func TestPAEKnownAnswer(t *testing.T) {
	// Independently built expectation: "DSSEv1" SP LEN SP type SP
	// LEN SP payload, lengths decimal ASCII.
	payload := []byte(`{"x":1}`)
	want := "DSSEv1 54 application/vnd.sealrun.operator-authorisation.v1+json 7 {\"x\":1}"
	if got := string(PAE(PayloadType, payload)); got != want {
		t.Errorf("PAE = %q, want %q", got, want)
	}
	if len(PayloadType) != 54 {
		t.Fatalf("payloadType length = %d, want 54", len(PayloadType))
	}
}

func TestVerifyNegativeTable(t *testing.T) {
	cases := []struct {
		name     string
		envelope func(t *testing.T) []byte
		want     string
	}{
		{
			name: "tampered signature",
			envelope: func(t *testing.T) []byte {
				raw := validEnvelope(t)
				var env map[string]any
				if err := json.Unmarshal(raw, &env); err != nil {
					t.Fatal(err)
				}
				sigs := env["signatures"].([]any)
				s0 := sigs[0].(map[string]any)
				sig, _ := base64.StdEncoding.DecodeString(s0["sig"].(string))
				sig[0] ^= 0xff
				s0["sig"] = base64.StdEncoding.EncodeToString(sig)
				out, _ := json.Marshal(env)
				return out
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "tampered payload after signing",
			envelope: func(t *testing.T) []byte {
				raw := validEnvelope(t)
				var env map[string]any
				if err := json.Unmarshal(raw, &env); err != nil {
					t.Fatal(err)
				}
				payload, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
				payload[10] ^= 0x01
				env["payload"] = base64.StdEncoding.EncodeToString(payload)
				out, _ := json.Marshal(env)
				return out
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "catalogue payloadType",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, operatorTestKey(), "application/vnd.sealrun.catalogue.v1+json", payloadBytes(t, nil))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "job payloadType",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, operatorTestKey(), "application/vnd.sealrun.job.v1+json", payloadBytes(t, nil))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "result payloadType",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, operatorTestKey(), "application/vnd.sealrun.result.v1+json", payloadBytes(t, nil))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "future v2 payloadType",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, operatorTestKey(), "application/vnd.sealrun.operator-authorisation.v2+json", payloadBytes(t, nil))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "zero signatures",
			envelope: func(t *testing.T) []byte {
				var env map[string]any
				if err := json.Unmarshal(validEnvelope(t), &env); err != nil {
					t.Fatal(err)
				}
				env["signatures"] = []any{}
				out, _ := json.Marshal(env)
				return out
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "two signatures",
			envelope: func(t *testing.T) []byte {
				var env map[string]any
				if err := json.Unmarshal(validEnvelope(t), &env); err != nil {
					t.Fatal(err)
				}
				sigs := env["signatures"].([]any)
				env["signatures"] = append(sigs, sigs[0])
				out, _ := json.Marshal(env)
				return out
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "non-canonical base64 payload padding",
			envelope: func(t *testing.T) []byte {
				var env map[string]any
				if err := json.Unmarshal(validEnvelope(t), &env); err != nil {
					t.Fatal(err)
				}
				p := env["payload"].(string)
				if strings.HasSuffix(p, "=") {
					env["payload"] = strings.TrimRight(p, "=")
				} else {
					env["payload"] = p + "="
				}
				out, _ := json.Marshal(env)
				return out
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "oversized envelope",
			envelope: func(t *testing.T) []byte {
				raw := validEnvelope(t)
				// Pad with JSON whitespace inside the object: still
				// one strict value, but over the 8192-byte cap.
				return append([]byte("{"+strings.Repeat(" ", 9000)), raw[1:]...)
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "unknown payload field signed correctly",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					m["ticket"] = "T-1"
				}))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "malformed authorisation UUID",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					m["authorisation_id"] = "not-a-uuid"
				}))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "malformed nonce length",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					m["nonce"] = base64.StdEncoding.EncodeToString(make([]byte, 31))
				}))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "lifetime 901 seconds",
			envelope: func(t *testing.T) []byte {
				issued := testNow.Add(-901 * time.Second)
				return signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					// Long lifetime but window containment also
					// fails; step 17 (lifetime) precedes step 18.
					m["issued_at"] = rfc(issued)
					m["expires_at"] = rfc(issued.Add(901 * time.Second))
				}))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "unprovisioned key",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, unknownTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(unknownTestKey())
				}))
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "catalogue key as operator",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, catalogueTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(catalogueTestKey())
				}))
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "job-signing key as operator",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, jobTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(jobTestKey())
				}))
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "revoked anchor valid signature",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, revokedTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(revokedTestKey())
				}))
			},
			want: rejection.CodeTrustAnchorRevoked,
		},
		{
			name: "operator_key_id disagrees with keyid",
			envelope: func(t *testing.T) []byte {
				return signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(operator2TestKey())
				}))
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replay := openTestReplay(t)
			_, failure := VerifyAndReserve(tc.envelope(t), testAnchors(), replay, testBinding(), testNow)
			expectFailure(t, failure, tc.want)
			if replay.Count() != 0 {
				t.Errorf("replay records = %d, want 0 (nothing reserved)", replay.Count())
			}
		})
	}
}

func TestVerifyBindingMismatches(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(map[string]any)
		binding func(Binding) Binding
	}{
		{"wrong machine", func(m map[string]any) { m["machine_id"] = "00000000-0000-4000-8000-000000000099" }, nil},
		{"wrong job", func(m map[string]any) { m["job_id"] = testJobID2 }, nil},
		{"wrong command", func(m map[string]any) { m["command_id"] = "test.other" }, nil},
		{"digest disagreement", func(m map[string]any) {
			sum := strings.Repeat("0", 64)
			m["parameters_sha256"] = sum
		}, nil},
		{"catalogue differs from job field", func(m map[string]any) { m["catalogue_version"] = 8 }, nil},
		{"catalogue differs from snapshot", nil, func(b Binding) Binding { b.JobCatalogueVersion = 7; b.CatalogueVersion = 8; return b }},
		{"window starts before job window minus skew", func(m map[string]any) {
			// Job issued testNow-60; minus 120s = testNow-180.
			// Authorisation issued testNow-181 (expires kept 300s
			// lifetime from testNow-181 would exceed job expiry;
			// use issued testNow-181, expires testNow-60+540 ok:
			// lifetime 721s <= 900).
			m["issued_at"] = rfc(testNow.Add(-181 * time.Second))
			m["expires_at"] = rfc(testNow.Add(540 * time.Second))
		}, nil},
		{"window outlives job", func(m map[string]any) {
			m["expires_at"] = rfc(testNow.Add(541 * time.Second))
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			replay := openTestReplay(t)
			binding := testBinding()
			if tc.binding != nil {
				binding = tc.binding(binding)
			}
			raw := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, tc.mutate))
			_, failure := VerifyAndReserve(raw, testAnchors(), replay, binding, testNow)
			expectFailure(t, failure, rejection.CodeOperatorAuthorisationMismatch)
			if replay.Count() != 0 {
				t.Errorf("replay records = %d, want 0", replay.Count())
			}
		})
	}
}

func TestVerifyLifetime900ValidAndTemporalBoundaries(t *testing.T) {
	// Lifetime exactly 900 verifies (window containment kept by
	// widening the binding job window).
	replay := openTestReplay(t)
	binding := testBinding()
	binding.JobIssuedAt = testNow.Add(-900 * time.Second)
	binding.JobExpiresAt = testNow.Add(900 * time.Second)
	raw900 := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["issued_at"] = rfc(testNow.Add(-900 * time.Second))
		m["expires_at"] = rfc(testNow)
	}))
	if _, failure := VerifyAndReserve(raw900, testAnchors(), replay, binding, testNow); failure != nil {
		t.Fatalf("lifetime 900 failed: %+v", failure)
	}

	// Temporal boundaries against the standard payload
	// (issued testNow-30, expires testNow+300) verified with
	// Verify (no reservation) at shifted nows.
	std := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, nil))
	boundaries := []struct {
		name string
		now  time.Time
		ok   bool
	}{
		{"exactly expires+120 valid", testNow.Add(300*time.Second + 120*time.Second), true},
		{"expires+121 expired", testNow.Add(300*time.Second + 121*time.Second), false},
		{"exactly issued-120 valid (now+120==issued)", testNow.Add(-30*time.Second - 120*time.Second), true},
		{"issued-121 not yet valid", testNow.Add(-30*time.Second - 121*time.Second), false},
	}
	for _, tc := range boundaries {
		t.Run(tc.name, func(t *testing.T) {
			_, failure := Verify(std, testAnchors(), testBinding(), tc.now)
			if tc.ok && failure != nil {
				t.Fatalf("boundary failed: %+v", failure)
			}
			if !tc.ok {
				expectFailure(t, failure, rejection.CodeOperatorAuthorisationExpired)
			}
		})
	}
}

func TestVerifyRevokedBeforeSignature(t *testing.T) {
	// Amendment J (issue #45): signature-invalid beats revoked.
	// A revoked anchor with a deliberately broken signature
	// reports operator_authorisation_invalid; with a valid
	// signature it reports trust_anchor_revoked (covered by
	// TestVerifyHelperCodeParity and the valid-signature path
	// in TestVerifyRevokedAfterSignature).
	replay := openTestReplay(t)
	raw := signEnvelope(t, revokedTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["operator_key_id"] = keyIDOf(revokedTestKey())
	}))
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	sigs := env["signatures"].([]any)
	s0 := sigs[0].(map[string]any)
	sig, _ := base64.StdEncoding.DecodeString(s0["sig"].(string))
	sig[5] ^= 0xff
	s0["sig"] = base64.StdEncoding.EncodeToString(sig)
	out, _ := json.Marshal(env)
	_, failure := VerifyAndReserve(out, testAnchors(), replay, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationInvalid)
}

func TestVerifyRevokedAfterSignature(t *testing.T) {
	// Amendment J: a revoked anchor with a valid signature
	// reports trust_anchor_revoked (flag or checker).
	replay := openTestReplay(t)
	raw := signEnvelope(t, revokedTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["operator_key_id"] = keyIDOf(revokedTestKey())
	}))
	_, failure := VerifyAndReserve(raw, testAnchors(), replay, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeTrustAnchorRevoked)
	// Checker-revoked (list) key with valid signature.
	raw2 := validEnvelope(t)
	_, failure = VerifyWithRevocation(raw2, testAnchors(), testBinding(), testNow, func(keyID string) bool {
		return keyID == keyIDOf(operatorTestKey())
	})
	expectFailure(t, failure, rejection.CodeTrustAnchorRevoked)
}

func TestVerifyNilAnchorsAndNilReplayFailClosed(t *testing.T) {
	raw := validEnvelope(t)
	_, failure := Verify(raw, nil, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationUnknownKey)

	replay := openTestReplay(t)
	if _, failure := VerifyAndReserve(raw, testAnchors(), nil, testBinding(), testNow); failure == nil ||
		failure.Code != rejection.CodeJobStateInvalid {
		t.Fatalf("nil replay failure = %+v, want job_state_invalid", failure)
	}
	if replay.Count() != 0 {
		t.Error("unrelated replay store touched")
	}
}

func TestEnvelopeStrictDecoding(t *testing.T) {
	valid := validEnvelope(t)
	mutateEnv := func(mutate func(map[string]any)) []byte {
		var env map[string]any
		if err := json.Unmarshal(valid, &env); err != nil {
			t.Fatal(err)
		}
		mutate(env)
		out, _ := json.Marshal(env)
		return out
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{"extra envelope key alg", mutateEnv(func(m map[string]any) { m["alg"] = "Ed25519" })},
		{"missing payload", mutateEnv(func(m map[string]any) { delete(m, "payload") })},
		{"uppercase keyid", mutateEnv(func(m map[string]any) {
			sigs := m["signatures"].([]any)
			s0 := sigs[0].(map[string]any)
			s0["keyid"] = strings.ToUpper(s0["keyid"].(string))
		})},
		{"63-byte signature", mutateEnv(func(m map[string]any) {
			sigs := m["signatures"].([]any)
			s0 := sigs[0].(map[string]any)
			s0["sig"] = base64.StdEncoding.EncodeToString(make([]byte, 63))
		})},
		{"extra signature key", mutateEnv(func(m map[string]any) {
			sigs := m["signatures"].([]any)
			s0 := sigs[0].(map[string]any)
			s0["alg"] = "Ed25519"
		})},
		{"empty payload", mutateEnv(func(m map[string]any) { m["payload"] = "" })},
		{"oversized decoded payload", mutateEnv(func(m map[string]any) {
			m["payload"] = base64.StdEncoding.EncodeToString(make([]byte, 4097))
		})},
		{"trailing data", append(append([]byte(nil), valid...), []byte(" {}")...)},
		{"duplicate envelope key", []byte(strings.Replace(string(valid), `"payloadType"`, `"payloadType":"x","payloadType"`, 1))},
		{"empty input", []byte{}},
		{"not an object", []byte(`[]`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := DecodeEnvelope(tc.raw); ok {
				t.Errorf("DecodeEnvelope(%s) accepted, want reject", tc.name)
			}
			replay := openTestReplay(t)
			_, failure := VerifyAndReserve(tc.raw, testAnchors(), replay, testBinding(), testNow)
			expectFailure(t, failure, rejection.CodeOperatorAuthorisationInvalid)
			if replay.Count() != 0 {
				t.Errorf("replay records = %d, want 0", replay.Count())
			}
		})
	}
}

func TestPayloadStrictDecoding(t *testing.T) {
	valid := payloadBytes(t, nil)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"missing nonce", removeField(t, valid, "nonce")},
		{"null required field", replaceField(t, valid, "nonce", "null")},
		{"wrong protocol version", replaceField(t, valid, "protocol_version", `"2"`)},
		{"float catalogue version", replaceField(t, valid, "catalogue_version", `7.0`)},
		{"string catalogue version", replaceField(t, valid, "catalogue_version", `"7"`)},
		{"zero catalogue version", replaceField(t, valid, "catalogue_version", `0`)},
		{"offset timestamp", replaceField(t, valid, "issued_at", `"2026-12-29T10:04:30+01:00"`)},
		{"expires not after issued", func() []byte {
			m := baseAuthPayload()
			m["expires_at"] = m["issued_at"]
			raw, _ := json.Marshal(m)
			return raw
		}()},
		{"uppercase digest", func() []byte {
			return payloadBytes(t, func(m map[string]any) { m["parameters_sha256"] = strings.ToUpper(m["parameters_sha256"].(string)) })
		}()},
		{"trailing data", append(append([]byte(nil), valid...), []byte(" {}")...)},
		{"duplicate key", []byte(strings.Replace(string(valid), `"job_id"`, `"job_id":"x","job_id"`, 1))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := DecodePayload(tc.raw); ok {
				t.Errorf("DecodePayload(%s) accepted, want reject", tc.name)
			}
		})
	}
	// Correctly signed strict-payload failures are invalid at
	// step 17 (signature passes, payload then rejects).
	raw := signEnvelope(t, operatorTestKey(), PayloadType, cases[3].raw)
	_, failure := VerifyAndReserve(raw, testAnchors(), openTestReplay(t), testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationInvalid)
}

func removeField(t *testing.T, raw []byte, name string) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, name)
	out, _ := json.Marshal(m)
	return out
}

func replaceField(t *testing.T, raw []byte, name, value string) []byte {
	t.Helper()
	s := string(raw)
	// Find "name": and replace its value token (string or number)
	// up to the next comma or closing brace at token level; the
	// test payloads are single-line marshalled maps with string
	// or integer values only.
	key := `"` + name + `":`
	i := strings.Index(s, key)
	if i < 0 {
		t.Fatalf("field %s not found in %s", name, s)
	}
	start := i + len(key)
	end := start
	if s[end] == '"' {
		end++
		for end < len(s) && s[end] != '"' {
			if s[end] == '\\' {
				end++
			}
			end++
		}
		end++
	} else {
		for end < len(s) && s[end] != ',' && s[end] != '}' {
			end++
		}
	}
	return []byte(s[:start] + value + s[end:])
}

// TestVerifyMultiFaultBindingBeforeTemporal pins step 18 before
// step 19: an authorisation that is both mismatched and expired
// (or not yet valid) reports operator_authorisation_mismatch.
func TestVerifyMultiFaultBindingBeforeTemporal(t *testing.T) {
	// Wrong machine + expired.
	replay := openTestReplay(t)
	raw := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["machine_id"] = "00000000-0000-4000-8000-000000000099"
	}))
	expiredNow := testNow.Add(421 * time.Second) // past expires+120
	_, failure := VerifyAndReserve(raw, testAnchors(), replay, testBinding(), expiredNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationMismatch)
	if replay.Count() != 0 {
		t.Error("multi-fault reserved something")
	}
	// Wrong digest + not yet valid.
	replay2 := openTestReplay(t)
	raw2 := signEnvelope(t, operatorTestKey(), PayloadType, payloadBytes(t, func(m map[string]any) {
		m["parameters_sha256"] = strings.Repeat("0", 64)
		m["issued_at"] = rfc(testNow.Add(300 * time.Second))
		m["expires_at"] = rfc(testNow.Add(500 * time.Second))
	}))
	_, failure = VerifyAndReserve(raw2, testAnchors(), replay2, testBinding(), testNow)
	expectFailure(t, failure, rejection.CodeOperatorAuthorisationMismatch)
	if replay2.Count() != 0 {
		t.Error("multi-fault reserved something")
	}
}
