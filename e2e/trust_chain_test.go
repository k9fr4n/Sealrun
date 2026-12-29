package e2e

import (
	"encoding/json"
	"testing"
)

// TestTrustChain is the package's only top-level test. Its table
// holds the ten pinned subtests: the positive control, the six
// mandatory negative scenarios and the four pinned extras (4b,
// 3b folded into the downgrade sequence, 5b, 6b). Every subtest
// runs in parallel in its own isolated temporary directory against
// the real binary; the downgrade sequence is sequential within its
// own subtest because its three steps share one fixture.
func TestTrustChain(t *testing.T) {
	// Scenario 0: positive control. Baseline fixture, no --params
	// (proving the {} default), must succeed so the rejections
	// cannot be explained by a broken agent.
	t.Run("positive_control", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signed := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payload)
		fx.writeCatalogue(t, signed.envelope)
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info"}))

		out := runSealrun(t, fx, "system.info", nil)
		assertPositiveRun(t, fx, out, 1, signed.payloadHash)
	})

	// Scenario 1: tampered catalogue. The payload is mutated after
	// signing (max_timeout_seconds 60 -> 61, still schema-valid, so
	// the rejection can only be the signature) while the original
	// keyid and signature are kept untouched.
	t.Run("tampered_catalogue", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signed := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payload)

		var decoded cataloguePayloadBody
		if err := json.Unmarshal(payload, &decoded); err != nil {
			t.Fatalf("%s: decoding the payload for tampering: %v", t.Name(), err)
		}
		decoded.Commands[0].MaxTimeoutSeconds = 61
		if decoded.Commands[0].Parameters.Properties == nil {
			decoded.Commands[0].Parameters.Properties = map[string]json.RawMessage{}
		}
		if decoded.Commands[0].Parameters.Required == nil {
			decoded.Commands[0].Parameters.Required = []string{}
		}
		mutated, err := json.Marshal(decoded)
		if err != nil {
			t.Fatalf("%s: re-encoding the tampered payload: %v", t.Name(), err)
		}
		fx.writeCatalogue(t, buildEnvelope(t, signed.keyID, signed.sig, mutated))
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info"}))

		out := runSealrun(t, fx, "system.info", nil)
		assertRejection(t, fx, out, rejectionExpectation{
			code:             "catalogue_signature_invalid",
			commandID:        "system.info",
			catalogueVersion: 0,
			signerKeyID:      "",
			parameterNames:   []string{},
			parametersHash:   paramsHashFor(nil),
			stateAbsent:      true,
		})
	})

	// Scenario 2: unknown key. The catalogue is correctly signed by
	// a second, untrusted key and presents its real keyid, while the
	// trust directory contains only the trusted key — so the
	// rejection can only be the unknown key, not a bad signature.
	t.Run("unknown_key", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		untrustedPriv, untrustedPub, _ := newKeyPair(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signed := signCatalogue(t, untrustedPriv, untrustedPub, payload)
		fx.writeCatalogue(t, signed.envelope)
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info"}))

		out := runSealrun(t, fx, "system.info", nil)
		assertRejection(t, fx, out, rejectionExpectation{
			code:             "catalogue_unknown_key",
			commandID:        "system.info",
			catalogueVersion: 0,
			signerKeyID:      "",
			parameterNames:   []string{},
			parametersHash:   paramsHashFor(nil),
			stateAbsent:      true,
		})
	})

	// Scenario 3 (including extra 3b): downgraded catalogue, as one
	// sequential three-step sequence in a single fixture directory.
	// Step 1 accepts v2 through the real binary (never by writing
	// the state file by hand); step 2 presents v1 and must roll
	// back; step 3 presents a same-version v2 substitution (timeout
	// 61, correctly signed) and must also roll back. The state file
	// stays byte-for-byte unchanged after step 1, and every step
	// appends exactly one audit entry.
	t.Run("downgraded_catalogue", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info"}))

		// Step 1: catalogue version 2 accepted, positive run.
		payloadV2 := marshalCataloguePayload(t, 2, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signedV2 := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payloadV2)
		fx.writeCatalogue(t, signedV2.envelope)
		out1 := runSealrun(t, fx, "system.info", nil)
		assertPositiveRun(t, fx, out1, 2, signedV2.payloadHash)
		acceptedRaw := stateRawBytes(t, fx)

		// Step 2: version 1 rollback, audit carries the attempted
		// version 1 and the verified trusted signer.
		payloadV1 := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signedV1 := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payloadV1)
		fx.writeCatalogue(t, signedV1.envelope)
		out2 := runSealrun(t, fx, "system.info", nil)
		assertRejection(t, fx, out2, rejectionExpectation{
			code:             "catalogue_rollback",
			commandID:        "system.info",
			catalogueVersion: 1,
			signerKeyID:      fx.trustedKeyID,
			parameterNames:   []string{},
			parametersHash:   paramsHashFor(nil),
			stateUnchanged:   acceptedRaw,
		})

		// Step 3 (extra 3b): same-version substitution at version 2
		// with a different payload, correctly signed.
		payloadV2Sub := marshalCataloguePayload(t, 2, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 61),
		})
		signedV2Sub := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payloadV2Sub)
		fx.writeCatalogue(t, signedV2Sub.envelope)
		out3 := runSealrun(t, fx, "system.info", nil)
		assertRejection(t, fx, out3, rejectionExpectation{
			code:             "catalogue_rollback",
			commandID:        "system.info",
			catalogueVersion: 2,
			signerKeyID:      fx.trustedKeyID,
			parameterNames:   []string{},
			parametersHash:   paramsHashFor(nil),
			stateUnchanged:   acceptedRaw,
		})
	})

	// Scenario 4: command absent from the catalogue. The catalogue
	// declares only system.info; invoking storage.volumes (also
	// unimplemented, which proves the catalogue check fires first)
	// is refused, but the catalogue was accepted beforehand so the
	// state advances to v1.
	t.Run("command_absent_from_catalogue", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signed := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payload)
		fx.writeCatalogue(t, signed.envelope)
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info"}))

		out := runSealrun(t, fx, "storage.volumes", nil)
		assertRejection(t, fx, out, rejectionExpectation{
			code:             "command_not_in_catalogue",
			commandID:        "storage.volumes",
			catalogueVersion: 1,
			signerKeyID:      fx.trustedKeyID,
			parameterNames:   []string{},
			parametersHash:   paramsHashFor(nil),
			stateVersion:     1,
			statePayloadHash: signed.payloadHash,
			stateSignerKeyID: fx.trustedKeyID,
		})
	})

	// Scenario 4b (extra): declared but not implemented. The
	// catalogue declares system.info and storage.volumes and the
	// policy allows both, so the refusal can only be the missing
	// binary implementation (ADR 0001's other direction).
	t.Run("command_not_implemented", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
			commandEntry("storage.volumes", "read-only", 60),
		})
		signed := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payload)
		fx.writeCatalogue(t, signed.envelope)
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info", "storage.volumes"}))

		out := runSealrun(t, fx, "storage.volumes", nil)
		assertRejection(t, fx, out, rejectionExpectation{
			code:             "command_not_implemented",
			commandID:        "storage.volumes",
			catalogueVersion: 1,
			signerKeyID:      fx.trustedKeyID,
			parameterNames:   []string{},
			parametersHash:   paramsHashFor(nil),
			stateVersion:     1,
			statePayloadHash: signed.payloadHash,
			stateSignerKeyID: fx.trustedKeyID,
		})
	})

	// Scenario 5: forbidden by local policy. The policy file is
	// present and valid (read-only mode) with an empty allowlist,
	// which refuses everything.
	t.Run("policy_forbidden", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signed := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payload)
		fx.writeCatalogue(t, signed.envelope)
		fx.writePolicy(t, policyYAML("read-only", []string{}))

		out := runSealrun(t, fx, "system.info", nil)
		assertRejection(t, fx, out, rejectionExpectation{
			code:             "policy_command_not_allowed",
			commandID:        "system.info",
			catalogueVersion: 1,
			signerKeyID:      fx.trustedKeyID,
			parameterNames:   []string{},
			parametersHash:   paramsHashFor(nil),
			stateVersion:     1,
			statePayloadHash: signed.payloadHash,
			stateSignerKeyID: fx.trustedKeyID,
		})
	})

	// Scenario 5b (extra): sensitive in read-only mode. The
	// catalogue declares system.info as sensitive and the read-only
	// policy lists it; the policy veto must fire before execution.
	t.Run("policy_sensitive_not_authorised", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "sensitive", 60),
		})
		signed := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payload)
		fx.writeCatalogue(t, signed.envelope)
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info"}))

		out := runSealrun(t, fx, "system.info", nil)
		assertRejection(t, fx, out, rejectionExpectation{
			code:             "policy_sensitive_not_authorised",
			commandID:        "system.info",
			catalogueVersion: 1,
			signerKeyID:      fx.trustedKeyID,
			parameterNames:   []string{},
			parametersHash:   paramsHashFor(nil),
			stateVersion:     1,
			statePayloadHash: signed.payloadHash,
			stateSignerKeyID: fx.trustedKeyID,
		})
	})

	// Scenario 6: parameters outside the schema. The marker value
	// must appear in neither the result nor the audit log (only
	// names plus the hash of the exact params string), in raw,
	// base64 or hex form.
	t.Run("parameters_outside_schema", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signed := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payload)
		fx.writeCatalogue(t, signed.envelope)
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info"}))

		params := `{"unexpected":"e2e-secret-marker"}`
		out := runSealrun(t, fx, "system.info", &params)
		assertRejection(t, fx, out, rejectionExpectation{
			code:             "parameters_invalid",
			commandID:        "system.info",
			catalogueVersion: 1,
			signerKeyID:      fx.trustedKeyID,
			parameterNames:   []string{"unexpected"},
			parametersHash:   sha256Hex([]byte(params)),
			secretMarker:     "e2e-secret-marker",
			stateVersion:     1,
			statePayloadHash: signed.payloadHash,
			stateSignerKeyID: fx.trustedKeyID,
		})
	})

	// Scenario 6b (extra): malformed parameters. Truncated JSON is
	// parameters_invalid at exit 3 with exactly one audit rejection
	// entry (parameter_names [] never null, hash of the exact
	// truncated string) — not a usage exit 2.
	t.Run("malformed_parameters", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		payload := marshalCataloguePayload(t, 1, []catalogueCommandEntry{
			commandEntry("system.info", "read-only", 60),
		})
		signed := signCatalogue(t, fx.trustedPriv, fx.trustedPub, payload)
		fx.writeCatalogue(t, signed.envelope)
		fx.writePolicy(t, policyYAML("read-only", []string{"system.info"}))

		params := `{"unexpected":`
		out := runSealrun(t, fx, "system.info", &params)
		assertRejection(t, fx, out, rejectionExpectation{
			code:             "parameters_invalid",
			commandID:        "system.info",
			catalogueVersion: 1,
			signerKeyID:      fx.trustedKeyID,
			parameterNames:   []string{},
			parametersHash:   sha256Hex([]byte(params)),
			stateVersion:     1,
			statePayloadHash: signed.payloadHash,
			stateSignerKeyID: fx.trustedKeyID,
		})
	})
}
