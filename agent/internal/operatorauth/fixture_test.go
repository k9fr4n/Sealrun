// Test-only helpers for operatorauth tests: deterministic
// TEST-ONLY Ed25519 keys from public seed labels, an independent
// PAE builder, and envelope/payload builders. Signing exists
// only in tests; production code verifies only. No committed
// private key material beyond the public seed labels.
package operatorauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

const (
	testMachineID = "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
	testJobID     = "00000000-0000-4000-8000-000000000001"
	testAuthID    = "00000000-0000-4000-8000-0000000000a1"
	testAuthID2   = "00000000-0000-4000-8000-0000000000a2"
	testJobID2    = "00000000-0000-4000-8000-000000000002"
)

var testNow = time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC)

func testKeyFromLabel(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// TEST ONLY keys (seed labels are public; never trusted).
func operatorTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-operator-key-v1")
}
func operator2TestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-operator2-key-v1")
}
func revokedTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-operator-revoked-key-v1")
}
func unknownTestKey() ed25519.PrivateKey { return testKeyFromLabel("sealrun-test-only-unknown-key-v1") }
func catalogueTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-catalogue-key-v1")
}
func jobTestKey() ed25519.PrivateKey { return testKeyFromLabel("sealrun-test-only-job-key-v1") }

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey { return priv.Public().(ed25519.PublicKey) }
func keyIDOf(priv ed25519.PrivateKey) string          { return KeyID(pubOf(priv)) }

// paeForTest builds the DSSE PAE independently of PAE().
func paeForTest(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	buf.WriteString("DSSEv1 ")
	buf.WriteString(strconv.Itoa(len(payloadType)))
	buf.WriteString(" ")
	buf.WriteString(payloadType)
	buf.WriteString(" ")
	buf.WriteString(strconv.Itoa(len(payload)))
	buf.WriteString(" ")
	buf.Write(payload)
	return buf.Bytes()
}

func signEnvelope(t *testing.T, priv ed25519.PrivateKey, payloadType string, payload []byte) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, paeForTest(payloadType, payload))
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{
			{"keyid": keyIDOf(priv), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// testParamsCanonical is the canonical form of the standard test
// parameters {"count":3,"name":"svc"} (keys already sorted), and
// testParamsDigest its SHA-256 computed here directly.
const testParamsCanonical = `{"count":3,"name":"svc"}`

func testParamsDigest() string {
	sum := sha256.Sum256([]byte(testParamsCanonical))
	return hex.EncodeToString(sum[:])
}

func testNonce(seed string) string {
	raw := sha256.Sum256([]byte(seed))
	return base64.StdEncoding.EncodeToString(raw[:])
}

// baseAuthPayload returns the valid authorisation payload fields
// for the standard binding at testNow.
func baseAuthPayload() map[string]any {
	return map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  testAuthID,
		"machine_id":        testMachineID,
		"job_id":            testJobID,
		"command_id":        "test.write",
		"parameters_sha256": testParamsDigest(),
		"catalogue_version": 7,
		"issued_at":         testNow.Add(-30 * time.Second).UTC().Format(time.RFC3339),
		"expires_at":        testNow.Add(300 * time.Second).UTC().Format(time.RFC3339),
		"nonce":             testNonce("nonce-one"),
		"operator_key_id":   keyIDOf(operatorTestKey()),
	}
}

func payloadBytes(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	m := baseAuthPayload()
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testBinding() Binding {
	return Binding{
		MachineID:           testMachineID,
		JobID:               testJobID,
		CommandID:           "test.write",
		ParametersSHA256:    testParamsDigest(),
		CatalogueVersion:    7,
		JobCatalogueVersion: 7,
		JobIssuedAt:         testNow.Add(-60 * time.Second),
		JobExpiresAt:        testNow.Add(540 * time.Second),
	}
}

func testAnchors() *AnchorStore {
	return NewAnchorStore([]Anchor{
		{Role: RoleOperator, KeyID: keyIDOf(operatorTestKey()), PublicKey: pubOf(operatorTestKey()), Revoked: false},
		{Role: RoleOperator, KeyID: keyIDOf(revokedTestKey()), PublicKey: pubOf(revokedTestKey()), Revoked: true},
	})
}

func openTestReplay(t *testing.T) *ReplayStore {
	t.Helper()
	store, err := OpenReplayStore(t.TempDir(), func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func rfc(t time.Time) string { return t.UTC().Format(time.RFC3339) }
