// Test-only signing helpers. Production code has no signing capability:
// these helpers exist only in tests, using the two pinned test-only
// seeds (public, deterministic, never trusted by a real deployment) or
// freshly generated throwaway keys.
package catalogue

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// pinnedPayloadV2 is the worked known-answer payload (268 bytes).
const pinnedPayloadV2 = `{"format_version":1,"version":2,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"system.info","platforms":["linux","windows"],"risk":"read-only","max_timeout_seconds":30,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`

// testKeyFromLabel derives a deterministic test-only key from a label.
func testKeyFromLabel(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func catalogueTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-catalogue-key-v1")
}

func unknownTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-unknown-key-v1")
}

func publicKey(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

// signEnvelopeBytes signs payloadBytes with priv over the PAE for payloadType.
func signEnvelopeBytes(priv ed25519.PrivateKey, payloadType string, payloadBytes []byte) []byte {
	sig := ed25519.Sign(priv, pae(payloadType, payloadBytes))
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payloadBytes),
		"signatures": []map[string]string{
			{"keyid": KeyID(publicKey(priv)), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		panic(err)
	}
	return raw
}

// signedEnvelope returns a correctly signed envelope for payloadBytes
// with the pinned catalogue test key and payload type.
func signedEnvelope(payloadBytes []byte) []byte {
	return signEnvelopeBytes(catalogueTestKey(), PayloadType, payloadBytes)
}

// envelopeMap decodes a helper-built envelope into a mutable map for
// tampering in tests (test code only).
func envelopeMap(t *testing.T, env []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(env, &m); err != nil {
		t.Fatalf("envelopeMap: %v", err)
	}
	return m
}

func marshalMap(t *testing.T, m map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshalMap: %v", err)
	}
	return raw
}

// writeTrustDir materialises a trust directory in t.TempDir() holding
// the given public keys, named <keyid>.pub with canonical base64 content.
func writeTrustDir(t *testing.T, pubs ...ed25519.PublicKey) string {
	t.Helper()
	dir := t.TempDir()
	for _, pub := range pubs {
		name := KeyID(pub) + ".pub"
		content := base64.StdEncoding.EncodeToString(pub) + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatalf("writeTrustDir: %v", err)
		}
	}
	return dir
}

// loadTrust loads a trust store from a fresh temp directory with pubs.
func loadTrust(t *testing.T, pubs ...ed25519.PublicKey) *TrustStore {
	t.Helper()
	store, err := LoadTrustStore(writeTrustDir(t, pubs...))
	if err != nil {
		t.Fatalf("loadTrust: %v", err)
	}
	return store
}

// defaultTrust returns a store trusting only the catalogue test key.
func defaultTrust(t *testing.T) *TrustStore {
	t.Helper()
	return loadTrust(t, publicKey(catalogueTestKey()))
}

// payloadWithCommands builds a payload with the given version,
// issued_at and raw commands JSON array contents.
func payloadWithCommands(version int, issuedAt, commandsRaw string) []byte {
	return []byte(fmt.Sprintf(`{"format_version":1,"version":%d,"issued_at":%q,"commands":%s}`, version, issuedAt, commandsRaw))
}

// systemInfoCommandRaw is the worked-example command object.
const systemInfoCommandRaw = `{"id":"system.info","platforms":["linux","windows"],"risk":"read-only","max_timeout_seconds":30,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}`

const emptySchemaRaw = `{"type":"object","properties":{},"required":[],"additional_properties":false}`

// rawPayload builds a payload from raw field JSON snippets.
func rawPayload(formatVersion, version, issuedAt, commands string) string {
	return fmt.Sprintf(`{"format_version":%s,"version":%s,"issued_at":%s,"commands":%s}`, formatVersion, version, issuedAt, commands)
}

func validCommandsRaw() string { return "[" + systemInfoCommandRaw + "]" }

// cmdWith builds a command object from raw snippets.
func cmdWith(id, platforms, risk, timeout, params string) string {
	return fmt.Sprintf(`{"id":%s,"platforms":%s,"risk":%s,"max_timeout_seconds":%s,"parameters":%s}`,
		id, platforms, risk, timeout, params)
}

func joinComma(parts []string) string { return strings.Join(parts, ",") }

// assertRejected checks err carries wantCode (via rejection.CodeOf)
// and cat is nil.
func assertRejected(t *testing.T, cat *Catalogue, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected rejection %q, got acceptance (catalogue %+v)", wantCode, cat)
	}
	if cat != nil {
		t.Fatalf("rejected catalogue must be nil, got %+v", cat)
	}
	if got := rejection.CodeOf(err); got != wantCode {
		t.Fatalf("code = %q, want %q (err: %v)", got, wantCode, err)
	}
}

func readFileBytes(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func writeFileBytes(t *testing.T, path string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// stateFilePath is sugar for the state file under a state dir.
func stateFilePath(stateDir string) string {
	return filepath.Join(stateDir, catalogueStateFileName)
}

// fixedClock returns a clock fixed at 2026-01-01T00:00:00Z for state tests.
func fixedClock() func() time.Time {
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return func() time.Time { return fixed }
}
