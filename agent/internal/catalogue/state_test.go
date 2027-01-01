package catalogue

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func payloadV(version int, issuedAt string) []byte {
	return payloadWithCommands(version, issuedAt, validCommandsRaw())
}

func acceptAt(t *testing.T, env []byte, trust *TrustStore, stateDir string) *Catalogue {
	t.Helper()
	cat, err := verifyAndAccept(env, trust, stateDir, fixedClock())
	if err != nil {
		t.Fatalf("verifyAndAccept: %v", err)
	}
	return cat
}

func readState(t *testing.T, stateDir string) []byte {
	t.Helper()
	return readFileBytes(t, stateFilePath(stateDir))
}

func TestFirstUseCreatesState(t *testing.T) {
	trust := defaultTrust(t)
	stateDir := filepath.Join(t.TempDir(), "state")
	cat := acceptAt(t, signedEnvelope([]byte(pinnedPayloadV2)), trust, stateDir)
	if cat.Version != 2 {
		t.Fatalf("version = %d", cat.Version)
	}
	data := readState(t, stateDir)
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("state is not JSON: %v (%s)", err, data)
	}
	if decoded["last_accepted_version"] != float64(2) {
		t.Errorf("last_accepted_version = %v", decoded["last_accepted_version"])
	}
	if decoded["catalogue_sha256"] != "06475bdf1b6fc34ab337bc14d97d70e435a97b9a579c53a72d9e0ae3d2c34a7e" {
		t.Errorf("catalogue_sha256 = %v", decoded["catalogue_sha256"])
	}
	if decoded["signer_key_id"] != "31f018a19c9a71e8cd8489d18f461c321aad72592615854805cd00f231b9fee9" {
		t.Errorf("signer_key_id = %v", decoded["signer_key_id"])
	}
	if decoded["accepted_at"] != "2026-01-01T00:00:00Z" {
		t.Errorf("accepted_at = %v, want fixed clock 2026-01-01T00:00:00Z", decoded["accepted_at"])
	}
	if !bytes.HasSuffix(data, []byte("\n")) {
		t.Error("state file must end with a trailing newline")
	}
	if bytes.Contains(data, []byte(" ")) && !bytes.Contains(data, []byte(": ")) {
		// Compact JSON: no spaces at all in this record.
		t.Errorf("state file is not compact: %s", data)
	}
	if runtime.GOOS == "linux" {
		info, err := os.Stat(stateFilePath(stateDir))
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("state file perm = %o, want 600", perm)
		}
		dirInfo, err := os.Stat(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("state dir perm = %o, want 700", perm)
		}
	}
	// No leftover temp files.
	entries, err := os.ReadDir(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != catalogueStateFileName {
			t.Errorf("unexpected file in state dir: %s", e.Name())
		}
	}
}

func TestHigherVersionAdvancesState(t *testing.T) {
	trust := defaultTrust(t)
	stateDir := t.TempDir()
	acceptAt(t, signedEnvelope(payloadV(2, "2026-01-01T00:00:00Z")), trust, stateDir)
	before := readState(t, stateDir)
	cat := acceptAt(t, signedEnvelope(payloadV(5, "2026-02-01T00:00:00Z")), trust, stateDir)
	if cat.Version != 5 {
		t.Fatalf("version = %d", cat.Version)
	}
	after := readState(t, stateDir)
	if bytes.Equal(before, after) {
		t.Error("state did not advance for higher version")
	}
	var decoded map[string]any
	if err := json.Unmarshal(after, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["last_accepted_version"] != float64(5) {
		t.Errorf("last_accepted_version = %v, want 5", decoded["last_accepted_version"])
	}
	wantHash := payloadSHA256Hex(payloadV(5, "2026-02-01T00:00:00Z"))
	if decoded["catalogue_sha256"] != wantHash {
		t.Errorf("catalogue_sha256 = %v, want %s", decoded["catalogue_sha256"], wantHash)
	}
}

func TestEqualVersionSameHashIdempotent(t *testing.T) {
	trust := defaultTrust(t)
	stateDir := t.TempDir()
	env := signedEnvelope([]byte(pinnedPayloadV2))
	acceptAt(t, env, trust, stateDir)
	before := readState(t, stateDir)
	acceptAt(t, env, trust, stateDir)
	after := readState(t, stateDir)
	if !bytes.Equal(before, after) {
		t.Errorf("state bytes changed on idempotent re-presentation:\nbefore %s\nafter  %s", before, after)
	}
}

func TestRollbackNegatives(t *testing.T) {
	trust := defaultTrust(t)
	stateDir := t.TempDir()
	acceptAt(t, signedEnvelope(payloadV(2, "2026-01-01T00:00:00Z")), trust, stateDir)
	before := readState(t, stateDir)

	tests := []struct {
		name    string
		payload []byte
	}{
		{"downgrade v1 after v2", payloadV(1, "2026-01-01T00:00:00Z")},
		{"equal version different hash", payloadV(2, "2026-03-01T00:00:00Z")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cat, err := verifyAndAccept(signedEnvelope(tc.payload), trust, stateDir, fixedClock())
			assertRejected(t, cat, err, rejection.CodeCatalogueRollback)
			if after := readState(t, stateDir); !bytes.Equal(before, after) {
				t.Errorf("state changed on rollback:\nbefore %s\nafter  %s", before, after)
			}
		})
	}
	// Row 27: execution field AND lower version -> catalogue_invalid
	// (content validated before anti-rollback), state unchanged.
	scriptPayload := []byte(`{"format_version":1,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"system.info","platforms":["linux"],"risk":"read-only","max_timeout_seconds":30,"parameters":` + emptySchemaRaw + `,"script":"echo hi"}]}`)
	cat, err := verifyAndAccept(signedEnvelope(scriptPayload), trust, stateDir, fixedClock())
	assertRejected(t, cat, err, rejection.CodeCatalogueInvalid)
	if after := readState(t, stateDir); !bytes.Equal(before, after) {
		t.Error("state changed on invalid lower-version catalogue")
	}
}

func TestFailedVerificationNeverTouchesState(t *testing.T) {
	trust := defaultTrust(t)
	// First use with a failing catalogue: no state file is created.
	stateDir := t.TempDir()
	envUnknown := signEnvelopeBytes(unknownTestKey(), PayloadType, []byte(pinnedPayloadV2))
	cat, err := verifyAndAccept(envUnknown, trust, stateDir, fixedClock())
	assertRejected(t, cat, err, rejection.CodeCatalogueUnknownKey)
	if _, statErr := os.Stat(stateFilePath(stateDir)); !os.IsNotExist(statErr) {
		t.Errorf("state file exists after failed first use (stat err %v)", statErr)
	}
	// Existing state: tampered higher version leaves it byte-identical.
	acceptAt(t, signedEnvelope(payloadV(2, "2026-01-01T00:00:00Z")), trust, stateDir)
	before := readState(t, stateDir)
	m := envelopeMap(t, signedEnvelope(payloadV(9, "2026-01-01T00:00:00Z")))
	m["payload"] = m["payload"].(string)[:12] + "AAAA" + m["payload"].(string)[16:]
	cat, err = verifyAndAccept(marshalMap(t, m), trust, stateDir, fixedClock())
	assertRejected(t, cat, err, rejection.CodeCatalogueSignatureInvalid)
	if after := readState(t, stateDir); !bytes.Equal(before, after) {
		t.Error("state changed after tampered catalogue")
	}
}

func TestCorruptStateNegatives(t *testing.T) {
	trust := defaultTrust(t)
	goodHash := payloadSHA256Hex([]byte(pinnedPayloadV2))
	keyID := KeyID(publicKey(catalogueTestKey()))
	good := fmt.Sprintf(`{"last_accepted_version":2,"catalogue_sha256":"%s","signer_key_id":"%s","accepted_at":"2026-01-01T00:00:00Z"}`+"\n", goodHash, keyID)

	cases := []struct {
		name string
		data []byte
	}{
		{"corrupt json", []byte(`{oops`)},
		{"not an object", []byte(`[]`)},
		{"empty file", []byte{}},
		{"unknown field", []byte(strings.Replace(good, `"accepted_at"`, `"extra":1,"accepted_at"`, 1))},
		{"missing field", []byte(fmt.Sprintf(`{"last_accepted_version":2,"catalogue_sha256":"%s","signer_key_id":"%s"}`+"\n", goodHash, keyID))},
		{"version zero", []byte(strings.Replace(good, `"last_accepted_version":2`, `"last_accepted_version":0`, 1))},
		{"version negative", []byte(strings.Replace(good, `"last_accepted_version":2`, `"last_accepted_version":-1`, 1))},
		{"version fractional", []byte(strings.Replace(good, `"last_accepted_version":2`, `"last_accepted_version":2.0`, 1))},
		{"hash uppercase", []byte(strings.Replace(good, goodHash, strings.ToUpper(goodHash), 1))},
		{"hash short", []byte(strings.Replace(good, goodHash, goodHash[:63], 1))},
		{"signer uppercase", []byte(strings.Replace(good, keyID, strings.ToUpper(keyID), 1))},
		{"accepted_at malformed", []byte(strings.Replace(good, `"2026-01-01T00:00:00Z"`, `"yesterday"`, 1))},
		{"accepted_at offset", []byte(strings.Replace(good, `"2026-01-01T00:00:00Z"`, `"2026-01-01T00:00:00+01:00"`, 1))},
		{"null field", []byte(strings.Replace(good, `"accepted_at":"2026-01-01T00:00:00Z"`, `"accepted_at":null`, 1))},
		{"duplicate key", []byte(strings.Replace(good, `"accepted_at"`, `"last_accepted_version":2,"accepted_at"`, 1))},
		{"over 4KiB", []byte(good + strings.Repeat(" ", 5000))},
		{"trailing second value", []byte(good + `{}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			writeFileBytes(t, stateFilePath(stateDir), tc.data, 0o600)
			// A valid higher-version catalogue must still fail closed.
			cat, err := verifyAndAccept(signedEnvelope(payloadV(3, "2026-01-01T00:00:00Z")), trust, stateDir, fixedClock())
			assertRejected(t, cat, err, rejection.CodeCatalogueStateInvalid)
			// Even the equal-version catalogue must fail closed.
			cat, err = verifyAndAccept(signedEnvelope([]byte(pinnedPayloadV2)), trust, stateDir, fixedClock())
			assertRejected(t, cat, err, rejection.CodeCatalogueStateInvalid)
			if after := readFileBytes(t, stateFilePath(stateDir)); !bytes.Equal(tc.data, after) {
				t.Errorf("corrupt state was modified:\nbefore %q\nafter  %q", tc.data, after)
			}
		})
	}
}

func TestStatePersistenceFailures(t *testing.T) {
	trust := defaultTrust(t)
	t.Run("empty state dir path", func(t *testing.T) {
		cat, err := verifyAndAccept(signedEnvelope(payloadV(2, "2026-01-01T00:00:00Z")), trust, "", fixedClock())
		assertRejected(t, cat, err, rejection.CodeCatalogueStateInvalid)
	})
	t.Run("state dir path is a file", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "afile")
		writeFileBytes(t, filePath, []byte("x"), 0o644)
		cat, err := verifyAndAccept(signedEnvelope(payloadV(2, "2026-01-01T00:00:00Z")), trust, filePath, fixedClock())
		assertRejected(t, cat, err, rejection.CodeCatalogueStateInvalid)
	})
	t.Run("state file is a directory", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := os.Mkdir(stateFilePath(stateDir), 0o755); err != nil {
			t.Fatal(err)
		}
		cat, err := verifyAndAccept(signedEnvelope(payloadV(2, "2026-01-01T00:00:00Z")), trust, stateDir, fixedClock())
		assertRejected(t, cat, err, rejection.CodeCatalogueStateInvalid)
	})
}

// Rows 22-23: permission-based cases are Linux-only.
func TestReadOnlyStateDir(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("permission-bit state directory cases run on Linux only")
	}
	trust := defaultTrust(t)
	stateDir := t.TempDir()
	acceptAt(t, signedEnvelope(payloadV(2, "2026-01-01T00:00:00Z")), trust, stateDir)
	before := readState(t, stateDir)

	if err := os.Chmod(stateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	// Restore permissions whatever happens so cleanup can run.
	defer func() { _ = os.Chmod(stateDir, 0o700) }()

	t.Run("higher version with read-only dir fails closed then succeeds", func(t *testing.T) {
		cat, err := verifyAndAccept(signedEnvelope(payloadV(3, "2026-01-01T00:00:00Z")), trust, stateDir, fixedClock())
		assertRejected(t, cat, err, rejection.CodeCatalogueStateInvalid)
		if after := readState(t, stateDir); !bytes.Equal(before, after) {
			t.Error("previous state not intact after persistence failure")
		}
		if err := os.Chmod(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(stateDir, 0o500) }()
		// The same catalogue now succeeds once writable.
		acceptAt(t, signedEnvelope(payloadV(3, "2026-01-01T00:00:00Z")), trust, stateDir)
	})

	t.Run("equal version same hash with read-only dir accepted", func(t *testing.T) {
		// Re-accept v2? No: state is now v3. Re-present v3 (same hash).
		if err := os.Chmod(stateDir, 0o500); err != nil {
			t.Fatal(err)
		}
		cat, err := verifyAndAccept(signedEnvelope(payloadV(3, "2026-01-01T00:00:00Z")), trust, stateDir, fixedClock())
		if err != nil {
			t.Fatalf("equal version/same hash with read-only dir rejected: %v", err)
		}
		if cat.Version != 3 {
			t.Errorf("version = %d", cat.Version)
		}
	})
}

func TestVerifyAndAcceptExportedUsesRealClock(t *testing.T) {
	trust := defaultTrust(t)
	stateDir := t.TempDir()
	cat, err := VerifyAndAccept(signedEnvelope([]byte(pinnedPayloadV2)), trust, stateDir)
	if err != nil {
		t.Fatalf("VerifyAndAccept: %v", err)
	}
	if cat.Version != 2 {
		t.Errorf("version = %d", cat.Version)
	}
	state, err := loadState(stateDir)
	if err != nil || state == nil {
		t.Fatalf("loadState = %+v, %v", state, err)
	}
	if state.LastAcceptedVersion != 2 || state.CatalogueSHA256 != cat.PayloadSHA256 || state.SignerKeyID != cat.SignerKeyID {
		t.Errorf("state = %+v", state)
	}
	if _, err := parseIssuedAt(state.AcceptedAt); err != nil {
		t.Errorf("accepted_at %q does not parse: %v", state.AcceptedAt, err)
	}
}

// TestVerifyAndAcceptWithVerifiedRollbackMetadata covers the
// additive #6 exposure: on catalogue_rollback the verified
// catalogue (attempted version + verified signer) is returned
// alongside the error, while VerifyAndAccept still returns nil
// and every other error returns nil from both.
func TestVerifyAndAcceptWithVerifiedRollbackMetadata(t *testing.T) {
	trust := defaultTrust(t)
	stateDir := t.TempDir()
	acceptAt(t, signedEnvelope(payloadV(2, "2026-01-01T00:00:00Z")), trust, stateDir)
	wantSigner := KeyID(publicKey(catalogueTestKey()))

	cat, err := VerifyAndAcceptWithVerified(signedEnvelope(payloadV(1, "2026-01-01T00:00:00Z")), trust, stateDir)
	if got := rejection.CodeOf(err); got != rejection.CodeCatalogueRollback {
		t.Fatalf("code = %q, want catalogue_rollback (err %v)", got, err)
	}
	if cat == nil {
		t.Fatal("rollback returned nil catalogue, want verified metadata")
	}
	if cat.Version != 1 {
		t.Errorf("attempted version = %d, want 1", cat.Version)
	}
	if cat.SignerKeyID != wantSigner {
		t.Errorf("signer = %q, want verified signer %q", cat.SignerKeyID, wantSigner)
	}
	// The pre-existing API is unchanged: nil catalogue on error.
	cat2, err2 := VerifyAndAccept(signedEnvelope(payloadV(1, "2026-01-01T00:00:00Z")), trust, stateDir)
	assertRejected(t, cat2, err2, rejection.CodeCatalogueRollback)
	// Equal-version-different-hash is also a rollback with metadata.
	cat3, err3 := VerifyAndAcceptWithVerified(signedEnvelope(payloadV(2, "2026-03-01T00:00:00Z")), trust, stateDir)
	if rejection.CodeOf(err3) != rejection.CodeCatalogueRollback || cat3 == nil || cat3.Version != 2 || cat3.SignerKeyID != wantSigner {
		t.Errorf("equal-version rollback = %+v, %v; want verified v2 metadata", cat3, err3)
	}
	// A non-rollback verification failure exposes nothing.
	envUnknown := signEnvelopeBytes(unknownTestKey(), PayloadType, []byte(pinnedPayloadV2))
	cat4, err4 := VerifyAndAcceptWithVerified(envUnknown, trust, stateDir)
	assertRejected(t, cat4, err4, rejection.CodeCatalogueUnknownKey)
}
