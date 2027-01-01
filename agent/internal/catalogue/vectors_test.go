package catalogue

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Vectors file schema (strictly decoded by this harness).
type vectorsFile struct {
	FormatVersion int        `json:"format_version"`
	Description   string     `json:"description"`
	TestKeys      []testKeyV `json:"test_keys"`
	Vectors       []vectorV  `json:"vectors"`
}

type testKeyV struct {
	Name            string `json:"name"`
	SeedHex         string `json:"seed_hex"`
	PublicKeyBase64 string `json:"public_key_base64"`
	KeyID           string `json:"keyid"`
}

type priorStateV struct {
	LastAcceptedVersion uint64 `json:"last_accepted_version"`
	CatalogueSHA256     string `json:"catalogue_sha256"`
	SignerKeyID         string `json:"signer_key_id"`
	AcceptedAt          string `json:"accepted_at"`
}

type expectedV struct {
	Outcome string  `json:"outcome"`
	Code    *string `json:"code"`
	Version *uint64 `json:"version"`
}

type vectorV struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Envelope    json.RawMessage `json:"envelope"`
	EnvelopeRaw *string         `json:"envelope_raw"`
	TrustKeyIDs []string        `json:"trust_keyids"`
	PriorState  *priorStateV    `json:"prior_state"`
	Expected    expectedV       `json:"expected"`
}

func vectorsPath(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// thisFile is agent/internal/catalogue/vectors_test.go; the spec
	// lives at <repo>/spec/catalogue/test-vectors.json. Never relative
	// to the working directory.
	dir := filepath.Dir(thisFile)
	path := filepath.Join(dir, "..", "..", "..", "spec", "catalogue", "test-vectors.json")
	return filepath.Clean(path)
}

func loadVectors(t *testing.T) vectorsFile {
	t.Helper()
	data, err := os.ReadFile(vectorsPath(t))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	if err := scanJSON(data, maxJSONDepth); err != nil {
		t.Fatalf("vectors file fails strict scan: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var vf vectorsFile
	if err := dec.Decode(&vf); err != nil {
		t.Fatalf("decode vectors file strictly: %v", err)
	}
	if vf.FormatVersion != 1 {
		t.Fatalf("vectors format_version = %d, want 1", vf.FormatVersion)
	}
	if vf.Description == "" {
		t.Fatal("vectors description is empty")
	}
	return vf
}

func TestPublishedVectors(t *testing.T) {
	vf := loadVectors(t)

	wantNames := []string{
		"valid-v2", "valid-empty-commands", "valid-darwin-only", "tampered-payload",
		"unknown-key", "downgraded", "equal-version-different-hash", "equal-version-same-hash",
		"execution-field", "unknown-top-level-field", "wrong-payload-type",
		"malformed-base64-payload", "malformed-base64-signature", "zero-signatures",
		"two-signatures", "version-zero", "trailing-data",
	}
	if len(vf.Vectors) != len(wantNames) {
		t.Fatalf("vectors count = %d, want %d pinned vectors", len(vf.Vectors), len(wantNames))
	}
	for i, want := range wantNames {
		if vf.Vectors[i].Name != want {
			t.Errorf("vector[%d].name = %q, want %q", i, vf.Vectors[i].Name, want)
		}
	}

	// Resolve and cross-check every published test key.
	keysByID := make(map[string]ed25519.PublicKey, len(vf.TestKeys))
	for _, tk := range vf.TestKeys {
		seed, err := hex.DecodeString(tk.SeedHex)
		if err != nil || len(seed) != ed25519.SeedSize {
			t.Fatalf("test key %q: bad seed_hex (%v)", tk.Name, err)
		}
		priv := ed25519.NewKeyFromSeed(seed)
		pub := publicKey(priv)
		if got := base64.StdEncoding.EncodeToString(pub); got != tk.PublicKeyBase64 {
			t.Errorf("test key %q public_key_base64 = %s, seed derives %s", tk.Name, tk.PublicKeyBase64, got)
		}
		if got := KeyID(pub); got != tk.KeyID {
			t.Errorf("test key %q keyid = %s, computed %s", tk.Name, tk.KeyID, got)
		}
		keysByID[tk.KeyID] = pub
	}
	if len(vf.TestKeys) != 2 {
		t.Fatalf("test_keys count = %d, want the 2 pinned test keys", len(vf.TestKeys))
	}

	for _, vec := range vf.Vectors {
		t.Run(vec.Name, func(t *testing.T) {
			// Exactly one of envelope / envelope_raw.
			hasEnvelope := len(vec.Envelope) > 0
			hasRaw := vec.EnvelopeRaw != nil
			if hasEnvelope == hasRaw {
				t.Fatalf("vector %s must have exactly one of envelope/envelope_raw", vec.Name)
			}
			var envelopeBytes []byte
			if hasRaw {
				envelopeBytes = []byte(*vec.EnvelopeRaw)
			} else {
				envelopeBytes = vec.Envelope
			}

			// Materialise the trust directory from trust_keyids.
			trustDir := t.TempDir()
			for _, id := range vec.TrustKeyIDs {
				pub, ok := keysByID[id]
				if !ok {
					t.Fatalf("trust_keyids references unknown test key %s", id)
				}
				content := base64.StdEncoding.EncodeToString(pub) + "\n"
				writeFileBytes(t, filepath.Join(trustDir, id+".pub"), []byte(content), 0o644)
			}
			trust, err := LoadTrustStore(trustDir)
			if err != nil {
				t.Fatalf("LoadTrustStore(vector trust): %v", err)
			}

			// Materialise prior state, if any.
			stateDir := t.TempDir()
			var priorBytes []byte
			if vec.PriorState != nil {
				priorBytes = mustMarshalState(t, vec.PriorState)
				writeFileBytes(t, stateFilePath(stateDir), priorBytes, 0o600)
			}

			cat, err := verifyAndAccept(envelopeBytes, trust, stateDir, fixedClock())

			switch vec.Expected.Outcome {
			case "accepted":
				if err != nil {
					t.Fatalf("expected accepted, got rejection: %v", err)
				}
				if vec.Expected.Code != nil {
					t.Errorf("accepted vector has non-null code %q", *vec.Expected.Code)
				}
				if vec.Expected.Version == nil {
					t.Fatal("accepted vector has null version")
				}
				if cat.Version != *vec.Expected.Version {
					t.Errorf("accepted version = %d, want %d", cat.Version, *vec.Expected.Version)
				}
				after := readState(t, stateDir)
				if vec.PriorState != nil && vec.PriorState.LastAcceptedVersion == *vec.Expected.Version &&
					vec.PriorState.CatalogueSHA256 == cat.PayloadSHA256 {
					// equal-version-same-hash: state byte-identical.
					if !bytes.Equal(priorBytes, after) {
						t.Errorf("state changed on idempotent acceptance:\nbefore %s\nafter  %s", priorBytes, after)
					}
				} else {
					// State advanced (or was created) to accepted version/hash.
					var decoded map[string]any
					if jerr := json.Unmarshal(after, &decoded); jerr != nil {
						t.Fatalf("state after acceptance is not JSON: %v", jerr)
					}
					if decoded["last_accepted_version"] != float64(*vec.Expected.Version) {
						t.Errorf("state version = %v, want %d", decoded["last_accepted_version"], *vec.Expected.Version)
					}
					if decoded["catalogue_sha256"] != cat.PayloadSHA256 {
						t.Errorf("state hash = %v, want %s", decoded["catalogue_sha256"], cat.PayloadSHA256)
					}
				}
			case "rejected":
				if vec.Expected.Code == nil {
					t.Fatal("rejected vector has null code")
				}
				assertRejected(t, cat, err, *vec.Expected.Code)
				if vec.PriorState == nil {
					if _, statErr := os.Stat(stateFilePath(stateDir)); !os.IsNotExist(statErr) {
						t.Errorf("state file created on rejection (stat err %v)", statErr)
					}
				} else {
					after := readState(t, stateDir)
					if !bytes.Equal(priorBytes, after) {
						t.Errorf("state changed on rejection:\nbefore %s\nafter  %s", priorBytes, after)
					}
				}
			default:
				t.Fatalf("unknown outcome %q", vec.Expected.Outcome)
			}
			_ = rejection.CodeOf // code assertions go through assertRejected
		})
	}
}

func mustMarshalState(t *testing.T, prior *priorStateV) []byte {
	t.Helper()
	raw, err := json.Marshal(rollbackState{
		LastAcceptedVersion: prior.LastAcceptedVersion,
		CatalogueSHA256:     prior.CatalogueSHA256,
		SignerKeyID:         prior.SignerKeyID,
		AcceptedAt:          prior.AcceptedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	return append(raw, '\n')
}
