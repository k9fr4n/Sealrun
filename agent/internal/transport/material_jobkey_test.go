package transport

// LoadMaterial must expose the enrolment-pinned job-signing key
// (public key + keyid) from enrolment.json: job verification
// consumes exactly this pin and never accepts key material from
// the network. This test proves the values round-trip from the
// on-disk enrolment artefacts and are internally consistent.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

func TestLoadMaterialExposesPinnedJobKey(t *testing.T) {
	ca := makeTestCA(t, "material job key test CA")
	stateDir := t.TempDir()
	now := time.Now()
	id := enrolledState(t, stateDir, ca, "https://localhost:8443", now.Add(-time.Hour), now.Add(24*time.Hour))
	cfg := testConfig("https://localhost:8443", ca, stateDir)

	mat, err := LoadMaterial(stateDir, cfg, id, now)
	if err != nil {
		t.Fatalf("LoadMaterial: %v", err)
	}
	if len(mat.JobSigningPublicKey) != 32 {
		t.Fatalf("pinned job key = %d bytes, want 32", len(mat.JobSigningPublicKey))
	}
	sum := sha256.Sum256(mat.JobSigningPublicKey)
	if got := hex.EncodeToString(sum[:]); got != mat.JobSigningKeyID {
		t.Errorf("keyid = %q, want SHA-256 of public key %q", mat.JobSigningKeyID, got)
	}
	// The exposed values must be exactly the enrolment.json pin.
	raw, err := os.ReadFile(filepath.Join(paths.EnrolmentDir(stateDir), "enrolment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var md struct {
		JobSigningPublicKey string `json:"job_signing_public_key"`
		JobSigningKeyID     string `json:"job_signing_key_id"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&md); err != nil {
		t.Fatal(err)
	}
	fileKey, err := base64.StdEncoding.DecodeString(md.JobSigningPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fileKey, []byte(mat.JobSigningPublicKey)) {
		t.Error("exposed job key does not match enrolment.json job_signing_public_key")
	}
	if md.JobSigningKeyID != mat.JobSigningKeyID {
		t.Error("exposed job keyid does not match enrolment.json job_signing_key_id")
	}
	// Identity sanity: the loaded identity is the enrolled one.
	if mat.Identity.MachineID != id.MachineID {
		t.Errorf("material machine = %q, want %q", mat.Identity.MachineID, id.MachineID)
	}
}
