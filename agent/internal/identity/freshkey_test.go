package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func parseLeafForTest(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	certs, ok := parseCertificatesStrict(pemBytes, 1)
	if !ok || len(certs) != 1 {
		t.Fatalf("leaf does not parse")
	}
	return certs[0]
}

func TestCommitFreshKeyLegacyAndActiveCertificate(t *testing.T) {
	stateDir := t.TempDir()
	id, _, err := Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	enrolDir := filepath.Join(stateDir, "enrolment")
	if err := os.MkdirAll(enrolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldLeafPEM := selfSignedLeafPEM(t, id.PublicKey, id.MachineID, base.Add(-time.Hour), base.Add(24*time.Hour))
	if err := os.WriteFile(filepath.Join(enrolDir, "client.crt"), oldLeafPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	// Legacy active certificate accessor.
	cert, machineID, err := ActiveCertificate(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if machineID != id.MachineID || cert.SerialNumber.String() != "7" {
		t.Fatalf("active cert = %v/%q, want serial 7 machine %q", cert.SerialNumber, machineID, id.MachineID)
	}
	// Fresh key commit (legacy layout).
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newLeafPEM := selfSignedLeafPEM(t, pub, id.MachineID, base.Add(-time.Hour), base.Add(24*time.Hour))
	if err := CommitFreshKey(stateDir, priv, parseLeafForTest(t, newLeafPEM), nil); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.MachineID != id.MachineID {
		t.Fatalf("machine_id changed: %q want %q", loaded.MachineID, id.MachineID)
	}
	if loaded.Fingerprint == id.Fingerprint || !bytes.Equal(loaded.PublicKey, pub) {
		t.Fatalf("fresh key did not replace identity key")
	}
}

func TestCommitFreshKeyGenerationLayout(t *testing.T) {
	stateDir, id, base := migratedState(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := selfSignedLeafPEM(t, pub, id.MachineID, base.Add(-time.Hour), base.Add(24*30*time.Hour))
	cert := parseLeafForTest(t, leafPEM)
	if err := CommitFreshKey(stateDir, priv, cert, leafPEM); err != nil {
		t.Fatal(err)
	}
	gen, err := LoadGeneration(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Number != 1 {
		t.Fatalf("generation = %d, want 1", gen.Number)
	}
	if gen.MachineID != id.MachineID || gen.Fingerprint == id.Fingerprint {
		t.Fatalf("generation identity = %q/%q", gen.MachineID, gen.Fingerprint)
	}
	if gen.PreviousGeneration != nil {
		t.Fatalf("previous generation retained: %v, want nil (compromised key destroyed)", *gen.PreviousGeneration)
	}
	if !bytes.Equal(gen.PublicKey, pub) {
		t.Fatalf("generation key is not the fresh key")
	}
	if _, err := os.Lstat(filepath.Join(Dir(stateDir), "gen-0")); !os.IsNotExist(err) {
		t.Fatalf("superseded generation directory still present (stat err %v)", err)
	}
	// Active certificate is the fresh generation's.
	active, machineID, err := ActiveCertificate(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if machineID != id.MachineID || active.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Fatalf("active cert mismatch")
	}
}
