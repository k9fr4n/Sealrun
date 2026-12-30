package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// selfSignedLeafPEM mints a binding-shaped leaf for pub
// (signer is a throwaway key; identity generation checks
// binding and hashes, chain validation lives elsewhere).
func selfSignedLeafPEM(t *testing.T, pub ed25519.PublicKey, machineID string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	_, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("urn:sealrun:machine:" + machineID)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: machineID},
		URIs:         []*url.URL{uri},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return pemEncodeCertForTest(der)
}

func pemEncodeCertForTest(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func migratedState(t *testing.T) (string, Identity, time.Time) {
	t.Helper()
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
	leaf := selfSignedLeafPEM(t, id.PublicKey, id.MachineID, base.Add(-24*time.Hour), base.Add(24*30*time.Hour))
	if err := os.WriteFile(filepath.Join(enrolDir, "client.crt"), leaf, 0o600); err != nil {
		t.Fatal(err)
	}
	migrated, err := MigrateLegacy(stateDir)
	if err != nil || !migrated {
		t.Fatalf("MigrateLegacy = %v, %v", migrated, err)
	}
	return stateDir, id, base
}

func TestMigrateLegacyRoundtrip(t *testing.T) {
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
	leaf := selfSignedLeafPEM(t, id.PublicKey, id.MachineID, base.Add(-time.Hour), base.Add(90*24*time.Hour))
	if err := os.WriteFile(filepath.Join(enrolDir, "client.crt"), leaf, 0o600); err != nil {
		t.Fatal(err)
	}
	// Dual-read before migration: legacy Load works.
	before, err := Load(stateDir)
	if err != nil || before.Fingerprint != id.Fingerprint {
		t.Fatalf("legacy Load = %+v err %v", before, err)
	}
	migrated, err := MigrateLegacy(stateDir)
	if err != nil || !migrated {
		t.Fatalf("MigrateLegacy = %v, %v", migrated, err)
	}
	// Legacy root key removed; generation layout in place.
	if _, err := os.Stat(filepath.Join(Dir(stateDir), privateKeyFileName)); !os.IsNotExist(err) {
		t.Fatal("legacy root identity.key still present after migration")
	}
	gen, err := LoadGeneration(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Legacy || gen.Number != 0 || gen.Fingerprint != id.Fingerprint || gen.MachineID != id.MachineID {
		t.Fatalf("generation = %+v", gen)
	}
	if gen.Certificate == nil || !gen.CertNotAfter.Equal(base.Add(90*24*time.Hour)) {
		t.Fatalf("cert window = %v..%v", gen.CertNotBefore, gen.CertNotAfter)
	}
	// Idempotent: second migration is a no-op.
	again, err := MigrateLegacy(stateDir)
	if err != nil || again {
		t.Fatalf("second MigrateLegacy = %v, %v", again, err)
	}
	// Load returns the same identity through the generation.
	after, err := Load(stateDir)
	if err != nil || after.Fingerprint != id.Fingerprint {
		t.Fatalf("post-migration Load = %+v err %v", after, err)
	}
}

func TestWriteCandidateCommitAndPreviousPub(t *testing.T) {
	stateDir, id, base := migratedState(t)
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := selfSignedLeafPEM(t, newPub, id.MachineID, base.Add(-time.Hour), base.Add(200*24*time.Hour))
	if err := WriteCandidate(stateDir, 1, newPriv, leaf, nil); err != nil {
		t.Fatal(err)
	}
	// Before commit the active generation is still gen-0.
	gen, err := LoadGeneration(stateDir)
	if err != nil || gen.Number != 0 {
		t.Fatalf("pre-commit generation = %+v err %v", gen, err)
	}
	keyPEM, ok := canonicalKeyPEM(newPriv)
	if !ok {
		t.Fatal("canonical key")
	}
	leafCert, ok := parseCertificatesStrict(leaf, 1)
	if !ok || len(leafCert) != 1 {
		t.Fatal("leaf parse")
	}
	retire := base.Add(24 * time.Hour)
	prev := 0
	certBytes := canonicalCertPEM(leafCert)
	cur := CurrentFor(1, fingerprintOf(newPub), leafCert[0], keyPEM, certBytes, nil, &prev, &retire)
	if err := CommitCurrent(stateDir, cur); err != nil {
		t.Fatal(err)
	}
	gen, err = LoadGeneration(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Number != 1 || gen.Fingerprint != fingerprintOf(newPub) {
		t.Fatalf("committed generation = %+v", gen)
	}
	if gen.PreviousPublicKey == nil || fingerprintOf(gen.PreviousPublicKey) != id.Fingerprint {
		t.Fatal("previous public key not exposed")
	}
	// Deleting the active generation is refused.
	if err := DeleteGeneration(stateDir, 1); err == nil {
		t.Fatal("active generation deletion allowed")
	}
}

func TestRecoverCandidatesDeletesUncommitted(t *testing.T) {
	stateDir, id, base := migratedState(t)
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := selfSignedLeafPEM(t, newPub, id.MachineID, base.Add(-time.Hour), base.Add(200*24*time.Hour))
	if err := WriteCandidate(stateDir, 1, newPriv, leaf, nil); err != nil {
		t.Fatal(err)
	}
	RecoverCandidates(stateDir)
	if _, err := os.Stat(filepath.Join(Dir(stateDir), "gen-1")); !os.IsNotExist(err) {
		t.Fatal("uncommitted gen-1 not recovered")
	}
	gen, err := LoadGeneration(stateDir)
	if err != nil || gen.Number != 0 {
		t.Fatalf("generation after recovery = %+v err %v", gen, err)
	}
}

func TestLoadRejectsCorruptCurrentHash(t *testing.T) {
	stateDir, _, _ := migratedState(t)
	keyPath := filepath.Join(Dir(stateDir), "gen-0", privateKeyFileName)
	data, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-5] ^= 0xFF
	if err := os.WriteFile(keyPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(stateDir); err == nil {
		t.Fatal("corrupt generation key loaded")
	}
}

func TestLoadRejectsTamperedCurrent(t *testing.T) {
	stateDir, _, _ := migratedState(t)
	curPath := filepath.Join(Dir(stateDir), currentFileName)
	data, err := os.ReadFile(curPath)
	if err != nil {
		t.Fatal(err)
	}
	// Flip a hex digit in key_id deterministically.
	text := string(data)
	idx := 0
	for i, c := range text {
		if c == 'a' {
			idx = i
			break
		}
		if c == 'b' || c == 'c' || c == 'd' || c == 'e' || c == 'f' || (c >= '0' && c <= '9') {
			idx = i
			break
		}
	}
	repl := byte('0')
	if text[idx] == '0' {
		repl = '1'
	}
	tampered := text[:idx] + string(repl) + text[idx+1:]
	if err := os.WriteFile(curPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(stateDir); err == nil {
		t.Fatal("tampered current.json loaded")
	}
}
