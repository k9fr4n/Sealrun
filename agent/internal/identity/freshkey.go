package identity

import (
	"crypto/ed25519"
	"crypto/x509"
	"os"
	"path/filepath"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// ActiveCertificate returns the active machine certificate
// and machine_id for terminality and revocation-guard
// checks (issue #45 amendment F): the certificate of the
// current.json generation when present, otherwise the
// legacy enrolment client certificate. It writes nothing.
func ActiveCertificate(stateDir string) (*x509.Certificate, string, error) {
	if stateDir == "" {
		return nil, "", identityInvalid("state directory is empty")
	}
	id, err := Load(stateDir)
	if err != nil {
		return nil, "", err
	}
	if _, err := os.Lstat(filepath.Join(Dir(stateDir), currentFileName)); err == nil {
		gen, gerr := LoadGeneration(stateDir)
		if gerr != nil {
			return nil, "", gerr
		}
		if gen.Certificate == nil {
			return nil, "", identityInvalid("active generation certificate is invalid")
		}
		return gen.Certificate, id.MachineID, nil
	}
	certPath := filepath.Join(paths.EnrolmentDir(stateDir), "client.crt")
	data, err := readValidatedFile(certPath, maxGenCertBytes)
	if err != nil {
		return nil, "", identityInvalid("active certificate file is invalid")
	}
	certs, ok := parseCertificatesStrict(data, 1)
	if !ok || len(certs) != 1 {
		return nil, "", identityInvalid("active certificate file is invalid")
	}
	return certs[0], id.MachineID, nil
}

// CommitFreshKey installs a freshly generated identity key
// and its issued certificate (issue #45 amendment F
// recovery): in the generation layout it writes generation
// n+1 and commits it through current.json with no retained
// previous generation (the compromised key is destroyed,
// never an overlap), then deletes the superseded generation
// on a best-effort basis; in the legacy layout it atomically
// replaces the root identity key. The machine_id never
// changes here (the enrolment server decides re-issue).
func CommitFreshKey(stateDir string, priv ed25519.PrivateKey, cert *x509.Certificate, chainPEM []byte) error {
	if stateDir == "" || len(priv) != ed25519.PrivateKeySize || cert == nil {
		return identityInvalid("fresh key commit is invalid")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return identityInvalid("fresh key commit is invalid")
	}
	keyPEM, ok := canonicalKeyPEM(priv)
	if !ok {
		return identityInvalid("fresh key commit is invalid")
	}
	dir := Dir(stateDir)
	if _, err := os.Lstat(filepath.Join(dir, currentFileName)); err == nil {
		gen, gerr := LoadGeneration(stateDir)
		if gerr != nil {
			return gerr
		}
		n := gen.Number + 1
		certPEM := canonicalCertPEM([]*x509.Certificate{cert})
		if err := WriteCandidate(stateDir, n, priv, certPEM, chainPEM); err != nil {
			return err
		}
		// Amendment A (audit-log protection): keep the
		// superseded key's public-only record before its
		// private key is destroyed below, so checkpoints it
		// signed stay verifiable. Failure refuses the commit:
		// destruction without a record would orphan them.
		if err := RecordRetiredPublicKey(stateDir, gen.Identity.PublicKey); err != nil {
			_ = DeleteGeneration(stateDir, n)
			return err
		}
		cur := CurrentFor(n, fingerprintOf(pub), cert, keyPEM, certPEM, chainPEM, nil, nil)
		if err := CommitCurrent(stateDir, cur); err != nil {
			_ = DeleteGeneration(stateDir, n)
			return err
		}
		// Best-effort destruction of the superseded
		// generation (quarantine by destruction; leftovers
		// are recovered as uncommitted candidates at the
		// next serve startup).
		_ = DeleteGeneration(stateDir, gen.Number)
		return nil
	}
	// Amendment A: record the superseded legacy key's public
	// half before replacing the root private key.
	if old, err := Load(stateDir); err == nil {
		if err := RecordRetiredPublicKey(stateDir, old.PublicKey); err != nil {
			return err
		}
	}
	if err := writeFileAtomic(dir, privateKeyFileName, keyPEM); err != nil {
		return identityInvalid("fresh key could not be persisted")
	}
	return nil
}
