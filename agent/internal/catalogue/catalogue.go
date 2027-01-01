// Package catalogue implements the signed command catalogue: a DSSE
// envelope carrying an Ed25519 signature over the payload, local trusted
// public keys, strict payload validation (including the parameter-schema
// subset) and persistent anti-rollback state.
//
// The catalogue is an authorisation manifest only: it declares command
// identifiers, platforms, risk levels, parameter schemas and maximum
// durations. It never contains a script, a command line or any execution
// definition, and this package executes nothing. Verification is
// fail-closed: on any error no catalogue is returned and no state
// advances. There is no catalogue signing or key generation here; the
// agent verifies only.
//
// Verify performs its checks in exactly this order, so the reason code
// is deterministic when several faults coexist:
//
//  1. Envelope strict decoding (catalogue_invalid).
//  2. Trust lookup by keyid (catalogue_unknown_key); the payload is not
//     parsed before this point.
//  3. Ed25519 verification over the PAE (catalogue_signature_invalid).
//  4. Payload strict decoding and semantic validation
//     (catalogue_invalid).
package catalogue

import (
	"crypto/ed25519"
	"io"
	"os"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Verify is pure: no file I/O, no state, no clock. The same inputs always
// produce the same result. On any error the returned catalogue is nil.
func Verify(envelopeBytes []byte, trust *TrustStore) (*Catalogue, error) {
	return VerifyWithRevocation(envelopeBytes, trust, nil)
}

// VerifyWithRevocation is Verify with the issue #45
// amendment J revocation insertion point: strict decode →
// unknown key → signature-invalid → revoked → payload and
// rollback checks. A nil checker keeps the merged behaviour.
func VerifyWithRevocation(envelopeBytes []byte, trust *TrustStore, revoked func(keyID string) bool) (*Catalogue, error) {
	env, err := decodeEnvelope(envelopeBytes)
	if err != nil {
		return nil, err
	}
	pub, ok := trust.lookup(env.keyID)
	if !ok {
		return nil, rejection.New(rejection.CodeCatalogueUnknownKey, "keyid %s is not in the trust store", env.keyID)
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, pae(env.payloadType, env.payload), env.signature) {
		return nil, rejection.New(rejection.CodeCatalogueSignatureInvalid, "signature does not verify for keyid %s", env.keyID)
	}
	if revoked != nil && revoked(env.keyID) {
		return nil, rejection.New(rejection.CodeTrustAnchorRevoked, "catalogue signer key is revoked")
	}
	cat, err := decodePayload(env.payload, env.keyID)
	if err != nil {
		return nil, err
	}
	return cat, nil
}

// VerifyAndAccept runs Verify first, then applies and persists the
// anti-rollback state: a catalogue that fails verification never touches
// the state file. Acceptance means persisted — if the new state cannot
// be persisted, the catalogue is not accepted. On any error the returned
// catalogue is nil.
func VerifyAndAccept(envelopeBytes []byte, trust *TrustStore, stateDir string) (*Catalogue, error) {
	cat, err := VerifyAndAcceptWithVerified(envelopeBytes, trust, stateDir)
	if err != nil {
		return nil, err
	}
	return cat, nil
}

// VerifyAndAcceptWithVerified is VerifyAndAccept with one additive
// exposure for the audit log: when the only failure is
// catalogue_rollback, the signature was verified and only the
// version was refused, so it returns the verified catalogue
// (attempted version and verified signer) alongside the rollback
// error. On every other error the returned catalogue is nil,
// exactly as in VerifyAndAccept. No format or behaviour changes:
// VerifyAndAccept discards the catalogue on any error as before.
func VerifyAndAcceptWithVerified(envelopeBytes []byte, trust *TrustStore, stateDir string) (*Catalogue, error) {
	return VerifyAndAcceptWithVerifiedRevoked(envelopeBytes, trust, stateDir, nil)
}

// VerifyAndAcceptWithVerifiedRevoked is
// VerifyAndAcceptWithVerified with the amendment J
// revocation checker in the catalogue pipeline.
func VerifyAndAcceptWithVerifiedRevoked(envelopeBytes []byte, trust *TrustStore, stateDir string, revoked func(keyID string) bool) (*Catalogue, error) {
	return verifyAndAcceptWithVerifiedRevoked(envelopeBytes, trust, stateDir, func() time.Time { return time.Now().UTC() }, revoked)
}

func verifyAndAccept(envelopeBytes []byte, trust *TrustStore, stateDir string, now func() time.Time) (*Catalogue, error) {
	cat, err := verifyAndAcceptWithVerified(envelopeBytes, trust, stateDir, now)
	if err != nil {
		return nil, err
	}
	return cat, nil
}

func verifyAndAcceptWithVerified(envelopeBytes []byte, trust *TrustStore, stateDir string, now func() time.Time) (*Catalogue, error) {
	return verifyAndAcceptWithVerifiedRevoked(envelopeBytes, trust, stateDir, now, nil)
}

func verifyAndAcceptWithVerifiedRevoked(envelopeBytes []byte, trust *TrustStore, stateDir string, now func() time.Time, revoked func(keyID string) bool) (*Catalogue, error) {
	cat, err := VerifyWithRevocation(envelopeBytes, trust, revoked)
	if err != nil {
		return nil, err
	}
	if err := applyState(cat, stateDir, now); err != nil {
		if rejection.CodeOf(err) == rejection.CodeCatalogueRollback {
			return cat, err
		}
		return nil, err
	}
	return cat, nil
}

// ReadEnvelopeFile reads a catalogue envelope file with the 1 MiB size
// limit enforced while reading. A missing file is catalogue_missing; a
// directory, a non-regular file, an unreadable file or a file over the
// limit is catalogue_invalid. Following a symlink for the catalogue file
// itself is acceptable (the administrator placed it, and its content is
// authenticated by signature), unlike trust key files.
func ReadEnvelopeFile(path string) ([]byte, error) {
	if path == "" {
		return nil, rejection.New(rejection.CodeCatalogueInvalid, "catalogue path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, rejection.New(rejection.CodeCatalogueMissing, "catalogue file %s does not exist", path)
		}
		return nil, rejection.New(rejection.CodeCatalogueInvalid, "catalogue file %s: %v", path, err)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		// Stat follows symlinks, so a symlink to a regular file is
		// acceptable here (see package documentation).
		return nil, rejection.New(rejection.CodeCatalogueInvalid, "catalogue file %s is not a regular file", path)
	}
	if info.Size() > maxEnvelopeBytes {
		return nil, rejection.New(rejection.CodeCatalogueInvalid, "catalogue file %s exceeds %d bytes", path, maxEnvelopeBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, rejection.New(rejection.CodeCatalogueMissing, "catalogue file %s does not exist", path)
		}
		return nil, rejection.New(rejection.CodeCatalogueInvalid, "catalogue file %s: %v", path, err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxEnvelopeBytes+1))
	if err != nil {
		return nil, rejection.New(rejection.CodeCatalogueInvalid, "catalogue file %s: %v", path, err)
	}
	if len(data) > maxEnvelopeBytes {
		return nil, rejection.New(rejection.CodeCatalogueInvalid, "catalogue file %s exceeds %d bytes", path, maxEnvelopeBytes)
	}
	return data, nil
}
