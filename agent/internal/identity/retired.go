// Retired identity-generation public keys (phase 3, audit-log
// protection amendment A): when a generation is retired —
// renewal key change, fresh-key re-enrolment, or any generation
// swap — a public-only record of its key is kept in
// <state>/identity/retired-public-keys/<keyid>.pub *before* the
// private key is destroyed (renewal destroys the old private
// key within 24 hours). The record lets the audit verifier
// select each checkpoint's key by signer_key_id indefinitely;
// it can verify old checkpoints but can never sign new ones.
// Records contain no private material, ever.
//
// Canonical public-key form (shared with the audit verifier,
// the helper's published key and export bundles; the small
// formatter/parser is duplicated per package by the merged
// tree's convention): standard base64 with padding (44
// characters) of the raw 32-byte Ed25519 public key followed by
// a single LF — 45 bytes total. Anything else (PEM, hex,
// missing padding, embedded whitespace, wrong length, or an
// encoding that does not re-encode to itself) is rejected.
package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
)

const maxPublicKeyRecordBytes = 64

// FormatPublicKey renders pub in the canonical public-key form.
func FormatPublicKey(pub ed25519.PublicKey) ([]byte, bool) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, false
	}
	out := make([]byte, 0, 45)
	out = append(out, base64.StdEncoding.EncodeToString(pub)...)
	out = append(out, '\n')
	return out, true
}

// ParsePublicKey parses data in exactly the canonical form.
func ParsePublicKey(data []byte) (ed25519.PublicKey, bool) {
	if len(data) != 45 || data[44] != '\n' {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(string(data[:44]))
	if err != nil || len(decoded) != ed25519.PublicKeySize {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(decoded) != string(data[:44]) {
		return nil, false
	}
	return ed25519.PublicKey(append([]byte(nil), decoded...)), true
}

// RetiredDir returns the retired-public-keys directory inside
// the identity directory for a state directory. Pure join.
func RetiredDir(stateDir string) string {
	return filepath.Join(Dir(stateDir), retiredDirName)
}

// RecordRetiredPublicKey persists the public-only record for a
// retiring generation key, atomically (temp file, fsync,
// rename), before the caller destroys the private key. It is
// idempotent: recording the same key again rewrites identical
// bytes. State and identity directories are created 0700 when
// absent; existing permissions are never widened.
func RecordRetiredPublicKey(stateDir string, pub ed25519.PublicKey) error {
	if stateDir == "" || len(pub) != ed25519.PublicKeySize {
		return identityInvalid("retired public key record is invalid")
	}
	content, ok := FormatPublicKey(pub)
	if !ok {
		return identityInvalid("retired public key record is invalid")
	}
	if err := os.MkdirAll(Dir(stateDir), 0o700); err != nil {
		return identityInvalid("retired public key record could not be persisted")
	}
	dir := RetiredDir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return identityInvalid("retired public key record could not be persisted")
	}
	name := fingerprintOf(pub) + ".pub"
	if err := writeFileAtomic(dir, name, content); err != nil {
		return identityInvalid("retired public key record could not be persisted")
	}
	return nil
}

// readRetiredPublicKeys loads every well-formed record in the
// retired directory, keyed by fingerprint. Malformed entries
// (wrong name, non-canonical content, fingerprint mismatch,
// non-regular or symlinked files) are skipped by this loader:
// verification then fails closed as an unknown signer_key_id
// for any checkpoint that needed the skipped record, which is
// the pinned detectable outcome for a deleted/corrupt record.
func readRetiredPublicKeys(stateDir string) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	if stateDir == "" {
		return out
	}
	dir := RetiredDir(stateDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, entry := range entries {
		name := entry.Name()
		keyID, ok := strings.CutSuffix(name, ".pub")
		if !ok || !isLowerHex64Text(keyID) {
			continue
		}
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > maxPublicKeyRecordBytes {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		pub, ok := ParsePublicKey(data)
		if !ok || fingerprintOf(pub) != keyID {
			continue
		}
		out[keyID] = pub
	}
	return out
}

// RetiredPublicKeys returns every well-formed retired
// public-only record by fingerprint. Missing directory yields
// an empty map.
func RetiredPublicKeys(stateDir string) map[string]ed25519.PublicKey {
	return readRetiredPublicKeys(stateDir)
}

// PublicKeyHistory returns every public key that may have
// signed audit checkpoints for this machine: the current
// identity key (legacy pair or active generation), the
// previous generation's key while it is still retained for
// overlap, and every retired public-only record. It is
// best-effort by design for verifier keyring assembly: any
// piece that does not load is simply absent, and checkpoints
// signed by an absent key then fail as unknown signers.
// Never returns private material.
func PublicKeyHistory(stateDir string) map[string]ed25519.PublicKey {
	out := readRetiredPublicKeys(stateDir)
	if id, err := Load(stateDir); err == nil && len(id.PublicKey) == ed25519.PublicKeySize {
		out[id.Fingerprint] = append(ed25519.PublicKey(nil), id.PublicKey...)
	}
	if gen, err := LoadGeneration(stateDir); err == nil && len(gen.PreviousPublicKey) == ed25519.PublicKeySize {
		out[fingerprintOf(gen.PreviousPublicKey)] = append(ed25519.PublicKey(nil), gen.PreviousPublicKey...)
	}
	return out
}
