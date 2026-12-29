// Package identity implements the machine identity lifecycle:
// generation, atomic persistence, loading and validation of the
// machine_id and its Ed25519 keypair.
//
// The identity lives in <state>/identity/ and consists of exactly
// two files: machine-id (canonical lowercase UUIDv4 plus a single
// LF) and identity.key (PEM PRIVATE KEY PKCS#8 Ed25519, LF line
// endings, trailing newline, no passphrase). There is no
// public-key file — the public key is always derived from the
// private key, so the two can never disagree — and no certificate
// or CSR file in this issue. The fingerprint is the lowercase hex
// SHA-256 of the raw 32-byte public key, the same derivation as
// the catalogue keyid.
//
// Persistence is atomic and crash-safe, mirroring v0.1 state
// handling: each file is written to a temporary file in the same
// directory (pattern <name>.tmp-*), fsynced, renamed into place,
// and the directory is fsynced where supported. identity.key is
// written before machine-id; an identity is present only when
// both files exist and validate together, so a crash between the
// two leaves a partial identity. On Linux the identity and state
// directories are created 0700 and the files 0600. On Windows
// permissions are best-effort via filesystem defaults and ACL
// hardening is deferred to phase-3 packaging; that limitation is
// stated honestly here and never claimed as done.
//
// The state machine is fail-closed. Neither file present is
// identity_missing for Load and creation for Ensure. Both present
// and valid round-trips, and Ensure then writes nothing. Exactly
// one present, either malformed, any extra unexpected file, a
// symlinked identity file or an oversized file is
// identity_invalid with no writes, no repair and no regeneration.
// The single exception: leftover temporary files from this
// package's own <name>.tmp-* pattern are cleaned by Ensure only
// when no identity files exist. Corrupt or partial identity
// recovery is an administrator decision (see
// docs/configuration.md), never an automatic reset.
//
// Private key material never appears in errors, logs or CLI
// output. Randomness comes only from crypto/rand; a randomness
// failure aborts generation before anything is written, leaving
// no partial identity. This package imports only paths,
// rejection and the standard library.
package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

// Identity is a validated machine identity. PrivateKey is the
// 64-byte Ed25519 private key (seed || public key), PublicKey its
// derived 32-byte public half, and Fingerprint the lowercase hex
// SHA-256 of the raw public key.
type Identity struct {
	// MachineID is the canonical lowercase UUIDv4 machine
	// identifier, stable for the life of the identity.
	MachineID string
	// PrivateKey is the Ed25519 private key. It must never be
	// logged, printed or exported.
	PrivateKey ed25519.PrivateKey
	// PublicKey is derived from PrivateKey.
	PublicKey ed25519.PublicKey
	// Fingerprint is hex SHA-256 of the raw public key.
	Fingerprint string
}

const (
	machineIDFileName  = "machine-id"
	privateKeyFileName = "identity.key"

	maxMachineIDBytes  = 64
	maxPrivateKeyBytes = 4 << 10 // 4 KiB
)

// Dir returns the identity directory for a state directory:
// <stateDir>/identity. It is a pure join; callers pass a resolved
// non-empty state directory (Load and Ensure reject an empty one).
func Dir(stateDir string) string {
	return paths.IdentityDir(stateDir)
}

// Load reads and validates the identity in stateDir without
// writing anything (it does not even create directories). A
// state directory with no identity files is identity_missing.
// A partial, malformed, oversized, symlinked or extra-file
// directory is identity_invalid. On any error the returned
// Identity is the zero value.
func Load(stateDir string) (Identity, error) {
	if stateDir == "" {
		return Identity{}, identityInvalid("state directory is empty")
	}
	insp, err := scan(stateDir)
	if err != nil {
		return Identity{}, err
	}
	if !insp.dirExists {
		return Identity{}, identityMissing()
	}
	if insp.hasMachineID != insp.hasPrivateKey {
		return Identity{}, identityInvalid("identity is partial")
	}
	if !insp.hasMachineID {
		if len(insp.extraNames) == 0 {
			return Identity{}, identityMissing()
		}
		return Identity{}, identityInvalid("unexpected file in identity directory")
	}
	if len(insp.extraNames) > 0 {
		return Identity{}, identityInvalid("unexpected file in identity directory")
	}
	return validatePair(stateDir)
}

// Ensure returns the existing identity in stateDir when both
// files exist and validate, writing nothing (created is false).
// When no identity files exist it generates a fresh identity
// (UUIDv4 and Ed25519 keypair from crypto/rand only, no UUID
// dependency), persists both files atomically with identity.key
// first, and returns created=true. Leftover *.tmp-* files from
// this package's own naming pattern are cleaned only in that
// absent case. Every other state — exactly one file, malformed
// files, extra files, symlinks, oversized files, an unwritable
// state directory — is identity_invalid with no writes, no
// repair and no regeneration; a randomness or persistence
// failure is likewise identity_invalid and leaves no complete
// identity behind.
func Ensure(stateDir string) (Identity, bool, error) {
	return ensureWithRand(stateDir, rand.Reader)
}

func ensureWithRand(stateDir string, randSrc io.Reader) (Identity, bool, error) {
	if stateDir == "" {
		return Identity{}, false, identityInvalid("state directory is empty")
	}
	insp, err := scan(stateDir)
	if err != nil {
		return Identity{}, false, err
	}
	if insp.hasMachineID || insp.hasPrivateKey {
		if insp.hasMachineID != insp.hasPrivateKey {
			return Identity{}, false, identityInvalid("identity is partial")
		}
		if len(insp.extraNames) > 0 {
			return Identity{}, false, identityInvalid("unexpected file in identity directory")
		}
		existing, err := validatePair(stateDir)
		if err != nil {
			return Identity{}, false, err
		}
		return existing, false, nil
	}
	if len(insp.otherExtraNames) > 0 {
		return Identity{}, false, identityInvalid("unexpected file in identity directory")
	}

	// Generate fully in memory before any write, directory
	// creation or temp cleanup, so a randomness failure leaves
	// no partial identity and changes nothing on disk.
	machineID, priv, err := generate(randSrc)
	if err != nil {
		return Identity{}, false, identityInvalid("identity generation failed")
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return Identity{}, false, identityInvalid("identity generation failed")
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if keyPEM == nil {
		return Identity{}, false, identityInvalid("identity generation failed")
	}

	dir := Dir(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Identity{}, false, identityInvalid("identity could not be persisted")
	}
	// Clean only our own leftover temp files, and only here,
	// where no identity files exist.
	for _, name := range insp.ownTempNames {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return Identity{}, false, identityInvalid("identity could not be persisted")
		}
	}
	// Pinned crash ordering: identity.key first, then
	// machine-id. A crash between them leaves a partial
	// identity, which is identity_invalid, never silently
	// completed.
	if err := writeFileAtomic(dir, privateKeyFileName, keyPEM); err != nil {
		return Identity{}, false, identityInvalid("identity could not be persisted")
	}
	if err := writeFileAtomic(dir, machineIDFileName, []byte(machineID+"\n")); err != nil {
		return Identity{}, false, identityInvalid("identity could not be persisted")
	}

	pub := priv.Public().(ed25519.PublicKey)
	return Identity{
		MachineID:   machineID,
		PrivateKey:  append(ed25519.PrivateKey(nil), priv...),
		PublicKey:   append(ed25519.PublicKey(nil), pub...),
		Fingerprint: fingerprintOf(pub),
	}, true, nil
}

// generate creates a fresh machine ID and keypair from randSrc
// only. The UUID is built inline (version/variant bits per
// RFC 9562, lowercase hyphenated) so no UUID dependency appears.
func generate(randSrc io.Reader) (string, ed25519.PrivateKey, error) {
	var idBytes [16]byte
	if _, err := io.ReadFull(randSrc, idBytes[:]); err != nil {
		return "", nil, err
	}
	idBytes[6] = (idBytes[6] & 0x0f) | 0x40
	idBytes[8] = (idBytes[8] & 0x3f) | 0x80
	_, priv, err := ed25519.GenerateKey(randSrc)
	if err != nil {
		return "", nil, err
	}
	return formatUUID(idBytes), priv, nil
}

func formatUUID(b [16]byte) string {
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:])
}

func fingerprintOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func identityMissing() error {
	return rejection.New(rejection.CodeIdentityMissing, "machine identity is missing")
}

// identityInvalid builds an identity_invalid rejection whose
// message names the rule or file but never file contents, key
// material or raw underlying error text.
func identityInvalid(rule string) error {
	return rejection.New(rejection.CodeIdentityInvalid, "machine identity is invalid: %s", rule)
}

// inspection is the read-only classification of an identity
// directory. scan never writes.
type inspection struct {
	dirExists       bool
	hasMachineID    bool
	hasPrivateKey   bool
	extraNames      []string // every entry other than the two identity files
	ownTempNames    []string // extra regular files matching our *.tmp-* pattern
	otherExtraNames []string // extra entries that are not own temp files
}

// scan classifies <stateDir>/identity. A missing identity
// directory (or missing state parent) is the absent case, not an
// error. A symlinked or non-directory identity path, and any
// stat/read failure, is identity_invalid.
func scan(stateDir string) (inspection, error) {
	// A state path that exists as a non-directory is invalid on
	// every OS. (Probing only <state>/identity would report
	// "not exist" on Windows for <file>/identity, hiding the
	// defect behind the absent case.) Stat follows links, so a
	// state path that is a symlink to a directory still qualifies.
	if info, err := os.Stat(stateDir); err == nil && !info.IsDir() {
		return inspection{}, identityInvalid("identity directory is invalid")
	}
	dir := Dir(stateDir)
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return inspection{dirExists: false}, nil
		}
		return inspection{}, identityInvalid("identity directory is invalid")
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return inspection{}, identityInvalid("identity directory is invalid")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return inspection{dirExists: false}, nil
		}
		return inspection{}, identityInvalid("identity directory is invalid")
	}
	insp := inspection{dirExists: true}
	for _, entry := range entries {
		name := entry.Name()
		switch name {
		case machineIDFileName:
			insp.hasMachineID = true
		case privateKeyFileName:
			insp.hasPrivateKey = true
		default:
			insp.extraNames = append(insp.extraNames, name)
			entryInfo, err := os.Lstat(filepath.Join(dir, name))
			if err != nil {
				return inspection{}, identityInvalid("unexpected file in identity directory")
			}
			if isOwnTempName(name) && entryInfo.Mode().IsRegular() {
				insp.ownTempNames = append(insp.ownTempNames, name)
			} else {
				insp.otherExtraNames = append(insp.otherExtraNames, name)
			}
		}
	}
	return insp, nil
}

func isOwnTempName(name string) bool {
	return strings.HasPrefix(name, machineIDFileName+".tmp-") ||
		strings.HasPrefix(name, privateKeyFileName+".tmp-")
}

// validatePair reads and validates both identity files together.
// Symlinked, non-regular or oversized files are rejected before
// parsing. On any error it returns the zero Identity.
func validatePair(stateDir string) (Identity, error) {
	dir := Dir(stateDir)

	machineContent, err := readValidatedFile(filepath.Join(dir, machineIDFileName), maxMachineIDBytes)
	if err != nil {
		return Identity{}, identityInvalid("machine-id file is invalid")
	}
	machineID, ok := parseMachineID(machineContent)
	if !ok {
		return Identity{}, identityInvalid("machine-id file is invalid")
	}

	keyContent, err := readValidatedFile(filepath.Join(dir, privateKeyFileName), maxPrivateKeyBytes)
	if err != nil {
		return Identity{}, identityInvalid("identity.key file is invalid")
	}
	priv, pub, ok := parsePrivateKey(keyContent)
	if !ok {
		return Identity{}, identityInvalid("identity.key file is invalid")
	}

	return Identity{
		MachineID:   machineID,
		PrivateKey:  priv,
		PublicKey:   pub,
		Fingerprint: fingerprintOf(pub),
	}, nil
}

func readValidatedFile(path string, maxBytes int64) ([]byte, error) {
	linkInfo, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if linkInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("symlink")
	}
	if linkInfo.IsDir() || !linkInfo.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if linkInfo.Size() > maxBytes {
		return nil, errors.New("oversized")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("oversized")
	}
	return data, nil
}

// parseMachineID reports whether content is exactly one canonical
// lowercase UUIDv4 plus a single trailing LF: 37 bytes, version
// nibble 4, variant [89ab], no BOM, whitespace or extra lines.
func parseMachineID(content []byte) (string, bool) {
	if len(content) != 37 || content[36] != '\n' {
		return "", false
	}
	s := string(content[:36])
	if !isCanonicalUUIDv4(s) {
		return "", false
	}
	return s, true
}

func isCanonicalUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '4' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
				return false
			}
		}
	}
	return true
}

// parsePrivateKey validates content as exactly one canonical PEM
// PRIVATE KEY block holding a PKCS#8 Ed25519 key: LF endings,
// trailing newline, no extra data, no headers, canonical
// re-encoding, and a derived public half matching the stored
// second half of the 64-byte private key.
func parsePrivateKey(content []byte) (ed25519.PrivateKey, ed25519.PublicKey, bool) {
	fail := func() (ed25519.PrivateKey, ed25519.PublicKey, bool) {
		return nil, nil, false
	}
	if len(content) == 0 || int64(len(content)) > maxPrivateKeyBytes {
		return fail()
	}
	if bytes.Contains(content, []byte{'\r'}) || content[len(content)-1] != '\n' {
		return fail()
	}
	block, rest := pem.Decode(content)
	if block == nil || len(rest) != 0 || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 {
		return fail()
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return fail()
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return fail()
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return fail()
	}
	if !bytes.Equal([]byte(priv[ed25519.SeedSize:]), []byte(pub)) {
		return fail()
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return fail()
	}
	canonical := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if canonical == nil || !bytes.Equal(canonical, content) {
		return fail()
	}
	return append(ed25519.PrivateKey(nil), priv...),
		append(ed25519.PublicKey(nil), pub...), true
}

// writeFileAtomic writes content to <dir>/<name> atomically: a
// temporary file in the same directory (pattern <name>.tmp-*,
// created 0600), full write, fsync, close, rename into place,
// then a best-effort fsync of the directory where supported
// (Linux; skipped on Windows, where rename replaces the
// destination). The temporary file is removed on any failure.
func writeFileAtomic(dir, name string, content []byte) error {
	tmp, err := os.CreateTemp(dir, name+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(dir, name)); err != nil {
		return err
	}
	renamed = true
	syncDir(dir)
	return nil
}

// syncDir fsyncs dir where the platform supports it (Linux). On
// other platforms it is a no-op. Errors are deliberately not
// surfaced: the rename has already happened, so reporting
// failure would misstate the persisted state.
func syncDir(dir string) {
	if runtime.GOOS != "linux" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
