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
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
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

	// Generation layout (issue #44 amendment C): each
	// generation directory gen-<n> holds exactly these files;
	// current.json is the single atomic commit point naming
	// the active generation. The legacy root pair above is
	// the dual-read migration window.
	currentFileName = "current.json"
	// retiredDirName holds public-only records of retired
	// identity-generation keys (phase 3, audit-log protection
	// amendment A): one <keyid>.pub file per retired key in
	// canonical public-key form, no private material ever. It
	// is the only permitted non-generation entry besides the
	// pinned root files.
	retiredDirName     = "retired-public-keys"
	genCertFileName    = "client.crt"
	genChainFileName   = "chain.pem"
	genStagingInfix    = ".staging-"
	maxCurrentBytes    = 8 << 10
	maxGenCertBytes    = 32 << 10
	maxGenChainBytes   = 64 << 10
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
	if insp.hasCurrent {
		// Amendment C: current.json is authoritative for
		// generation, fingerprint and certificate window; a
		// leftover legacy root key is ignored for trust.
		if len(insp.extraNames) > 0 {
			return Identity{}, identityInvalid("unexpected file in identity directory")
		}
		gen, err := loadCurrentGeneration(stateDir)
		if err != nil {
			return Identity{}, err
		}
		return gen.Identity, nil
	}
	// Dual-read migration window: while current.json is
	// absent the legacy layout is read exactly as merged.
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
	if insp.hasCurrent {
		if len(insp.extraNames) > 0 {
			return Identity{}, false, identityInvalid("unexpected file in identity directory")
		}
		gen, err := loadCurrentGeneration(stateDir)
		if err != nil {
			return Identity{}, false, err
		}
		return gen.Identity, false, nil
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
	// Clean only our own leftover temp files and staging
	// generation directories, and only here, where no
	// identity files exist.
	for _, name := range insp.ownTempNames {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			return Identity{}, false, identityInvalid("identity could not be persisted")
		}
	}
	for _, name := range insp.stagingNames {
		if err := os.RemoveAll(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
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
	hasCurrent      bool
	hasRetiredDir   bool
	genDirs         map[int]bool // committed generation directories by number
	stagingNames    []string     // gen-<n>.staging-* directories (never committed)
	extraNames      []string     // entries other than the allowed legacy/generation names
	ownTempNames    []string     // extra regular files matching our *.tmp-* pattern
	otherExtraNames []string     // extra entries that are not own temp files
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
	insp := inspection{dirExists: true, genDirs: map[int]bool{}}
	for _, entry := range entries {
		name := entry.Name()
		if name == retiredDirName {
			info, err := os.Lstat(filepath.Join(dir, name))
			if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				insp.extraNames = append(insp.extraNames, name)
				insp.otherExtraNames = append(insp.otherExtraNames, name)
			} else {
				insp.hasRetiredDir = true
			}
			continue
		}
		switch name {
		case machineIDFileName:
			insp.hasMachineID = true
			continue
		case privateKeyFileName:
			insp.hasPrivateKey = true
			continue
		case currentFileName:
			insp.hasCurrent = true
			continue
		}
		entryInfo, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			return inspection{}, identityInvalid("unexpected file in identity directory")
		}
		isDir := entryInfo.IsDir() && entryInfo.Mode()&os.ModeSymlink == 0
		if n, ok := parseGenDirName(name); ok && isDir {
			insp.genDirs[n] = true
			continue
		}
		if isGenStagingName(name) && isDir {
			insp.stagingNames = append(insp.stagingNames, name)
			continue
		}
		insp.extraNames = append(insp.extraNames, name)
		if isOwnTempName(name) && entryInfo.Mode().IsRegular() {
			insp.ownTempNames = append(insp.ownTempNames, name)
		} else {
			insp.otherExtraNames = append(insp.otherExtraNames, name)
		}
	}
	return insp, nil
}

func isOwnTempName(name string) bool {
	return strings.HasPrefix(name, machineIDFileName+".tmp-") ||
		strings.HasPrefix(name, privateKeyFileName+".tmp-") ||
		strings.HasPrefix(name, currentFileName+".tmp-")
}

// genDirName is the canonical directory name for generation n.
func genDirName(n int) string { return "gen-" + strconv.Itoa(n) }

// parseGenDirName reports whether name is exactly gen-<n>
// for a canonical non-negative n.
func parseGenDirName(name string) (int, bool) {
	rest, ok := strings.CutPrefix(name, "gen-")
	if !ok || rest == "" {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 || genDirName(n) != name {
		return 0, false
	}
	return n, true
}

// isGenStagingName reports whether name matches
// gen-<n>.staging-<suffix> for a canonical n.
func isGenStagingName(name string) bool {
	rest, ok := strings.CutPrefix(name, "gen-")
	if !ok {
		return false
	}
	numText, suffix, ok := strings.Cut(rest, genStagingInfix)
	if !ok || suffix == "" {
		return false
	}
	n, err := strconv.Atoi(numText)
	return err == nil && n >= 0 && genDirName(n)+genStagingInfix == name[:len(name)-len(suffix)]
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

// ---------------------------------------------------------------------
// Identity generations (issue #44 amendment C). current.json is
// the single atomic commit point and the authority for the
// active generation, its fingerprint and its certificate
// window. machine-id is unchanged. While current.json is
// absent the legacy root pair is read exactly as merged
// (dual-read migration window, see MigrateLegacy).
// ---------------------------------------------------------------------

// Current is the on-disk current.json content: exactly the
// pinned fields, in this order, strict JSON. PreviousGeneration
// and RetireAfter are both present (non-null) exactly when a
// retiring previous generation is retained.
type Current struct {
	Version              int     `json:"version"`
	Generation           int     `json:"generation"`
	KeyID                string  `json:"key_id"`
	CertificateNotBefore string  `json:"certificate_not_before"`
	CertificateNotAfter  string  `json:"certificate_not_after"`
	IdentityKeySHA256    string  `json:"identity_key_sha256"`
	CertificateSHA256    string  `json:"certificate_sha256"`
	ChainSHA256          string  `json:"chain_sha256"`
	PreviousGeneration   *int    `json:"previous_generation"`
	RetireAfter          *string `json:"retire_after"`
}

// Generation is the validated active identity generation.
// For the legacy dual-read layout Legacy is true, Number is
// 0 and Certificate is nil (the certificate lives under
// enrolment/ until migration).
type Generation struct {
	Identity
	Number             int
	Legacy             bool
	Certificate        *x509.Certificate
	ChainPEM           []byte
	CertNotBefore      time.Time
	CertNotAfter       time.Time
	PreviousGeneration *int
	RetireAfter        *time.Time
	Current            *Current
	// PreviousPublicKey is the retiring generation's public
	// key when its directory is present and parses
	// (best-effort; nil otherwise). Results signed before
	// the swap remain verifiable with it during overlap.
	PreviousPublicKey ed25519.PublicKey
}

var currentFields = map[string]bool{
	"version":                true,
	"generation":             true,
	"key_id":                 true,
	"certificate_not_before": true,
	"certificate_not_after":  true,
	"identity_key_sha256":    true,
	"certificate_sha256":     true,
	"chain_sha256":           true,
	"previous_generation":    true,
	"retire_after":           true,
}

// LoadGeneration reads and validates the active identity
// generation (or the legacy pair while current.json is
// absent) without writing anything.
func LoadGeneration(stateDir string) (Generation, error) {
	if stateDir == "" {
		return Generation{}, identityInvalid("state directory is empty")
	}
	insp, err := scan(stateDir)
	if err != nil {
		return Generation{}, err
	}
	if !insp.dirExists {
		return Generation{}, identityMissing()
	}
	if insp.hasCurrent {
		if len(insp.extraNames) > 0 {
			return Generation{}, identityInvalid("unexpected file in identity directory")
		}
		return loadCurrentGeneration(stateDir)
	}
	id, err := Load(stateDir)
	if err != nil {
		return Generation{}, err
	}
	return Generation{Identity: id, Legacy: true, Number: 0}, nil
}

func loadCurrentGeneration(stateDir string) (Generation, error) {
	dir := Dir(stateDir)
	curBytes, err := readValidatedFile(filepath.Join(dir, currentFileName), maxCurrentBytes)
	if err != nil {
		return Generation{}, identityInvalid("current.json file is invalid")
	}
	cur, ok := parseCurrent(curBytes)
	if !ok {
		return Generation{}, identityInvalid("current.json file is invalid")
	}
	machineContent, err := readValidatedFile(filepath.Join(dir, machineIDFileName), maxMachineIDBytes)
	if err != nil {
		return Generation{}, identityInvalid("machine-id file is invalid")
	}
	machineID, ok := parseMachineID(machineContent)
	if !ok {
		return Generation{}, identityInvalid("machine-id file is invalid")
	}
	genPath := filepath.Join(dir, genDirName(cur.Generation))
	info, err := os.Lstat(genPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return Generation{}, identityInvalid("active generation directory is invalid")
	}
	entries, err := os.ReadDir(genPath)
	if err != nil || len(entries) != 3 {
		return Generation{}, identityInvalid("active generation directory is invalid")
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Name()] = true
	}
	if !seen[privateKeyFileName] || !seen[genCertFileName] || !seen[genChainFileName] {
		return Generation{}, identityInvalid("active generation directory is invalid")
	}
	keyBytes, err := readValidatedFile(filepath.Join(genPath, privateKeyFileName), maxPrivateKeyBytes)
	if err != nil || sha256Hex(keyBytes) != cur.IdentityKeySHA256 {
		return Generation{}, identityInvalid("active generation key is invalid")
	}
	priv, pub, ok := parsePrivateKey(keyBytes)
	if !ok {
		return Generation{}, identityInvalid("active generation key is invalid")
	}
	certBytes, err := readValidatedFile(filepath.Join(genPath, genCertFileName), maxGenCertBytes)
	if err != nil || sha256Hex(certBytes) != cur.CertificateSHA256 {
		return Generation{}, identityInvalid("active generation certificate is invalid")
	}
	certs, ok := parseCertificatesStrict(certBytes, 1)
	if !ok || len(certs) != 1 {
		return Generation{}, identityInvalid("active generation certificate is invalid")
	}
	cert := certs[0]
	if !certBindsKey(cert, machineID, pub) {
		return Generation{}, identityInvalid("active generation certificate is invalid")
	}
	chainBytes, err := readValidatedFile(filepath.Join(genPath, genChainFileName), maxGenChainBytes)
	if err != nil || sha256Hex(chainBytes) != cur.ChainSHA256 {
		return Generation{}, identityInvalid("active generation chain is invalid")
	}
	if _, ok := parseCertificatesStrict(chainBytes, 8); !ok {
		return Generation{}, identityInvalid("active generation chain is invalid")
	}
	fingerprint := fingerprintOf(pub)
	if cur.KeyID != fingerprint {
		return Generation{}, identityInvalid("current.json key_id does not match the active key")
	}
	notBefore, ok1 := parseStrictUTCText(cur.CertificateNotBefore)
	notAfter, ok2 := parseStrictUTCText(cur.CertificateNotAfter)
	if !ok1 || !ok2 || !notBefore.Equal(cert.NotBefore) || !notAfter.Equal(cert.NotAfter) {
		return Generation{}, identityInvalid("current.json certificate window is invalid")
	}
	gen := Generation{
		Identity: Identity{
			MachineID:   machineID,
			PrivateKey:  priv,
			PublicKey:   pub,
			Fingerprint: fingerprint,
		},
		Number:             cur.Generation,
		Certificate:        cert,
		ChainPEM:           append([]byte(nil), chainBytes...),
		CertNotBefore:      cert.NotBefore,
		CertNotAfter:       cert.NotAfter,
		PreviousGeneration: cur.PreviousGeneration,
		Current:            cur,
	}
	if cur.RetireAfter != nil {
		retireAfter, ok := parseStrictUTCText(*cur.RetireAfter)
		if !ok {
			return Generation{}, identityInvalid("current.json retire_after is invalid")
		}
		gen.RetireAfter = &retireAfter
	}
	if cur.PreviousGeneration != nil {
		prevKeyPath := filepath.Join(dir, genDirName(*cur.PreviousGeneration), privateKeyFileName)
		if prevBytes, err := readValidatedFile(prevKeyPath, maxPrivateKeyBytes); err == nil {
			if _, prevPub, ok := parsePrivateKey(prevBytes); ok {
				gen.PreviousPublicKey = prevPub
			}
		}
	}
	return gen, nil
}

// parseCurrent strictly decodes current.json: exact field
// set, plain integer syntax, lowercase-hex hashes, strict UTC
// windows, and previous_generation/retire_after both present
// or both null.
func parseCurrent(data []byte) (*Current, bool) {
	fields, ok := strictObjectLocal(data, currentFields)
	if !ok || len(fields) != len(currentFields) {
		return nil, false
	}
	getInt := func(name string) (int, bool) {
		text := strings.TrimSpace(string(fields[name]))
		n, err := strconv.Atoi(text)
		if err != nil || strings.ContainsAny(text, ".eE") {
			return 0, false
		}
		return n, true
	}
	getString := func(name string) (string, bool) {
		return strictStringLocal(fields[name])
	}
	cur := &Current{}
	var ok1 bool
	if cur.Version, ok1 = getInt("version"); !ok1 || cur.Version != 1 {
		return nil, false
	}
	if cur.Generation, ok1 = getInt("generation"); !ok1 || cur.Generation < 0 {
		return nil, false
	}
	if cur.KeyID, ok1 = getString("key_id"); !ok1 || !isLowerHex64Text(cur.KeyID) {
		return nil, false
	}
	if cur.CertificateNotBefore, ok1 = getString("certificate_not_before"); !ok1 {
		return nil, false
	}
	if _, ok := parseStrictUTCText(cur.CertificateNotBefore); !ok {
		return nil, false
	}
	if cur.CertificateNotAfter, ok1 = getString("certificate_not_after"); !ok1 {
		return nil, false
	}
	if _, ok := parseStrictUTCText(cur.CertificateNotAfter); !ok {
		return nil, false
	}
	for _, name := range []string{"identity_key_sha256", "certificate_sha256", "chain_sha256"} {
		value, ok := getString(name)
		if !ok || !isLowerHex64Text(value) {
			return nil, false
		}
		switch name {
		case "identity_key_sha256":
			cur.IdentityKeySHA256 = value
		case "certificate_sha256":
			cur.CertificateSHA256 = value
		case "chain_sha256":
			cur.ChainSHA256 = value
		}
	}
	prevRaw := strings.TrimSpace(string(fields["previous_generation"]))
	retireRaw := strings.TrimSpace(string(fields["retire_after"]))
	prevNull := prevRaw == "null"
	retireNull := retireRaw == "null"
	if prevNull != retireNull {
		return nil, false
	}
	if !prevNull {
		n, err := strconv.Atoi(prevRaw)
		if err != nil || n < 0 || strings.ContainsAny(prevRaw, ".eE") {
			return nil, false
		}
		text, ok := strictStringLocal(fields["retire_after"])
		if !ok {
			return nil, false
		}
		if _, ok := parseStrictUTCText(text); !ok {
			return nil, false
		}
		cur.PreviousGeneration = &n
		cur.RetireAfter = &text
	}
	return cur, true
}

// strictObjectLocal decodes data as one JSON object with
// duplicate-key and unknown-field rejection and no trailing
// data (the enrolment reader's discipline, local copy).
func strictObjectLocal(data []byte, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, false
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, ok := keyTok.(string)
		if !ok || !allowed[key] {
			return nil, false
		}
		if _, dup := out[key]; dup {
			return nil, false
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, false
		}
		out[key] = raw
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, false
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return out, true
}

func strictStringLocal(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func parseStrictUTCText(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func isLowerHex64Text(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// certBindsKey is the enrolment binding re-checked for a
// generation: public key equal, CN exactly machine_id, a
// single SAN URI urn:sealrun:machine:<machine_id>, no other
// SANs.
func certBindsKey(cert *x509.Certificate, machineID string, pub ed25519.PublicKey) bool {
	certPub, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok || len(certPub) != ed25519.PublicKeySize || !bytes.Equal([]byte(certPub), []byte(pub)) {
		return false
	}
	if cert.Subject.CommonName != machineID {
		return false
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != "urn:sealrun:machine:"+machineID {
		return false
	}
	if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 || len(cert.EmailAddresses) != 0 {
		return false
	}
	return true
}

// parseCertificatesStrict parses data as 0..maxBlocks PEM
// CERTIFICATE blocks with nothing but whitespace between
// them. Empty (whitespace-only) input yields no certificates.
func parseCertificatesStrict(data []byte, maxBlocks int) ([]*x509.Certificate, bool) {
	var certs []*x509.Certificate
	rest := data
	for {
		rest = bytes.TrimLeft(rest, " \t\r\n")
		if len(rest) == 0 {
			return certs, true
		}
		if !bytes.HasPrefix(rest, []byte("-----BEGIN ")) {
			return nil, false
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, false
		}
		certs = append(certs, cert)
		if len(certs) > maxBlocks {
			return nil, false
		}
	}
}

func canonicalCertPEM(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func canonicalKeyPEM(priv ed25519.PrivateKey) ([]byte, bool) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, false
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return out, out != nil
}

// WriteCandidate writes generation n (identity key, issued
// leaf and chain) via a staging directory on the same
// filesystem, fsynced and renamed into place. It validates
// the key/certificate binding against machine-id before
// writing. It never touches current.json.
func WriteCandidate(stateDir string, n int, priv ed25519.PrivateKey, certPEM, chainPEM []byte) error {
	if stateDir == "" || n < 0 {
		return identityInvalid("generation write is invalid")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return identityInvalid("candidate key is invalid")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return identityInvalid("candidate key is invalid")
	}
	dir := Dir(stateDir)
	machineContent, err := readValidatedFile(filepath.Join(dir, machineIDFileName), maxMachineIDBytes)
	if err != nil {
		return identityInvalid("machine-id file is invalid")
	}
	machineID, ok := parseMachineID(machineContent)
	if !ok {
		return identityInvalid("machine-id file is invalid")
	}
	certs, ok := parseCertificatesStrict(certPEM, 1)
	if !ok || len(certs) != 1 || !certBindsKey(certs[0], machineID, pub) {
		return identityInvalid("candidate certificate is invalid")
	}
	chainCerts, ok := parseCertificatesStrict(chainPEM, 8)
	if !ok {
		return identityInvalid("candidate chain is invalid")
	}
	keyPEM, ok := canonicalKeyPEM(priv)
	if !ok {
		return identityInvalid("candidate key is invalid")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return identityInvalid("candidate generation could not be persisted")
	}
	stagingPath := ""
	for attempts := 0; attempts < 8 && stagingPath == ""; attempts++ {
		var suffix [8]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return identityInvalid("candidate generation could not be persisted")
		}
		candidate := filepath.Join(dir, genDirName(n)+genStagingInfix+hex.EncodeToString(suffix[:]))
		if err := os.Mkdir(candidate, 0o700); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return identityInvalid("candidate generation could not be persisted")
		}
		stagingPath = candidate
	}
	if stagingPath == "" {
		return identityInvalid("candidate generation could not be persisted")
	}
	fail := func() error {
		_ = os.RemoveAll(stagingPath)
		return identityInvalid("candidate generation could not be persisted")
	}
	files := []struct {
		name    string
		content []byte
	}{
		{privateKeyFileName, keyPEM},
		{genCertFileName, canonicalCertPEM(certs)},
		{genChainFileName, canonicalCertPEM(chainCerts)},
	}
	for _, f := range files {
		if err := writeFileSyncGen(stagingPath, f.name, f.content); err != nil {
			return fail()
		}
	}
	syncDir(stagingPath)
	genPath := filepath.Join(dir, genDirName(n))
	if info, err := os.Lstat(genPath); err == nil && info.IsDir() {
		return fail()
	}
	if err := os.Rename(stagingPath, genPath); err != nil {
		return fail()
	}
	syncDir(dir)
	return nil
}

func writeFileSyncGen(dir, name string, content []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// CommitCurrent atomically replaces current.json (temporary
// file, fsync, rename, fsync directory where supported).
// This replace is the identity commit point.
func CommitCurrent(stateDir string, cur Current) error {
	if stateDir == "" {
		return identityInvalid("state directory is empty")
	}
	data, err := json.Marshal(cur)
	if err != nil {
		return identityInvalid("current.json could not be persisted")
	}
	data = append(data, '\n')
	if err := writeFileAtomic(Dir(stateDir), currentFileName, data); err != nil {
		return identityInvalid("current.json could not be persisted")
	}
	return nil
}

// CurrentFor builds the Current record for a validated
// generation from its exact file bytes.
func CurrentFor(n int, keyID string, cert *x509.Certificate, keyBytes, certBytes, chainBytes []byte, previous *int, retireAfter *time.Time) Current {
	cur := Current{
		Version:              1,
		Generation:           n,
		KeyID:                keyID,
		CertificateNotBefore: cert.NotBefore.UTC().Format(time.RFC3339),
		CertificateNotAfter:  cert.NotAfter.UTC().Format(time.RFC3339),
		IdentityKeySHA256:    sha256Hex(keyBytes),
		CertificateSHA256:    sha256Hex(certBytes),
		ChainSHA256:          sha256Hex(chainBytes),
		PreviousGeneration:   previous,
	}
	if retireAfter != nil {
		text := retireAfter.UTC().Format(time.RFC3339)
		cur.RetireAfter = &text
	}
	return cur
}

// DeleteGeneration deletes generation n after overwriting
// its private key best-effort. Deleting the generation named
// by current.json is refused.
func DeleteGeneration(stateDir string, n int) error {
	if stateDir == "" || n < 0 {
		return identityInvalid("generation is invalid")
	}
	dir := Dir(stateDir)
	if curBytes, err := readValidatedFile(filepath.Join(dir, currentFileName), maxCurrentBytes); err == nil {
		if cur, ok := parseCurrent(curBytes); ok && cur.Generation == n {
			return identityInvalid("cannot delete the active generation")
		}
	}
	genPath := filepath.Join(dir, genDirName(n))
	removeGenerationDir(genPath)
	syncDir(dir)
	return nil
}

func removeGenerationDir(genPath string) {
	keyPath := filepath.Join(genPath, privateKeyFileName)
	if info, err := os.Lstat(keyPath); err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
		if f, err := os.OpenFile(keyPath, os.O_WRONLY, 0); err == nil {
			zeros := make([]byte, info.Size())
			_, _ = f.Write(zeros)
			_ = f.Sync()
			_ = f.Close()
		}
	}
	_ = os.RemoveAll(genPath)
}

// RecoverCandidates deletes uncommitted generation
// directories and staging leftovers at serve startup: with
// current.json present every gen-<n> other than the active
// and referenced previous generation is uncommitted; without
// current.json every gen-<n> is uncommitted (the legacy
// layout is authoritative in the dual-read window). It is
// best-effort over an unreadable identity directory: Load
// surfaces the pinned refusal afterwards.
func RecoverCandidates(stateDir string) {
	if stateDir == "" {
		return
	}
	insp, err := scan(stateDir)
	if err != nil || !insp.dirExists {
		return
	}
	dir := Dir(stateDir)
	for _, name := range insp.stagingNames {
		_ = os.RemoveAll(filepath.Join(dir, name))
	}
	keep := map[int]bool{}
	if insp.hasCurrent {
		if curBytes, err := readValidatedFile(filepath.Join(dir, currentFileName), maxCurrentBytes); err == nil {
			if cur, ok := parseCurrent(curBytes); ok {
				keep[cur.Generation] = true
				if cur.PreviousGeneration != nil {
					keep[*cur.PreviousGeneration] = true
				}
			}
		}
	}
	for n := range insp.genDirs {
		if !keep[n] {
			removeGenerationDir(filepath.Join(dir, genDirName(n)))
		}
	}
	syncDir(dir)
}

// MigrateLegacy performs the one-time generation migration
// (amendment C) on first serve start after upgrade: when
// current.json is absent and the legacy pair plus the
// enrolment certificate exist and bind, the key and
// certificate are copied into gen-0 (empty chain),
// current.json is written atomically, the result is
// verified loadable, and only then is the legacy root key
// removed. It reports whether migration happened. Any
// non-migratable state reports false without an error so
// the caller's Load surfaces the pinned refusal.
func MigrateLegacy(stateDir string) (bool, error) {
	if stateDir == "" {
		return false, nil
	}
	if _, err := os.Lstat(filepath.Join(Dir(stateDir), currentFileName)); err == nil {
		return false, nil
	}
	insp, err := scan(stateDir)
	if err != nil || !insp.dirExists || !insp.hasMachineID || !insp.hasPrivateKey {
		return false, nil
	}
	id, err := validatePair(stateDir)
	if err != nil {
		return false, nil
	}
	enrolDir := paths.EnrolmentDir(stateDir)
	certBytes, err := readValidatedFile(filepath.Join(enrolDir, genCertFileName), maxGenCertBytes)
	if err != nil {
		return false, nil
	}
	certs, ok := parseCertificatesStrict(certBytes, 1)
	if !ok || len(certs) != 1 || !certBindsKey(certs[0], id.MachineID, id.PublicKey) {
		return false, nil
	}
	// Any gen-0 present without current.json is an
	// uncommitted candidate from a crashed migration.
	if insp.genDirs[0] {
		removeGenerationDir(filepath.Join(Dir(stateDir), genDirName(0)))
	}
	keyPEM, ok := canonicalKeyPEM(id.PrivateKey)
	if !ok {
		return false, nil
	}
	certPEM := canonicalCertPEM(certs)
	if err := WriteCandidate(stateDir, 0, id.PrivateKey, certPEM, nil); err != nil {
		return false, err
	}
	cur := CurrentFor(0, id.Fingerprint, certs[0], keyPEM, certPEM, nil, nil, nil)
	if err := CommitCurrent(stateDir, cur); err != nil {
		return false, err
	}
	gen, err := loadCurrentGeneration(stateDir)
	if err != nil || gen.Number != 0 || gen.Fingerprint != id.Fingerprint {
		if err == nil {
			err = identityInvalid("migrated generation did not verify")
		}
		return false, err
	}
	if err := os.Remove(filepath.Join(Dir(stateDir), privateKeyFileName)); err != nil && !os.IsNotExist(err) {
		return false, identityInvalid("legacy identity key could not be removed")
	}
	syncDir(Dir(stateDir))
	return true, nil
}
