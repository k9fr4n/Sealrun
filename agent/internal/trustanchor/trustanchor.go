// Package trustanchor implements trust-anchor rotation
// state (issue #44): the per-role rotated bundle store
// under <state>/trust/, effective anchor sets (bootstrap
// version 0 or the last accepted bundle), and bundle
// acceptance (same-role signer, monotonic versions,
// bounded overlap, no resurrection).
//
// This package imports only the standard library plus
// catalogue (bootstrap .pub store), operatorauth (anchor
// records) and rejection-compatible code strings. It never
// touches the network: fetching lives in trustsync, and
// the server is only a courier for the envelopes accepted
// here. Corrupt bundle or state files are errors the
// caller maps fail-closed per role; nothing here ever
// resets, repairs or deletes rotation state.
package trustanchor

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
)

// The five rotation roles, exactly as pinned.
const (
	RoleCatalogue  = "catalogue"
	RoleJobSigning = "job-signing"
	RoleOperator   = "operator"
	RoleUpdate     = "update"
	RoleCA         = "ca"
)

// Roles lists every role in heartbeat/report order.
var Roles = []string{RoleCatalogue, RoleJobSigning, RoleOperator, RoleUpdate, RoleCA}

// IsRole reports whether role is one of the five pinned names.
func IsRole(role string) bool {
	for _, r := range Roles {
		if r == role {
			return true
		}
	}
	return false
}

// BundleFileName is the rotated bundle file name for a role
// under <state>/trust/ (amendment A: the .bundle.json
// suffix keeps bundles apart from the signed catalogue at
// <state>/catalogue.json).
func BundleFileName(role string) string { return role + ".bundle.json" }

// StateFileName is the rotation state file name under
// <state>/trust/.
const StateFileName = "state.json"

// RawKeyID is the pinned key-id derivation for every role
// except ca (amendment B): lowercase hex SHA-256 of the raw
// 32-byte Ed25519 public key.
func RawKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// DERKeyID is the ca-role key-id derivation (amendment B
// exception): lowercase hex SHA-256 of the certificate DER.
func DERKeyID(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// Entry is one anchor key in an effective set: a bootstrap
// anchor (no window unless the record carries one) or a
// bundle entry (always windowed). For ca, Certificate is
// set and PublicKey is nil.
type Entry struct {
	KeyID       string
	PublicKey   ed25519.PublicKey
	Certificate *x509.Certificate
	NotBefore   time.Time
	NotAfter    time.Time
	HasWindow   bool
	Status      string // "", "active" or "retiring"
	RetireAfter *time.Time
	// Revoked carries the bootstrap anchor record's revoked
	// flag (operator/update records only; bundle entries
	// are never revoked — removal is the mechanism).
	Revoked bool
}

// Retiring reports whether the entry is a retiring key.
func (e Entry) Retiring() bool { return e.Status == "retiring" }

// UsableAt reports whether the entry may verify artefacts
// at t: inside its window when it has one, and strictly
// before retire_after for a retiring entry. Bootstrap
// entries without a window are usable at any time (merged
// semantics), except ca certificates whose own validity
// window always applies.
func (e Entry) UsableAt(t time.Time) bool {
	if e.Revoked {
		return false
	}
	if e.HasWindow {
		if t.Before(e.NotBefore) || t.After(e.NotAfter) {
			return false
		}
	} else if e.Certificate != nil {
		if t.Before(e.Certificate.NotBefore) || t.After(e.Certificate.NotAfter) {
			return false
		}
	}
	if e.Retiring() {
		if e.RetireAfter == nil || !t.Before(*e.RetireAfter) {
			return false
		}
	}
	return true
}

// EffectiveSet is the set of anchor entries currently
// trusted for one role.
type EffectiveSet struct {
	entries []Entry
	byID    map[string]Entry
}

// NewEffectiveSet builds a set from entries (later
// duplicates are ignored: first wins, sets are built from
// validated sources).
func NewEffectiveSet(entries []Entry) EffectiveSet {
	s := EffectiveSet{entries: append([]Entry(nil), entries...)}
	s.byID = make(map[string]Entry, len(entries))
	for _, e := range entries {
		if _, dup := s.byID[e.KeyID]; !dup {
			s.byID[e.KeyID] = e
		}
	}
	return s
}

// Entries returns a copy of the set's entries.
func (s EffectiveSet) Entries() []Entry {
	return append([]Entry(nil), s.entries...)
}

// Lookup returns the entry for keyID.
func (s EffectiveSet) Lookup(keyID string) (Entry, bool) {
	e, ok := s.byID[keyID]
	return e, ok
}

// Empty reports whether the set trusts nothing.
func (s EffectiveSet) Empty() bool { return len(s.entries) == 0 }

// UsableSigner returns the entry for keyID when it exists
// and is usable at t.
func (s EffectiveSet) UsableSigner(keyID string, t time.Time) (Entry, bool) {
	e, ok := s.byID[keyID]
	if !ok || !e.UsableAt(t) {
		return Entry{}, false
	}
	return e, true
}

// CatalogueBootstrap derives the version-0 catalogue set
// from the merged .pub trust store (amendment A/F: any
// provisioned key is trusted, no windows).
func CatalogueBootstrap(store *catalogue.TrustStore) EffectiveSet {
	if store == nil {
		return NewEffectiveSet(nil)
	}
	var entries []Entry
	for _, keyID := range store.KeyIDs() {
		pub, ok := store.PublicKey(keyID)
		if ok {
			entries = append(entries, Entry{KeyID: keyID, PublicKey: pub})
		}
	}
	return NewEffectiveSet(entries)
}

// JobSigningBootstrap derives the version-0 job-signing
// set from the enrolment pin (a single key).
func JobSigningBootstrap(pub ed25519.PublicKey) EffectiveSet {
	if len(pub) != ed25519.PublicKeySize {
		return NewEffectiveSet(nil)
	}
	return NewEffectiveSet([]Entry{{KeyID: RawKeyID(pub), PublicKey: append(ed25519.PublicKey(nil), pub...)}})
}

// AnchorsBootstrap derives a version-0 set from an
// operatorauth anchor store (operator or update role),
// preserving record windows (amendment E).
func AnchorsBootstrap(store *operatorauth.AnchorStore) EffectiveSet {
	if store == nil {
		return NewEffectiveSet(nil)
	}
	var entries []Entry
	for _, a := range store.Anchors() {
		e := Entry{
			KeyID:     a.KeyID,
			PublicKey: append(ed25519.PublicKey(nil), a.PublicKey...),
			Status:    a.Status,
			Revoked:   a.Revoked,
		}
		if a.NotBeforeText != "" && a.NotAfterText != "" {
			if nb, ok1 := parseUTC(a.NotBeforeText); ok1 {
				if na, ok2 := parseUTC(a.NotAfterText); ok2 {
					e.NotBefore, e.NotAfter, e.HasWindow = nb, na, true
				}
			}
		}
		if a.RetireAfterText != "" {
			if ra, ok := parseUTC(a.RetireAfterText); ok {
				e.RetireAfter = &ra
			}
		}
		entries = append(entries, e)
	}
	return NewEffectiveSet(entries)
}

// CABundleBootstrap derives the version-0 ca set from the
// enrolment CA bundle certificates.
func CABundleBootstrap(certs []*x509.Certificate) EffectiveSet {
	var entries []Entry
	for _, c := range certs {
		entries = append(entries, Entry{KeyID: DERKeyID(c), Certificate: c})
	}
	return NewEffectiveSet(entries)
}

func parseUTC(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func formatUTC(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// roleState is one role's persisted rotation state in
// state.json.
type roleState struct {
	BundleVersion  uint64   `json:"bundle_version"`
	EnvelopeSHA256 string   `json:"envelope_sha256"`
	ActiveKeyID    string   `json:"active_key_id"`
	RetiringKeyID  *string  `json:"retiring_key_id"`
	RetiringSince  *string  `json:"retiring_since"`
	RetireAfter    *string  `json:"retire_after"`
	RemovedKeyIDs  []string `json:"removed_key_ids"`
	LastIssuedAt   string   `json:"last_issued_at"`
}

type fileState struct {
	Version int                   `json:"version"`
	Roles   map[string]*roleState `json:"roles"`
}

func emptyFileState() *fileState {
	return &fileState{Version: 1, Roles: map[string]*roleState{}}
}

// Store is the on-disk rotation store under <state>/trust.
// Methods read current disk state on every call so loops
// always consult fresh effective sets.
type Store struct {
	StateDir string
}

// TrustDir returns the <state>/trust directory.
func (s Store) TrustDir() string { return filepath.Join(s.StateDir, "trust") }

func (s Store) statePath() string { return filepath.Join(s.TrustDir(), StateFileName) }

func (s Store) bundlePath(role string) string {
	return filepath.Join(s.TrustDir(), BundleFileName(role))
}

// loadState strictly loads state.json. A missing file is
// the empty state (bootstrap only). Any defect is an error.
func (s Store) loadState() (*fileState, error) {
	st := emptyFileState()
	data, err := readGuardedFile(s.statePath(), 64<<10)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(st); err != nil {
		return nil, fmt.Errorf("trustanchor: corrupt state.json: %v", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("trustanchor: corrupt state.json: trailing data")
	}
	if st.Version != 1 || st.Roles == nil {
		return nil, fmt.Errorf("trustanchor: corrupt state.json: version")
	}
	for role, rs := range st.Roles {
		if !IsRole(role) || rs == nil {
			return nil, fmt.Errorf("trustanchor: corrupt state.json: role")
		}
		if rs.RemovedKeyIDs == nil {
			rs.RemovedKeyIDs = []string{}
		}
	}
	return st, nil
}

// Versions returns the accepted bundle_version per role
// (0 while only bootstrap trust exists). A corrupt role
// reports 0 here; verification paths fail closed on the
// same corruption through Effective/Accept errors.
func (s Store) Versions() map[string]uint64 {
	out := map[string]uint64{}
	for _, role := range Roles {
		out[role] = 0
	}
	st, err := s.loadState()
	if err != nil {
		return out
	}
	for role, rs := range st.Roles {
		out[role] = rs.BundleVersion
	}
	return out
}

// BundleVersion returns the accepted version for one role.
func (s Store) BundleVersion(role string) uint64 {
	return s.Versions()[role]
}

// OperatorFreshnessBound reports whether an operator bundle
// has ever been accepted and whether it is stale (30 days
// past its issued_at) at now. Bootstrap-only fleets have
// no freshness bound (amendment E).
func (s Store) OperatorFreshnessBound(now time.Time) (accepted bool, stale bool) {
	st, err := s.loadState()
	if err != nil {
		return false, false
	}
	rs := st.Roles[RoleOperator]
	if rs == nil {
		return false, false
	}
	issued, ok := parseUTC(rs.LastIssuedAt)
	if !ok {
		return false, false
	}
	return true, !now.Before(issued.Add(30 * 24 * time.Hour))
}

// Effective returns the role's effective anchor set: the
// accepted bundle's entries when one exists and its stored
// hash matches, otherwise the bootstrap set. A bundle file
// whose hash mismatches state.json, or state without its
// bundle file, is corruption (fail-closed error).
func (s Store) Effective(role string, bootstrap EffectiveSet) (EffectiveSet, error) {
	if !IsRole(role) {
		return EffectiveSet{}, fmt.Errorf("trustanchor: unknown role %q", role)
	}
	st, err := s.loadState()
	if err != nil {
		return EffectiveSet{}, err
	}
	rs := st.Roles[role]
	if rs == nil {
		return bootstrap, nil
	}
	data, err := readGuardedFile(s.bundlePath(role), maxBundleEnvelopeBytes)
	if err != nil {
		return EffectiveSet{}, fmt.Errorf("trustanchor: bundle file for %s unreadable: %v", role, err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != rs.EnvelopeSHA256 {
		return EffectiveSet{}, fmt.Errorf("trustanchor: bundle file for %s hash mismatch", role)
	}
	_, payload, err := decodeBundleEnvelope(data)
	if err != nil {
		return EffectiveSet{}, fmt.Errorf("trustanchor: bundle for %s undecodable: %v", role, err)
	}
	entries, err := payloadEntries(payload)
	if err != nil {
		return EffectiveSet{}, fmt.Errorf("trustanchor: bundle for %s invalid: %v", role, err)
	}
	return NewEffectiveSet(entries), nil
}

// EffectiveCA returns the root-pool certificates for CA
// validation: the accepted CA bundle's certificates when
// one exists (amendment D), otherwise the bootstrap
// bundle. The second result reports whether a bundle pool
// is in force.
func (s Store) EffectiveCA(bootstrap []*x509.Certificate) ([]*x509.Certificate, bool, error) {
	set, err := s.Effective(RoleCA, CABundleBootstrap(bootstrap))
	if err != nil {
		return nil, false, err
	}
	st, err := s.loadState()
	if err != nil {
		return nil, false, err
	}
	if st.Roles[RoleCA] == nil {
		return bootstrap, false, nil
	}
	var pool []*x509.Certificate
	for _, e := range set.Entries() {
		if e.Certificate != nil {
			pool = append(pool, e.Certificate)
		}
	}
	if len(pool) == 0 {
		return nil, true, fmt.Errorf("trustanchor: accepted ca bundle has no certificates")
	}
	return pool, true, nil
}

func readGuardedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("trustanchor: %s is not a regular file", filepath.Base(path))
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("trustanchor: %s is oversize", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("trustanchor: %s is oversize", filepath.Base(path))
	}
	return data, nil
}

// writeFileAtomicSync writes content to dir/name atomically:
// temporary file in the same directory (0600), fsync,
// rename, fsync directory where supported.
func writeFileAtomicSync(dir, name string, content []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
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

// sortedUniqueStrings returns the sorted de-duplicated set.
func sortedUniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out
}

// ParseCertBundle strictly parses data as PEM CERTIFICATE
// blocks (whitespace between blocks only), at most max
// certificates. Empty input yields no certificates.
func ParseCertBundle(data []byte, max int) ([]*x509.Certificate, error) {
	certs, ok := parseCertificatesStrict(data, max)
	if !ok {
		return nil, fmt.Errorf("trustanchor: certificate bundle is invalid")
	}
	return certs, nil
}
