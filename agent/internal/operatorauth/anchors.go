// Operator trust anchors in the local trust store (pinned in
// docs/operator-authorisation.md).
//
// Anchors are provisioned locally by an administrator into one
// JSON file in the agent configuration directory (default
// <config>/operator-trust.json; packaging siblings install it
// root-owned on Linux, administrator/SYSTEM-owned on Windows,
// never writable by the agent user). The file holds exactly one
// top-level field, "anchors", an array of records each with
// exactly: role (exactly "operator"), key_id (derived, never
// trusted as supplied), public_key (canonical standard base64 of
// the raw 32-byte Ed25519 public key), provisioned_at (RFC 3339
// UTC) and revoked (boolean). The loader recomputes key_id from
// public_key and rejects the whole store as invalid if a stored
// key_id disagrees or any record is malformed.
//
// Anchors are never accepted from the server, a job, a catalogue,
// a heartbeat or enrolment material, signed or unsigned: no code
// path in this package reads one. Multiple anchors may coexist
// with no priority or fallback semantics. An absent file is an
// empty store (read-only operation continues, no capability); a
// malformed store is flagged invalid and fails closed for
// sensitive work.
package operatorauth

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"runtime"

	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

// RoleOperator is the only anchor role this store records.
const RoleOperator = "operator"

const (
	maxAnchors      = 64
	maxAnchorStoreB = 1 << 20 // 1 MiB
)

// Anchor is one provisioned operator trust anchor.
type Anchor struct {
	Role              string
	KeyID             string
	PublicKey         ed25519.PublicKey
	ProvisionedAtText string
	Revoked           bool
}

// AnchorStore is the set of provisioned operator anchors by
// keyid. The zero value is an empty store. A store loaded with
// invalid=true (malformed file) looks up nothing.
type AnchorStore struct {
	anchors map[string]Anchor
	invalid bool
}

// NewAnchorStore builds a store from already-validated anchors
// (tests and wiring that constructed anchors from the loader).
// Anchors are keyed by their KeyID field as supplied; LoadAnchors
// is the validating constructor for file content.
func NewAnchorStore(anchors []Anchor) *AnchorStore {
	s := &AnchorStore{anchors: make(map[string]Anchor, len(anchors))}
	for _, a := range anchors {
		s.anchors[a.KeyID] = a
	}
	return s
}

// Invalid reports whether the store file was present but
// malformed, so sensitive work must fail closed.
func (s *AnchorStore) Invalid() bool { return s != nil && s.invalid }

// Lookup returns the anchor for keyID, if provisioned. A nil or
// invalid store returns false for every key.
func (s *AnchorStore) Lookup(keyID string) (Anchor, bool) {
	if s == nil || s.invalid {
		return Anchor{}, false
	}
	a, ok := s.anchors[keyID]
	return a, ok
}

// Counts returns (provisioned, revoked) anchor counts. An invalid
// store reports zeroes: nothing in it is trusted.
func (s *AnchorStore) Counts() (provisioned, revoked int) {
	if s == nil || s.invalid {
		return 0, 0
	}
	for _, a := range s.anchors {
		provisioned++
		if a.Revoked {
			revoked++
		}
	}
	return provisioned, revoked
}

// NonRevokedCount returns the number of provisioned, non-revoked
// operator anchors.
func (s *AnchorStore) NonRevokedCount() int {
	provisioned, revoked := s.Counts()
	return provisioned - revoked
}

var anchorStoreFields = map[string]bool{"anchors": true}

var anchorRecordFields = map[string]bool{
	"role":           true,
	"key_id":         true,
	"public_key":     true,
	"provisioned_at": true,
	"revoked":        true,
}

// LoadAnchors loads and strictly validates the operator trust
// store at path. An absent file returns an empty store and a nil
// error (read-only operation continues). Every other defect —
// empty path, symlink, non-regular or oversize file, malformed
// JSON or record, a role other than "operator", duplicate key
// ids, a key_id that disagrees with the recomputed fingerprint of
// public_key, or a group/world-writable file on Linux — returns
// a flagged-invalid store and a trust_store_invalid error. The
// file is never modified.
func LoadAnchors(path string) (*AnchorStore, error) {
	invalid := func(format string, args ...any) (*AnchorStore, error) {
		return &AnchorStore{anchors: map[string]Anchor{}, invalid: true},
			rejection.New(rejection.CodeTrustStoreInvalid, "operator trust store: %s", fmt.Sprintf(format, args...))
	}
	if path == "" {
		return invalid("path is empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &AnchorStore{anchors: map[string]Anchor{}}, nil
		}
		return invalid("cannot stat file")
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return invalid("file is a symlink")
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return invalid("file is not a regular file")
	}
	if info.Size() > maxAnchorStoreB {
		return invalid("file exceeds %d bytes", maxAnchorStoreB)
	}
	if runtime.GOOS == "linux" && info.Mode().Perm()&0o022 != 0 {
		// The agent must never find its trust store writable by
		// group or others; packaging installs it root-owned. On
		// Windows the ACL installation is the packaging
		// sibling's pinned duty (see docs).
		return invalid("file is group/world-writable")
	}
	file, err := os.Open(path)
	if err != nil {
		return invalid("cannot read file")
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxAnchorStoreB+1))
	if err != nil {
		return invalid("cannot read file")
	}
	if len(data) > maxAnchorStoreB {
		return invalid("file exceeds %d bytes", maxAnchorStoreB)
	}
	if err := scanJSON(data); err != nil {
		return invalid("malformed JSON")
	}
	fields, ok := objectFields(data, anchorStoreFields)
	if !ok || len(fields) != 1 {
		return invalid("top level must contain exactly anchors")
	}
	raws, ok := splitRawArray(fields["anchors"])
	if !ok || len(raws) > maxAnchors {
		return invalid("anchors must be an array of at most %d records", maxAnchors)
	}
	store := &AnchorStore{anchors: make(map[string]Anchor, len(raws))}
	for _, raw := range raws {
		anchor, err := decodeAnchorRecord(raw)
		if err != nil {
			return &AnchorStore{anchors: map[string]Anchor{}, invalid: true},
				rejection.New(rejection.CodeTrustStoreInvalid, "operator trust store: %s", err.Error())
		}
		if _, dup := store.anchors[anchor.KeyID]; dup {
			return invalid("duplicate key_id")
		}
		store.anchors[anchor.KeyID] = anchor
	}
	return store, nil
}

func decodeAnchorRecord(raw []byte) (Anchor, error) {
	invalid := func(format string, args ...any) (Anchor, error) {
		return Anchor{}, fmt.Errorf(format, args...)
	}
	if err := scanJSON(raw); err != nil {
		return invalid("record: malformed JSON")
	}
	fields, ok := objectFields(raw, anchorRecordFields)
	if !ok || len(fields) != len(anchorRecordFields) {
		return invalid("record must contain exactly role, key_id, public_key, provisioned_at, revoked")
	}
	role, ok := strictStringField(fields["role"])
	if !ok || role != RoleOperator {
		return invalid("record role is not %q", RoleOperator)
	}
	keyID, ok := strictStringField(fields["key_id"])
	if !ok || !isLowerHex64(keyID) {
		return invalid("record key_id is malformed")
	}
	pubText, ok := strictStringField(fields["public_key"])
	if !ok {
		return invalid("record public_key is not a string")
	}
	pubBytes, err := canonicalBase64(pubText)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return invalid("record public_key is not canonical base64 of 32 bytes")
	}
	pub := ed25519.PublicKey(append([]byte(nil), pubBytes...))
	if got := KeyID(pub); got != keyID {
		return invalid("record key_id does not match public_key fingerprint")
	}
	provisionedText, ok := strictStringField(fields["provisioned_at"])
	if !ok {
		return invalid("record provisioned_at is not a string")
	}
	if _, ok := parseStrictUTC(provisionedText); !ok {
		return invalid("record provisioned_at is not RFC 3339 UTC")
	}
	revoked, ok := strictBoolField(fields["revoked"])
	if !ok {
		return invalid("record revoked is not a boolean")
	}
	return Anchor{
		Role:              role,
		KeyID:             keyID,
		PublicKey:         pub,
		ProvisionedAtText: provisionedText,
		Revoked:           revoked,
	}, nil
}
