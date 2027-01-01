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
	"sort"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// RoleOperator is the anchor role the operator store records.
const RoleOperator = "operator"

// RoleUpdate is the anchor role the update store records
// (issue #44 amendment A). The record format is identical;
// only the pinned role value differs.
const RoleUpdate = "update"

const (
	maxAnchors      = 64
	maxAnchorStoreB = 1 << 20 // 1 MiB
)

// Anchor is one provisioned operator trust anchor. The
// window fields are the optional issue #44 amendment E
// extension: absent fields mean exactly the merged semantics
// (active, no window), so every existing provisioned file
// stays valid unchanged. Status is "", "active" or
// "retiring"; "" is the merged active semantics.
type Anchor struct {
	Role              string
	KeyID             string
	PublicKey         ed25519.PublicKey
	ProvisionedAtText string
	Revoked           bool
	NotBeforeText     string
	NotAfterText      string
	Status            string
	RetireAfterText   string
}

// Retiring reports whether the anchor is in its retiring
// overlap window (amendment E status exactly "retiring").
func (a Anchor) Retiring() bool { return a.Status == "retiring" }

// ValidAt reports whether the anchor may authorise at t
// (amendment E): not revoked handling is the caller's (the
// revoked code is distinct), but a revoked anchor never
// validates here either. The window is
// [not_before, not_after] inclusive when present; a retiring
// anchor authorises only strictly before its retire_after.
// Absent fields impose no bound (merged semantics).
func (a Anchor) ValidAt(t time.Time) bool {
	if a.Revoked {
		return false
	}
	if a.NotBeforeText != "" {
		nb, ok := parseStrictUTC(a.NotBeforeText)
		if !ok || t.Before(nb) {
			return false
		}
	}
	if a.NotAfterText != "" {
		na, ok := parseStrictUTC(a.NotAfterText)
		if !ok || t.After(na) {
			return false
		}
	}
	if a.Retiring() {
		ra, ok := parseStrictUTC(a.RetireAfterText)
		if !ok || !t.Before(ra) {
			return false
		}
	}
	return true
}

// AnchorStore is the set of provisioned operator anchors by
// keyid. The zero value is an empty store. A store loaded with
// invalid=true (malformed file) looks up nothing.
type AnchorStore struct {
	anchors map[string]Anchor
	invalid bool
}

// NewInvalidAnchorStore builds a flagged-invalid store:
// every lookup fails, so sensitive work refuses closed
// (issue #44 operator-bundle freshness bound).
func NewInvalidAnchorStore() *AnchorStore {
	return &AnchorStore{anchors: map[string]Anchor{}, invalid: true}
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

// Anchors returns every anchor in the store sorted by key
// id (issue #44: building rotated effective sets needs the
// full set). An invalid store returns nothing: nothing in it
// is trusted.
func (s *AnchorStore) Anchors() []Anchor {
	if s == nil || s.invalid {
		return nil
	}
	out := make([]Anchor, 0, len(s.anchors))
	for _, a := range s.anchors {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].KeyID < out[j].KeyID })
	return out
}

// NonRevokedCount returns the number of provisioned, non-revoked
// operator anchors.
func (s *AnchorStore) NonRevokedCount() int {
	provisioned, revoked := s.Counts()
	return provisioned - revoked
}

var anchorStoreFields = map[string]bool{"anchors": true}

// anchorRecordRequiredFields are the merged record fields,
// always required. The optional amendment E window fields
// (not_before, not_after, status, retire_after) may appear
// additionally; absent means merged semantics.
var anchorRecordRequiredFields = map[string]bool{
	"role":           true,
	"key_id":         true,
	"public_key":     true,
	"provisioned_at": true,
	"revoked":        true,
}

var anchorRecordFields = map[string]bool{
	"role":           true,
	"key_id":         true,
	"public_key":     true,
	"provisioned_at": true,
	"revoked":        true,
	"not_before":     true,
	"not_after":      true,
	"status":         true,
	"retire_after":   true,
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
	return LoadAnchorsForRole(path, RoleOperator)
}

// LoadAnchorsForRole is LoadAnchors for an explicit pinned
// role ("operator" or "update", issue #44 amendment A): the
// record format is identical, every record's role must equal
// the pinned role, and an absent file is an empty store.
func LoadAnchorsForRole(path, role string) (*AnchorStore, error) {
	if role != RoleOperator && role != RoleUpdate {
		return &AnchorStore{anchors: map[string]Anchor{}, invalid: true},
			rejection.New(rejection.CodeTrustStoreInvalid, "trust store: unknown anchor role")
	}
	invalid := func(format string, args ...any) (*AnchorStore, error) {
		return &AnchorStore{anchors: map[string]Anchor{}, invalid: true},
			rejection.New(rejection.CodeTrustStoreInvalid, "trust store (%s): %s", role, fmt.Sprintf(format, args...))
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
		anchor, err := decodeAnchorRecord(raw, role)
		if err != nil {
			return &AnchorStore{anchors: map[string]Anchor{}, invalid: true},
				rejection.New(rejection.CodeTrustStoreInvalid, "trust store (%s): %s", role, err.Error())
		}
		if _, dup := store.anchors[anchor.KeyID]; dup {
			return invalid("duplicate key_id")
		}
		store.anchors[anchor.KeyID] = anchor
	}
	return store, nil
}

func decodeAnchorRecord(raw []byte, wantRole string) (Anchor, error) {
	invalid := func(format string, args ...any) (Anchor, error) {
		return Anchor{}, fmt.Errorf(format, args...)
	}
	if err := scanJSON(raw); err != nil {
		return invalid("record: malformed JSON")
	}
	fields, ok := objectFields(raw, anchorRecordFields)
	if !ok {
		return invalid("record contains unknown fields")
	}
	for name := range anchorRecordRequiredFields {
		if _, present := fields[name]; !present {
			return invalid("record must contain role, key_id, public_key, provisioned_at, revoked")
		}
	}
	role, ok := strictStringField(fields["role"])
	if !ok || role != wantRole {
		return invalid("record role is not %q", wantRole)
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
	// Optional amendment E window fields. Absent means merged
	// semantics (active, no window).
	anchor := Anchor{
		Role:              role,
		KeyID:             keyID,
		PublicKey:         pub,
		ProvisionedAtText: provisionedText,
		Revoked:           revoked,
	}
	optionalTime := func(name string) (time.Time, string, bool, bool) {
		rawField, present := fields[name]
		if !present {
			return time.Time{}, "", false, true
		}
		text, ok := strictStringField(rawField)
		if !ok {
			return time.Time{}, "", true, false
		}
		parsed, ok := parseStrictUTC(text)
		return parsed, text, true, ok
	}
	var notBefore, notAfter time.Time
	var hasNotBefore, hasNotAfter bool
	if parsed, text, present, ok := optionalTime("not_before"); !ok {
		return invalid("record not_before is not RFC 3339 UTC")
	} else if present {
		anchor.NotBeforeText = text
		notBefore, hasNotBefore = parsed, true
	}
	if parsed, text, present, ok := optionalTime("not_after"); !ok {
		return invalid("record not_after is not RFC 3339 UTC")
	} else if present {
		anchor.NotAfterText = text
		notAfter, hasNotAfter = parsed, true
	}
	if hasNotBefore && hasNotAfter && !notBefore.Before(notAfter) {
		return invalid("record not_before is not before not_after")
	}
	if rawStatus, present := fields["status"]; present {
		status, ok := strictStringField(rawStatus)
		if !ok || (status != "active" && status != "retiring") {
			return invalid("record status is not active or retiring")
		}
		anchor.Status = status
	}
	_, hasRetireAfter := fields["retire_after"]
	switch anchor.Status {
	case "retiring":
		if !hasRetireAfter {
			return invalid("record retiring requires retire_after")
		}
	case "active":
		if hasRetireAfter {
			return invalid("record active forbids retire_after")
		}
	default: // absent status = merged active semantics
		if hasRetireAfter {
			return invalid("record retire_after requires status retiring")
		}
	}
	if _, text, present, ok := optionalTime("retire_after"); !ok {
		return invalid("record retire_after is not RFC 3339 UTC")
	} else if present {
		anchor.RetireAfterText = text
	}
	return anchor, nil
}
