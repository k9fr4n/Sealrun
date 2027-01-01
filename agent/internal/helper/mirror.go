// The helper's mirrored operator revocation state and its
// own emergency file (issue #45 amendment D): the mirror is
// an administrator-ceremony copy of the agent's accepted
// operator envelope, fully verified at startup against the
// recorded signer key and the helper's own anchors, with an
// anti-rollback high-water mark in helper state. The
// emergency file is re-read at every invocation. The helper
// judges the revoked set, never freshness (the agent gates
// freshness before dispatch).
package helper

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
)

const maxMirrorBytes = 512 << 10

var mirrorFields = map[string]bool{
	"format_version":    true,
	"envelope":          true,
	"signer_public_key": true,
	"payload_sha256":    true,
}

// loadMirror loads and verifies the mirrored operator list
// at path. Absent returns present=false with an empty set.
// Any present-but-defective mirror is an error (fail-closed
// startup refusal, including rollback against the recorded
// high-water handled by the caller).
func loadMirror(path string, anchors *operatorauth.AnchorStore, now time.Time) (set verify.EntrySet, present bool, version uint64, hash string, err error) {
	info, lerr := os.Lstat(path)
	if lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return verify.NewEntrySet(nil), false, 0, "", nil
		}
		return verify.EntrySet{}, false, 0, "", fmt.Errorf("mirror cannot be stat-ed")
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxMirrorBytes {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror file is invalid")
	}
	f, oerr := os.Open(path)
	if oerr != nil {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror cannot be read")
	}
	defer func() { _ = f.Close() }()
	data, rerr := io.ReadAll(io.LimitReader(f, maxMirrorBytes+1))
	if rerr != nil || int64(len(data)) > maxMirrorBytes {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror cannot be read")
	}
	if serr := scanJSON(data); serr != nil {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror is malformed")
	}
	fields, ok := objectFields(data, mirrorFields)
	if !ok || len(fields) != len(mirrorFields) {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror fields invalid")
	}
	fv, ok := strictUint64Field(fields["format_version"])
	if !ok || fv != 1 {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror format_version invalid")
	}
	pubText, ok := strictStringField(fields["signer_public_key"])
	if !ok {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror signer_public_key invalid")
	}
	pub, derr := base64.StdEncoding.DecodeString(pubText)
	if derr != nil || len(pub) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(pub) != pubText {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror signer_public_key invalid")
	}
	wantHash, ok := strictStringField(fields["payload_sha256"])
	if !ok || !isLowerHex64Local(wantHash) {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror payload_sha256 invalid")
	}
	envRaw := bytes.TrimSpace(fields["envelope"])
	env, ok := verify.DecodeEnvelope(envRaw)
	if !ok {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror envelope invalid")
	}
	if verify.PayloadSHA256(env.Payload) != wantHash {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror payload hash mismatch")
	}
	if !env.Verify(ed25519.PublicKey(pub)) {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror signature invalid")
	}
	// The signer must be one of the helper's own operator
	// anchors with exactly the recorded public key.
	anchor, found := anchors.Lookup(env.KeyID)
	if !found || !bytes.Equal(append([]byte(nil), anchor.PublicKey...), pub) {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror signer is not a helper operator anchor")
	}
	payload, derr2 := verify.DecodePayload(env.Payload)
	if derr2 != nil {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror payload invalid")
	}
	if payload.RootRole != verify.RoleOperator || payload.SignerKeyID != env.KeyID {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror payload role or signer invalid")
	}
	if err := payload.ValidateSemantics(now); err != nil {
		return verify.EntrySet{}, true, 0, "", fmt.Errorf("mirror payload semantics invalid")
	}
	return verify.NewEntrySet(payload.Entries), true, payload.ListVersion, wantHash, nil
}

func isLowerHex64Local(s string) bool {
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

// loadHelperEmergency reads and parses the helper's own
// emergency file for one invocation. Absent is normal;
// present-but-malformed (including unreadable artefacts)
// reports malformed=true.
func loadHelperEmergency(path string) ([]verify.EmergencyEntry, bool) {
	if path == "" {
		return nil, false
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false
		}
		return nil, true
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > (4<<20) {
		return nil, true
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, true
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil || int64(len(data)) > (4<<20) {
		return nil, true
	}
	entries, perr := verify.ParseEmergency(data)
	if perr != nil {
		return nil, true
	}
	return entries, false
}
