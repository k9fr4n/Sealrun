package updateverify

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
)

// MaxApprovalBytes caps the manual approval file (amendment H).
const MaxApprovalBytes = 4 << 10

// MaxApprovalWindow caps the approval validity window.
const MaxApprovalWindow = 7 * 24 * time.Hour

// Approval is a strictly decoded administrator approval for one
// exact manifest.
type Approval struct {
	Version               string
	BuildNumber           uint64
	ManifestPayloadSHA256 string
	ApprovedAt            time.Time
	ExpiresAt             time.Time
}

// ApprovalState classifies an approval-file load. Only
// ApprovalMatched may install.
type ApprovalState int

const (
	ApprovalAbsent ApprovalState = iota
	ApprovalMatched
	ApprovalMismatch // names a different version, build or hash
	ApprovalExpired
	ApprovalMalformed
)

var approvalFields = map[string]bool{
	"version": true, "build_number": true,
	"manifest_payload_sha256": true, "approved_at": true, "expires_at": true,
}

// LoadApproval reads and strictly validates the approval file
// at path against one exact manifest (version, build, payload
// hash) at now. A missing file is ApprovalAbsent; a present but
// defective file is ApprovalMalformed. Symlinks are refused.
func LoadApproval(path, wantVersion string, wantBuild uint64, wantHash string, now time.Time) (*Approval, ApprovalState) {
	data, absent, malformed := readGuarded(path, MaxApprovalBytes)
	if absent {
		return nil, ApprovalAbsent
	}
	if malformed {
		return nil, ApprovalMalformed
	}
	fields, ok := strictObject(data, approvalFields)
	if !ok || len(fields) != len(approvalFields) {
		return nil, ApprovalMalformed
	}
	version, ok1 := strictString(fields["version"])
	hash, ok2 := strictString(fields["manifest_payload_sha256"])
	build, ok3 := strictUintInRange(fields["build_number"], 1, buildinfo.MaxBuildNumber)
	approvedText, ok4 := strictString(fields["approved_at"])
	expiresText, ok5 := strictString(fields["expires_at"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return nil, ApprovalMalformed
	}
	encoded, formOK := buildinfo.EncodeVersionBuild(version)
	if !formOK || encoded != build || !IsLowerHex64(hash) {
		return nil, ApprovalMalformed
	}
	approvedAt, ok1 := parseStrictUTC(approvedText)
	expiresAt, ok2 := parseStrictUTC(expiresText)
	if !ok1 || !ok2 || !expiresAt.After(approvedAt) || expiresAt.Sub(approvedAt) > MaxApprovalWindow {
		return nil, ApprovalMalformed
	}
	ap := &Approval{
		Version:               version,
		BuildNumber:           build,
		ManifestPayloadSHA256: hash,
		ApprovedAt:            approvedAt,
		ExpiresAt:             expiresAt,
	}
	if now.After(expiresAt) {
		return ap, ApprovalExpired
	}
	if version != wantVersion || build != wantBuild || hash != wantHash {
		return ap, ApprovalMismatch
	}
	return ap, ApprovalMatched
}

func readGuarded(path string, maxBytes int64) (data []byte, absent bool, malformed bool) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, true, false
		}
		return nil, false, true
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, false, true
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, true
	}
	defer func() { _ = f.Close() }()
	data, err = io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false, true
	}
	return data, false, false
}

// MirrorFields are the exact fields of a revocation mirror
// file (amendment C): the same shape the helper already uses
// for its operator mirror.
var mirrorFields = map[string]bool{
	"format_version": true, "envelope": true,
	"signer_public_key": true, "payload_sha256": true,
}

// Mirror is a parsed revocation mirror file. Semantic payload
// verification (role, signer, freshness) is the caller's job
// with the revocation verify package.
type Mirror struct {
	FormatVersion   uint64
	Envelope        json.RawMessage
	SignerPublicKey []byte
	PayloadSHA256   string
}

// ParseMirror strictly parses mirror file bytes: exact field
// set, format_version 1, canonical base64 32-byte signer key,
// 64-lowercase-hex payload hash.
func ParseMirror(data []byte) (*Mirror, error) {
	fields, ok := strictObject(data, mirrorFields)
	if !ok || len(fields) != len(mirrorFields) {
		return nil, fmt.Errorf("updateverify: mirror shape is invalid")
	}
	fv, ok := strictUintInRange(fields["format_version"], 1, 1)
	if !ok {
		return nil, fmt.Errorf("updateverify: mirror format_version is invalid")
	}
	pubText, ok := strictString(fields["signer_public_key"])
	if !ok {
		return nil, fmt.Errorf("updateverify: mirror signer_public_key is invalid")
	}
	pub, ok := canonicalStdBase64(pubText)
	if !ok || len(pub) != 32 {
		return nil, fmt.Errorf("updateverify: mirror signer_public_key is invalid")
	}
	hash, ok := strictString(fields["payload_sha256"])
	if !ok || !IsLowerHex64(hash) {
		return nil, fmt.Errorf("updateverify: mirror payload_sha256 is invalid")
	}
	envRaw := fields["envelope"]
	if len(envRaw) == 0 || envRaw[0] != '{' {
		return nil, fmt.Errorf("updateverify: mirror envelope is invalid")
	}
	dup := json.RawMessage(copiedBytes(envRaw))
	return &Mirror{FormatVersion: fv, Envelope: dup, SignerPublicKey: pub, PayloadSHA256: hash}, nil
}

func copiedBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
