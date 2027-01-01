// The helper audit log (issue #40, chained in phase 3): its
// own append-only JSONL log with exactly the 22 pinned
// fields per entry (the merged 18-field schema at version 2
// plus seq, prev_hash, checkpoint_signature, entry_hash),
// one object per line, hash-chained with signed checkpoints
// under the helper audit-signing key, size-based rotation,
// and a persisted head anchor — the identical constructions
// as the agent log, applied to the helper schema through the
// shared auditchain engine. Fields that were not
// authenticated are empty strings or zero. Parameter values
// beyond the allowlisted service_name itself never appear.
//
// Accounting: one refusal entry per refused request, one
// intent entry before dispatch and one outcome entry after,
// and one entry for an exact idempotent retry naming the
// original audit id. If the intent entry cannot be written,
// the operation does not happen. If the outcome entry cannot
// be written, the response reports failure, the authorisation
// stays burned, and the helper stops accepting new requests
// (exiting 3). History is never truncated or rewritten
// except by the pinned rotation/retention discipline.
package helper

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// AuditSchemaVersion is the pinned helper audit schema
// version, stated in docs/privileged-helper.md.
const AuditSchemaVersion = 2

// Helper audit rotation limits: the same size limit and
// retention count as the merged agent log defaults (the
// helper has no policy file; sibling b deferred rotation to
// the audit-chain issue, which pins these values).
const (
	helperAuditMaxSizeBytes = 10 << 20 // 10 MiB
	helperAuditMaxFiles     = 5
)

// Audit events.
const (
	EventRefusal         = "refusal"
	EventIntent          = "intent"
	EventOutcome         = "outcome"
	EventIdempotentRetry = "idempotent_retry"
)

// AuditEntry is one helper audit log line: exactly the 22
// pinned fields. The four chain fields are stamped by the
// writer; builders leave them zero.
type AuditEntry struct {
	SchemaVersion       int    `json:"schema_version"`
	TS                  string `json:"ts"`
	AuditID             string `json:"audit_id"`
	RequestID           string `json:"request_id"`
	JobID               string `json:"job_id"`
	Operation           string `json:"operation"`
	CommandID           string `json:"command_id"`
	ServiceName         string `json:"service_name"`
	CatalogueVersion    uint64 `json:"catalogue_version"`
	OperatorKeyID       string `json:"operator_key_id"`
	AuthorisationID     string `json:"authorisation_id"`
	ParametersSHA256    string `json:"parameters_sha256"`
	Peer                string `json:"peer"`
	Event               string `json:"event"`
	Status              string `json:"status"`
	ReasonCode          string `json:"reason_code"`
	DurationMs          int64  `json:"duration_ms"`
	HelperVersion       string `json:"helper_version"`
	Seq                 uint64 `json:"seq"`
	PrevHash            string `json:"prev_hash"`
	CheckpointSignature string `json:"checkpoint_signature"`
	EntryHash           string `json:"entry_hash"`
}

func entryValues(entry AuditEntry) map[string]any {
	return map[string]any{
		"schema_version":       int64(entry.SchemaVersion),
		"ts":                   entry.TS,
		"audit_id":             entry.AuditID,
		"request_id":           entry.RequestID,
		"job_id":               entry.JobID,
		"operation":            entry.Operation,
		"command_id":           entry.CommandID,
		"service_name":         entry.ServiceName,
		"catalogue_version":    entry.CatalogueVersion,
		"operator_key_id":      entry.OperatorKeyID,
		"authorisation_id":     entry.AuthorisationID,
		"parameters_sha256":    entry.ParametersSHA256,
		"peer":                 entry.Peer,
		"event":                entry.Event,
		"status":               entry.Status,
		"reason_code":          entry.ReasonCode,
		"duration_ms":          entry.DurationMs,
		"helper_version":       entry.HelperVersion,
		"seq":                  entry.Seq,
		"prev_hash":            entry.PrevHash,
		"checkpoint_signature": entry.CheckpointSignature,
		"entry_hash":           entry.EntryHash,
	}
}

// auditLog is the chained helper audit writer.
type auditLog struct {
	w    *auditchain.Writer
	path string
}

// openAuditLog verifies the retained helper chain (including
// checkpoint signatures under the helper audit-signing key
// and the head anchor), migrates a legacy v1 set by
// appending its binding checkpoint, and opens the log for
// chained appends. A broken chain fails closed: the error is
// the typed auditchain chain error and the file is left
// untouched. A missing log is created on open (genesis is
// deferred to the first write, which is the startup
// checkpoint the server writes immediately after open).
func openAuditLog(path string, priv ed25519.PrivateKey, pub ed25519.PublicKey, nowFn func() time.Time) (*auditLog, error) {
	fp := auditchain.Fingerprint(pub)
	w, err := auditchain.OpenWriter(auditchain.WriterConfig{
		Schema:            auditchain.HelperSchema(),
		LogPath:           path,
		MaxSizeBytes:      helperAuditMaxSizeBytes,
		MaxFiles:          helperAuditMaxFiles,
		Keys:              map[string]ed25519.PublicKey{fp: pub},
		Signer:            priv,
		SignerFingerprint: fp,
		RequireSigner:     true,
		Version:           buildinfo.Version,
		Now:               nowFn,
		NewCheckpointID:   newAuditEntryID,
	})
	if err != nil {
		return nil, err
	}
	return &auditLog{w: w, path: path}, nil
}

// Write appends one entry chained, syncs it and updates the
// head anchor before returning. Any failure is an error: the
// caller must treat the log as broken (no dispatch after
// intent failure; stop accepting after outcome failure). A
// broken external tail is a typed auditchain chain error.
func (l *auditLog) Write(entry AuditEntry) error {
	if l == nil || l.w == nil {
		return fmt.Errorf("audit: log is unavailable")
	}
	if entry.SchemaVersion != AuditSchemaVersion {
		entry.SchemaVersion = AuditSchemaVersion
	}
	return l.w.Write(entryValues(entry))
}

// WriteCheckpoint appends one helper checkpoint entry.
func (l *auditLog) WriteCheckpoint(kind string) error {
	if l == nil || l.w == nil {
		return fmt.Errorf("audit: log is unavailable")
	}
	return l.w.WriteCheckpoint(kind)
}

// Close closes the log writer.
func (l *auditLog) Close() error {
	if l == nil || l.w == nil {
		return nil
	}
	return l.w.Close()
}

// newAuditEntryID returns a fresh UUIDv4 for an audit entry.
func newAuditEntryID() string {
	id, err := helperipc.NewUUIDv4()
	if err != nil {
		// crypto/rand failure is catastrophic; there is no
		// honest fallback identifier. Return the nil UUID
		// form so callers still write a well-formed entry;
		// startup would already have failed on a broken RNG
		// in practice.
		return helperipc.NilUUIDv4
	}
	return id
}

// baseEntry builds the common entry skeleton for one request.
// ts and duration are filled by finish.
func baseEntry(peer string, now time.Time) AuditEntry {
	return AuditEntry{
		SchemaVersion: AuditSchemaVersion,
		TS:            now.UTC().Format(time.RFC3339Nano),
		AuditID:       newAuditEntryID(),
		Peer:          peer,
		HelperVersion: buildinfo.Version,
	}
}

// ---------------------------------------------------------------------
// Helper audit-signing key (phase 3): generated on first
// helper start inside helper state, private key 0600 in the
// helper-owned directory (the agent has no access), public
// key published atomically at the agent-readable location in
// canonical base64 form. The key authorises nothing: it
// attests only to helper audit heads and is distinct from
// every trust root.
// ---------------------------------------------------------------------

const helperAuditSigningKeyFileName = "audit-signing.key"

// loadOrCreateAuditSigningKey loads the helper audit-signing
// private key from stateDir, generating and persisting it
// (0600, atomic) on first start, and publishes/reconciles the
// public key at pubPath: missing is (re)published atomically;
// a present key that does not match the private key is an
// error, never silently overwritten with a different key.
func loadOrCreateAuditSigningKey(stateDir, pubPath string) (ed25519.PrivateKey, ed25519.PublicKey, string, error) {
	keyPath := filepath.Join(stateDir, helperAuditSigningKeyFileName)
	var priv ed25519.PrivateKey
	data, err := os.ReadFile(keyPath)
	switch {
	case err == nil:
		parsed, ok := parseHelperPrivateKey(data)
		if !ok {
			return nil, nil, "", fmt.Errorf("audit: signing key file is malformed")
		}
		priv = parsed
	case os.IsNotExist(err):
		_, generated, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return nil, nil, "", fmt.Errorf("audit: signing key generation failed")
		}
		der, merr := x509.MarshalPKCS8PrivateKey(generated)
		if merr != nil {
			return nil, nil, "", fmt.Errorf("audit: signing key generation failed")
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if pemBytes == nil {
			return nil, nil, "", fmt.Errorf("audit: signing key generation failed")
		}
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return nil, nil, "", fmt.Errorf("audit: signing key could not be persisted")
		}
		if err := writeFileAtomic0600(stateDir, helperAuditSigningKeyFileName, pemBytes); err != nil {
			return nil, nil, "", fmt.Errorf("audit: signing key could not be persisted")
		}
		priv = generated
	default:
		return nil, nil, "", fmt.Errorf("audit: signing key cannot be read")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, nil, "", fmt.Errorf("audit: signing key is malformed")
	}
	fp := auditchain.Fingerprint(pub)
	formed, ok := auditchain.FormatPublicKey(pub)
	if !ok {
		return nil, nil, "", fmt.Errorf("audit: signing key is malformed")
	}
	if err := publishAuditPublicKey(pubPath, formed); err != nil {
		return nil, nil, "", err
	}
	return priv, pub, fp, nil
}

func publishAuditPublicKey(pubPath string, formed []byte) error {
	if pubPath == "" {
		return fmt.Errorf("audit: published key path is empty")
	}
	existing, err := os.ReadFile(pubPath)
	switch {
	case err == nil:
		if string(existing) == string(formed) {
			return chgrpPublishedKey(pubPath)
		}
		return fmt.Errorf("audit_chain_invalid: published audit public key does not match the signing key")
	case !os.IsNotExist(err):
		return fmt.Errorf("audit: published public key cannot be read")
	}
	dir := filepath.Dir(pubPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("audit: published public key could not be persisted")
	}
	if err := writeFileAtomicMode(dir, filepath.Base(pubPath), formed, 0o640); err != nil {
		return fmt.Errorf("audit: published public key could not be persisted")
	}
	return chgrpPublishedKey(pubPath)
}

// chgrpPublishedKey sets the published file's group to the
// agent's group (sealrun) so the pinned 0640 mode grants the
// agent read access — the same chgrp the helper performs for
// its IPC socket (it is a member of sealrun for exactly this
// purpose). Best-effort where the group does not exist (unit
// tests on developer machines); a failed chgrp on a system
// that has the group is a persistence error.
func chgrpPublishedKey(pubPath string) error {
	grp, err := user.LookupGroup("sealrun")
	if err != nil {
		return nil
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		return nil
	}
	if err := os.Chown(pubPath, -1, gid); err != nil {
		return fmt.Errorf("audit: published public key could not be persisted")
	}
	return nil
}

// parseHelperPrivateKey validates canonical PEM PKCS#8
// Ed25519 exactly as the identity package does (local copy:
// the helper must not import identity).
func parseHelperPrivateKey(content []byte) (ed25519.PrivateKey, bool) {
	if len(content) == 0 || len(content) > 4<<10 {
		return nil, false
	}
	for _, b := range content {
		if b == '\r' {
			return nil, false
		}
	}
	if content[len(content)-1] != '\n' {
		return nil, false
	}
	block, rest := pem.Decode(content)
	if block == nil || len(rest) != 0 || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 {
		return nil, false
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, false
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(priv) != ed25519.PrivateKeySize {
		return nil, false
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || string(priv[ed25519.SeedSize:]) != string(pub) {
		return nil, false
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, false
	}
	canonical := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if string(canonical) != string(content) {
		return nil, false
	}
	return append(ed25519.PrivateKey(nil), priv...), true
}

func writeFileAtomic0600(dir, name string, content []byte) error {
	return writeFileAtomicMode(dir, name, content, 0o600)
}

func writeFileAtomicMode(dir, name string, content []byte, mode os.FileMode) error {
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
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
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
	auditchain.SyncDir(dir)
	return nil
}
