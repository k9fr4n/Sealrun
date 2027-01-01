// Anti-rollback state persistence.
//
// The state file <state-dir>/catalogue-state.json records the last
// accepted catalogue version, the SHA-256 of its exact payload bytes,
// the signer keyid, and the acceptance time. Semantics are exact and
// fail-closed: no state file accepts and creates state; a higher version
// accepts and atomically persists before returning; equal version with
// the same hash accepts idempotently without rewriting; equal version
// with a different hash, or any lower version, is catalogue_rollback; a
// corrupt state file is catalogue_state_invalid and is never reset,
// repaired or deleted automatically (recovery is an administrator act).
// On every rejection the state file is untouched. Persistence failures
// mean the catalogue is not accepted.
//
// v0.1 assumes a single agent process per state directory; no
// inter-process locking is provided. The state is only as trustworthy as
// the state directory's permissions (ADR 0003).
package catalogue

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	catalogueStateFileName = "catalogue-state.json"
	maxStateFileBytes      = 4 << 10 // 4 KiB
)

type rollbackState struct {
	LastAcceptedVersion uint64 `json:"last_accepted_version"`
	CatalogueSHA256     string `json:"catalogue_sha256"`
	SignerKeyID         string `json:"signer_key_id"`
	AcceptedAt          string `json:"accepted_at"`
}

// statePath returns the state file path for a state directory.
func statePath(stateDir string) string {
	return filepath.Join(stateDir, catalogueStateFileName)
}

// loadState reads and strictly validates the state file. A missing file
// returns (nil, nil) meaning first use. Any other problem — including a
// directory or non-regular file in place of the state file, an oversize
// file, or malformed content — is catalogue_state_invalid and the file
// is left byte-for-byte untouched.
func loadState(stateDir string) (*rollbackState, error) {
	stateInvalid := func(format string, args ...any) error {
		return rejection.New(rejection.CodeCatalogueStateInvalid, format, args...)
	}
	path := statePath(stateDir)
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, stateInvalid("state file: %v", err)
	}
	if info.IsDir() || !info.Mode().IsRegular() {
		return nil, stateInvalid("state file is not a regular file")
	}
	if info.Size() > maxStateFileBytes {
		return nil, stateInvalid("state file exceeds %d bytes", maxStateFileBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, stateInvalid("state file: %v", err)
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxStateFileBytes+1))
	if err != nil {
		return nil, stateInvalid("state file: %v", err)
	}
	if len(data) > maxStateFileBytes {
		return nil, stateInvalid("state file exceeds %d bytes", maxStateFileBytes)
	}
	if err := scanJSON(data, maxJSONDepth); err != nil {
		return nil, stateInvalid("state file: %v", err)
	}
	generic, err := decodeGeneric(data)
	if err != nil {
		return nil, stateInvalid("state file: %v", err)
	}
	if containsNull(generic) {
		return nil, stateInvalid("state file contains null")
	}
	obj, ok := asObject(generic)
	if !ok {
		return nil, stateInvalid("state file is not a JSON object")
	}
	keys := keySet("last_accepted_version", "catalogue_sha256", "signer_key_id", "accepted_at")
	if err := checkObjectKeys(obj, keys, keys); err != nil {
		return nil, stateInvalid("state file: %v", err)
	}
	version, err := uint64Value(obj["last_accepted_version"])
	if err != nil {
		return nil, stateInvalid("last_accepted_version: %v", err)
	}
	if version == 0 {
		return nil, stateInvalid("last_accepted_version must be at least 1")
	}
	hash, ok := asString(obj["catalogue_sha256"])
	if !ok {
		return nil, stateInvalid("catalogue_sha256 is not a string")
	}
	if !isKeyIDForm(hash) {
		return nil, stateInvalid("catalogue_sha256 is malformed")
	}
	signer, ok := asString(obj["signer_key_id"])
	if !ok {
		return nil, stateInvalid("signer_key_id is not a string")
	}
	if !isKeyIDForm(signer) {
		return nil, stateInvalid("signer_key_id is malformed")
	}
	acceptedStr, ok := asString(obj["accepted_at"])
	if !ok {
		return nil, stateInvalid("accepted_at is not a string")
	}
	if _, err := parseIssuedAt(acceptedStr); err != nil {
		return nil, stateInvalid("accepted_at: %v", err)
	}
	return &rollbackState{
		LastAcceptedVersion: version,
		CatalogueSHA256:     hash,
		SignerKeyID:         signer,
		AcceptedAt:          acceptedStr,
	}, nil
}

// persistState atomically writes newState to the state file: a temporary
// file in the same directory (created 0600), full content, fsync, close,
// rename over the destination, then fsync the directory where supported
// (Linux; skipped on Windows, where rename replaces the destination).
// The temporary file is removed on any failure, leaving any previous
// state intact. A failure is catalogue_state_invalid stating that the
// state could not be persisted.
func persistState(stateDir string, newState rollbackState) error {
	persistFail := func(format string, args ...any) error {
		return rejection.New(rejection.CodeCatalogueStateInvalid, "state could not be persisted: %s", fmt.Sprintf(format, args...))
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return persistFail("%v", err)
	}
	content, err := json.Marshal(newState)
	if err != nil {
		return persistFail("%v", err)
	}
	content = append(content, '\n')
	tmp, err := os.CreateTemp(stateDir, catalogueStateFileName+".tmp-*")
	if err != nil {
		return persistFail("%v", err)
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
		return persistFail("%v", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return persistFail("%v", err)
	}
	if err := tmp.Close(); err != nil {
		return persistFail("%v", err)
	}
	if err := os.Rename(tmpName, statePath(stateDir)); err != nil {
		return persistFail("%v", err)
	}
	renamed = true
	syncStateDir(stateDir)
	return nil
}

// syncStateDir fsyncs the state directory where the platform supports
// it (Linux). On other platforms it is a no-op. Errors are deliberately
// not surfaced: the rename has already happened, so reporting failure
// would misstate the persisted state.
func syncStateDir(stateDir string) {
	if runtime.GOOS != "linux" {
		return
	}
	dir, err := os.Open(stateDir)
	if err != nil {
		return
	}
	_ = dir.Sync()
	_ = dir.Close()
}

// applyState applies the anti-rollback semantics for a verified
// catalogue: load prior state, compare, and persist if acceptance
// requires it. now supplies the acceptance timestamp (injectable in
// tests; production uses time.Now().UTC() truncated to seconds).
func applyState(cat *Catalogue, stateDir string, now func() time.Time) error {
	if stateDir == "" {
		return rejection.New(rejection.CodeCatalogueStateInvalid, "state could not be persisted: state directory path is empty")
	}
	prior, err := loadState(stateDir)
	if err != nil {
		return err
	}
	if prior != nil {
		switch {
		case cat.Version < prior.LastAcceptedVersion:
			return rejection.New(rejection.CodeCatalogueRollback, "catalogue version %d is below last accepted version %d", cat.Version, prior.LastAcceptedVersion)
		case cat.Version == prior.LastAcceptedVersion:
			if cat.PayloadSHA256 == prior.CatalogueSHA256 {
				// Idempotent re-presentation: accept without
				// rewriting (the original accepted_at stands,
				// and this works with a read-only state dir).
				return nil
			}
			return rejection.New(rejection.CodeCatalogueRollback, "catalogue version %d was already accepted with different content", cat.Version)
		}
	}
	acceptedAt := now().UTC().Truncate(time.Second).Format(time.RFC3339)
	return persistState(stateDir, rollbackState{
		LastAcceptedVersion: cat.Version,
		CatalogueSHA256:     cat.PayloadSHA256,
		SignerKeyID:         cat.SignerKeyID,
		AcceptedAt:          acceptedAt,
	})
}
