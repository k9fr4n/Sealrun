// The helper state file (issue #40): one JSON file holding
// both the replay records (same fields and retention rule as
// the agent replay store: kept until expiry + 120s skew +
// 3600s grace, pruned only past that bound during a successful
// write) and the idempotency records (request_id -> SHA-256 of
// the exact request frame bytes + recorded outcome, retained
// 3600s).
//
// An exact request_id retry returns the recorded outcome
// without a second dispatch; the same request_id with
// different bytes is helper_rejected. Reservation (replay
// record + pending idempotency record) persists atomically
// before dispatch, so a crash after reservation burns the
// authorisation. Writes use the pinned atomic discipline
// (temporary file in the same directory, fsync, rename, fsync
// directory where supported) with helper-only permissions.
// A corrupt state file is fail-closed at startup and is never
// reset, repaired or deleted.
package helper

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
)

// IdempotencyRetentionSeconds is the pinned retention of
// idempotency records (3600s from completion, or from
// reservation while pending).
const IdempotencyRetentionSeconds = 3600

const (
	maxStateBytes    = 16 << 10 << 10 // 16 MiB
	stateFileVersion = 1

	// Idempotency pending marker: a record whose outcome is
	// not yet finalised has an empty status. A retry hitting
	// a pending record is refused helper_rejected (the
	// authorisation may already have acted) and never causes
	// a second dispatch.
	idemPending = ""
)

// IdempotencyRecord is one idempotency outcome record.
type IdempotencyRecord struct {
	RequestID   string `json:"request_id"`
	FrameSHA256 string `json:"frame_sha256"`
	Status      string `json:"status"` // "", ok, rejected or failed
	ReasonCode  string `json:"reason_code"`
	AuditID     string `json:"audit_id"`
	CompletedAt string `json:"completed_at"`
}

type stateFile struct {
	Version            int                   `json:"version"`
	ReplayRecords      []operatorauth.Record `json:"replay_records"`
	IdempotencyRecords []IdempotencyRecord   `json:"idempotency_records"`
	// Revocation mirror high-water (issue #45 amendment D):
	// optional for backward compatibility with previously
	// seeded state files; both present or both absent.
	RevocationMirrorVersion uint64 `json:"revocation_mirror_version,omitempty"`
	RevocationMirrorHash    string `json:"revocation_mirror_hash,omitempty"`
}

// stateStore is the in-process, mutex-serialised helper state.
// The server handles one request at a time; the mutex is
// defence in depth for tests and shutdown interlocks.
type stateStore struct {
	mu      sync.Mutex
	dir     string
	path    string
	replay  []operatorauth.Record
	idem    []IdempotencyRecord
	corrupt bool
	nowFn   func() time.Time
	// mirror high-water (issue #45 amendment D)
	mirrorVersion uint64
	mirrorHash    string
}

// MirrorHighwater returns the recorded mirror version/hash.
func (s *stateStore) MirrorHighwater() (uint64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mirrorVersion, s.mirrorHash
}

// SetMirrorHighwater persists a newer (or first) mirror
// high-water. Rollback (lower version, or equal version
// with a different hash) is an error and persists nothing.
func (s *stateStore) SetMirrorHighwater(version uint64, hash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if version < s.mirrorVersion || (version == s.mirrorVersion && s.mirrorVersion != 0 && hash != s.mirrorHash) {
		return fmt.Errorf("state: revocation mirror rollback refused")
	}
	if version == s.mirrorVersion && hash == s.mirrorHash {
		return nil
	}
	s.mirrorVersion = version
	s.mirrorHash = hash
	return s.persistLocked(s.replay, s.idem, s.nowFn())
}

// openState loads the state file at path. A missing file is an
// error unless createMissing is set (test seeding and first
// provisioning by an internal constructor only; production
// startup passes false so a missing state file fails closed
// and packaging must provision it). A malformed, truncated,
// oversize or schema-invalid file returns a flagged-corrupt
// store and an error; the file is left byte-for-byte
// untouched.
func openState(path string, createMissing bool, now func() time.Time) (*stateStore, error) {
	if now == nil {
		now = time.Now
	}
	s := &stateStore{dir: filepath.Dir(path), path: path, nowFn: now}
	fail := func(format string, args ...any) (*stateStore, error) {
		s.corrupt = true
		return s, fmt.Errorf("state: %s", fmt.Sprintf(format, args...))
	}
	if path == "" {
		return fail("path is empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			if !createMissing {
				return fail("state file is missing")
			}
			s.replay = []operatorauth.Record{}
			s.idem = []IdempotencyRecord{}
			if err := s.persistLocked(s.replay, s.idem, now()); err != nil {
				return fail("cannot create initial state file")
			}
			return s, nil
		}
		return fail("cannot stat state file")
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return fail("state file is not a regular file")
	}
	if info.Size() > maxStateBytes {
		return fail("state file exceeds %d bytes", maxStateBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return fail("cannot read state file")
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxStateBytes+1))
	if err != nil {
		return fail("cannot read state file")
	}
	if len(data) > maxStateBytes {
		return fail("state file exceeds %d bytes", maxStateBytes)
	}
	replay, idem, mirrorVersion, mirrorHash, derr := decodeStateFile(data)
	if derr != nil {
		return fail("%v", derr)
	}
	s.replay = replay
	s.idem = idem
	s.mirrorVersion = mirrorVersion
	s.mirrorHash = mirrorHash
	return s, nil
}

var stateTopFields = map[string]bool{
	"version":             true,
	"replay_records":      true,
	"idempotency_records": true,
	// Issue #45 amendment D optional mirror high-water.
	"revocation_mirror_version": true,
	"revocation_mirror_hash":    true,
}

var stateReplayFields = map[string]bool{
	"authorisation_id": true,
	"nonce":            true,
	"job_id":           true,
	"operator_key_id":  true,
	"expires_at":       true,
	"reserved_at":      true,
	"outcome_stage":    true,
}

var stateIdemFields = map[string]bool{
	"request_id":   true,
	"frame_sha256": true,
	"status":       true,
	"reason_code":  true,
	"audit_id":     true,
	"completed_at": true,
}

func decodeStateFile(data []byte) ([]operatorauth.Record, []IdempotencyRecord, uint64, string, error) {
	if err := scanJSON(data); err != nil {
		return nil, nil, 0, "", fmt.Errorf("malformed JSON")
	}
	fields, ok := objectFields(data, stateTopFields)
	if !ok {
		return nil, nil, 0, "", fmt.Errorf("top level fields invalid")
	}
	_, hasVersion := fields["version"]
	_, hasReplay := fields["replay_records"]
	_, hasIdem := fields["idempotency_records"]
	_, hasMirrorV := fields["revocation_mirror_version"]
	_, hasMirrorH := fields["revocation_mirror_hash"]
	if !hasVersion || !hasReplay || !hasIdem || hasMirrorV != hasMirrorH {
		return nil, nil, 0, "", fmt.Errorf("top level must contain version, replay_records, idempotency_records and optionally the mirror high-water pair")
	}
	var mirrorVersion uint64
	var mirrorHash string
	if hasMirrorV {
		mv, okv := strictUint64Field(fields["revocation_mirror_version"])
		mh, okh := strictStringField(fields["revocation_mirror_hash"])
		if !okv || !okh || !helperipc.IsLowerHex64(mh) {
			return nil, nil, 0, "", fmt.Errorf("revocation mirror high-water invalid")
		}
		mirrorVersion, mirrorHash = mv, mh
	}
	version, ok := strictUint64Field(fields["version"])
	if !ok || version != stateFileVersion {
		return nil, nil, 0, "", fmt.Errorf("version is not integer 1")
	}
	rawReplay, ok := splitRawArray(fields["replay_records"])
	if !ok {
		return nil, nil, 0, "", fmt.Errorf("replay_records is not an array")
	}
	replay := make([]operatorauth.Record, 0, len(rawReplay))
	seenIDs := map[string]struct{}{}
	seenNonces := map[string]struct{}{}
	for _, raw := range rawReplay {
		rec, err := decodeReplayRecord(raw)
		if err != nil {
			return nil, nil, 0, "", err
		}
		if _, dup := seenIDs[rec.AuthorisationID]; dup {
			return nil, nil, 0, "", fmt.Errorf("duplicate authorisation_id in state")
		}
		if _, dup := seenNonces[rec.Nonce]; dup {
			return nil, nil, 0, "", fmt.Errorf("duplicate nonce in state")
		}
		seenIDs[rec.AuthorisationID] = struct{}{}
		seenNonces[rec.Nonce] = struct{}{}
		replay = append(replay, rec)
	}
	rawIdem, ok := splitRawArray(fields["idempotency_records"])
	if !ok {
		return nil, nil, 0, "", fmt.Errorf("idempotency_records is not an array")
	}
	idem := make([]IdempotencyRecord, 0, len(rawIdem))
	seenRequests := map[string]struct{}{}
	for _, raw := range rawIdem {
		rec, err := decodeIdempotencyRecord(raw)
		if err != nil {
			return nil, nil, 0, "", err
		}
		if _, dup := seenRequests[rec.RequestID]; dup {
			return nil, nil, 0, "", fmt.Errorf("duplicate request_id in state")
		}
		seenRequests[rec.RequestID] = struct{}{}
		idem = append(idem, rec)
	}
	return replay, idem, mirrorVersion, mirrorHash, nil
}

func decodeReplayRecord(raw []byte) (operatorauth.Record, error) {
	invalid := func(msg string) (operatorauth.Record, error) {
		return operatorauth.Record{}, fmt.Errorf("replay record: %s", msg)
	}
	if err := scanJSON(raw); err != nil {
		return invalid("malformed JSON")
	}
	fields, ok := objectFields(raw, stateReplayFields)
	if !ok || len(fields) != len(stateReplayFields) {
		return invalid("must contain exactly the seven pinned fields")
	}
	str := func(name string) (string, bool) { return strictStringField(fields[name]) }
	authID, ok1 := str("authorisation_id")
	nonce, ok2 := str("nonce")
	jobID, ok3 := str("job_id")
	keyID, ok4 := str("operator_key_id")
	expiresAt, ok5 := str("expires_at")
	reservedAt, ok6 := str("reserved_at")
	outcome, ok7 := str("outcome_stage")
	if !ok1 || !helperipc.IsUUIDv4(authID) {
		return invalid("authorisation_id is malformed")
	}
	if !ok2 || !isCanonicalBase64Of32(nonce) {
		return invalid("nonce is not canonical base64 of 32 bytes")
	}
	if !ok3 || !helperipc.IsUUIDv4(jobID) {
		return invalid("job_id is malformed")
	}
	if !ok4 || !helperipc.IsLowerHex64(keyID) {
		return invalid("operator_key_id is malformed")
	}
	if !ok5 {
		return invalid("expires_at is not a string")
	}
	if _, ok := parseStrictUTC(expiresAt); !ok {
		return invalid("expires_at is not RFC 3339 UTC")
	}
	if !ok6 {
		return invalid("reserved_at is not a string")
	}
	if _, ok := parseStrictUTC(reservedAt); !ok {
		return invalid("reserved_at is not RFC 3339 UTC")
	}
	if !ok7 || (outcome != operatorauth.OutcomeReserved && outcome != operatorauth.OutcomeCompleted) {
		return invalid("outcome_stage is not a pinned value")
	}
	return operatorauth.Record{
		AuthorisationID: authID, Nonce: nonce, JobID: jobID,
		OperatorKeyID: keyID, ExpiresAt: expiresAt, ReservedAt: reservedAt,
		OutcomeStage: outcome,
	}, nil
}

func decodeIdempotencyRecord(raw []byte) (IdempotencyRecord, error) {
	invalid := func(msg string) (IdempotencyRecord, error) {
		return IdempotencyRecord{}, fmt.Errorf("idempotency record: %s", msg)
	}
	if err := scanJSON(raw); err != nil {
		return invalid("malformed JSON")
	}
	fields, ok := objectFields(raw, stateIdemFields)
	if !ok || len(fields) != len(stateIdemFields) {
		return invalid("must contain exactly the six pinned fields")
	}
	str := func(name string) (string, bool) { return strictStringField(fields[name]) }
	requestID, ok1 := str("request_id")
	frameSHA, ok2 := str("frame_sha256")
	status, ok3 := str("status")
	reason, ok4 := str("reason_code")
	auditID, ok5 := str("audit_id")
	completedAt, ok6 := str("completed_at")
	if !ok1 || !helperipc.IsUUIDv4(requestID) {
		return invalid("request_id is malformed")
	}
	if !ok2 || !helperipc.IsLowerHex64(frameSHA) {
		return invalid("frame_sha256 is malformed")
	}
	if !ok3 || !ok4 {
		return invalid("status/reason_code is not a string")
	}
	switch status {
	case idemPending:
		// Outcome not yet finalised (crash after reservation).
	case "ok":
		if reason != "" {
			return invalid("ok record carries a reason_code")
		}
	case "rejected", "failed":
		if !helperipc.EmittableReasonCode(reason) {
			return invalid("record reason_code is not emittable")
		}
	default:
		return invalid("status is not pinned")
	}
	if !ok5 || !helperipc.IsUUIDv4(auditID) {
		return invalid("audit_id is malformed")
	}
	if !ok6 {
		return invalid("completed_at is not a string")
	}
	if _, ok := parseStrictUTC(completedAt); !ok {
		return invalid("completed_at is not RFC 3339 UTC")
	}
	return IdempotencyRecord{
		RequestID: requestID, FrameSHA256: frameSHA, Status: status,
		ReasonCode: reason, AuditID: auditID, CompletedAt: completedAt,
	}, nil
}

func isCanonicalBase64Of32(s string) bool {
	// Canonical standard base64 with padding, exactly 32 bytes:
	// decode-then-re-encode must reproduce s byte for byte.
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	if base64.StdEncoding.EncodeToString(decoded) != s {
		return false
	}
	return len(decoded) == 32
}

// ReplayHit reports whether either replay index already holds
// the authorisation.
func (s *stateStore) ReplayHit(authorisationID, nonce string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.replayHitLocked(authorisationID, nonce)
}

func (s *stateStore) replayHitLocked(authorisationID, nonce string) bool {
	for _, rec := range s.replay {
		if rec.AuthorisationID == authorisationID || rec.Nonce == nonce {
			return true
		}
	}
	return false
}

// IdempotencyLookup returns the record for requestID, if any.
func (s *stateStore) IdempotencyLookup(requestID string) (IdempotencyRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range s.idem {
		if rec.RequestID == requestID {
			return rec, true
		}
	}
	return IdempotencyRecord{}, false
}

// Reserve atomically persists a replay record plus the pending
// idempotency record for this request before any dispatch.
// replayed=true means either replay index hit and nothing was
// written. Pruning past the retention bounds happens only as
// part of this successful write.
func (s *stateStore) Reserve(replay operatorauth.Record, pending IdempotencyRecord) (replayed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return false, fmt.Errorf("state: store is corrupt")
	}
	if s.replayHitLocked(replay.AuthorisationID, replay.Nonce) {
		return true, nil
	}
	// A pending/final record for the same request_id with a
	// different frame is an idempotency conflict handled by
	// the pipeline before reservation; reaching here with an
	// existing record is a programming error, so fail closed.
	for _, rec := range s.idem {
		if rec.RequestID == pending.RequestID {
			return false, fmt.Errorf("state: idempotency record already exists")
		}
	}
	now := s.nowFn().UTC()
	nextReplay := pruneReplay(s.replay, now)
	nextReplay = append(nextReplay, replay)
	nextIdem := pruneIdem(s.idem, now)
	nextIdem = append(nextIdem, pending)
	if err := s.persistLocked(nextReplay, nextIdem, now); err != nil {
		return false, err
	}
	s.replay = nextReplay
	s.idem = nextIdem
	return false, nil
}

// Finalise replaces the pending idempotency record with its
// outcome and persists atomically, pruning past bounds.
func (s *stateStore) Finalise(final IdempotencyRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return fmt.Errorf("state: store is corrupt")
	}
	found := false
	next := make([]IdempotencyRecord, 0, len(s.idem))
	for _, rec := range s.idem {
		if rec.RequestID == final.RequestID {
			if rec.Status != idemPending {
				return fmt.Errorf("state: idempotency record already finalised")
			}
			next = append(next, final)
			found = true
		} else {
			next = append(next, rec)
		}
	}
	if !found {
		return fmt.Errorf("state: pending idempotency record missing")
	}
	now := s.nowFn().UTC()
	nextReplay := pruneReplay(s.replay, now)
	nextIdem := pruneIdem(next, now)
	// The just-finalised record is never pruned by this write
	// (its completion is now, inside retention), and its
	// replay record shares the same reservation instant;
	// pruneReplay keeps unexpired records by construction.
	if err := s.persistLocked(nextReplay, nextIdem, now); err != nil {
		return err
	}
	s.replay = nextReplay
	s.idem = nextIdem
	return nil
}

// pruneReplay drops records past expiry + skew + grace. At
// exactly the bound the record is kept (same rule as the agent
// store).
func pruneReplay(records []operatorauth.Record, now time.Time) []operatorauth.Record {
	out := make([]operatorauth.Record, 0, len(records))
	for _, rec := range records {
		expiresAt, ok := parseStrictUTC(rec.ExpiresAt)
		if !ok {
			out = append(out, rec)
			continue
		}
		bound := expiresAt.Add(operatorauth.ClockSkew).
			Add(time.Duration(operatorauth.ReplayGraceSeconds) * time.Second)
		if now.After(bound) {
			continue
		}
		out = append(out, rec)
	}
	return out
}

// pruneIdem drops records past completion + 3600s. At exactly
// the bound the record is kept.
func pruneIdem(records []IdempotencyRecord, now time.Time) []IdempotencyRecord {
	out := make([]IdempotencyRecord, 0, len(records))
	for _, rec := range records {
		completedAt, ok := parseStrictUTC(rec.CompletedAt)
		if !ok {
			out = append(out, rec)
			continue
		}
		bound := completedAt.Add(time.Duration(IdempotencyRetentionSeconds) * time.Second)
		if now.After(bound) {
			continue
		}
		out = append(out, rec)
	}
	return out
}

// persistLocked atomically writes the state file: temporary
// file in the same directory (0600), fsync, rename, fsync
// directory where supported.
func (s *stateStore) persistLocked(replay []operatorauth.Record, idem []IdempotencyRecord, _ time.Time) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("state: store could not be persisted")
	}
	if replay == nil {
		replay = []operatorauth.Record{}
	}
	if idem == nil {
		idem = []IdempotencyRecord{}
	}
	content, err := json.Marshal(stateFile{
		Version: stateFileVersion, ReplayRecords: replay, IdempotencyRecords: idem,
		RevocationMirrorVersion: s.mirrorVersion, RevocationMirrorHash: s.mirrorHash,
	})
	if err != nil {
		return fmt.Errorf("state: store could not be persisted")
	}
	content = append(content, '\n')
	tmp, err := os.CreateTemp(s.dir, "state.json.tmp-*")
	if err != nil {
		return fmt.Errorf("state: store could not be persisted")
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
		return fmt.Errorf("state: store could not be persisted")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("state: store could not be persisted")
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("state: store could not be persisted")
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("state: store could not be persisted")
	}
	renamed = true
	syncStateDir(s.dir)
	return nil
}

func syncStateDir(dir string) {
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
