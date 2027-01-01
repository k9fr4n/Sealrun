// Persistent single-use replay store for operator
// authorisations (pinned in docs/operator-authorisation.md).
//
// One JSON file in the existing state directory
// (<state>/operator-authorisation-replay.json):
//
//	{"records":[{"authorisation_id":...,"nonce":...,"job_id":...,
//	"operator_key_id":...,"expires_at":...,"reserved_at":...,
//	"outcome_stage":"reserved"}]}
//
// Each record contains exactly the seven fields above. Records
// are indexed by authorisation_id and by nonce; a hit on either
// index is a replay. Reservation is serialised in-process and
// the store write (temporary file in the same directory, fsync,
// rename, fsync directory where supported, mode 0600) completes
// before any dispatch, so a crash after reservation burns the
// authorisation and reuse is impossible. A record is kept until
// at least expires_at + 120s skew + 3600s grace; pruning removes
// only records past that bound and only during a successful
// store write. A corrupt store is fail-closed for sensitive work
// (job_state_invalid), is never automatically reset, repaired or
// deleted, and read-only operation continues.
package operatorauth

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Outcome stages recorded in the store. This issue writes only
// OutcomeReserved; OutcomeCompleted is recognised on load so a
// later sibling can distinguish reserved from completed without
// a format change. Once reserved, an authorisation is never
// usable again whatever the stage.
const (
	OutcomeReserved    = "reserved"
	OutcomeCompleted   = "completed"
	ReplayGraceSeconds = 3600
)

const (
	maxReplayStoreBytes = 16 << 10 << 10 // 16 MiB
	replayFileName      = "operator-authorisation-replay.json"
)

// Record is one replay-store reservation.
type Record struct {
	AuthorisationID string `json:"authorisation_id"`
	Nonce           string `json:"nonce"`
	JobID           string `json:"job_id"`
	OperatorKeyID   string `json:"operator_key_id"`
	ExpiresAt       string `json:"expires_at"`
	ReservedAt      string `json:"reserved_at"`
	OutcomeStage    string `json:"outcome_stage"`
}

type replayFile struct {
	Records []Record `json:"records"`
}

// ReplayStore is the in-process, mutex-serialised replay store.
type ReplayStore struct {
	mu      sync.Mutex
	dir     string
	path    string
	records []Record
	corrupt bool
	nowFn   func() time.Time
}

// stateInvalid builds the existing state code used for every
// replay-store failure: the store is anti-replay state.
func stateInvalid(format string, args ...any) error {
	return rejection.New(rejection.CodeJobStateInvalid, "operator authorisation replay store: %s", fmt.Sprintf(format, args...))
}

// OpenReplayStore loads the replay store under stateDir. An
// absent file is an empty store. A malformed, truncated,
// oversize or schema-invalid file returns a flagged-corrupt
// store (Corrupt() true) and a job_state_invalid error; the file
// is left byte-for-byte untouched.
func OpenReplayStore(stateDir string, now func() time.Time) (*ReplayStore, error) {
	if now == nil {
		now = time.Now
	}
	s := &ReplayStore{nowFn: now}
	fail := func(format string, args ...any) (*ReplayStore, error) {
		s.corrupt = true
		return s, stateInvalid(format, args...)
	}
	if stateDir == "" {
		return fail("state directory is empty")
	}
	s.dir = stateDir
	s.path = filepath.Join(stateDir, replayFileName)
	info, err := os.Lstat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.records = []Record{}
			return s, nil
		}
		return fail("cannot stat store file")
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return fail("store file is not a regular file")
	}
	if info.Size() > maxReplayStoreBytes {
		return fail("store file exceeds %d bytes", maxReplayStoreBytes)
	}
	file, err := os.Open(s.path)
	if err != nil {
		return fail("cannot read store file")
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxReplayStoreBytes+1))
	if err != nil {
		return fail("cannot read store file")
	}
	if len(data) > maxReplayStoreBytes {
		return fail("store file exceeds %d bytes", maxReplayStoreBytes)
	}
	records, err := decodeReplayFile(data)
	if err != nil {
		return fail("%v", err)
	}
	s.records = records
	return s, nil
}

var replayFileFields = map[string]bool{"records": true}

var recordFields = map[string]bool{
	"authorisation_id": true,
	"nonce":            true,
	"job_id":           true,
	"operator_key_id":  true,
	"expires_at":       true,
	"reserved_at":      true,
	"outcome_stage":    true,
}

func decodeReplayFile(data []byte) ([]Record, error) {
	if err := scanJSON(data); err != nil {
		return nil, fmt.Errorf("malformed JSON")
	}
	fields, ok := objectFields(data, replayFileFields)
	if !ok || len(fields) != 1 {
		return nil, fmt.Errorf("top level must contain exactly records")
	}
	raws, ok := splitRawArray(fields["records"])
	if !ok {
		return nil, fmt.Errorf("records is not an array")
	}
	records := make([]Record, 0, len(raws))
	seenIDs := map[string]struct{}{}
	seenNonces := map[string]struct{}{}
	for _, raw := range raws {
		rec, err := decodeRecord(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seenIDs[rec.AuthorisationID]; dup {
			return nil, fmt.Errorf("duplicate authorisation_id in store")
		}
		if _, dup := seenNonces[rec.Nonce]; dup {
			return nil, fmt.Errorf("duplicate nonce in store")
		}
		seenIDs[rec.AuthorisationID] = struct{}{}
		seenNonces[rec.Nonce] = struct{}{}
		records = append(records, rec)
	}
	return records, nil
}

func decodeRecord(raw []byte) (Record, error) {
	invalid := func(msg string) (Record, error) { return Record{}, fmt.Errorf("record: %s", msg) }
	if err := scanJSON(raw); err != nil {
		return invalid("malformed JSON")
	}
	fields, ok := objectFields(raw, recordFields)
	if !ok || len(fields) != len(recordFields) {
		return invalid("must contain exactly the seven pinned fields")
	}
	str := func(name string) (string, bool) { return strictStringField(fields[name]) }
	authorisationID, ok1 := str("authorisation_id")
	nonce, ok2 := str("nonce")
	jobID, ok3 := str("job_id")
	operatorKeyID, ok4 := str("operator_key_id")
	expiresAt, ok5 := str("expires_at")
	reservedAt, ok6 := str("reserved_at")
	outcome, ok7 := str("outcome_stage")
	if !ok1 || !isUUIDv4(authorisationID) {
		return invalid("authorisation_id is malformed")
	}
	if !ok2 {
		return invalid("nonce is not a string")
	}
	nonceBytes, err := canonicalBase64(nonce)
	if err != nil || len(nonceBytes) != 32 {
		return invalid("nonce is not canonical base64 of 32 bytes")
	}
	if !ok3 || !isUUIDv4(jobID) {
		return invalid("job_id is malformed")
	}
	if !ok4 || !isLowerHex64(operatorKeyID) {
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
	if !ok7 || (outcome != OutcomeReserved && outcome != OutcomeCompleted) {
		return invalid("outcome_stage is not a pinned value")
	}
	return Record{
		AuthorisationID: authorisationID,
		Nonce:           nonce,
		JobID:           jobID,
		OperatorKeyID:   operatorKeyID,
		ExpiresAt:       expiresAt,
		ReservedAt:      reservedAt,
		OutcomeStage:    outcome,
	}, nil
}

// Corrupt reports whether the store file was malformed at load.
// A corrupt store refuses every sensitive reservation and is
// never reset, repaired or deleted by this package.
func (s *ReplayStore) Corrupt() bool { return s != nil && s.corrupt }

// Count returns the number of stored records.
func (s *ReplayStore) Count() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

// containsLocked reports whether either replay index hits.
func (s *ReplayStore) containsLocked(authorisationID, nonce string) bool {
	for _, rec := range s.records {
		if rec.AuthorisationID == authorisationID || rec.Nonce == nonce {
			return true
		}
	}
	return false
}

// Check reports whether authorisationID or nonce is already
// reserved. corrupt=true means the store cannot be trusted and
// the caller must fail closed (job_state_invalid) without
// dispatching.
func (s *ReplayStore) Check(authorisationID, nonce string) (replayed, corrupt bool) {
	if s == nil {
		return false, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return false, true
	}
	return s.containsLocked(authorisationID, nonce), false
}

// Reserve atomically persists rec unless either replay index
// already hits. Pruning of records past expiry+skew+grace
// happens only as part of this successful write. On any
// persistence failure nothing is recorded in memory and the
// previous file (if any) is untouched. reserved/outcome fields
// of rec are the caller's; OutcomeStage is set to "reserved" by
// VerifyAndReserve before calling.
func (s *ReplayStore) Reserve(rec Record) (replayed bool, err error) {
	if s == nil {
		return false, stateInvalid("replay store is unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return false, stateInvalid("replay store is corrupt")
	}
	if s.containsLocked(rec.AuthorisationID, rec.Nonce) {
		return true, nil
	}
	now := s.nowFn().UTC()
	next := make([]Record, 0, len(s.records)+1)
	for _, existing := range s.records {
		if prunable(existing, now) {
			continue
		}
		next = append(next, existing)
	}
	next = append(next, rec)
	if err := s.persistLocked(next); err != nil {
		return false, err
	}
	s.records = next
	return false, nil
}

// prunable reports whether rec is past expires_at + skew +
// grace. At exactly the bound the record is kept.
func prunable(rec Record, now time.Time) bool {
	expiresAt, ok := parseStrictUTC(rec.ExpiresAt)
	if !ok {
		return false
	}
	bound := expiresAt.Add(ClockSkew).Add(time.Duration(ReplayGraceSeconds) * time.Second)
	return now.After(bound)
}

// persistLocked atomically writes records: temporary file in the
// same directory (0600), fsync, rename, fsync directory where
// supported. The caller holds mu.
func (s *ReplayStore) persistLocked(records []Record) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return stateInvalid("store could not be persisted")
	}
	content, err := json.Marshal(replayFile{Records: records})
	if err != nil {
		return stateInvalid("store could not be persisted")
	}
	content = append(content, '\n')
	tmp, err := os.CreateTemp(s.dir, replayFileName+".tmp-*")
	if err != nil {
		return stateInvalid("store could not be persisted")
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
		return stateInvalid("store could not be persisted")
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return stateInvalid("store could not be persisted")
	}
	if err := tmp.Close(); err != nil {
		return stateInvalid("store could not be persisted")
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return stateInvalid("store could not be persisted")
	}
	renamed = true
	syncReplayDir(s.dir)
	return nil
}

func syncReplayDir(dir string) {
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

// RecordFor builds the reservation record for a verified
// payload. reservedAt is now truncated to seconds (RFC 3339 UTC).
func RecordFor(p *Payload, now time.Time) Record {
	return Record{
		AuthorisationID: p.AuthorisationID,
		Nonce:           p.Nonce,
		JobID:           p.JobID,
		OperatorKeyID:   p.OperatorKeyID,
		ExpiresAt:       p.ExpiresAtText,
		ReservedAt:      now.UTC().Truncate(time.Second).Format(time.RFC3339),
		OutcomeStage:    OutcomeReserved,
	}
}
