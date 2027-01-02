package jobstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// DecisionKind is the outcome kind returned by DecideAndPersist.
// The caller (cli) maps them onto the jobs.Store admission
// outcomes: Accept ->
// Admitted, DuplicateTerminal/DuplicateInFlight ->
// DuplicateKnown, DuplicateConflict/NonceReuse ->
// DuplicateConflict, AtCapacity/Degraded -> the caller audits
// job_state_invalid and returns QueueFull, Paused -> QueueFull
// with no audit entry (deferral, not rejection).
type DecisionKind int

const (
	DecisionAccept DecisionKind = iota
	DecisionDuplicateTerminal
	DecisionDuplicateInFlight
	DecisionDuplicateConflict
	DecisionNonceReuse
	DecisionAtCapacity
	DecisionDegraded
	DecisionPaused
)

// Input is the store's view of one verified job. It mirrors the
// verified-job contract of the jobs package without importing it.
type Input struct {
	JobID            string
	MachineID        string
	CommandID        string
	Nonce            string
	PayloadSHA256    string
	SignerKeyID      string
	CatalogueVersion uint64
	IssuedAt         time.Time
	ExpiresAt        time.Time
	// AuthorisationID is the operator authorisation the job
	// was admitted under (issue #41 sensitive jobs only; ""
	// for read-only jobs). Recorded on the admission record.
	AuthorisationID string
	// Updates retention triple (issue #72): set only by the
	// operations executor, only for updates.install jobs.
	// All three must be present together or all absent;
	// validateRecord enforces the pairing on the record.
	EffectiveParameters     json.RawMessage
	OperatorAuthorisation   json.RawMessage
	UpdatesAdmissionContext json.RawMessage
}

// Decision is the outcome of DecideAndPersist. Record is a clone
// of the new or existing record where one exists (nil for nonce
// reuse and capacity refusals).
type Decision struct {
	Kind   DecisionKind
	Record *Record
}

// Config carries the store opening parameters. Zero caps take the
// pinned defaults. MaxRecordBytes is the per-record cap
// (policy max_output_bytes + 64 KiB, clamped to the 65 MiB
// absolute cap by the caller); zero means the absolute cap.
type Config struct {
	StateDir       string
	MachineID      string
	MaxRecordBytes int64
	MaxRecords     int
	MaxTotalBytes  int64
	Now            func() time.Time
	Stderr         io.Writer
}

// Store is the durable per-job record store. The zero value is
// not usable; construct with Open. All methods are safe for
// concurrent use; index mutations happen under one mutex and
// execution (in the caller) happens outside it, after the
// running transition is durable.
type Store struct {
	jobsDir        string
	stateDir       string
	machineID      string
	maxRecordBytes int64
	maxRecords     int
	maxTotalBytes  int64
	nowFn          func() time.Time
	stderr         io.Writer

	mu         sync.Mutex
	byID       map[string]*Record
	byNonce    map[string]string
	sizes      map[string]int64
	totalBytes int64
	degraded   bool

	// persistHook is a test-only fault-injection seam (same
	// package tests), nil in production. It is called around the
	// rename in persistLocked; a panic is recovered by the caller
	// wrapper and reported as errCrashSimulated so the test can
	// abandon this instance and reopen the real recovery path.
	persistHook func(point string, rec *Record) error
}

var errCrashSimulated = errors.New("jobstate: simulated crash (test only)")

// JobsDirName is the records directory name under the state dir.
const JobsDirName = "jobs"

func (s *Store) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *Store) nowTrunc() time.Time {
	return s.now().UTC().Truncate(time.Second)
}

// Open validates and loads the store under stateDir, building the
// job_id and nonce indexes from a full scan. Any unreadable,
// malformed, oversized or inconsistent record, foreign file or
// symlink in jobs/, duplicate nonce, or over-cap load is
// job_state_invalid and nothing in the store is modified (the
// jobs directory itself is created when absent). .tmp-*
// leftovers of a crashed atomic write are deleted only after
// every record validates, and counted on stderr.
func Open(cfg Config) (*Store, error) {
	if cfg.StateDir == "" {
		return nil, invalid("state directory is empty")
	}
	if !isUUIDv4(cfg.MachineID) {
		return nil, invalid("machine_id is not a canonical UUIDv4")
	}
	maxRecordBytes := cfg.MaxRecordBytes
	if maxRecordBytes <= 0 || maxRecordBytes > MaxRecordBytesAbs {
		maxRecordBytes = MaxRecordBytesAbs
	}
	maxRecords := cfg.MaxRecords
	if maxRecords <= 0 {
		maxRecords = MaxRecords
	}
	maxTotal := cfg.MaxTotalBytes
	if maxTotal <= 0 {
		maxTotal = MaxTotalBytes
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	s := &Store{
		jobsDir:        filepath.Join(cfg.StateDir, JobsDirName),
		stateDir:       cfg.StateDir,
		machineID:      cfg.MachineID,
		maxRecordBytes: maxRecordBytes,
		maxRecords:     maxRecords,
		maxTotalBytes:  maxTotal,
		nowFn:          nowFn,
		stderr:         stderr,
		byID:           map[string]*Record{},
		byNonce:        map[string]string{},
		sizes:          map[string]int64{},
	}
	if err := s.ensureJobsDir(); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(s.jobsDir)
	if err != nil {
		return nil, invalid("jobs directory %s cannot be read", s.jobsDir)
	}
	var tmpFiles []string
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(s.jobsDir, name)
		if strings.HasPrefix(name, ".tmp-") {
			info, lerr := os.Lstat(path)
			if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return nil, invalid("temporary file %s in jobs directory is invalid", path)
			}
			tmpFiles = append(tmpFiles, path)
			continue
		}
		stem, ok := recordStem(name)
		if !ok {
			return nil, invalid("foreign file %s in jobs directory", path)
		}
		info, lerr := os.Lstat(path)
		if lerr != nil {
			return nil, invalid("record %s cannot be stat-ed", path)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, invalid("record %s is a symlink", path)
		}
		if !info.Mode().IsRegular() {
			return nil, invalid("record %s is not a regular file", path)
		}
		// Size cap checked from Stat before any read.
		if info.Size() > s.maxRecordBytes {
			return nil, invalid("record %s exceeds the per-record size cap", path)
		}
		s.totalBytes += info.Size()
		if s.totalBytes > s.maxTotalBytes {
			return nil, invalid("job state total bytes exceed the cap at %s", s.jobsDir)
		}
		if len(s.byID) >= s.maxRecords {
			return nil, invalid("job state record count exceeds the cap at %s", s.jobsDir)
		}
		rec, rerr := s.readRecordFile(path)
		if rerr != nil {
			return nil, rerr
		}
		if verr := validateRecord(rec, stem, s.machineID); verr != nil {
			return nil, invalid("%s: %s", path, verrMessage(verr))
		}
		if _, dup := s.byNonce[rec.Nonce]; dup {
			return nil, invalid("duplicate nonce across records at %s", path)
		}
		s.byID[rec.JobID] = rec
		s.byNonce[rec.Nonce] = rec.JobID
		s.sizes[rec.JobID] = info.Size()
	}
	// Every record validated: .tmp-* leftovers can never enable
	// replay (the rename never happened), so delete and count.
	for _, path := range tmpFiles {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return nil, invalid("stale temporary file %s cannot be removed", path)
		}
	}
	if len(tmpFiles) > 0 {
		fmt.Fprintf(s.stderr, "sealrun serve: removed %d stale temporary job-state file(s)\n", len(tmpFiles))
		syncDir(s.jobsDir)
	}
	return s, nil
}

func verrMessage(err error) string {
	if rej := rejection.CodeOf(err); rej != "" {
		// Strip the "<code>: " prefix for embedding after a path.
		msg := err.Error()
		return strings.TrimPrefix(msg, rej+": ")
	}
	return err.Error()
}

func recordStem(name string) (string, bool) {
	if !strings.HasSuffix(name, ".json") {
		return "", false
	}
	stem := strings.TrimSuffix(name, ".json")
	if !isUUIDv4(stem) {
		return "", false
	}
	return stem, true
}

func (s *Store) ensureJobsDir() error {
	if err := os.MkdirAll(s.stateDir, 0o700); err != nil {
		return invalid("state directory %s cannot be created", s.stateDir)
	}
	info, err := os.Lstat(s.jobsDir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return invalid("jobs path %s is not a directory", s.jobsDir)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return invalid("jobs directory %s cannot be stat-ed", s.jobsDir)
	}
	if err := os.MkdirAll(s.jobsDir, 0o700); err != nil {
		return invalid("jobs directory %s cannot be created", s.jobsDir)
	}
	return nil
}

func (s *Store) readRecordFile(path string) (*Record, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid("record %s cannot be read", path)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, s.maxRecordBytes+1))
	if err != nil {
		return nil, invalid("record %s cannot be read", path)
	}
	if int64(len(data)) > s.maxRecordBytes {
		return nil, invalid("record %s exceeds the per-record size cap", path)
	}
	rec, derr := decodeRecordBytes(data)
	if derr != nil {
		return nil, invalid("%s: %s", path, verrMessage(derr))
	}
	return rec, nil
}

// callPersistHook invokes the test-only fault-injection hook,
// recovering a panic as a simulated crash.
func (s *Store) callPersistHook(point string, rec *Record) (err error, crashed bool) {
	if s.persistHook == nil {
		return nil, false
	}
	defer func() {
		if r := recover(); r != nil {
			err = errCrashSimulated
			crashed = true
		}
	}()
	err = s.persistHook(point, rec)
	return err, false
}

// persistLocked atomically writes rec with a bounded retry on
// transient filesystem errors (CI correction round 3: a single
// transient failure — e.g. a Windows sharing violation on the
// rename under antivirus load — must not latch the store
// degraded and wedge every later redelivery). Simulated-crash
// hook errors are never retried. Caller holds s.mu.
func (s *Store) persistLocked(rec *Record) (int64, error) {
	var size int64
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		size, err = s.persistOnceLocked(rec)
		if err == nil || errors.Is(err, errCrashSimulated) {
			return size, err
		}
		if attempt < 2 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	return size, err
}

// persistOnceLocked is one atomic-write attempt: temp file in
// jobs/, write, fsync, rename over the target, fsync the
// directory where the OS supports it. Caller holds s.mu.
func (s *Store) persistOnceLocked(rec *Record) (int64, error) {
	data := MarshalRecord(rec)
	if data == nil {
		return 0, invalid("record %s cannot be serialised", rec.JobID)
	}
	if int64(len(data)) > s.maxRecordBytes {
		return 0, invalid("record %s exceeds the per-record size cap", rec.JobID)
	}
	tmp, err := os.CreateTemp(s.jobsDir, ".tmp-*")
	if err != nil {
		return 0, invalid("record %s cannot be persisted", rec.JobID)
	}
	tmpName := tmp.Name()
	keepTmp := false
	defer func() {
		_ = tmp.Close()
		if !keepTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return 0, invalid("record %s cannot be persisted", rec.JobID)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return 0, invalid("record %s cannot be persisted", rec.JobID)
	}
	if err := tmp.Sync(); err != nil {
		return 0, invalid("record %s cannot be persisted", rec.JobID)
	}
	if err := tmp.Close(); err != nil {
		return 0, invalid("record %s cannot be persisted", rec.JobID)
	}
	if herr, crashed := s.callPersistHook("beforeRename", rec); crashed {
		keepTmp = true // simulated death: the .tmp-* leftover stays
		return 0, herr
	} else if herr != nil {
		return 0, invalid("record %s cannot be persisted", rec.JobID)
	}
	target := filepath.Join(s.jobsDir, rec.JobID+".json")
	if err := os.Rename(tmpName, target); err != nil {
		return 0, invalid("record %s cannot be persisted", rec.JobID)
	}
	keepTmp = false
	syncDir(s.jobsDir)
	if herr, crashed := s.callPersistHook("afterRename", rec); crashed {
		return 0, herr
	} else if herr != nil {
		return int64(len(data)), invalid("record %s cannot be persisted", rec.JobID)
	}
	return int64(len(data)), nil
}

func syncDir(dir string) {
	if runtime.GOOS != "linux" {
		return
	}
	f, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = f.Sync()
	_ = f.Close()
}

// replaceLocked installs rec in the indexes, fixing byte accounting.
func (s *Store) replaceLocked(rec *Record, size int64) {
	if old, ok := s.sizes[rec.JobID]; ok {
		s.totalBytes -= old
	}
	s.byID[rec.JobID] = rec.clone()
	s.byNonce[rec.Nonce] = rec.JobID
	s.sizes[rec.JobID] = size
	s.totalBytes += size
}

// reloadLocked re-reads one record from disk into the cache after
// a persistence error (in-memory state is a cache, never the
// authority). A missing or unreadable file leaves the cache as is.
func (s *Store) reloadLocked(jobID string) {
	path := filepath.Join(s.jobsDir, jobID+".json")
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return
	}
	if info.Size() > s.maxRecordBytes {
		return
	}
	rec, rerr := s.readRecordFile(path)
	if rerr != nil {
		return
	}
	if verr := validateRecord(rec, jobID, s.machineID); verr != nil {
		return
	}
	s.replaceLocked(rec, info.Size())
}

func (s *Store) validateInput(in Input) error {
	if !isUUIDv4(in.JobID) {
		return invalid("job_id is not a canonical UUIDv4")
	}
	if in.MachineID != s.machineID {
		return invalid("job machine_id is not this machine")
	}
	if !isLowerHex64(in.Nonce) {
		return invalid("job nonce is not 64 lowercase hex chars")
	}
	if !isLowerHex64(in.PayloadSHA256) {
		return invalid("job payload hash is not 64 lowercase hex chars")
	}
	if !isCommandID(in.CommandID) {
		return invalid("job command_id is malformed")
	}
	if !isLowerHex64(in.SignerKeyID) {
		return invalid("job signer_key_id is not 64 lowercase hex chars")
	}
	if !in.ExpiresAt.After(in.IssuedAt) {
		return invalid("job expires_at is not after issued_at")
	}
	if in.AuthorisationID != "" && !isUUIDv4(in.AuthorisationID) {
		return invalid("authorisation_id is not a canonical UUIDv4")
	}
	// Updates retention triple (issue #72): all three or
	// none, and only for updates.install.
	retained := 0
	for _, raw := range []json.RawMessage{in.EffectiveParameters, in.OperatorAuthorisation, in.UpdatesAdmissionContext} {
		if len(raw) > 0 {
			retained++
		}
	}
	if retained != 0 && retained != 3 {
		return invalid("job updates retention fields must be present together")
	}
	if retained == 3 && in.CommandID != "updates.install" {
		return invalid("job updates retention is only for updates.install")
	}
	return nil
}

// DecideAndPersist applies the duplicate decision table under
// the store mutex and, for an accepted job, persists the
// received record before returning. maxInFlight is the policy
// concurrency limit used for the acceptance pause
// (received+running >= maxInFlight+10 pauses acceptance as
// deferral, DecisionPaused); zero or negative disables the pause
// check beyond the caps themselves.
func (s *Store) DecideAndPersist(in Input, maxInFlight int) (Decision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.validateInput(in); err != nil {
		return Decision{}, err
	}
	// Duplicate/nonce decisions are read-only (no new
	// acceptance is persisted), so they resolve even while
	// degraded: a redelivery of a known job must never wedge
	// into the degraded refusal loop (CI correction round 3).
	if rec, ok := s.byID[in.JobID]; ok {
		clone := rec.clone()
		switch {
		case rec.JobPayloadSHA256 != in.PayloadSHA256:
			return Decision{Kind: DecisionDuplicateConflict, Record: clone}, nil
		case Terminal(rec.State):
			return Decision{Kind: DecisionDuplicateTerminal, Record: clone}, nil
		default:
			return Decision{Kind: DecisionDuplicateInFlight, Record: clone}, nil
		}
	}
	if _, ok := s.byNonce[in.Nonce]; ok {
		return Decision{Kind: DecisionNonceReuse}, nil
	}
	if s.degraded {
		return Decision{Kind: DecisionDegraded}, nil
	}
	received, running := s.inFlightLocked()
	if maxInFlight > 0 && received+running >= maxInFlight+10 {
		return Decision{Kind: DecisionPaused}, nil
	}
	if len(s.byID) >= s.maxRecords || s.totalBytes >= s.maxTotalBytes {
		if _, perr := s.pruneLocked(s.nowTrunc()); perr != nil {
			s.degraded = true
			return Decision{}, perr
		}
		if len(s.byID) >= s.maxRecords || s.totalBytes >= s.maxTotalBytes {
			return Decision{Kind: DecisionAtCapacity}, nil
		}
	}
	nowStr := formatRecordTime(s.nowTrunc())
	rec := &Record{
		SchemaVersion:    SchemaVersion,
		JobID:            in.JobID,
		Nonce:            in.Nonce,
		JobPayloadSHA256: in.PayloadSHA256,
		CommandID:        in.CommandID,
		MachineID:        in.MachineID,
		SignerKeyID:      in.SignerKeyID,
		CatalogueVersion: 0,
		IssuedAt:         formatRecordTime(in.IssuedAt),
		ExpiresAt:        formatRecordTime(in.ExpiresAt),
		State:            StateReceived,
		ReceivedAt:       nowStr,
		RejectionCode:    "",
		AuditRecorded:    false,
		UpdatedAt:        nowStr,
	}
	if in.AuthorisationID != "" {
		rec.AuthorisationID = strPtr(in.AuthorisationID)
	}
	if len(in.EffectiveParameters) > 0 {
		rec.EffectiveParameters = append(json.RawMessage(nil), in.EffectiveParameters...)
		rec.OperatorAuthorisation = append(json.RawMessage(nil), in.OperatorAuthorisation...)
		rec.UpdatesAdmissionContext = append(json.RawMessage(nil), in.UpdatesAdmissionContext...)
	}
	if verr := validateRecord(rec, rec.JobID, s.machineID); verr != nil {
		return Decision{}, verr
	}
	size, err := s.persistLocked(rec)
	if err != nil {
		if errors.Is(err, errCrashSimulated) {
			return Decision{}, err
		}
		s.reloadLocked(in.JobID)
		s.degraded = true
		return Decision{}, invalid("received record for job %s cannot be persisted", in.JobID)
	}
	s.replaceLocked(rec, size)
	return Decision{Kind: DecisionAccept, Record: rec.clone()}, nil
}

// MarkRunning persists the running transition. It must be called
// (and succeed) immediately before the command's Execute.
func (s *Store) MarkRunning(jobID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byID[jobID]
	if !ok {
		return invalid("job %s is not known", jobID)
	}
	if rec.State != StateReceived {
		return invalid("job %s cannot enter running from %s", jobID, rec.State)
	}
	clone := rec.clone()
	nowStr := formatRecordTime(s.nowTrunc())
	clone.State = StateRunning
	clone.StartedAt = strPtr(nowStr)
	clone.UpdatedAt = nowStr
	if verr := validateRecord(clone, jobID, s.machineID); verr != nil {
		return verr
	}
	size, err := s.persistLocked(clone)
	if err != nil {
		if errors.Is(err, errCrashSimulated) {
			return err
		}
		s.reloadLocked(jobID)
		s.degraded = true
		return invalid("running record for job %s cannot be persisted", jobID)
	}
	s.replaceLocked(clone, size)
	return nil
}

// MarkDispatchIntent atomically persists the issue-#41
// dispatch intent (received -> running with dispatch_intent_at
// set, fsynced before the caller contacts the helper). It must
// be called (and succeed) immediately before dispatch: a crash
// after it leaves a running record whose recovery outcome is
// outcome_unknown, never a re-dispatch.
func (s *Store) MarkDispatchIntent(jobID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byID[jobID]
	if !ok {
		return invalid("job %s is not known", jobID)
	}
	if rec.State != StateReceived {
		return invalid("job %s cannot record dispatch intent from %s", jobID, rec.State)
	}
	clone := rec.clone()
	nowStr := formatRecordTime(s.nowTrunc())
	clone.State = StateRunning
	clone.StartedAt = strPtr(nowStr)
	clone.DispatchIntentAt = strPtr(nowStr)
	clone.UpdatedAt = nowStr
	if verr := validateRecord(clone, jobID, s.machineID); verr != nil {
		return verr
	}
	size, err := s.persistLocked(clone)
	if err != nil {
		if errors.Is(err, errCrashSimulated) {
			return err
		}
		s.reloadLocked(jobID)
		s.degraded = true
		return invalid("dispatch intent for job %s cannot be persisted", jobID)
	}
	s.replaceLocked(clone, size)
	return nil
}

// PersistTerminal persists the terminal transition (completed or
// rejected) with the stored result envelope. started_at stays as
// recorded (null for a received -> rejected pipeline refusal).
func (s *Store) PersistTerminal(jobID string, result Result, catalogueVersion uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byID[jobID]
	if !ok {
		return invalid("job %s is not known", jobID)
	}
	if Terminal(rec.State) {
		return invalid("job %s is already terminal", jobID)
	}
	clone := rec.clone()
	now := s.nowTrunc()
	nowStr := formatRecordTime(now)
	if rec.ReceivedAt != "" {
		if rt, ok := parseRecordTime(rec.ReceivedAt); ok && now.Before(rt) {
			nowStr = rec.ReceivedAt
		}
	}
	if clone.StartedAt != nil {
		if st, ok := parseRecordTime(*clone.StartedAt); ok && now.Before(st) {
			nowStr = *clone.StartedAt
		}
	}
	resClone := result
	resClone.Data = append([]byte(nil), result.Data...)
	if result.Error != nil {
		errObj := *result.Error
		resClone.Error = &errObj
	}
	clone.Result = &resClone
	clone.FinishedAt = strPtr(nowStr)
	clone.UpdatedAt = nowStr
	clone.CatalogueVersion = catalogueVersion
	clone.AuditRecorded = false
	if result.Status == "rejected" {
		clone.State = StateRejected
		if result.Error != nil {
			clone.RejectionCode = result.Error.Code
		}
	} else {
		clone.State = StateCompleted
		clone.RejectionCode = ""
	}
	if verr := validateRecord(clone, jobID, s.machineID); verr != nil {
		return verr
	}
	size, err := s.persistLocked(clone)
	if err != nil {
		if errors.Is(err, errCrashSimulated) {
			return err
		}
		s.reloadLocked(jobID)
		s.degraded = true
		return invalid("terminal record for job %s cannot be persisted", jobID)
	}
	s.replaceLocked(clone, size)
	return nil
}

// MarkAuditRecorded persists audit_recorded=true for a terminal
// record whose delivery audit entry has been appended.
func (s *Store) MarkAuditRecorded(jobID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byID[jobID]
	if !ok {
		return invalid("job %s is not known", jobID)
	}
	if !Terminal(rec.State) {
		return invalid("job %s is not terminal", jobID)
	}
	if rec.AuditRecorded {
		return nil
	}
	clone := rec.clone()
	clone.AuditRecorded = true
	clone.UpdatedAt = formatRecordTime(s.nowTrunc())
	if verr := validateRecord(clone, jobID, s.machineID); verr != nil {
		return verr
	}
	size, err := s.persistLocked(clone)
	if err != nil {
		if errors.Is(err, errCrashSimulated) {
			return err
		}
		s.reloadLocked(jobID)
		s.degraded = true
		return invalid("audit flag for job %s cannot be persisted", jobID)
	}
	s.replaceLocked(clone, size)
	return nil
}

// MarkResultAcked persists result_acked_at for a terminal
// record. It is the only writer of that field and belongs to the
// result-transmission sibling (the caller mediates; the ordering
// pin is: persist result_acked_at first, then delete the queue
// entry). The transition is idempotent: an already-acknowledged
// record returns nil without rewriting. at is truncated to second
// precision (the record timestamp form); updated_at advances to
// at only when at is later than the recorded updated_at.
func (s *Store) MarkResultAcked(jobID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byID[jobID]
	if !ok {
		return invalid("job %s is not known", jobID)
	}
	if !Terminal(rec.State) {
		return invalid("job %s is not terminal", jobID)
	}
	if rec.ResultAckedAt != nil {
		return nil
	}
	ackStr := formatRecordTime(at.UTC().Truncate(time.Second))
	clone := rec.clone()
	clone.ResultAckedAt = strPtr(ackStr)
	if updated, parsed := parseRecordTime(rec.UpdatedAt); parsed {
		if acked, parsedAck := parseRecordTime(ackStr); parsedAck && acked.After(updated) {
			clone.UpdatedAt = ackStr
		}
	}
	if verr := validateRecord(clone, jobID, s.machineID); verr != nil {
		return verr
	}
	size, err := s.persistLocked(clone)
	if err != nil {
		if errors.Is(err, errCrashSimulated) {
			return err
		}
		s.reloadLocked(jobID)
		s.degraded = true
		return invalid("result acknowledgement for job %s cannot be persisted", jobID)
	}
	s.replaceLocked(clone, size)
	return nil
}

// ListUnacknowledged returns clones of every terminal record
// whose result_acked_at is not set — the result sibling's
// reconciliation and pending-in-record input — sorted FIFO by
// (finished_at, job_id).
func (s *Store) ListUnacknowledged() []*Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Record
	for _, rec := range s.byID {
		if Terminal(rec.State) && rec.ResultAckedAt == nil {
			out = append(out, rec.clone())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		fi, fj := "", ""
		if out[i].FinishedAt != nil {
			fi = *out[i].FinishedAt
		}
		if out[j].FinishedAt != nil {
			fj = *out[j].FinishedAt
		}
		if fi != fj {
			return fi < fj
		}
		return out[i].JobID < out[j].JobID
	})
	return out
}

// Get returns a clone of the record for jobID, if known.
func (s *Store) Get(jobID string) (*Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.byID[jobID]
	if !ok {
		return nil, false
	}
	return rec.clone(), true
}

// Len returns the number of records.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID)
}

// TotalBytes returns the total record bytes accounted.
func (s *Store) TotalBytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalBytes
}

func (s *Store) inFlightLocked() (received, running int) {
	for _, rec := range s.byID {
		switch rec.State {
		case StateReceived:
			received++
		case StateRunning:
			running++
		}
	}
	return received, running
}

// InFlight returns the received and running counts (the
// acceptance-pause input).
func (s *Store) InFlight() (received, running int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inFlightLocked()
}

// JobCounters returns heartbeat counters derived from the
// records: completed (completed/success), failed (completed
// with failed/timeout, plus interrupted), rejected (rejected).
func (s *Store) JobCounters() (completed, failed, rejected uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rec := range s.byID {
		switch rec.State {
		case StateCompleted:
			if rec.Result != nil && rec.Result.Status == "success" {
				completed++
			} else {
				failed++
			}
		case StateInterrupted:
			failed++
		case StateRejected:
			rejected++
		}
	}
	return completed, failed, rejected
}

// MarkDegraded refuses all new acceptance until ClearDegraded or
// a restart revalidates the store.
func (s *Store) MarkDegraded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.degraded = true
}

// ClearDegraded lifts a degradation set by a since-recovered
// persistence failure.
func (s *Store) ClearDegraded() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.degraded = false
}

// Degraded reports whether acceptance is currently refused.
func (s *Store) Degraded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.degraded
}

// eligible reports pruning eligibility: terminal,
// result_acked_at set (an unacknowledged result is never pruned;
// the field is honoured even before the result sibling writes
// it), finished more than 30 days ago, and past
// expires_at + 120s skew + 7 days.
func eligible(rec *Record, now time.Time) bool {
	if !Terminal(rec.State) || rec.ResultAckedAt == nil || rec.FinishedAt == nil {
		return false
	}
	finishedAt, ok1 := parseRecordTime(*rec.FinishedAt)
	expiresAt, ok2 := parseRecordTime(rec.ExpiresAt)
	if !ok1 || !ok2 {
		return false
	}
	return now.After(finishedAt.Add(30*24*time.Hour)) &&
		now.After(expiresAt.Add(120*time.Second+7*24*time.Hour))
}

// Prune deletes eligible records, oldest finished_at first, only
// as many as needed to return below the caps. It returns the
// number pruned (also counted on stderr). Pruning is housekeeping,
// not a delivery: no per-record audit entry.
func (s *Store) Prune() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pruneLocked(s.nowTrunc())
}

func (s *Store) pruneLocked(now time.Time) (int, error) {
	// "Below the caps" is strict: at len == maxRecords (or
	// total == maxTotalBytes) one eligible deletion is needed
	// to be below the cap and make room for an acceptance.
	needCount := 0
	if len(s.byID) >= s.maxRecords {
		needCount = len(s.byID) - s.maxRecords + 1
	}
	var needBytes int64
	if s.totalBytes >= s.maxTotalBytes {
		needBytes = s.totalBytes - s.maxTotalBytes + 1
	}
	if needCount <= 0 && needBytes <= 0 {
		return 0, nil
	}
	var elig []*Record
	for _, rec := range s.byID {
		if eligible(rec, now) {
			elig = append(elig, rec)
		}
	}
	sort.Slice(elig, func(i, j int) bool {
		fi, _ := parseRecordTime(*elig[i].FinishedAt)
		fj, _ := parseRecordTime(*elig[j].FinishedAt)
		if !fi.Equal(fj) {
			return fi.Before(fj)
		}
		return elig[i].JobID < elig[j].JobID
	})
	pruned := 0
	for _, rec := range elig {
		if needCount <= 0 && needBytes <= 0 {
			break
		}
		path := filepath.Join(s.jobsDir, rec.JobID+".json")
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return pruned, invalid("record %s cannot be pruned", path)
		}
		if old, ok := s.sizes[rec.JobID]; ok {
			s.totalBytes -= old
			needBytes -= old
			delete(s.sizes, rec.JobID)
		}
		delete(s.byNonce, rec.Nonce)
		delete(s.byID, rec.JobID)
		pruned++
		needCount--
	}
	if pruned > 0 {
		syncDir(s.jobsDir)
		fmt.Fprintf(s.stderr, "sealrun serve: pruned %d job record(s)\n", pruned)
	}
	return pruned, nil
}

// RecordPath returns the on-disk path of a job's record.
func (s *Store) RecordPath(jobID string) string {
	return filepath.Join(s.jobsDir, jobID+".json")
}

// JobsDir returns the records directory.
func (s *Store) JobsDir() string { return s.jobsDir }
