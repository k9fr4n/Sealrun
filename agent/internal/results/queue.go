// The durable offline result queue: one file per unacknowledged
// result under <state>/results/<job_id>.json (0700 directory,
// 0600 files on Linux), exact 14-field record schema in pinned
// order, strict decoding, full load validation (including DSSE
// signature verification against this machine's public key), and
// atomic temp-fsync-rename-dirfsync persistence. Foreign files,
// symlinks or invalid entries are job_state_invalid, fail-closed:
// nothing is deleted or repaired automatically. .tmp-* leftovers
// of a crashed atomic write are deleted only after every entry
// validates.
package results

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Queue states.
const (
	QueueQueued      = "queued"
	QueueConflict    = "conflict"
	QueueQuarantined = "quarantined"
)

// Persisted last_outcome tokens.
const (
	OutcomeNone             = ""
	OutcomeStored           = "stored"
	OutcomeDuplicate        = "duplicate"
	OutcomeConflict         = "conflict"
	OutcomePermanentRefusal = "permanent_refusal"
	OutcomeAuthFailure      = "auth_failure"
	OutcomeRetryableFailure = "retryable_failure"
)

// Entry is one queue record. Field order is the pinned on-disk
// JSON order; every field is always present. Envelope holds the
// exact DSSE envelope bytes to POST, verbatim.
type Entry struct {
	SchemaVersion    int             `json:"schema_version"`
	JobID            string          `json:"job_id"`
	MachineID        string          `json:"machine_id"`
	CommandID        string          `json:"command_id"`
	CatalogueVersion uint64          `json:"catalogue_version"`
	ResultSHA256     string          `json:"result_sha256"`
	Envelope         json.RawMessage `json:"envelope"`
	State            string          `json:"state"`
	QueuedAt         string          `json:"queued_at"`
	FinishedAt       string          `json:"finished_at"`
	Attempts         int             `json:"attempts"`
	LastAttemptAt    *string         `json:"last_attempt_at"`
	NextAttemptAt    string          `json:"next_attempt_at"`
	LastOutcome      string          `json:"last_outcome"`

	// size is the on-disk byte size accounted (not serialised).
	size int64
}

// Clone returns a deep copy safe to hand across goroutines.
func (e *Entry) clone() *Entry {
	if e == nil {
		return nil
	}
	out := *e
	out.Envelope = append(json.RawMessage(nil), e.Envelope...)
	if e.LastAttemptAt != nil {
		v := *e.LastAttemptAt
		out.LastAttemptAt = &v
	}
	return &out
}

var entryFields = []string{
	"schema_version", "job_id", "machine_id", "command_id",
	"catalogue_version", "result_sha256", "envelope", "state",
	"queued_at", "finished_at", "attempts", "last_attempt_at",
	"next_attempt_at", "last_outcome",
}

// Queue is the loaded offline queue. It is not safe for concurrent
// use; the Transmitter serialises all access under its mutex.
type Queue struct {
	dir       string
	machineID string
	pub       ed25519.PublicKey
	// pubProvider, when set (issue #44 identity rotation),
	// supplies every currently acceptable signer public key
	// (active plus retiring generation), so results signed
	// before a key swap stay valid and transmissible. Nil
	// uses the static construction pub exactly as merged.
	pubProvider func() []ed25519.PublicKey
	entries     map[string]*Entry
	total       int64
}

// SetPubProvider installs the acceptable-signer provider
// consulted at every validation. It must return 32-byte
// public keys; anything else is ignored.
func (q *Queue) SetPubProvider(fn func() []ed25519.PublicKey) {
	q.pubProvider = fn
}

// pubs returns the currently acceptable signer keys.
func (q *Queue) pubs() []ed25519.PublicKey {
	if q.pubProvider != nil {
		var out []ed25519.PublicKey
		seen := map[string]bool{}
		for _, pub := range q.pubProvider() {
			if len(pub) != ed25519.PublicKeySize {
				continue
			}
			keyID := KeyIDOf(pub)
			if !seen[keyID] {
				seen[keyID] = true
				out = append(out, append(ed25519.PublicKey(nil), pub...))
			}
		}
		return out
	}
	if len(q.pub) == ed25519.PublicKeySize {
		return []ed25519.PublicKey{q.pub}
	}
	return nil
}

// NewQueue binds the queue directory and this machine's identity.
// It writes nothing; Load creates the directory when absent.
func NewQueue(dir, machineID string, pub ed25519.PublicKey) *Queue {
	return &Queue{
		dir:       dir,
		machineID: machineID,
		pub:       append(ed25519.PublicKey(nil), pub...),
		entries:   map[string]*Entry{},
	}
}

// Dir returns the queue directory.
func (q *Queue) Dir() string { return q.dir }

// Entries returns clones of all loaded entries.
func (q *Queue) Entries() []*Entry {
	out := make([]*Entry, 0, len(q.entries))
	for _, e := range q.entries {
		out = append(out, e.clone())
	}
	return out
}

// Get returns a clone of one entry.
func (q *Queue) Get(jobID string) (*Entry, bool) {
	e, ok := q.entries[jobID]
	if !ok {
		return nil, false
	}
	return e.clone(), true
}

// Count returns the entry count. Total returns accounted bytes.
func (q *Queue) Count() int   { return len(q.entries) }
func (q *Queue) Total() int64 { return q.total }
func (q *Queue) has(jobID string) bool {
	_, ok := q.entries[jobID]
	return ok
}

// Load validates and loads every entry under the queue directory,
// creating the directory (0700 on Linux) when absent. Any foreign
// file, symlink, oversized or invalid entry, or a load above the
// pinned count/byte bounds is job_state_invalid and nothing is
// deleted except — after every entry validates — .tmp-* leftovers
// of crashed atomic writes (the rename never happened, so the
// result was never queued; reconciliation re-enqueues it from the
// job record).
func (q *Queue) Load(stderr io.Writer) error {
	if q.dir == "" {
		return invalidState("queue directory is empty")
	}
	if !isUUIDv4(q.machineID) {
		return invalidState("queue machine_id is not a canonical UUIDv4")
	}
	if len(q.pubs()) == 0 {
		return invalidState("queue public key is invalid")
	}
	if err := q.ensureDir(); err != nil {
		return err
	}
	dirEntries, err := os.ReadDir(q.dir)
	if err != nil {
		return invalidState("queue directory %s cannot be read", q.dir)
	}
	q.entries = map[string]*Entry{}
	q.total = 0
	var tmpFiles []string
	for _, dirEntry := range dirEntries {
		name := dirEntry.Name()
		path := filepath.Join(q.dir, name)
		if strings.HasPrefix(name, ".tmp-") {
			info, lerr := os.Lstat(path)
			if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return invalidState("temporary file %s in queue directory is invalid", path)
			}
			tmpFiles = append(tmpFiles, path)
			continue
		}
		stem, ok := queueStem(name)
		if !ok {
			return invalidState("foreign file %s in queue directory", path)
		}
		info, lerr := os.Lstat(path)
		if lerr != nil {
			return invalidState("queue entry %s cannot be stat-ed", path)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return invalidState("queue entry %s is a symlink", path)
		}
		if !info.Mode().IsRegular() {
			return invalidState("queue entry %s is not a regular file", path)
		}
		if info.Size() > MaxEntryBytes {
			return invalidState("queue entry %s exceeds the per-entry size cap", path)
		}
		if int64(len(q.entries))+1 > MaxQueueEntries {
			return invalidState("queue entry count exceeds the cap at %s", q.dir)
		}
		q.total += info.Size()
		if q.total > MaxQueueBytes {
			return invalidState("queue total bytes exceed the cap at %s", q.dir)
		}
		entry, rerr := q.readEntryFile(path, info.Size())
		if rerr != nil {
			return rerr
		}
		if verr := q.validateEntry(entry, stem); verr != nil {
			return invalidState("%s: %s", path, verrMessage(verr))
		}
		q.entries[entry.JobID] = entry
	}
	for _, path := range tmpFiles {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return invalidState("stale temporary queue file %s cannot be removed", path)
		}
	}
	if len(tmpFiles) > 0 && stderr != nil {
		fmt.Fprintf(stderr, "sealrun serve: removed %d stale temporary result-queue file(s)\n", len(tmpFiles))
		syncDir(q.dir)
	}
	return nil
}

func queueStem(name string) (string, bool) {
	if !strings.HasSuffix(name, ".json") {
		return "", false
	}
	stem := strings.TrimSuffix(name, ".json")
	if !isUUIDv4(stem) {
		return "", false
	}
	return stem, true
}

func (q *Queue) ensureDir() error {
	info, err := os.Lstat(q.dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return invalidState("queue path %s is not a directory", q.dir)
		}
		return nil
	}
	if !os.IsNotExist(err) {
		return invalidState("queue directory %s cannot be stat-ed", q.dir)
	}
	if err := os.MkdirAll(q.dir, 0o700); err != nil {
		return invalidState("queue directory %s cannot be created", q.dir)
	}
	return nil
}

func (q *Queue) readEntryFile(path string, size int64) (*Entry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, invalidState("queue entry %s cannot be read", path)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxEntryBytes+1))
	if err != nil {
		return nil, invalidState("queue entry %s cannot be read", path)
	}
	if int64(len(data)) > MaxEntryBytes {
		return nil, invalidState("queue entry %s exceeds the per-entry size cap", path)
	}
	entry, derr := decodeEntryBytes(data)
	if derr != nil {
		return nil, invalidState("%s: %s", path, verrMessage(derr))
	}
	entry.size = int64(len(data))
	return entry, nil
}

// decodeEntryBytes strictly decodes one queue record file: exactly
// the 14 pinned fields, no unknown fields, no duplicate keys at
// any depth, no trailing data, null only where nullable.
func decodeEntryBytes(data []byte) (*Entry, error) {
	if err := scanJSONStrict(data); err != nil {
		return nil, invalidState("queue entry is not strict JSON")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil || top == nil {
		return nil, invalidState("queue entry is not a JSON object")
	}
	if len(top) != len(entryFields) {
		return nil, invalidState("queue entry does not have exactly the pinned fields")
	}
	for _, name := range entryFields {
		raw, ok := top[name]
		if !ok {
			return nil, invalidState("queue entry is missing field %q", name)
		}
		if name != "last_attempt_at" && string(bytes.TrimSpace(raw)) == "null" {
			return nil, invalidState("queue entry field %q must not be null", name)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var entry Entry
	if err := dec.Decode(&entry); err != nil {
		return nil, invalidState("queue entry does not match the pinned schema")
	}
	if err := decTrailing(dec); err != nil {
		return nil, err
	}
	return &entry, nil
}

// validateEntry applies the full pinned load-validation table for
// one entry: schema, identity match, envelope shape and payload
// decoding, payload/record field agreement, recomputed payload
// hash, signature verification against this machine's public key,
// timestamps, and attempts/last_attempt consistency.
func (q *Queue) validateEntry(e *Entry, fileStem string) error {
	if e.SchemaVersion != QueueSchemaVersion {
		return invalidState("queue schema_version is not 1")
	}
	if !isUUIDv4(e.JobID) || e.JobID != fileStem {
		return invalidState("queue job_id does not match its file name")
	}
	if e.MachineID != q.machineID || !isUUIDv4(e.MachineID) {
		return invalidState("queue machine_id is not this machine")
	}
	if !isCommandID(e.CommandID) {
		return invalidState("queue command_id is malformed")
	}
	if !isLowerHex64(e.ResultSHA256) {
		return invalidState("queue result_sha256 is not 64 lowercase hex chars")
	}
	switch e.State {
	case QueueQueued, QueueConflict, QueueQuarantined:
	default:
		return invalidState("queue state is not a pinned value")
	}
	queuedAt, ok1 := parseStrictUTC(e.QueuedAt)
	_, ok2 := parseStrictUTC(e.FinishedAt)
	nextAt, ok3 := parseStrictUTC(e.NextAttemptAt)
	if !ok1 || !ok2 || !ok3 {
		return invalidState("queue timestamps are not RFC 3339 UTC")
	}
	if nextAt.Before(queuedAt) {
		return invalidState("queue next_attempt_at is before queued_at")
	}
	var lastAt *time.Time
	if e.LastAttemptAt != nil {
		t, ok := parseStrictUTC(*e.LastAttemptAt)
		if !ok {
			return invalidState("queue last_attempt_at is not RFC 3339 UTC")
		}
		lastAt = &t
		if nextAt.Before(t) {
			return invalidState("queue next_attempt_at is before last_attempt_at")
		}
	}
	if e.Attempts < 0 {
		return invalidState("queue attempts is negative")
	}
	if e.Attempts == 0 {
		if lastAt != nil || e.LastOutcome != OutcomeNone {
			return invalidState("queue attempts consistency violated")
		}
	} else {
		if lastAt == nil || e.LastOutcome == OutcomeNone {
			return invalidState("queue attempts consistency violated")
		}
	}
	switch e.LastOutcome {
	case OutcomeNone, OutcomeStored, OutcomeDuplicate, OutcomeConflict,
		OutcomePermanentRefusal, OutcomeAuthFailure, OutcomeRetryableFailure:
	default:
		return invalidState("queue last_outcome is not a pinned value")
	}
	switch e.State {
	case QueueConflict:
		if e.LastOutcome != OutcomeConflict {
			return invalidState("conflict queue entry must carry last_outcome conflict")
		}
	case QueueQuarantined:
		if e.LastOutcome != OutcomePermanentRefusal {
			return invalidState("quarantined queue entry must carry last_outcome permanent_refusal")
		}
	case QueueQueued:
		if e.LastOutcome == OutcomeConflict || e.LastOutcome == OutcomePermanentRefusal {
			return invalidState("queued queue entry carries a terminal outcome")
		}
	}
	payloadBytes, keyID, sig, err := decodeEnvelope(e.Envelope)
	if err != nil {
		return err
	}
	// Amendment I overlap: an envelope signed by any
	// currently acceptable machine key (active or retiring
	// generation) validates; with no provider this is the
	// single static key exactly as merged.
	verified := false
	var lastErr error
	for _, pub := range q.pubs() {
		if err := verifyEnvelopeSignature(pub, payloadBytes, keyID, sig); err == nil {
			verified = true
			break
		} else {
			lastErr = err
		}
	}
	if !verified {
		if lastErr != nil {
			return lastErr
		}
		return invalidState("queue public key is invalid")
	}
	if payloadSHA256(payloadBytes) != e.ResultSHA256 {
		return invalidState("queue result_sha256 does not match the payload")
	}
	p, err := decodePayload(payloadBytes)
	if err != nil {
		return err
	}
	if p.JobID != e.JobID || p.MachineID != e.MachineID ||
		p.CommandID != e.CommandID || p.CatalogueVersion != e.CatalogueVersion ||
		p.FinishedAt != e.FinishedAt {
		return invalidState("queue payload does not match the queue record fields")
	}
	return nil
}

// MarshalEntry serialises an entry in pinned field order with a
// trailing newline, as written to disk.
func MarshalEntry(e *Entry) []byte {
	data, err := json.Marshal(e)
	if err != nil {
		return nil
	}
	return append(data, '\n')
}

// renameFile is the rename seam for put's atomic publish
// (test-only fault injection, same-package tests).
var renameFile = os.Rename

// renameWithRetry retries the atomic-publish rename a bounded
// number of times: on Windows a rename over a target a scanner
// momentarily holds open fails transiently, and a single-shot
// failure here would leave the entry's durable state stale
// forever (in-memory schedule kept, disk never updated — CI
// correction round 3).
func renameWithRetry(tmpName, target string) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if err = renameFile(tmpName, target); err == nil {
			return nil
		}
		if attempt < 4 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	return err
}

// put persists e atomically and installs it in the index. Callers
// check bounds before calling; put itself enforces the per-entry
// cap. queue.mu discipline is the Transmitter's mutex.
func (q *Queue) put(e *Entry) (int64, error) {
	data := MarshalEntry(e)
	if data == nil {
		return 0, invalidState("queue entry for job %s cannot be serialised", e.JobID)
	}
	if int64(len(data)) > MaxEntryBytes {
		return 0, invalidState("queue entry for job %s exceeds the per-entry size cap", e.JobID)
	}
	tmp, err := os.CreateTemp(q.dir, ".tmp-*")
	if err != nil {
		return 0, invalidState("queue entry for job %s cannot be persisted", e.JobID)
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
		return 0, invalidState("queue entry for job %s cannot be persisted", e.JobID)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return 0, invalidState("queue entry for job %s cannot be persisted", e.JobID)
	}
	if err := tmp.Sync(); err != nil {
		return 0, invalidState("queue entry for job %s cannot be persisted", e.JobID)
	}
	if err := tmp.Close(); err != nil {
		return 0, invalidState("queue entry for job %s cannot be persisted", e.JobID)
	}
	target := filepath.Join(q.dir, e.JobID+".json")
	if err := renameWithRetry(tmpName, target); err != nil {
		return 0, invalidState("queue entry for job %s cannot be persisted", e.JobID)
	}
	keepTmp = false
	syncDir(q.dir)
	size := int64(len(data))
	if old, ok := q.entries[e.JobID]; ok {
		q.total -= old.size
	}
	cp := e.clone()
	cp.size = size
	q.entries[e.JobID] = cp
	q.total += size
	return size, nil
}

// removeEntry deletes one entry file and its index entry, fsyncing
// the directory. A missing file is treated as already deleted.
func (q *Queue) removeEntry(jobID string) error {
	path := filepath.Join(q.dir, jobID+".json")
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return invalidState("queue entry for job %s cannot be deleted", jobID)
	}
	if old, ok := q.entries[jobID]; ok {
		q.total -= old.size
		delete(q.entries, jobID)
	}
	syncDir(q.dir)
	return nil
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

func verrMessage(err error) string {
	msg := err.Error()
	if idx := strings.Index(msg, ": "); idx > 0 {
		return msg[idx+2:]
	}
	return msg
}
