// Package audit implements the local audit log: one JSON Lines entry
// per runner pipeline outcome, appended to a local file with
// fsync-per-entry durability and size-based rotation.
//
// The runner builds each Event; this package only validates,
// serialises, appends and rotates. It imports only the standard
// library; it must not import policy, catalogue, runner or cli.
// Policy carries its own copy of
// the audit bounds constants (see the policy package): the bounds
// values are cross-referenced in comments on both sides and tested
// on both sides, deliberately without an import either way.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Audit rotation bounds, inclusive. The policy package carries the
// identical values (min/max size 65536..1073741824, files 1..50) and
// validates them at policy load; keep the two sides in sync.
const (
	minMaxSizeBytes = 65536      // 64 KiB
	maxMaxSizeBytes = 1073741824 // 1 GiB
	minMaxFiles     = 1
	maxMaxFiles     = 50

	defaultMaxSizeBytes = 10 << 20 // 10 MiB
	defaultMaxFiles     = 5

	schemaVersion = 1
)

// Audit event values. The v0.1 runner uses execution and rejection.
// Enrolment (phase 2) adds exactly enrolment_success and
// enrolment_failure: an enum extension within the agent's own log,
// so schema_version stays 1 and the 14-field schema is unchanged.
// Transport refusals (phase 2, mTLS heartbeat), catalogue sync
// refusals (phase 2) and unauthenticated job refusals (phase 2,
// job retrieval) reuse rejection with the pinned empty
// job_id/command_id shape for exactly the reason codes listed in
// emptyShapeRejectionCodes; see validateEvent. The literals below
// mirror the rejection package codes of the same names (this
// package imports only the standard library; the cross-reference
// is maintained by tests).
const (
	EventExecution        = "execution"
	EventRejection        = "rejection"
	EventEnrolmentSuccess = "enrolment_success"
	EventEnrolmentFailure = "enrolment_failure"
	// EventResultTransmission is the result-transmission sibling's
	// extension: exactly one value added to the enum, schema and
	// field set unchanged. Its entries carry the machine signer
	// fingerprint in signer_key_id (the result signer, distinct
	// from the catalogue/job signers on delivery entries); see
	// docs/audit-log.md and docs/result-transmission.md.
	EventResultTransmission = "result_transmission"
	// Certificate renewal and trust-anchor rotation events
	// (phase 3, issue #44 amendment G): exactly these seven
	// values are added to the closed enum. Like enrolment
	// events they require empty job_id/command_id; status uses
	// the merged success/rejected vocabulary and
	// catalogue_version stays 0 (never a bundle version).
	EventCertificateRenewal      = "certificate_renewal"
	EventIdentityRotation        = "identity_rotation"
	EventTrustRotationCatalogue  = "trust_rotation_catalogue"
	EventTrustRotationJobSigning = "trust_rotation_job_signing"
	EventTrustRotationOperator   = "trust_rotation_operator"
	EventTrustRotationUpdate     = "trust_rotation_update"
	EventTrustRotationCA         = "trust_rotation_ca"
	// Revocation events (phase 3, issue #45 amendment I):
	// exactly these six values are added to the closed enum.
	// Like rotation events they require empty job_id/command_id
	// and catalogue_version 0 (never a list version).
	EventRevocationCatalogue  = "revocation_catalogue"
	EventRevocationJobSigning = "revocation_job_signing"
	EventRevocationOperator   = "revocation_operator"
	EventRevocationUpdate     = "revocation_update"
	EventRevocationCA         = "revocation_ca"
	EventRevocationEmergency  = "revocation_emergency"
)

// Config carries the rotation limits for a Log.
type Config struct {
	MaxSizeBytes int64 // rotation threshold, bytes
	MaxFiles     int   // rotated files kept (audit.log.1 .. .N)
}

// DefaultConfig returns the v0.1 default rotation limits:
// 10 MiB (10485760 bytes) and 5 rotated files.
func DefaultConfig() Config {
	return Config{MaxSizeBytes: defaultMaxSizeBytes, MaxFiles: defaultMaxFiles}
}

// Validate reports whether c is within the pinned bounds
// (max_size_bytes 65536..1073741824, max_files 1..50). It returns a
// plain error naming the field and range, never a rejection error
// and never the offending value.
func (c Config) Validate() error {
	if c.MaxSizeBytes < minMaxSizeBytes || c.MaxSizeBytes > maxMaxSizeBytes {
		return fmt.Errorf("audit: max_size_bytes is outside %d..%d", minMaxSizeBytes, maxMaxSizeBytes)
	}
	if c.MaxFiles < minMaxFiles || c.MaxFiles > maxMaxFiles {
		return fmt.Errorf("audit: max_files is outside %d..%d", minMaxFiles, maxMaxFiles)
	}
	return nil
}

// Event is one audit log entry. Field order is the pinned on-disk
// JSON order; no field uses omitempty, so every field is always
// present (0 / "" / [] when not applicable). The runner guarantees
// the values; Write re-validates defensively.
type Event struct {
	SchemaVersion    int      `json:"schema_version"`
	TS               string   `json:"ts"`
	JobID            string   `json:"job_id"`
	Event            string   `json:"event"`
	CommandID        string   `json:"command_id"`
	CatalogueVersion uint64   `json:"catalogue_version"`
	SignerKeyID      string   `json:"signer_key_id"`
	ParameterNames   []string `json:"parameter_names"`
	ParametersSHA256 string   `json:"parameters_sha256"`
	Status           string   `json:"status"`
	ReasonCode       string   `json:"reason_code"`
	ExitCode         int      `json:"exit_code"`
	DurationMs       int64    `json:"duration_ms"`
	AgentVersion     string   `json:"agent_version"`
}

// emptyShapeRejectionCodes are the only rejection reason codes
// allowed the pinned empty job_id/command_id shape: the transport
// refusals (server_untrusted, identity_invalid), the catalogue
// sync refusals (the six v0.1 catalogue codes a sync attempt can
// produce; catalogue_missing is excluded because a missing file at
// sync startup is not a rejection), and the unauthenticated job
// refusals (job_invalid for a malformed batch or envelope, plus
// job_unknown_key and job_signature_invalid before the payload is
// authenticated — an unauthenticated job_id is attacker-chosen
// text and is never written as an identifier). Adding a code here
// is adding an audit-shape decision, never a silent widening.
var emptyShapeRejectionCodes = map[string]bool{
	"server_untrusted":            true,
	"identity_invalid":            true,
	"catalogue_invalid":           true,
	"catalogue_signature_invalid": true,
	"catalogue_unknown_key":       true,
	"catalogue_rollback":          true,
	"catalogue_state_invalid":     true,
	"trust_store_invalid":         true,
	"job_invalid":                 true,
	"job_unknown_key":             true,
	"job_signature_invalid":       true,
	// Issue #44 amendment G completions: rotation rejections
	// carry the same empty job_id/command_id shape.
	"trust_anchor_revoked":               true,
	"certificate_revoked":                true,
	"operator_authorisation_unknown_key": true,
	"operator_authorisation_invalid":     true,
	"update_invalid":                     true,
}

// validateEvent is the defence-in-depth check pinned for Write.
func validateEvent(ev Event) error {
	if ev.SchemaVersion != schemaVersion {
		return errors.New("audit: schema_version must be 1")
	}
	switch ev.Event {
	case EventExecution:
		if ev.JobID == "" {
			return errors.New("audit: job_id must not be empty")
		}
		if ev.CommandID == "" {
			return errors.New("audit: command_id must not be empty")
		}
	case EventRejection:
		// Transport refusals and catalogue sync refusals carry the
		// pinned empty job_id/command_id shape, but only for the
		// phase-2 reason codes in emptyShapeRejectionCodes and
		// only as a rejected entry. Every other rejection keeps
		// the v0.1 non-empty rule.
		emptyShape := ev.JobID == "" && ev.CommandID == "" &&
			ev.Status == "rejected" &&
			emptyShapeRejectionCodes[ev.ReasonCode]
		if emptyShape {
			break
		}
		if ev.JobID == "" {
			return errors.New("audit: job_id must not be empty")
		}
		if ev.CommandID == "" {
			return errors.New("audit: command_id must not be empty")
		}
	case EventResultTransmission:
		// Result transmission entries correlate by job_id with
		// the job's single delivery entry: both identifiers are
		// always present by the pinned field mapping.
		if ev.JobID == "" {
			return errors.New("audit: job_id must not be empty")
		}
		if ev.CommandID == "" {
			return errors.New("audit: command_id must not be empty")
		}
	case EventEnrolmentSuccess, EventEnrolmentFailure:
		// Enrolment entries carry empty job_id/command_id by the
		// pinned audit extension (see docs/enrolment.md).
		if ev.JobID != "" {
			return errors.New("audit: job_id must be empty for enrolment events")
		}
		if ev.CommandID != "" {
			return errors.New("audit: command_id must be empty for enrolment events")
		}
	case EventCertificateRenewal, EventIdentityRotation,
		EventTrustRotationCatalogue, EventTrustRotationJobSigning,
		EventTrustRotationOperator, EventTrustRotationUpdate,
		EventTrustRotationCA:
		// Rotation entries carry empty job_id/command_id by
		// the pinned audit extension (issue #44 amendment G).
		if ev.JobID != "" {
			return errors.New("audit: job_id must be empty for rotation events")
		}
		if ev.CommandID != "" {
			return errors.New("audit: command_id must be empty for rotation events")
		}
	case EventRevocationCatalogue, EventRevocationJobSigning,
		EventRevocationOperator, EventRevocationUpdate,
		EventRevocationCA, EventRevocationEmergency:
		// Revocation entries carry empty job_id/command_id by
		// the pinned audit extension (issue #45 amendment I).
		if ev.JobID != "" {
			return errors.New("audit: job_id must be empty for revocation events")
		}
		if ev.CommandID != "" {
			return errors.New("audit: command_id must be empty for revocation events")
		}
	default:
		return errors.New("audit: event is not a known value")
	}
	switch ev.Status {
	case "success", "failed", "timeout", "rejected":
	default:
		return errors.New("audit: status is not a known value")
	}
	if ev.ParameterNames == nil {
		return errors.New("audit: parameter_names must not be nil")
	}
	if _, err := time.Parse(time.RFC3339Nano, ev.TS); err != nil {
		return errors.New("audit: ts must parse as RFC 3339")
	}
	return nil
}

// Log is an open append-only audit file with size-based rotation.
// A Log is safe for concurrent use: one mutex serialises Write
// (including rotation), SetLimits, Check and Close.
type Log struct {
	mu      sync.Mutex
	path    string
	cfg     Config
	file    *os.File
	closed  bool
	needsLF bool // partial tail pending: next Write prepends one '\n'
}

// Open validates cfg, opens/creates the file at path with
// O_CREATE|O_APPEND|O_WRONLY, mode 0600 at creation, and returns a
// ready log or an error; it never returns a half-usable log and
// never creates parent directories. Existing content is never
// parsed, repaired or truncated: if a non-empty file does not end
// in '\n' (crash mid-write), the first Write prepends a single
// '\n' so the partial tail stays its own line.
func Open(path string, cfg Config) (*Log, error) {
	if path == "" {
		return nil, errors.New("audit: path must not be empty")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: cannot open audit log: %w", err)
	}
	needsLF, err := partialTail(file, path)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("audit: cannot inspect audit log: %w", err)
	}
	syncParentDir(path)
	return &Log{path: path, cfg: cfg, file: file, needsLF: needsLF}, nil
}

// partialTail reports whether the open file is non-empty and its
// last byte is not '\n'. The write-only handle cannot be read, so
// the last byte is read through a short-lived read handle.
func partialTail(file *os.File, path string) (bool, error) {
	info, err := file.Stat()
	if err != nil {
		return false, err
	}
	size := info.Size()
	if size == 0 {
		return false, nil
	}
	readFile, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = readFile.Close() }()
	var last [1]byte
	if _, err := readFile.ReadAt(last[:], size-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}

// Check reports whether the log is still open and its file is
// stat-able. It writes nothing (in particular no probe byte).
func (l *Log) Check() error {
	if l == nil {
		return errors.New("audit: log is nil")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.file == nil {
		return errors.New("audit: log is closed")
	}
	if _, err := l.file.Stat(); err != nil {
		return fmt.Errorf("audit: log file cannot be stat-ed: %w", err)
	}
	return nil
}

// Write validates ev, serialises it as one LF-terminated JSON
// line, rotates first if needed, appends, and fsyncs. An invalid
// event is an error and nothing is written (no partial line, no
// rotation triggered).
func (l *Log) Write(ev Event) error {
	if l == nil {
		return errors.New("audit: log is nil")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.file == nil {
		return errors.New("audit: log is closed")
	}
	if err := validateEvent(ev); err != nil {
		return err
	}
	serialised, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("audit: cannot serialise event: %w", err)
	}
	entry := append(serialised, '\n')
	prefixLen := int64(0)
	if l.needsLF {
		prefixLen = 1
	}
	entryLen := int64(len(entry)) + prefixLen

	info, err := l.file.Stat()
	if err != nil {
		return fmt.Errorf("audit: cannot stat audit log: %w", err)
	}
	size := info.Size()
	if size > 0 && size+entryLen > l.cfg.MaxSizeBytes {
		if err := l.rotateLocked(); err != nil {
			return err
		}
		// rotateLocked replaced the file with a fresh empty one
		// (or reopened the preserved active file on failure-free
		// paths only on success here) and cleared needsLF when
		// the fresh file is empty; recompute the payload below
		// from the current state.
		if l.needsLF {
			prefixLen = 1
		} else {
			prefixLen = 0
		}
	}
	payload := entry
	if l.needsLF {
		payload = append([]byte{'\n'}, entry...)
	}
	if _, err := l.file.Write(payload); err != nil {
		return fmt.Errorf("audit: cannot write audit entry: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("audit: cannot sync audit entry: %w", err)
	}
	l.needsLF = false
	return nil
}

// SetLimits validates cfg and replaces the rotation limits under
// the same mutex that serialises writes. On error the prior
// limits are kept. Used once by the runner after policy load.
func (l *Log) SetLimits(cfg Config) error {
	if l == nil {
		return errors.New("audit: log is nil")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return errors.New("audit: log is closed")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	l.cfg = cfg
	return nil
}

// Close closes the underlying file. It is idempotent: a second
// Close is a no-op returning nil. Write and SetLimits after Close
// return an error and write nothing.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	file := l.file
	l.file = nil
	if file == nil {
		return nil
	}
	return file.Close()
}

// rotateLocked performs the pinned rotation algorithm. The caller
// holds mu and the active file is open. On failure after the
// active file was closed, it attempts to reopen the active path in
// append mode so the log object stays usable, and returns the
// original rotation error.
func (l *Log) rotateLocked() error {
	// (a) Delete pre-existing <name>.<k> with numeric k >
	// max_files (config shrink since last run). Non-numeric
	// suffixes are not ours and are never touched.
	if err := l.deleteExcessRotatedLocked(); err != nil {
		return err
	}
	// (b) Close the active file (mandatory on Windows: an open
	// file cannot be renamed).
	wasNeedsLF := l.needsLF
	_ = l.file.Close()
	l.file = nil
	fail := func(err error) error {
		// Attempt to reopen the active path so the log stays
		// usable for the next write.
		if reopenErr := l.reopenActiveLocked(wasNeedsLF); reopenErr != nil {
			// Keep the original rotation error visible; the
			// log is unusable (file nil) and later writes and
			// checks will fail closed.
			return err
		}
		return err
	}
	maxFiles := l.cfg.MaxFiles
	// (c) Delete <name>.<max_files> if present.
	maxPath := rotatedPath(l.path, maxFiles)
	if err := os.Remove(maxPath); err != nil && !os.IsNotExist(err) {
		return fail(fmt.Errorf("audit: cannot delete oldest rotated log: %w", err))
	}
	// (d) Rename descending: .(N-1) -> .N, ..., .1 -> .2, so no
	// rename target exists (Windows rename does not overwrite).
	for k := maxFiles - 1; k >= 1; k-- {
		src := rotatedPath(l.path, k)
		dst := rotatedPath(l.path, k+1)
		if _, err := os.Stat(src); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return fail(fmt.Errorf("audit: cannot stat rotated log: %w", err))
		}
		if err := os.Rename(src, dst); err != nil {
			return fail(fmt.Errorf("audit: cannot rotate log: %w", err))
		}
	}
	// (e) Rename <name> -> <name>.1.
	if err := os.Rename(l.path, rotatedPath(l.path, 1)); err != nil {
		return fail(fmt.Errorf("audit: cannot rotate active log: %w", err))
	}
	// (f) Reopen <name> fresh.
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fail(fmt.Errorf("audit: cannot reopen audit log after rotation: %w", err))
	}
	l.file = file
	l.needsLF = false
	// (g) Best-effort directory sync (Linux only, inside).
	syncParentDir(l.path)
	return nil
}

// deleteExcessRotatedLocked implements rotation step (a).
func (l *Log) deleteExcessRotatedLocked() error {
	dir := filepath.Dir(l.path)
	base := filepath.Base(l.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("audit: cannot list audit directory: %w", err)
	}
	prefix := base + "."
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		suffix := name[len(prefix):]
		k, ok := parseNumericSuffix(suffix)
		if !ok {
			continue
		}
		if k > l.cfg.MaxFiles {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("audit: cannot delete excess rotated log: %w", err)
			}
		}
	}
	return nil
}

// parseNumericSuffix parses a non-empty all-decimal-digits suffix.
func parseNumericSuffix(suffix string) (int, bool) {
	if suffix == "" {
		return 0, false
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false
		}
	}
	k, err := strconv.Atoi(suffix)
	if err != nil {
		return 0, false
	}
	return k, true
}

func rotatedPath(path string, k int) string {
	return path + "." + strconv.Itoa(k)
}

// reopenActiveLocked reopens the active path in append mode after
// a failed rotation and recomputes the partial-tail flag from the
// reopened file (preserving needsLF when the same partial-tail
// file is reopened).
func (l *Log) reopenActiveLocked(wasNeedsLF bool) error {
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	needsLF, err := partialTail(file, l.path)
	if err != nil {
		_ = file.Close()
		// Fall back to the pre-rotation flag: the common failure
		// modes reopen the untouched active file.
		file2, err2 := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err2 != nil {
			return err2
		}
		l.file = file2
		l.needsLF = wasNeedsLF
		return nil
	}
	l.file = file
	l.needsLF = needsLF
	return nil
}

// syncParentDir best-effort fsyncs the parent directory of path
// on Linux. On Windows it is a no-op. Errors are deliberately
// ignored: directory sync alone never fails an outcome.
func syncParentDir(path string) {
	if runtime.GOOS != "linux" {
		return
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return
	}
	_ = dir.Sync()
	_ = dir.Close()
}
