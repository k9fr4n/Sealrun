// The helper audit log (issue #40): its own append-only JSONL
// log with exactly the 18 pinned fields per entry, one object
// per line. Fields that were not authenticated are empty
// strings or zero. Parameter values beyond the allowlisted
// service_name itself never appear; there are no other
// parameters.
//
// Accounting: one refusal entry per refused request, one
// intent entry before dispatch and one outcome entry after,
// and one entry for an exact idempotent retry naming the
// original audit id. If the intent entry cannot be written,
// the operation does not happen. If the outcome entry cannot
// be written, the response reports failure, the authorisation
// stays burned, and the helper stops accepting new requests.
// This issue writes no rotation and no hash chain; history is
// never truncated or rewritten.
package helper

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/helperipc"
)

// AuditSchemaVersion is the pinned helper audit schema
// version, stated in docs/privileged-helper.md.
const AuditSchemaVersion = 1

// Audit events.
const (
	EventRefusal         = "refusal"
	EventIntent          = "intent"
	EventOutcome         = "outcome"
	EventIdempotentRetry = "idempotent_retry"
)

// AuditEntry is one helper audit log line: exactly the 18
// pinned fields.
type AuditEntry struct {
	SchemaVersion    int    `json:"schema_version"`
	TS               string `json:"ts"`
	AuditID          string `json:"audit_id"`
	RequestID        string `json:"request_id"`
	JobID            string `json:"job_id"`
	Operation        string `json:"operation"`
	CommandID        string `json:"command_id"`
	ServiceName      string `json:"service_name"`
	CatalogueVersion uint64 `json:"catalogue_version"`
	OperatorKeyID    string `json:"operator_key_id"`
	AuthorisationID  string `json:"authorisation_id"`
	ParametersSHA256 string `json:"parameters_sha256"`
	Peer             string `json:"peer"`
	Event            string `json:"event"`
	Status           string `json:"status"`
	ReasonCode       string `json:"reason_code"`
	DurationMs       int64  `json:"duration_ms"`
	HelperVersion    string `json:"helper_version"`
}

var auditEntryFields = map[string]bool{
	"schema_version":    true,
	"ts":                true,
	"audit_id":          true,
	"request_id":        true,
	"job_id":            true,
	"operation":         true,
	"command_id":        true,
	"service_name":      true,
	"catalogue_version": true,
	"operator_key_id":   true,
	"authorisation_id":  true,
	"parameters_sha256": true,
	"peer":              true,
	"event":             true,
	"status":            true,
	"reason_code":       true,
	"duration_ms":       true,
	"helper_version":    true,
}

// auditLog is the append-only helper audit writer.
type auditLog struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// openAuditLog validates any existing log content (every line
// must be one object with exactly the 18 pinned fields, schema
// version 1 and a UUIDv4 audit_id), then opens the log for
// append with mode 0600 at creation. A malformed existing log
// fails closed: the error names the audit check and the file
// is left untouched. A missing log is created on open.
func openAuditLog(path string) (*auditLog, error) {
	if path == "" {
		return nil, fmt.Errorf("audit: path is empty")
	}
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("audit: log is not a regular file")
		}
		if err := validateAuditLogFile(path); err != nil {
			return nil, err
		}
	case !os.IsNotExist(err):
		return nil, fmt.Errorf("audit: cannot stat log")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: cannot open log for append")
	}
	return &auditLog{file: file, path: path}, nil
}

func validateAuditLogFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("audit: cannot read existing log")
	}
	defer func() { _ = file.Close() }()
	reader := bufio.NewReaderSize(file, 64*1024)
	for {
		line, rerr := reader.ReadBytes('\n')
		trimmed := bytesTrimSpace(line)
		if len(trimmed) > 0 {
			if err := validateAuditLine(trimmed); err != nil {
				return err
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return fmt.Errorf("audit: cannot read existing log")
		}
	}
	return nil
}

func bytesTrimSpace(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

func validateAuditLine(line []byte) error {
	if err := scanJSON(line); err != nil {
		return fmt.Errorf("audit: existing log is malformed")
	}
	fields, ok := objectFields(line, auditEntryFields)
	if !ok || len(fields) != len(auditEntryFields) {
		return fmt.Errorf("audit: existing log entry does not carry exactly the pinned fields")
	}
	version, ok := strictUint64Field(fields["schema_version"])
	if !ok || version != AuditSchemaVersion {
		return fmt.Errorf("audit: existing log entry has wrong schema_version")
	}
	auditID, ok := strictStringField(fields["audit_id"])
	if !ok || !helperipc.IsUUIDv4(auditID) {
		return fmt.Errorf("audit: existing log entry has malformed audit_id")
	}
	return nil
}

// Write appends one entry and syncs it to disk before
// returning. Any failure is an error: the caller must treat
// the log as broken (no dispatch after intent failure; stop
// accepting after outcome failure).
func (l *auditLog) Write(entry AuditEntry) error {
	if l == nil || l.file == nil {
		return fmt.Errorf("audit: log is unavailable")
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("audit: cannot encode entry")
	}
	data = append(data, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.file.Write(data); err != nil {
		return fmt.Errorf("audit: cannot append entry")
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("audit: cannot sync entry")
	}
	return nil
}

// Close closes the log file.
func (l *auditLog) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	return l.file.Close()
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
