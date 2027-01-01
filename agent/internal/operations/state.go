// Persistent operation state (issue #69): operations-state.json
// schema 1 with exactly the pinned top-level and record
// fields, at most 64 operations and 4 MiB, strict decoding,
// atomic fsync writes, and fail-closed corruption handling
// (the file is left untouched for administrator repair; raw
// parameter values are never stored agent-side).
package operations

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
)

// Outcome is the terminal outcome object: exactly
// {result, reason_code, detail}. reason_code is null exactly
// on success/cancellation; detail is a per-command enumeration
// value or null.
type Outcome struct {
	Result     string  `json:"result"`
	ReasonCode *string `json:"reason_code"`
	Detail     *string `json:"detail"`
}

// Record is one operation record: exactly the 21 pinned
// fields, in the pinned order.
type Record struct {
	OperationID        string   `json:"operation_id"`
	Family             string   `json:"family"`
	CommandID          string   `json:"command_id"`
	JobID              string   `json:"job_id"`
	CatalogueVersion   uint64   `json:"catalogue_version"`
	ParametersSHA256   string   `json:"parameters_sha256"`
	AuthorisationID    string   `json:"authorisation_id"`
	State              string   `json:"state"`
	Phase              string   `json:"phase"`
	Percent            *int     `json:"percent"`
	ExecuteAt          string   `json:"execute_at"`
	AdmittedAt         string   `json:"admitted_at"`
	UpdatedAt          string   `json:"updated_at"`
	DispatchIntentAt   *string  `json:"dispatch_intent_at"`
	HelperRegisteredAt *string  `json:"helper_registered_at"`
	TerminalAt         *string  `json:"terminal_at"`
	Outcome            *Outcome `json:"outcome"`
	LockKeySHA256      string   `json:"lock_key_sha256"`
	BootIDSHA256       *string  `json:"boot_id_sha256"`
	NextUpdateSeq      int64    `json:"next_update_seq"`
	LastAckedSeq       int64    `json:"last_acked_seq"`
}

// Clone returns a deep copy safe to hand across goroutines.
func (r *Record) Clone() *Record {
	if r == nil {
		return nil
	}
	out := *r
	out.Percent = cloneIntPtr(r.Percent)
	out.DispatchIntentAt = cloneStrPtr(r.DispatchIntentAt)
	out.HelperRegisteredAt = cloneStrPtr(r.HelperRegisteredAt)
	out.TerminalAt = cloneStrPtr(r.TerminalAt)
	out.BootIDSHA256 = cloneStrPtr(r.BootIDSHA256)
	if r.Outcome != nil {
		o := *r.Outcome
		o.ReasonCode = cloneStrPtr(r.Outcome.ReasonCode)
		o.Detail = cloneStrPtr(r.Outcome.Detail)
		out.Outcome = &o
	}
	return &out
}

// IsTerminal reports whether the record is in a terminal state.
func (r *Record) IsTerminal() bool { return r != nil && IsTerminalState(r.State) }

// TerminalSeq is the sequence of the terminal update:
// next_update_seq-1 after the terminal allocation.
func (r *Record) TerminalSeq() int64 {
	if r == nil {
		return 0
	}
	return r.NextUpdateSeq - 1
}

type stateFile struct {
	SchemaVersion int       `json:"schema_version"`
	MachineID     string    `json:"machine_id"`
	Operations    []*Record `json:"operations"`
}

var stateTopFields = map[string]bool{
	"schema_version": true, "machine_id": true, "operations": true,
}

var recordFields = map[string]bool{
	"operation_id": true, "family": true, "command_id": true,
	"job_id": true, "catalogue_version": true, "parameters_sha256": true,
	"authorisation_id": true, "state": true, "phase": true,
	"percent": true, "execute_at": true, "admitted_at": true,
	"updated_at": true, "dispatch_intent_at": true,
	"helper_registered_at": true, "terminal_at": true, "outcome": true,
	"lock_key_sha256": true, "boot_id_sha256": true,
	"next_update_seq": true, "last_acked_seq": true,
}

// nullableRecordFields may be JSON null; every other field is
// required non-null.
var nullableRecordFields = map[string]bool{
	"percent": true, "dispatch_intent_at": true,
	"helper_registered_at": true, "terminal_at": true, "outcome": true,
	"boot_id_sha256": true,
}

func encodeState(machineID string, records []*Record) ([]byte, error) {
	if len(records) > MaxOperations {
		return nil, fmt.Errorf("operations: state exceeds operation cap")
	}
	sorted := append([]*Record(nil), records...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].AdmittedAt != sorted[j].AdmittedAt {
			return sorted[i].AdmittedAt < sorted[j].AdmittedAt
		}
		return sorted[i].OperationID < sorted[j].OperationID
	})
	if sorted == nil {
		sorted = []*Record{}
	}
	data, err := json.Marshal(stateFile{SchemaVersion: 1, MachineID: machineID, Operations: sorted})
	if err != nil {
		return nil, err
	}
	if len(data) > MaxStateBytes {
		return nil, fmt.Errorf("operations: state exceeds size cap")
	}
	return data, nil
}

func decodeState(data []byte, machineID string) ([]*Record, error) {
	if len(data) > MaxStateBytes {
		return nil, fmt.Errorf("operations: state file oversized")
	}
	if err := scanJSON(data); err != nil {
		return nil, err
	}
	fields, ok := objectFields(data, stateTopFields)
	if !ok || len(fields) != len(stateTopFields) {
		return nil, fmt.Errorf("operations: state top level fields invalid")
	}
	version, ok := strictInt64Field(fields["schema_version"])
	if !ok || version != 1 {
		return nil, fmt.Errorf("operations: state schema version invalid")
	}
	machine, ok := strictStringField(fields["machine_id"])
	if !ok || machine != machineID || !isUUIDv4(machine) {
		return nil, fmt.Errorf("operations: state machine mismatch")
	}
	rawOps, ok := splitRawArray(fields["operations"])
	if !ok {
		return nil, fmt.Errorf("operations: operations is not an array")
	}
	if len(rawOps) > MaxOperations {
		return nil, fmt.Errorf("operations: state holds %d operations", len(rawOps))
	}
	records := make([]*Record, 0, len(rawOps))
	seenOps := map[string]struct{}{}
	seenJobs := map[string]struct{}{}
	for _, raw := range rawOps {
		rec, err := decodeRecord(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seenOps[rec.OperationID]; dup {
			return nil, fmt.Errorf("operations: duplicate operation_id in state")
		}
		if _, dup := seenJobs[rec.JobID]; dup {
			return nil, fmt.Errorf("operations: duplicate job_id in state")
		}
		seenOps[rec.OperationID] = struct{}{}
		seenJobs[rec.JobID] = struct{}{}
		records = append(records, rec)
	}
	// Sorted by admitted_at then operation_id.
	for i := 1; i < len(records); i++ {
		prev, cur := records[i-1], records[i]
		if prev.AdmittedAt > cur.AdmittedAt ||
			(prev.AdmittedAt == cur.AdmittedAt && prev.OperationID >= cur.OperationID) {
			return nil, fmt.Errorf("operations: state records are not sorted")
		}
	}
	return records, nil
}

func decodeRecord(raw []byte) (*Record, error) {
	invalid := func(msg string) (*Record, error) {
		return nil, fmt.Errorf("operations: record: %s", msg)
	}
	fields, ok := objectFields(raw, recordFields)
	if !ok || len(fields) != len(recordFields) {
		return invalid("must contain exactly the 21 pinned fields")
	}
	for name, value := range fields {
		if !nullableRecordFields[name] && isNullRaw(value) {
			return invalid("field " + name + " must not be null")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rec Record
	if err := dec.Decode(&rec); err != nil {
		return invalid("does not match the pinned schema")
	}
	if _, err := dec.Token(); err != io.EOF {
		return invalid("has trailing data")
	}
	// Plain-integer forms for the integer fields (the typed
	// decode accepts exponent forms into some targets).
	if _, ok := strictUint64Field(fields["catalogue_version"]); !ok {
		return invalid("catalogue_version is not a plain unsigned integer")
	}
	if _, ok := strictInt64Field(fields["next_update_seq"]); !ok {
		return invalid("next_update_seq is not a plain integer")
	}
	if _, ok := strictInt64Field(fields["last_acked_seq"]); !ok {
		return invalid("last_acked_seq is not a plain integer")
	}
	if !isNullRaw(fields["percent"]) {
		if _, ok := strictInt64Field(fields["percent"]); !ok {
			return invalid("percent is not a plain integer")
		}
	}
	if !isNullRaw(fields["outcome"]) {
		if err := validateOutcomeRaw(fields["outcome"], rec.State); err != nil {
			return invalid(err.Error())
		}
	}
	if err := validateRecordSemantics(&rec); err != nil {
		return invalid(err.Error())
	}
	return &rec, nil
}

// validateOutcomeRaw strictly checks a terminal outcome object
// against the state it belongs to.
func validateOutcomeRaw(raw json.RawMessage, state string) error {
	fields, ok := objectFields(raw, map[string]bool{
		"result": true, "reason_code": true, "detail": true,
	})
	if !ok || len(fields) != 3 {
		return fmt.Errorf("outcome must contain exactly result, reason_code and detail")
	}
	result, ok := strictStringField(fields["result"])
	if !ok || result != outcomeResultForState(state) {
		return fmt.Errorf("outcome result does not match state")
	}
	var reason *string
	if !isNullRaw(fields["reason_code"]) {
		s, ok := strictStringField(fields["reason_code"])
		if !ok {
			return fmt.Errorf("outcome reason_code is not a string")
		}
		reason = &s
	}
	if state == StateSucceeded || state == StateCancelled {
		if reason != nil {
			return fmt.Errorf("outcome reason_code must be null on success/cancellation")
		}
	} else if reason == nil || !IsReasonCode(*reason) {
		return fmt.Errorf("outcome reason_code is outside the closed registry")
	}
	if !isNullRaw(fields["detail"]) {
		s, ok := strictStringField(fields["detail"])
		if !ok || !isDetailToken(s) {
			return fmt.Errorf("outcome detail is not a pinned token")
		}
	}
	return nil
}

func validateRecordSemantics(rec *Record) error {
	bad := func(msg string) error { return fmt.Errorf("%s", msg) }
	if !isUUIDv4(rec.OperationID) {
		return bad("operation_id is not UUIDv4")
	}
	if !isUUIDv4(rec.JobID) {
		return bad("job_id is not UUIDv4")
	}
	if !validFamily(rec.Family) {
		return bad("family is not a pinned value")
	}
	if !isCommandID(rec.CommandID) {
		return bad("command_id is outside the grammar")
	}
	if rec.CatalogueVersion < 1 {
		return bad("catalogue_version is below 1")
	}
	if !isLowerHex64(rec.ParametersSHA256) {
		return bad("parameters_sha256 is not 64 lowercase hex")
	}
	if !isUUIDv4(rec.AuthorisationID) {
		return bad("authorisation_id is not UUIDv4")
	}
	if !validState(rec.State) {
		return bad("state is not a pinned value")
	}
	terminal := IsTerminalState(rec.State)
	if terminal {
		if rec.Phase != "terminal" {
			return bad("terminal record phase must be terminal")
		}
		if rec.TerminalAt == nil {
			return bad("terminal record without terminal_at")
		}
		if rec.Outcome == nil {
			return bad("terminal record without outcome")
		}
	} else {
		if rec.Phase == "terminal" || !validPhaseFor(rec.Family, rec.Phase) {
			return bad("phase is not a pinned value for the family")
		}
		if rec.TerminalAt != nil {
			return bad("non-terminal record with terminal_at")
		}
		if rec.Outcome != nil {
			return bad("non-terminal record with outcome")
		}
	}
	if rec.Percent != nil && (*rec.Percent < 0 || *rec.Percent > 100) {
		return bad("percent is outside 0..100")
	}
	executeAt, ok1 := parseStrictSeconds(rec.ExecuteAt)
	admittedAt, ok2 := parseStrictSeconds(rec.AdmittedAt)
	updatedAt, ok3 := parseStrictSeconds(rec.UpdatedAt)
	if !ok1 || !ok2 || !ok3 {
		return bad("execute_at/admitted_at/updated_at are not RFC 3339 UTC seconds")
	}
	if updatedAt.Before(admittedAt) {
		return bad("updated_at is before admitted_at")
	}
	if executeAt.Before(admittedAt) {
		return bad("execute_at is before admitted_at")
	}
	for _, ts := range []*string{rec.DispatchIntentAt, rec.HelperRegisteredAt, rec.TerminalAt} {
		if ts == nil {
			continue
		}
		t, ok := parseStrictSeconds(*ts)
		if !ok {
			return bad("optional timestamp is not RFC 3339 UTC seconds")
		}
		if t.Before(admittedAt) {
			return bad("optional timestamp is before admitted_at")
		}
		if t.After(updatedAt) {
			return bad("optional timestamp is after updated_at")
		}
	}
	if rec.Outcome != nil {
		raw, err := json.Marshal(rec.Outcome)
		if err != nil {
			return bad("outcome cannot be serialised")
		}
		if err := validateOutcomeRaw(raw, rec.State); err != nil {
			return err
		}
	}
	if !isLowerHex64(rec.LockKeySHA256) {
		return bad("lock_key_sha256 is not 64 lowercase hex")
	}
	if rec.BootIDSHA256 != nil {
		if !isLowerHex64(*rec.BootIDSHA256) {
			return bad("boot_id_sha256 is not 64 lowercase hex")
		}
		if rec.Family != FamilySystemReboot {
			return bad("boot_id_sha256 is present for a non-reboot operation")
		}
	}
	if rec.NextUpdateSeq < 1 {
		return bad("next_update_seq is below 1")
	}
	if rec.LastAckedSeq < 0 || rec.LastAckedSeq > rec.NextUpdateSeq-1 {
		return bad("last_acked_seq is outside 0..next_update_seq-1")
	}
	return nil
}

// validateOutcomeForTransition checks a caller-supplied
// outcome against a target terminal state.
func validateOutcomeForTransition(outcome *Outcome, toState string) error {
	if !IsTerminalState(toState) {
		if outcome != nil {
			return fmt.Errorf("operations: non-terminal transition carries an outcome")
		}
		return nil
	}
	if outcome == nil {
		return fmt.Errorf("operations: terminal transition requires an outcome")
	}
	raw, err := json.Marshal(outcome)
	if err != nil {
		return fmt.Errorf("operations: outcome cannot be serialised")
	}
	return validateOutcomeRaw(raw, toState)
}

// loadStateFile reads and strictly decodes the state file. An
// absent file is an empty store; anything present but invalid
// is corruption (corrupt=true, file untouched).
func loadStateFile(dir, machineID string) (records []*Record, corrupt bool) {
	path := filepath.Join(dir, OperationsStateFileName)
	data, err := readCappedFile(path, MaxStateBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return []*Record{}, false
		}
		return nil, true
	}
	records, err = decodeState(data, machineID)
	if err != nil {
		return nil, true
	}
	return records, false
}

func readCappedFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, fmt.Errorf("operations: %s is not a capped regular file", filepath.Base(path))
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return io.ReadAll(io.LimitReader(file, maxBytes+1))
}

// writeAtomic persists data via a same-directory temporary
// file (0600), fsync, rename and directory fsync where
// supported — the established Sealrun discipline.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		_ = tmp.Close()
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	renamed = true
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
