// The helper long-operation framework (issue #69): a
// dedicated operations-state.json store (schema 1) beside
// state.json, the six typed operation registrations with full
// independent re-verification, idempotent status
// re-presentation by operation_id lookup before any temporal
// check, the cancel_reboot exception, helper-side locks and
// the window_confirmed due-check. Production backends for
// start_service, stop_service and schedule_reboot arrive
// with issue #70 (backend_servicecontrol.go); with no
// backend installed, or an availability refusal, a first
// registration is refused helper_rejected after full
// verification, audited, with no record created. The 30-day
// operation retention here is
// separate from the 3600-second replay/idempotency retention
// in state.json.
package helper

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
)

// operationOutcome is the helper-side terminal outcome object.
type operationOutcome struct {
	Result     string  `json:"result"`
	ReasonCode *string `json:"reason_code"`
	Detail     *string `json:"detail"`
}

// updateItemState is one per-item entry of the
// install_updates record extension (issue #72). Category
// "" means unstated (not yet classified by re-collection);
// CandidateVersion "" means unstated; Outcome nil means
// unresolved.
type updateItemState struct {
	UpdateID         string  `json:"update_id"`
	Category         string  `json:"category"`
	CandidateVersion string  `json:"candidate_version"`
	Outcome          *string `json:"outcome"`
}

// operationRecord is one helper operation record: exactly the
// eighteen pinned fields, plus the six install_updates
// extension fields (issue #72) present iff the operation
// is install_updates and absent otherwise (omitted on the
// wire for every other operation, and accepted absent on
// decode for records written before the extension). The
// typed parameters persist only inside this
// administrator-owned helper boundary.
type operationRecord struct {
	OperationID      string            `json:"operation_id"`
	Operation        string            `json:"operation"`
	CommandID        string            `json:"command_id"`
	JobID            string            `json:"job_id"`
	MachineID        string            `json:"machine_id"`
	CatalogueVersion uint64            `json:"catalogue_version"`
	ParametersSHA256 string            `json:"parameters_sha256"`
	Parameters       json.RawMessage   `json:"parameters"`
	AuthorisationID  *string           `json:"authorisation_id"`
	ExecuteAt        string            `json:"execute_at"`
	State            string            `json:"state"`
	Phase            string            `json:"phase"`
	Percent          *int              `json:"percent"`
	RegisteredAt     string            `json:"registered_at"`
	UpdatedAt        string            `json:"updated_at"`
	TerminalAt       *string           `json:"terminal_at"`
	Outcome          *operationOutcome `json:"outcome"`
	// install_updates extension fields (present iff
	// Operation == install_updates).
	Source          *string           `json:"source,omitempty"`
	WindowEndsAt    *string           `json:"window_ends_at,omitempty"`
	BootIDSHA256    *string           `json:"boot_id_sha256,omitempty"`
	RebootPending   *bool             `json:"reboot_pending,omitempty"`
	RebootPerformed *bool             `json:"reboot_performed,omitempty"`
	Items           []updateItemState `json:"items,omitempty"`
}

func (r *operationRecord) clone() *operationRecord {
	out := *r
	out.Parameters = append(json.RawMessage(nil), r.Parameters...)
	if r.AuthorisationID != nil {
		v := *r.AuthorisationID
		out.AuthorisationID = &v
	}
	if r.Percent != nil {
		v := *r.Percent
		out.Percent = &v
	}
	if r.TerminalAt != nil {
		v := *r.TerminalAt
		out.TerminalAt = &v
	}
	if r.Outcome != nil {
		o := *r.Outcome
		if r.Outcome.ReasonCode != nil {
			v := *r.Outcome.ReasonCode
			o.ReasonCode = &v
		}
		if r.Outcome.Detail != nil {
			v := *r.Outcome.Detail
			o.Detail = &v
		}
		out.Outcome = &o
	}
	out.Source = cloneHelperStr(r.Source)
	out.WindowEndsAt = cloneHelperStr(r.WindowEndsAt)
	out.BootIDSHA256 = cloneHelperStr(r.BootIDSHA256)
	out.RebootPending = cloneHelperBool(r.RebootPending)
	out.RebootPerformed = cloneHelperBool(r.RebootPerformed)
	out.Items = cloneUpdateItems(r.Items)
	return &out
}

func cloneHelperBool(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func cloneUpdateItems(items []updateItemState) []updateItemState {
	if items == nil {
		return nil
	}
	out := make([]updateItemState, len(items))
	for i, item := range items {
		out[i] = updateItemState{
			UpdateID: item.UpdateID, Category: item.Category,
			CandidateVersion: item.CandidateVersion, Outcome: cloneHelperStr(item.Outcome),
		}
	}
	return out
}

func (r *operationRecord) terminal() bool {
	switch r.State {
	case "succeeded", "failed", "cancelled", "outcome_unknown":
		return true
	}
	return false
}

type operationStoreFile struct {
	SchemaVersion int                `json:"schema_version"`
	Operations    []*operationRecord `json:"operations"`
}

const (
	maxOperationRecords           = 64
	maxOperationStoreBytes        = 4 << 20
	operationRetentionAge         = 30 * 24 * time.Hour
	maxHelperConcurrentOperations = 4
)

// operationStore is the mutex-serialised helper operation
// store. The server handles one request at a time; the mutex
// is defence in depth for tests.
type operationStore struct {
	mu      sync.Mutex
	dir     string
	path    string
	records []*operationRecord
	corrupt bool
	nowFn   func() time.Time
}

// loadOperationStore loads the dedicated operations file. An
// absent file is an empty store (created atomically on first
// registration); a corrupt file is flagged and left untouched
// — registrations refuse helper_rejected while it stands.
func loadOperationStore(path string, nowFn func() time.Time) *operationStore {
	s := &operationStore{dir: filepath.Dir(path), path: path, nowFn: nowFn}
	if nowFn == nil {
		s.nowFn = time.Now
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			s.records = []*operationRecord{}
			return s
		}
		s.corrupt = true
		return s
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() || info.Size() > maxOperationStoreBytes {
		s.corrupt = true
		return s
	}
	file, err := os.Open(path)
	if err != nil {
		s.corrupt = true
		return s
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxOperationStoreBytes+1))
	if err != nil || int64(len(data)) > maxOperationStoreBytes {
		s.corrupt = true
		return s
	}
	records, derr := decodeOperationStore(data)
	if derr != nil {
		s.corrupt = true
		return s
	}
	s.records = records
	return s
}

var operationStoreTopFields = map[string]bool{
	"schema_version": true, "operations": true,
}

var operationRecordFields = map[string]bool{
	"operation_id": true, "operation": true, "command_id": true,
	"job_id": true, "machine_id": true, "catalogue_version": true,
	"parameters_sha256": true, "parameters": true,
	"authorisation_id": true, "execute_at": true, "state": true,
	"phase": true, "percent": true, "registered_at": true,
	"updated_at": true, "terminal_at": true, "outcome": true,
	// install_updates extension (issue #72): present iff
	// the operation is install_updates; absent on records
	// written before the extension.
	"source": true, "window_ends_at": true, "boot_id_sha256": true,
	"reboot_pending": true, "reboot_performed": true, "items": true,
}

var operationUpdateExtensionFields = []string{
	"source", "window_ends_at", "boot_id_sha256",
	"reboot_pending", "reboot_performed", "items",
}

var operationStates = map[string]bool{
	"admitted": true, "scheduled": true, "running": true,
	"cancelling": true, "succeeded": true, "failed": true,
	"cancelled": true, "outcome_unknown": true,
}

// helperClosedReasonCodes mirrors the closed 57-code registry
// from the rejection constants (compiler-checked list).
var helperClosedReasonCodes = func() map[string]bool {
	codes := []string{
		rejection.CodeCatalogueMissing, rejection.CodeCatalogueInvalid,
		rejection.CodeTrustStoreInvalid, rejection.CodeCatalogueStateInvalid,
		rejection.CodeCatalogueSignatureInvalid, rejection.CodeCatalogueUnknownKey,
		rejection.CodeCatalogueRollback, rejection.CodeCommandNotInCatalogue,
		rejection.CodeCommandNotImplemented, rejection.CodePlatformNotSupported,
		rejection.CodePolicyMissing, rejection.CodePolicyInvalid,
		rejection.CodePolicyCommandNotAllowed, rejection.CodePolicySensitiveNotAuthorised,
		rejection.CodeParametersInvalid, rejection.CodeAuditUnavailable,
		rejection.CodeExecutionFailed, rejection.CodeExecutionTimeout,
		rejection.CodeOutputTooLarge,
		rejection.CodeConfigMissing, rejection.CodeConfigInvalid,
		rejection.CodeIdentityMissing, rejection.CodeIdentityInvalid,
		rejection.CodeEnrolmentRejected, rejection.CodeServerUntrusted,
		rejection.CodeJobInvalid, rejection.CodeJobSignatureInvalid,
		rejection.CodeJobUnknownKey, rejection.CodeJobWrongTarget,
		rejection.CodeJobExpired, rejection.CodeJobReplay,
		rejection.CodeJobStateInvalid, rejection.CodeResultQueueFull,
		rejection.CodeOperatorAuthorisationMissing,
		rejection.CodeOperatorAuthorisationInvalid,
		rejection.CodeOperatorAuthorisationUnknownKey,
		rejection.CodeOperatorAuthorisationExpired,
		rejection.CodeOperatorAuthorisationMismatch,
		rejection.CodeOperatorAuthorisationReplayed,
		rejection.CodeHelperUnavailable, rejection.CodeHelperRejected,
		rejection.CodeTrustAnchorRevoked, rejection.CodeCertificateRevoked,
		rejection.CodeUpdateInvalid, rejection.CodeUpdateRollback,
		rejection.CodeAuditChainInvalid,
		rejection.CodePolicyDataNotAllowed,
		rejection.CodePolicyOperateNotAuthorised,
		rejection.CodeCommandRateLimited, rejection.CodeEventInvalid,
		rejection.CodeEventQueueFull,
		rejection.CodeOperationConflict,
		rejection.CodeOperationChannelUnavailable,
		rejection.CodeMaintenanceWindowClosed,
		rejection.CodeOperationNotFound,
		rejection.CodeOperationNotCancellable,
		rejection.CodeProcessIdentityMismatch,
	}
	m := make(map[string]bool, len(codes))
	for _, c := range codes {
		m[c] = true
	}
	return m
}()

func decodeOperationStore(data []byte) ([]*operationRecord, error) {
	if len(data) == 0 || int64(len(data)) > maxOperationStoreBytes {
		return nil, fmt.Errorf("helper operations: store oversized or empty")
	}
	if err := scanJSON(data); err != nil {
		return nil, fmt.Errorf("helper operations: malformed JSON")
	}
	fields, ok := objectFields(data, operationStoreTopFields)
	if !ok || len(fields) != len(operationStoreTopFields) {
		return nil, fmt.Errorf("helper operations: top level fields invalid")
	}
	version, ok := strictUint64Field(fields["schema_version"])
	if !ok || version != 1 {
		return nil, fmt.Errorf("helper operations: schema version invalid")
	}
	rawOps, ok := splitRawArray(fields["operations"])
	if !ok {
		return nil, fmt.Errorf("helper operations: operations is not an array")
	}
	if len(rawOps) > maxOperationRecords {
		return nil, fmt.Errorf("helper operations: store holds %d records", len(rawOps))
	}
	records := make([]*operationRecord, 0, len(rawOps))
	seen := map[string]struct{}{}
	for _, raw := range rawOps {
		rec, err := decodeOperationRecord(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[rec.OperationID]; dup {
			return nil, fmt.Errorf("helper operations: duplicate operation_id")
		}
		seen[rec.OperationID] = struct{}{}
		records = append(records, rec)
	}
	return records, nil
}

func decodeOperationRecord(raw []byte) (*operationRecord, error) {
	invalid := func(msg string) (*operationRecord, error) {
		return nil, fmt.Errorf("helper operations: record: %s", msg)
	}
	fields, ok := objectFields(raw, operationRecordFields)
	baseFields := len(operationRecordFields) - len(operationUpdateExtensionFields)
	if !ok || (len(fields) != baseFields && len(fields) != len(operationRecordFields)) {
		return invalid("must contain exactly the pinned fields, plus the install_updates extension when present")
	}
	for _, name := range []string{
		"operation_id", "operation", "command_id", "job_id", "machine_id",
		"catalogue_version", "parameters_sha256", "parameters",
		"execute_at", "state", "phase", "registered_at", "updated_at",
	} {
		if isNullRawHelper(fields[name]) {
			return invalid("field " + name + " must not be null")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var rec operationRecord
	if err := dec.Decode(&rec); err != nil {
		return invalid("does not match the pinned schema")
	}
	if _, ok := strictUint64Field(fields["catalogue_version"]); !ok {
		return invalid("catalogue_version is not a plain unsigned integer")
	}
	if !helperipc.IsUUIDv4(rec.OperationID) || !helperipc.IsUUIDv4(rec.JobID) || !helperipc.IsUUIDv4(rec.MachineID) {
		return invalid("identifier is not UUIDv4")
	}
	bound, isNew := helperipc.CommandForOperation(rec.Operation)
	if !isNew || bound != rec.CommandID {
		return invalid("operation/command binding invalid")
	}
	if rec.AuthorisationID != nil {
		if !helperipc.IsUUIDv4(*rec.AuthorisationID) {
			return invalid("authorisation_id is not UUIDv4")
		}
	} else if rec.Operation != helperipc.OperationCancelReboot {
		return invalid("authorisation_id must not be null for this operation")
	}
	if rec.CatalogueVersion < 1 || !helperipc.IsLowerHex64(rec.ParametersSHA256) {
		return invalid("catalogue_version or digest invalid")
	}
	trimmed := bytes.TrimSpace(rec.Parameters)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return invalid("parameters is not an object")
	}
	if !operationStates[rec.State] {
		return invalid("state is not a pinned value")
	}
	executeAt, ok1 := parseStrictSecondsHelper(rec.ExecuteAt)
	registeredAt, ok2 := parseStrictSecondsHelper(rec.RegisteredAt)
	updatedAt, ok3 := parseStrictSecondsHelper(rec.UpdatedAt)
	if !ok1 || !ok2 || !ok3 {
		return invalid("timestamps are not RFC 3339 UTC seconds")
	}
	if updatedAt.Before(registeredAt) {
		return invalid("updated_at is before registered_at")
	}
	_ = executeAt
	if rec.terminal() {
		if rec.Phase != "terminal" || rec.TerminalAt == nil || rec.Outcome == nil {
			return invalid("terminal record pairing invalid")
		}
		if err := validateHelperOutcome(rec.Outcome, rec.State); err != nil {
			return invalid(err.Error())
		}
	} else {
		if rec.Phase == "terminal" || rec.TerminalAt != nil || rec.Outcome != nil {
			return invalid("non-terminal record pairing invalid")
		}
		if !isPhaseTokenHelper(rec.Phase) {
			return invalid("phase token invalid")
		}
	}
	if rec.TerminalAt != nil {
		if _, ok := parseStrictSecondsHelper(*rec.TerminalAt); !ok {
			return invalid("terminal_at is not RFC 3339 UTC seconds")
		}
	}
	if rec.Percent != nil && (*rec.Percent < 0 || *rec.Percent > 100) {
		return invalid("percent is outside 0..100")
	}
	// install_updates extension pairing (issue #72):
	// all six fields present iff install_updates, absent
	// otherwise (absent accepted for pre-extension
	// records of other operations).
	extensionPresent := 0
	for _, name := range operationUpdateExtensionFields {
		if _, present := fields[name]; present {
			extensionPresent++
		}
	}
	if rec.Operation == helperipc.OperationInstallUpdates {
		if extensionPresent != len(operationUpdateExtensionFields) {
			return invalid("install_updates record is missing extension fields")
		}
		if err := validateUpdateExtension(&rec); err != nil {
			return invalid(err.Error())
		}
	} else if extensionPresent != 0 {
		return invalid("install_updates extension fields are present on another operation")
	}
	return &rec, nil
}

// validateUpdateExtension strictly checks the
// install_updates record extension against the typed
// parameters: source and window form, boot hash form, and
// the per-item list in authorised order with pinned
// category/outcome vocabularies.
func validateUpdateExtension(rec *operationRecord) error {
	if rec.Source == nil || (*rec.Source != "windows_update" && *rec.Source != "packagekit") {
		return fmt.Errorf("source is not a pinned value")
	}
	if rec.WindowEndsAt == nil {
		return fmt.Errorf("window_ends_at is missing")
	}
	if _, ok := parseStrictSecondsHelper(*rec.WindowEndsAt); !ok {
		return fmt.Errorf("window_ends_at is not RFC 3339 UTC seconds")
	}
	if rec.BootIDSHA256 == nil || !helperipc.IsLowerHex64(*rec.BootIDSHA256) {
		return fmt.Errorf("boot_id_sha256 is not 64 lowercase hex")
	}
	if rec.RebootPending == nil || rec.RebootPerformed == nil {
		return fmt.Errorf("reboot flags are missing")
	}
	params, ok := helperipc.OperationUpdatesParams(rec.Parameters)
	if !ok {
		return fmt.Errorf("parameters do not strictly extract")
	}
	if len(rec.Items) != len(params.UpdateIDs) {
		return fmt.Errorf("items do not match the authorised list length")
	}
	seen := map[string]struct{}{}
	for i, item := range rec.Items {
		if item.UpdateID != params.UpdateIDs[i] {
			return fmt.Errorf("items are not in authorised order")
		}
		if _, dup := seen[item.UpdateID]; dup {
			return fmt.Errorf("items contain a duplicate identifier")
		}
		seen[item.UpdateID] = struct{}{}
		if item.Category != "" && !helperipc.UpdatesCategoryValid(item.Category) {
			return fmt.Errorf("item category is not pinned")
		}
		if item.Outcome != nil && !helperipc.UpdatesOutcomeValid(*item.Outcome) {
			return fmt.Errorf("item outcome is not pinned")
		}
		if len(item.CandidateVersion) > 256 {
			return fmt.Errorf("item candidate_version is oversized")
		}
	}
	return nil
}

func validateHelperOutcome(o *operationOutcome, state string) error {
	want := map[string]string{
		"succeeded": "succeeded", "failed": "failed",
		"cancelled": "cancelled", "outcome_unknown": "outcome_unknown",
	}[state]
	if o.Result != want {
		return fmt.Errorf("outcome result does not match state")
	}
	if state == "succeeded" || state == "cancelled" {
		if o.ReasonCode != nil {
			return fmt.Errorf("outcome reason must be null on success/cancellation")
		}
	} else if o.ReasonCode == nil || !helperClosedReasonCodes[*o.ReasonCode] {
		return fmt.Errorf("outcome reason is outside the closed registry")
	}
	if o.Detail != nil && !isPhaseTokenHelper(*o.Detail) {
		return fmt.Errorf("outcome detail token invalid")
	}
	return nil
}

func isPhaseTokenHelper(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func parseStrictSecondsHelper(s string) (time.Time, bool) {
	if len(s) == 0 || s[len(s)-1] != 'Z' {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Format(time.RFC3339) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func isNullRawHelper(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

// Corrupt reports whether the store file was corrupt at load.
func (s *operationStore) Corrupt() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.corrupt
}

func (s *operationStore) lookup(operationID string) (*operationRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return nil, false
	}
	for _, rec := range s.records {
		if rec.OperationID == operationID {
			return rec.clone(), true
		}
	}
	return nil, false
}

func (s *operationStore) list() []*operationRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*operationRecord, len(s.records))
	for i, rec := range s.records {
		out[i] = rec.clone()
	}
	return out
}

func (s *operationStore) create(rec *operationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return fmt.Errorf("helper operations: store is corrupt")
	}
	for _, existing := range s.records {
		if existing.OperationID == rec.OperationID {
			return fmt.Errorf("helper operations: duplicate operation_id")
		}
	}
	candidate := append(append([]*operationRecord{}, purgeOperationRecords(s.records, s.nowFn())...), rec.clone())
	if len(candidate) > maxOperationRecords {
		return fmt.Errorf("helper operations: record cap reached")
	}
	return s.persistLocked(candidate)
}

func (s *operationStore) update(rec *operationRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.corrupt {
		return fmt.Errorf("helper operations: store is corrupt")
	}
	// A terminal record never changes again (issue #72
	// iteration 3): an asynchronous driver racing a
	// terminal transition authored elsewhere (refresh
	// allowlist failure) must not resurrect or rewrite
	// it — the update refuses and the driver aborts.
	for _, existing := range s.records {
		if existing.OperationID == rec.OperationID && existing.terminal() {
			return fmt.Errorf("helper operations: record is terminal")
		}
	}
	found := false
	candidate := make([]*operationRecord, 0, len(s.records))
	for _, existing := range purgeOperationRecords(s.records, s.nowFn()) {
		if existing.OperationID == rec.OperationID {
			candidate = append(candidate, rec.clone())
			found = true
		} else {
			candidate = append(candidate, existing)
		}
	}
	if !found {
		// The record may have been purged by this very write's
		// retention pass only if it was terminal and old; an
		// update after purge is a programming error.
		return fmt.Errorf("helper operations: record not found")
	}
	return s.persistLocked(candidate)
}

func purgeOperationRecords(records []*operationRecord, now time.Time) []*operationRecord {
	out := make([]*operationRecord, 0, len(records))
	for _, rec := range records {
		if rec.terminal() && rec.TerminalAt != nil {
			if termAt, ok := parseStrictSecondsHelper(*rec.TerminalAt); ok && now.After(termAt.Add(operationRetentionAge)) {
				continue
			}
		}
		out = append(out, rec)
	}
	return out
}

func (s *operationStore) persistLocked(records []*operationRecord) error {
	if records == nil {
		records = []*operationRecord{}
	}
	data, err := json.Marshal(operationStoreFile{SchemaVersion: 1, Operations: records})
	if err != nil {
		return fmt.Errorf("helper operations: store could not be persisted")
	}
	if len(data) > maxOperationStoreBytes {
		return fmt.Errorf("helper operations: store exceeds size cap")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return fmt.Errorf("helper operations: store could not be persisted")
	}
	if err := writeFileAtomicMode(s.dir, filepath.Base(s.path), data, 0o600); err != nil {
		return fmt.Errorf("helper operations: store could not be persisted")
	}
	s.records = records
	return nil
}

// --- backend seam (test-only in this issue) ---

// operationBackendResult is one backend-seam outcome.
type operationBackendResult struct {
	State      string
	Phase      string
	Percent    *int
	ReasonCode string
	// Detail is the per-command detail token (issue #70),
	// adopted onto the terminal outcome when it is a valid
	// token and dropped otherwise.
	Detail string
	// install_updates extension adoption (issue #72):
	// empty/nil members leave the recorded values alone.
	UpdatesSource          string
	UpdatesWindowEndsAt    string
	UpdatesBootID          string
	UpdatesRebootPending   *bool
	UpdatesRebootPerformed *bool
	UpdatesItems           []updateItemState
}

// operationBackendFunc is the backend seam. Tests set it
// directly on the Server; production wiring installs the
// issue #70 dispatcher through Config. With no backend (or
// an availability refusal) every first registration fails
// closed helper_rejected with no record created.
type operationBackendFunc func(ctx context.Context, rec operationRecord) (operationBackendResult, error)

func initialPhaseForOperation(operation string) string {
	switch operation {
	case helperipc.OperationScheduleReboot:
		return "scheduled"
	default:
		return "queued"
	}
}

// operationLockKey derives the helper-side family lock key
// from a record's typed parameters (same keys as the agent).
func operationLockKey(rec *operationRecord) string {
	switch rec.Operation {
	case helperipc.OperationStartService, helperipc.OperationStopService:
		name, _ := helperipc.OperationServiceName(rec.Parameters)
		return "service_control:" + name
	case helperipc.OperationScheduleReboot:
		return "system_reboot"
	case helperipc.OperationInstallUpdates:
		return "updates_install"
	case helperipc.OperationTerminateProcess:
		// Issue #71: the full identity tuple key, exactly as
		// the agent derives it. A record whose parameters do
		// not strictly extract cannot exist (schema gate), so
		// the tolerant key is only defence in depth.
		return helperipc.TerminateLockKey(rec.Parameters)
	}
	return rec.OperationID
}

// peerPIDContextKey carries the authenticated agent peer PID
// into backend invocations (issue #71 ancestry checks). The
// peer verdict comes from Accept (SO_PEERCRED on Linux, pipe
// client PID on Windows); a zero value means unknown and the
// backend fails closed for terminate_process.
type peerPIDContextKey struct{}

func contextWithPeerPID(ctx context.Context, pid int64) context.Context {
	return context.WithValue(ctx, peerPIDContextKey{}, pid)
}

func peerPIDFromContext(ctx context.Context) int64 {
	if ctx == nil {
		return 0
	}
	if pid, ok := ctx.Value(peerPIDContextKey{}).(int64); ok {
		return pid
	}
	return 0
}

func (s *Server) operationConflict(candidate *operationRecord) bool {
	if s.opsStore == nil {
		return false
	}
	key := operationLockKey(candidate)
	active := 0
	for _, rec := range s.opsStore.list() {
		if rec.terminal() {
			continue
		}
		active++
		if operationLockKey(rec) == key {
			return true
		}
		// Cross-family lock (issue #72): install_updates
		// never coexists with a non-terminal service
		// control or reboot operation, in either
		// registration direction.
		if candidate.Operation == helperipc.OperationInstallUpdates {
			switch rec.Operation {
			case helperipc.OperationStartService, helperipc.OperationStopService, helperipc.OperationScheduleReboot:
				return true
			}
		}
		switch candidate.Operation {
		case helperipc.OperationStartService, helperipc.OperationStopService, helperipc.OperationScheduleReboot:
			if rec.Operation == helperipc.OperationInstallUpdates {
				return true
			}
		}
	}
	return active >= maxHelperConcurrentOperations
}

// serviceControlBusy reports whether a non-terminal
// start_service/stop_service record for exactly this service
// exists (issue #70 iteration 3, L6 restart serialisation),
// or whether any non-terminal install_updates record exists
// (issue #72 iteration 3: restarting a service underneath a
// running installation is the interference the cross-family
// lock exists to prevent; the restart pipeline consults this
// helper, so both directions are covered here. The reciprocal
// direction — install_updates registration while a synchronous
// restart_service execution is in flight — cannot be observed
// helper-side because restart_service writes no operation
// record; its executions are short and the agent-side locks
// bound admission instead.)
func (s *Server) serviceControlBusy(serviceName string) bool {
	if s.opsStore == nil {
		return false
	}
	for _, rec := range s.opsStore.list() {
		if rec.terminal() {
			continue
		}
		if rec.Operation == helperipc.OperationInstallUpdates {
			return true
		}
		if rec.Operation != helperipc.OperationStartService && rec.Operation != helperipc.OperationStopService {
			continue
		}
		if name, ok := helperipc.OperationServiceName(rec.Parameters); ok && name == serviceName {
			return true
		}
	}
	return false
}

// --- pipeline ---

func (s *Server) respondOperation(conn net.Conn, resp *helperipc.OperationResponse, started time.Time) {
	payload, err := resp.Marshal()
	if err != nil {
		return
	}
	_ = writeFrameWithTimeout(conn, payload, s.responseTimeout())
}

func (s *Server) refuseOperation(conn net.Conn, base AuditEntry, actx auditContext, started time.Time, code, echoRequestID string) {
	entry := actx.entry(base, EventRefusal, helperipc.StatusRejected, code, started)
	if err := s.audit.Write(entry); err != nil {
		s.markBroken(err)
	}
	s.respondOperation(conn, &helperipc.OperationResponse{
		Version:        helperipc.Version,
		RequestID:      echoRequestID,
		Status:         helperipc.StatusRejected,
		ReasonCode:     code,
		AuditID:        entry.AuditID,
		CompletedAt:    s.nowFn(),
		OperationState: "failed",
		Phase:          "terminal",
		Percent:        nil,
	}, started)
}

// backendAvailable reports whether a backend callable is
// installed and does not refuse this operation through the
// availability pre-check. A nil availability func (test
// fakes) means available whenever a backend exists.
func (s *Server) backendAvailable(operation string) bool {
	if s.operationBackend == nil {
		return false
	}
	if s.operationBackendAvailable == nil {
		return true
	}
	return s.operationBackendAvailable(operation)
}

func operationResponseForRecord(requestID string, rec *operationRecord, auditID string, completedAt time.Time) *helperipc.OperationResponse {
	resp := &helperipc.OperationResponse{
		Version:        helperipc.Version,
		RequestID:      requestID,
		Status:         helperipc.StatusOK,
		ReasonCode:     "",
		AuditID:        auditID,
		CompletedAt:    completedAt,
		OperationState: rec.State,
		Phase:          rec.Phase,
		Percent:        cloneHelperInt(rec.Percent),
	}
	if rec.terminal() && (rec.State == "failed" || rec.State == "outcome_unknown") {
		resp.Status = helperipc.StatusFailed
		code := rejection.CodeExecutionFailed
		if rec.Outcome != nil && rec.Outcome.ReasonCode != nil && helperipc.EmittableReasonCode(*rec.Outcome.ReasonCode) {
			code = *rec.Outcome.ReasonCode
		}
		resp.ReasonCode = code
	}
	if rec.Outcome != nil && rec.Outcome.Detail != nil {
		resp.Detail = cloneHelperStr(rec.Outcome.Detail)
	}
	// Terminal install_updates records carry the strict
	// five-field result object (issue #72), built from
	// the persisted per-item record.
	if rec.Operation == helperipc.OperationInstallUpdates && rec.terminal() {
		if raw, ok := marshalTerminalUpdatesResult(rec); ok {
			resp.Result = raw
		}
	}
	return resp
}

// marshalTerminalUpdatesResult builds the terminal
// result object for one terminal install_updates record.
func marshalTerminalUpdatesResult(rec *operationRecord) (json.RawMessage, bool) {
	if rec.Source == nil {
		return nil, false
	}
	params, ok := helperipc.OperationUpdatesParams(rec.Parameters)
	if !ok {
		return nil, false
	}
	result := helperipc.TerminalUpdatesResult{
		Source:          *rec.Source,
		RebootPolicy:    params.RebootPolicy,
		RebootPending:   rec.RebootPending != nil && *rec.RebootPending,
		RebootPerformed: rec.RebootPerformed != nil && *rec.RebootPerformed,
	}
	if len(rec.Items) != len(params.UpdateIDs) {
		return nil, false
	}
	for _, item := range rec.Items {
		entry := helperipc.TerminalUpdateItem{UpdateID: item.UpdateID, Outcome: "outcome_unknown"}
		if item.Category != "" {
			cat := item.Category
			entry.Category = &cat
		}
		if item.Outcome != nil {
			entry.Outcome = *item.Outcome
		}
		result.Items = append(result.Items, entry)
	}
	raw, err := json.Marshal(result)
	if err != nil || !helperipc.ValidateUpdatesTerminalResult(raw) {
		return nil, false
	}
	return raw, true
}

func cloneHelperStr(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func cloneHelperInt(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func formatHelperSeconds(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

func (s *Server) revokedChecker() (func(string) bool, bool) {
	emergencyEntries, malformed := loadHelperEmergency(s.cfg.RevocationEmergencyPath)
	if malformed {
		return nil, true
	}
	emergencySet := verify.EmergencyEntrySet(emergencyEntries, verify.RoleOperator)
	return func(keyID string) bool {
		return s.mirrorSet.KeyRevoked(keyID) || emergencySet.KeyRevoked(keyID)
	}, false
}

// handleOperation is the long-operation pipeline (issue #69):
// peer authentication already passed; strict decode and schema
// and fresh-deadline bounds; operation_id lookup FIRST for
// re-presentations (binding-only verification, no temporal
// re-check); cancel_reboot without authorisation; first
// registrations with full verification, allowlist, locks,
// replay reservation and the (test-only) backend.
func (s *Server) handleOperation(conn net.Conn, acc acceptedConn, frame []byte, base AuditEntry, started time.Time, acceptAt time.Time) {
	req, err := helperipc.DecodeOperationRequest(frame)
	if err != nil {
		s.refuseOperation(conn, base, auditContext{}, started, rejection.CodeHelperRejected, helperipc.NilUUIDv4)
		return
	}
	var actx auditContext
	if helperipc.IsUUIDv4(req.RequestID) {
		actx.requestID = req.RequestID
	}
	echo := actx.requestID
	if echo == "" {
		echo = helperipc.NilUUIDv4
	}
	if !req.ValidateOperationSchema() || !deadlineInBounds(req.DeadlineAt, acceptAt) {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, echo)
		return
	}
	actx.operation = req.Operation
	actx.commandID = req.CommandID
	actx.catalogueVer = req.CatalogueVersion
	serviceName := ""
	if req.Operation == helperipc.OperationStartService || req.Operation == helperipc.OperationStopService {
		serviceName, _ = helperipc.OperationServiceName(req.Parameters)
		actx.serviceName = serviceName
	}
	// Issue #71: for terminate_process the validated process
	// name rides the existing helper-audit target field,
	// exactly as service_name does for restart_service.
	terminateName := ""
	var terminateParams helperipc.TerminateParams
	if req.Operation == helperipc.OperationTerminateProcess {
		if parsed, ok := helperipc.OperationTerminateParams(req.Parameters); ok {
			terminateParams = parsed
			terminateName = parsed.ProcessName
			actx.serviceName = terminateName
		}
	}
	if s.opsStore == nil || s.opsStore.Corrupt() {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	now := s.nowFn()

	if req.Operation == helperipc.OperationCancelReboot {
		s.handleCancelReboot(conn, base, actx, started, req, now)
		return
	}

	// Idempotent status re-presentation: lookup by
	// operation_id before any temporal check (amendment F).
	if rec, found := s.opsStore.lookup(req.OperationID); found {
		s.handleRePresentation(conn, base, actx, started, req, rec, now, acceptAt, int64(acc.peer.PID))
		return
	}

	// First registration.
	if req.WindowConfirmed != nil {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	if req.ExecuteAt.After(acceptAt.Add(7 * 24 * time.Hour)) {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	if req.Operation == helperipc.OperationInstallUpdates {
		// Issue #72: operation + reboot permission at
		// registration; categories are enforced at
		// installation start against the re-collection.
		updParams, _ := helperipc.OperationUpdatesParams(req.Parameters)
		if s.allowlist == nil || !s.allowlist.AllowsUpdates(nil, updParams.RebootPolicy, req.MachineID, req.CatalogueVersion) {
			s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
			return
		}
	} else if req.Operation == helperipc.OperationTerminateProcess {
		if s.allowlist == nil || !s.allowlist.AllowsTerminate(terminateName, terminateParams.Force, req.MachineID, req.CatalogueVersion) {
			s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
			return
		}
		// Compiled critical-process list, after the allowlist
		// and before any backend contact; it wins over every
		// allowlist (issue #71).
		if helperipc.ProcessNameDenied(terminateName) {
			s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
			return
		}
	} else if s.allowlist == nil || !s.allowlist.AllowsOperation(req.Operation, serviceName, req.MachineID, req.CatalogueVersion) {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	// Issue #70: the compiled critical-service denylist is
	// checked after the allowlist and before any backend
	// contact; it wins over both allowlists. It applies to
	// start/stop only, never to restart_service.
	if (req.Operation == helperipc.OperationStartService || req.Operation == helperipc.OperationStopService) &&
		helperipc.ServiceDenied(serviceName) {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	recomputed, _, derr := operatorauth.ParametersDigest(req.Parameters)
	if derr != nil {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	revokedCheck, malformed := s.revokedChecker()
	if malformed {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	verified, failure := operatorauth.VerifyHelperWithRevocation(req.OperatorAuthorisation, s.anchors, operatorauth.HelperBinding{
		MachineID: req.MachineID, JobID: req.JobID, CommandID: req.CommandID,
		ParametersSHA256: recomputed, CatalogueVersion: req.CatalogueVersion,
	}, now, revokedCheck)
	if failure != nil {
		code := failure.Code
		if !helperipc.EmittableReasonCode(code) {
			code = rejection.CodeHelperRejected
		}
		s.refuseOperation(conn, base, actx, started, code, req.RequestID)
		return
	}
	if req.ParametersSHA256 != recomputed {
		s.refuseOperation(conn, base, actx, started, rejection.CodeOperatorAuthorisationMismatch, req.RequestID)
		return
	}
	actx.jobID = verified.Payload.JobID
	actx.operatorKeyID = verified.Payload.OperatorKeyID
	actx.authorisationID = verified.Payload.AuthorisationID
	actx.paramsSHA = recomputed

	draft := &operationRecord{
		OperationID:      req.OperationID,
		Operation:        req.Operation,
		CommandID:        req.CommandID,
		JobID:            req.JobID,
		MachineID:        req.MachineID,
		CatalogueVersion: req.CatalogueVersion,
		ParametersSHA256: recomputed,
		Parameters:       append(json.RawMessage(nil), req.Parameters...),
		AuthorisationID:  strPtrHelper(verified.Payload.AuthorisationID),
		ExecuteAt:        formatHelperSeconds(req.ExecuteAt),
		// Persisted as admitted before any backend contact
		// (issue #69 iteration 2, major 2): the record exists
		// and is fsynced before the backend can effect
		// anything, so a backend failure always leaves a
		// persisted record to transition, never an effect
		// without a record.
		State:        "admitted",
		Phase:        initialPhaseForOperation(req.Operation),
		RegisteredAt: formatHelperSeconds(now),
		UpdatedAt:    formatHelperSeconds(now),
	}
	// Issue #72: the install_updates draft carries the
	// extension fields from the first persisted moment:
	// native source, registered window end, boot identity
	// at dispatch, cleared reboot flags, and one
	// unresolved item per authorised identifier in order.
	if req.Operation == helperipc.OperationInstallUpdates {
		updParams, _ := helperipc.OperationUpdatesParams(req.Parameters)
		bootHash, bootErr := helperBootIDHash()
		if bootErr != nil || !helperipc.IsLowerHex64(bootHash) {
			s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
			return
		}
		source := updatesNativeSource
		windowEnd := req.WindowEndsAtText
		falseFlag := false
		draft.Source = &source
		draft.WindowEndsAt = &windowEnd
		draft.BootIDSHA256 = &bootHash
		draft.RebootPending = &falseFlag
		draft.RebootPerformed = &falseFlag
		for _, id := range updParams.UpdateIDs {
			draft.Items = append(draft.Items, updateItemState{UpdateID: id})
		}
	}
	if s.operationConflict(draft) {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	// Issue #70 iteration 3 (M1): schedule_reboot execute_at
	// must agree with the authorised delay: the agent computes
	// execute_at = admission + delay, so at registration the
	// helper accepts only [acceptAt+delay-30s,
	// acceptAt+delay+5s]. Placed after full verification and
	// the digest check but before replay reservation (like
	// the conflict refusal above), so a refused mismatched
	// execute_at does not burn the authorisation replay entry.
	if req.Operation == helperipc.OperationScheduleReboot {
		delay, _, paramsOK := helperipc.OperationRebootParams(req.Parameters)
		earliest := acceptAt.Add(time.Duration(delay)*time.Second - 30*time.Second)
		latest := acceptAt.Add(time.Duration(delay)*time.Second + 5*time.Second)
		if !paramsOK || req.ExecuteAt.Before(earliest) || req.ExecuteAt.After(latest) {
			s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
			return
		}
	}

	// Replay reservation before any backend contact.
	frameSum := sha256.Sum256(frame)
	frameSHA := hex.EncodeToString(frameSum[:])
	outcomeAuditID := newAuditEntryID()
	pending := IdempotencyRecord{
		RequestID:   req.RequestID,
		FrameSHA256: frameSHA,
		Status:      "",
		ReasonCode:  "",
		AuditID:     outcomeAuditID,
		CompletedAt: formatHelperSeconds(now),
	}
	replayed, rerr := s.state.Reserve(operatorauth.RecordFor(verified.Payload, now), pending)
	if rerr != nil {
		s.markBroken(rerr)
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	if replayed {
		s.refuseOperation(conn, base, actx, started, rejection.CodeOperatorAuthorisationReplayed, req.RequestID)
		return
	}
	finalise := func(status, reason string) {
		final := IdempotencyRecord{
			RequestID:   req.RequestID,
			FrameSHA256: frameSHA,
			Status:      status,
			ReasonCode:  reason,
			AuditID:     outcomeAuditID,
			CompletedAt: helperipc.FormatCompletedAt(s.nowFn()),
		}
		if err := s.state.Finalise(final); err != nil {
			s.markBroken(err)
		}
	}
	if !s.backendAvailable(req.Operation) {
		// No backend, or the installed backend refuses this
		// operation (terminate_process/install_updates until
		// their owning issues): fail closed after full
		// verification, audited, with no record — exactly the
		// nil-backend semantics.
		finalise(helperipc.StatusRejected, rejection.CodeHelperRejected)
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	intent := actx.entry(base, EventIntent, "pending", "", started)
	if err := s.audit.Write(intent); err != nil {
		s.markBroken(err)
		s.respondOperation(conn, &helperipc.OperationResponse{
			Version: helperipc.Version, RequestID: req.RequestID,
			Status: helperipc.StatusRejected, ReasonCode: rejection.CodeHelperRejected,
			AuditID: intent.AuditID, CompletedAt: s.nowFn(),
			OperationState: "failed", Phase: "terminal",
		}, started)
		return
	}
	// Persist the admitted record (fsync) BEFORE the backend
	// is invoked: a create failure refuses with the backend
	// never contacted. The nil-backend production path above
	// is checked before this point, so fail-closed production
	// registrations still create no record (pinned).
	if err := s.opsStore.create(draft); err != nil {
		s.markBroken(err)
		finalise(helperipc.StatusFailed, rejection.CodeHelperRejected)
		s.respondOperation(conn, &helperipc.OperationResponse{
			Version: helperipc.Version, RequestID: req.RequestID,
			Status: helperipc.StatusFailed, ReasonCode: rejection.CodeHelperRejected,
			AuditID: outcomeAuditID, CompletedAt: s.nowFn(),
			OperationState: "failed", Phase: "terminal",
		}, started)
		return
	}
	ctx, cancel := context.WithDeadline(context.Background(), acceptAt.Add(maxOperationWindow))
	defer cancel()
	ctx = contextWithPeerPID(ctx, int64(acc.peer.PID))
	backendResult, berr := s.operationBackend(ctx, *draft)
	completedAt := s.nowFn()
	if berr != nil || !operationStates[backendResult.State] {
		backendResult = operationBackendResult{State: "failed", Phase: "terminal", ReasonCode: rejection.CodeExecutionFailed}
	}
	rec := applyBackendResult(draft, backendResult, completedAt)
	if err := s.opsStore.update(rec); err != nil {
		// The agent maps a failed status with a non-failed
		// operation_state to outcome_unknown (iteration 3, N2).
		// The admitted record is persisted and re-presentable;
		// only the result update failed. Report failure and
		// stop accepting (the record stays admitted for
		// recovery proof rather than an effect without one).
		s.markBroken(err)
		finalise(helperipc.StatusFailed, rejection.CodeHelperRejected)
		s.respondOperation(conn, &helperipc.OperationResponse{
			Version: helperipc.Version, RequestID: req.RequestID,
			Status: helperipc.StatusFailed, ReasonCode: rejection.CodeHelperRejected,
			AuditID: outcomeAuditID, CompletedAt: completedAt,
			OperationState: rec.State, Phase: rec.Phase, Percent: cloneHelperInt(rec.Percent),
		}, started)
		return
	}
	status := helperipc.StatusOK
	reason := ""
	if rec.terminal() {
		if rec.State == "failed" || rec.State == "outcome_unknown" {
			status = helperipc.StatusFailed
			if rec.Outcome != nil && rec.Outcome.ReasonCode != nil {
				reason = *rec.Outcome.ReasonCode
			}
		}
		outcomeEntry := actx.entry(base, EventOutcome, status, reason, started)
		outcomeEntry.AuditID = outcomeAuditID
		outcomeEntry.TS = completedAt.UTC().Format(time.RFC3339Nano)
		if err := s.audit.Write(outcomeEntry); err != nil {
			s.markBroken(err)
			s.respondOperation(conn, &helperipc.OperationResponse{
				Version: helperipc.Version, RequestID: req.RequestID,
				Status: helperipc.StatusFailed, ReasonCode: rejection.CodeHelperRejected,
				AuditID: outcomeAuditID, CompletedAt: completedAt,
				OperationState: rec.State, Phase: rec.Phase, Percent: cloneHelperInt(rec.Percent),
			}, started)
			return
		}
	}
	finalise(status, reason)
	s.respondOperation(conn, operationResponseForRecord(req.RequestID, rec, outcomeAuditID, completedAt), started)
}

func strPtrHelper(s string) *string { return &s }

// applyBackendResult folds one backend outcome into a record
// copy: state/phase/percent adoption with terminal pairing.
func applyBackendResult(rec *operationRecord, result operationBackendResult, now time.Time) *operationRecord {
	out := rec.clone()
	if result.State != "" {
		out.State = result.State
	}
	if result.Phase != "" {
		out.Phase = result.Phase
	}
	out.Percent = cloneHelperInt(result.Percent)
	// Percent regression keeps the prior value (fail-closed
	// adoption, mirroring the agent side).
	if rec.Percent != nil && (out.Percent == nil || *out.Percent < *rec.Percent) {
		out.Percent = cloneHelperInt(rec.Percent)
	}
	// install_updates extension adoption (issue #72).
	if result.UpdatesSource != "" {
		v := result.UpdatesSource
		out.Source = &v
	}
	if result.UpdatesWindowEndsAt != "" {
		v := result.UpdatesWindowEndsAt
		out.WindowEndsAt = &v
	}
	if result.UpdatesBootID != "" {
		v := result.UpdatesBootID
		out.BootIDSHA256 = &v
	}
	if result.UpdatesRebootPending != nil {
		out.RebootPending = cloneHelperBool(result.UpdatesRebootPending)
	}
	if result.UpdatesRebootPerformed != nil {
		out.RebootPerformed = cloneHelperBool(result.UpdatesRebootPerformed)
	}
	if result.UpdatesItems != nil {
		out.Items = cloneUpdateItems(result.UpdatesItems)
	}
	out.UpdatedAt = formatHelperSeconds(now)
	if out.terminal() {
		out.Phase = "terminal"
		nowStr := formatHelperSeconds(now)
		out.TerminalAt = &nowStr
		outcome := &operationOutcome{Result: out.State}
		if out.State == "failed" || out.State == "outcome_unknown" {
			code := result.ReasonCode
			if !helperClosedReasonCodes[code] {
				code = rejection.CodeExecutionFailed
			}
			outcome.ReasonCode = &code
		}
		if isPhaseTokenHelper(result.Detail) {
			outcome.Detail = &result.Detail
		}
		out.Outcome = outcome
	} else {
		out.TerminalAt = nil
		out.Outcome = nil
	}
	return out
}

// handleRePresentation serves an exact-binding re-presentation
// of a recorded operation: binding-only verification (no
// temporal re-check), window due-check for schedule_reboot,
// backend refresh where a test backend exists, and the
// recorded state with no re-execution.
func (s *Server) handleRePresentation(conn net.Conn, base AuditEntry, actx auditContext, started time.Time, req *helperipc.OperationRequest, rec *operationRecord, now time.Time, acceptAt time.Time, peerPID int64) {
	recomputed, _, derr := operatorauth.ParametersDigest(req.Parameters)
	if derr != nil {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	storedAuth := ""
	if rec.AuthorisationID != nil {
		storedAuth = *rec.AuthorisationID
	}
	storedExecuteAt, execOK := parseStrictSecondsHelper(rec.ExecuteAt)
	if !execOK || !req.ExecuteAt.Equal(storedExecuteAt) {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	// Issue #72: a differing window_ends_at is a differing
	// binding.
	if rec.Operation == helperipc.OperationInstallUpdates {
		if rec.WindowEndsAt == nil || req.WindowEndsAtText != *rec.WindowEndsAt {
			s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
			return
		}
	}
	if rec.Operation != req.Operation || rec.CommandID != req.CommandID ||
		rec.JobID != req.JobID || rec.MachineID != req.MachineID ||
		rec.CatalogueVersion != req.CatalogueVersion ||
		rec.ParametersSHA256 != req.ParametersSHA256 || rec.ParametersSHA256 != recomputed {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	revokedCheck, malformed := s.revokedChecker()
	if malformed {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	verified, failure := operatorauth.VerifyHelperBindingOnlyWithRevocation(req.OperatorAuthorisation, s.anchors, operatorauth.HelperBinding{
		MachineID: req.MachineID, JobID: req.JobID, CommandID: req.CommandID,
		ParametersSHA256: recomputed, CatalogueVersion: req.CatalogueVersion,
	}, now, revokedCheck)
	if failure != nil {
		code := failure.Code
		if !helperipc.EmittableReasonCode(code) {
			code = rejection.CodeHelperRejected
		}
		s.refuseOperation(conn, base, actx, started, code, req.RequestID)
		return
	}
	if verified.Payload.AuthorisationID != storedAuth {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	actx.jobID = verified.Payload.JobID
	actx.operatorKeyID = verified.Payload.OperatorKeyID
	actx.authorisationID = verified.Payload.AuthorisationID
	actx.paramsSHA = recomputed

	if req.Operation == helperipc.OperationScheduleReboot && req.WindowConfirmed != nil && *req.WindowConfirmed {
		executeAt, _ := parseStrictSecondsHelper(rec.ExecuteAt)
		if !executeAt.IsZero() {
			s.muWindowConfirm(rec.OperationID, acceptAt, executeAt)
		}
	}
	updated := s.refreshOperation(base, actx, started, rec, now, acceptAt, peerPID)
	auditID := newAuditEntryID()
	s.respondOperation(conn, operationResponseForRecord(req.RequestID, updated, auditID, s.nowFn()), started)
}

func (s *Server) muWindowConfirm(operationID string, acceptAt, executeAt time.Time) {
	s.windowMu.Lock()
	defer s.windowMu.Unlock()
	if s.windowConfirmations == nil {
		s.windowConfirmations = map[string]time.Time{}
	}
	s.windowConfirmations[operationID] = acceptAt
}

func (s *Server) windowConfirmedAt(operationID string, executeAt time.Time) bool {
	s.windowMu.Lock()
	defer s.windowMu.Unlock()
	at, ok := s.windowConfirmations[operationID]
	if !ok {
		return false
	}
	return !at.Before(executeAt.Add(-300*time.Second)) && !at.After(executeAt.Add(300*time.Second))
}

// recordAllowlistAllows re-checks the helper allowlist for a
// recorded operation (issue #70 iteration 3, M2): execution-
// time tightening takes effect at the next refresh that would
// invoke a backend. A nil allowlist refuses, mirroring
// registration.
func (s *Server) recordAllowlistAllows(rec *operationRecord) bool {
	if s.allowlist == nil {
		return false
	}
	// Issue #72: install_updates refreshes re-check
	// operation and reboot permission (categories are
	// re-checked by the driver at installation start).
	if rec.Operation == helperipc.OperationInstallUpdates {
		parsed, ok := helperipc.OperationUpdatesParams(rec.Parameters)
		if !ok {
			return false
		}
		return s.allowlist.AllowsUpdates(nil, parsed.RebootPolicy, rec.MachineID, rec.CatalogueVersion)
	}
	// Issue #71: terminate refreshes re-check operation,
	// exact name and force permission — the new gates never
	// repeat the #70 denylist-refresh gap for these fields.
	if rec.Operation == helperipc.OperationTerminateProcess {
		parsed, ok := helperipc.OperationTerminateParams(rec.Parameters)
		if !ok {
			return false
		}
		if !s.allowlist.AllowsTerminate(parsed.ProcessName, parsed.Force, rec.MachineID, rec.CatalogueVersion) {
			return false
		}
		return !helperipc.ProcessNameDenied(parsed.ProcessName)
	}
	serviceName := ""
	if rec.Operation == helperipc.OperationStartService || rec.Operation == helperipc.OperationStopService {
		serviceName, _ = helperipc.OperationServiceName(rec.Parameters)
	}
	if !s.allowlist.AllowsOperation(rec.Operation, serviceName, rec.MachineID, rec.CatalogueVersion) {
		return false
	}
	if (rec.Operation == helperipc.OperationStartService || rec.Operation == helperipc.OperationStopService) &&
		helperipc.ServiceDenied(serviceName) {
		return false
	}
	return true
}

// failRefreshAllowlist terminalises a refresh whose
// execution-time allowlist re-check failed, through the same
// persist+audit path as a backend transition. The detail is
// per-operation: terminate_process records stay inside their
// pinned 8-detail enumeration (refused_critical), while every
// other operation keeps the merged os_authorisation_denied.
func (s *Server) failRefreshAllowlist(base AuditEntry, actx auditContext, started time.Time, rec *operationRecord, now time.Time) *operationRecord {
	detail := "os_authorisation_denied"
	if rec.Operation == helperipc.OperationTerminateProcess {
		detail = "refused_critical"
	}
	if rec.Operation == helperipc.OperationInstallUpdates {
		detail = "partial_failure"
	}
	updated := s.persistBackendTransition(base, actx, started, rec, operationBackendResult{
		State: "failed", Phase: "terminal",
		ReasonCode: rejection.CodeHelperRejected, Detail: detail,
	}, now)
	// Issue #72 iteration 3: a terminalised install_updates
	// record cancels its asynchronous driver so no further
	// native call can resurrect it.
	if rec.Operation == helperipc.OperationInstallUpdates && s.updatesCanceller != nil {
		s.updatesCanceller.CancelOperation(rec.OperationID)
	}
	return updated
}

// refreshOperation applies the schedule_reboot due-check and,
// where a test backend exists, a backend refresh. Terminal
// transitions persist and audit their outcome here. Without a
// backend (production) a recorded state is returned unchanged
// except the due-check failure below. Before any backend
// invocation the allowlist is re-checked (M2); backend calls
// run under an acceptAt-based deadline (M3), mirroring
// registration.
func (s *Server) refreshOperation(base AuditEntry, actx auditContext, started time.Time, rec *operationRecord, now time.Time, acceptAt time.Time, peerPID int64) *operationRecord {
	if rec.terminal() {
		return rec
	}
	refreshCtx, cancel := context.WithDeadline(context.Background(), acceptAt.Add(maxOperationWindow))
	defer cancel()
	refreshCtx = contextWithPeerPID(refreshCtx, peerPID)
	if rec.Operation == helperipc.OperationScheduleReboot && rec.State == StateScheduledHelper {
		executeAt, ok := parseStrictSecondsHelper(rec.ExecuteAt)
		if ok && !now.Before(executeAt) {
			if s.windowConfirmedAt(rec.OperationID, executeAt) && s.backendAvailable(rec.Operation) {
				if !s.recordAllowlistAllows(rec) {
					return s.failRefreshAllowlist(base, actx, started, rec, now)
				}
				if result, err := s.operationBackend(refreshCtx, *rec); err == nil && operationStates[result.State] {
					return s.persistBackendTransition(base, actx, started, rec, result, now)
				}
				return rec
			}
			if now.After(executeAt.Add(300 * time.Second)) {
				failed := rec.clone()
				failed.State = "failed"
				failed.Phase = "terminal"
				nowStr := formatHelperSeconds(now)
				failed.TerminalAt = &nowStr
				code := rejection.CodeMaintenanceWindowClosed
				windowDetail := "window_closed"
				failed.Outcome = &operationOutcome{Result: "failed", ReasonCode: &code, Detail: &windowDetail}
				failed.UpdatedAt = nowStr
				if err := s.opsStore.update(failed); err != nil {
					s.markBroken(err)
					return rec
				}
				entry := actx.entry(base, EventOutcome, helperipc.StatusFailed, code, started)
				entry.TS = nowStr
				if err := s.audit.Write(entry); err != nil {
					s.markBroken(err)
				}
				return failed
			}
			return rec
		}
		return rec
	}
	if s.backendAvailable(rec.Operation) {
		if !s.recordAllowlistAllows(rec) {
			return s.failRefreshAllowlist(base, actx, started, rec, now)
		}
		if result, err := s.operationBackend(refreshCtx, *rec); err == nil && operationStates[result.State] {
			return s.persistBackendTransition(base, actx, started, rec, result, now)
		}
	}
	return rec
}

// StateScheduledHelper is the helper-side scheduled state
// literal (kept local: the helper imports no operations
// package by design).
const StateScheduledHelper = "scheduled"

func (s *Server) persistBackendTransition(base AuditEntry, actx auditContext, started time.Time, rec *operationRecord, result operationBackendResult, now time.Time) *operationRecord {
	updated := applyBackendResult(rec, result, now)
	sameState := updated.State == rec.State && updated.Phase == rec.Phase &&
		((updated.Percent == nil && rec.Percent == nil) ||
			(updated.Percent != nil && rec.Percent != nil && *updated.Percent == *rec.Percent))
	if sameState {
		return rec
	}
	if err := s.opsStore.update(updated); err != nil {
		s.markBroken(err)
		return rec
	}
	if updated.terminal() {
		status := helperipc.StatusOK
		reason := ""
		if updated.State == "failed" || updated.State == "outcome_unknown" {
			status = helperipc.StatusFailed
			if updated.Outcome != nil && updated.Outcome.ReasonCode != nil {
				reason = *updated.Outcome.ReasonCode
			}
		}
		entry := actx.entry(base, EventOutcome, status, reason, started)
		entry.TS = formatHelperSeconds(now)
		if err := s.audit.Write(entry); err != nil {
			s.markBroken(err)
		}
	}
	return updated
}

// handleCancelReboot serves cancel_reboot: no operator
// authorisation is presented or accepted, no allowlist gate
// applies (cancellation only reduces risk), and the target
// must be a recorded scheduled schedule_reboot for this
// machine, reached over the authenticated agent peer.
func (s *Server) handleCancelReboot(conn net.Conn, base AuditEntry, actx auditContext, started time.Time, req *helperipc.OperationRequest, now time.Time) {
	target, ok := helperipc.OperationIDParam(req.Parameters)
	if !ok || req.OperationID != target {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	recomputed, _, derr := operatorauth.ParametersDigest(req.Parameters)
	if derr != nil || req.ParametersSHA256 != recomputed {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	actx.jobID = req.JobID
	actx.paramsSHA = recomputed
	rec, found := s.opsStore.lookup(target)
	if !found || rec.Operation != helperipc.OperationScheduleReboot || rec.State != "scheduled" || rec.MachineID != req.MachineID {
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	cancelled := rec.clone()
	cancelled.State = "cancelled"
	cancelled.Phase = "terminal"
	nowStr := formatHelperSeconds(now)
	cancelled.TerminalAt = &nowStr
	cancelDetail := "cancelled"
	cancelled.Outcome = &operationOutcome{Result: "cancelled", Detail: &cancelDetail}
	cancelled.UpdatedAt = nowStr
	if err := s.opsStore.update(cancelled); err != nil {
		s.markBroken(err)
		s.refuseOperation(conn, base, actx, started, rejection.CodeHelperRejected, req.RequestID)
		return
	}
	entry := actx.entry(base, EventOutcome, helperipc.StatusOK, "", started)
	if err := s.audit.Write(entry); err != nil {
		s.markBroken(err)
	}
	s.respondOperation(conn, operationResponseForRecord(req.RequestID, cancelled, entry.AuditID, s.nowFn()), started)
}
