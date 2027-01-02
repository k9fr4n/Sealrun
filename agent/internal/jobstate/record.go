// Package jobstate implements persistent per-job state and
// anti-replay for managed mode: one JSON record per accepted job
// under <state>/jobs/, a received -> running -> completed state
// machine (plus received -> rejected and crash-recovery
// interrupted), the job_id/nonce uniqueness index rebuilt by a
// startup scan, persist-before-execute ordering with the audit
// log, retention/pruning that can never re-enable replay inside
// the expiry window, corrupt-state fail-closed behaviour and the
// single-instance lock.
//
// Import direction is pinned: jobstate imports rejection only
// (plus the standard library). It must not import catalogue,
// policy, commands, audit or any transport package: the audit
// interaction is expressed through the small interfaces and value
// types defined here, and the caller (cli) mediates between the
// store and the runner. Nothing here imports os/exec.
//
// The store is not encrypted and carries no hash chain (log/state
// protection is phase 3, as with the v0.1 audit log): a writer
// inside the state directory is inside the trust boundary. See
// docs/job-state.md.
package jobstate

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Record states. Terminal states are completed, rejected and
// interrupted; no transition ever leaves a terminal state.
const (
	StateReceived    = "received"
	StateRunning     = "running"
	StateCompleted   = "completed"
	StateRejected    = "rejected"
	StateInterrupted = "interrupted"
)

// InterruptedResultMessage is the exact synthesised-result error
// message for a job interrupted by a crash, pinned by the issue.
const InterruptedResultMessage = "job interrupted by agent restart; not re-executed"

// OutcomeUnknownResultMessage is the synthesised-result error
// message for a sensitive job interrupted after its dispatch
// intent was persisted (issue #41): the restart may or may not
// have happened, the outcome is unknown, and the job is never
// re-dispatched automatically.
const OutcomeUnknownResultMessage = "outcome unknown after dispatch intent; not re-dispatched"

// Pinned store bounds (docs/job-state.md).
const (
	MaxRecords        = 10000
	MaxTotalBytes     = 256 << 20 // 256 MiB across jobs/
	MaxRecordBytesAbs = 65 << 20  // 65 MiB absolute per record
	recordOverhead    = 64 << 10  // 64 KiB over policy max_output
	SchemaVersion     = 1
)

// ResultError is the stored envelope error object.
type ResultError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Result is the stored terminal result: the exact v0.1 envelope
// (job_id, status, exit_code, started_at, finished_at, stdout,
// stderr, data, agent_version, and error{code,message} on
// failure/rejection). Sibling result transmission builds the
// protocol v1 payload from it (adding machine_id,
// catalogue_version, protocol_version "1" and command_id, and
// materialising error as null on success) without changing this
// schema.
type Result struct {
	JobID        string          `json:"job_id"`
	Status       string          `json:"status"`
	ExitCode     int             `json:"exit_code"`
	StartedAt    string          `json:"started_at"`
	FinishedAt   string          `json:"finished_at"`
	Stdout       string          `json:"stdout"`
	Stderr       string          `json:"stderr"`
	Data         json.RawMessage `json:"data"`
	AgentVersion string          `json:"agent_version"`
	Error        *ResultError    `json:"error,omitempty"`
}

// Record is one durable per-job record. Field order is the pinned
// on-disk JSON order; every field is always present. Parameter
// values are never stored. ResultAckedAt is defined here so the
// schema does not change in the result-transmission sibling, and
// is only ever written by that sibling.
type Record struct {
	SchemaVersion    int     `json:"schema_version"`
	JobID            string  `json:"job_id"`
	Nonce            string  `json:"nonce"`
	JobPayloadSHA256 string  `json:"job_payload_sha256"`
	CommandID        string  `json:"command_id"`
	MachineID        string  `json:"machine_id"`
	SignerKeyID      string  `json:"signer_key_id"`
	CatalogueVersion uint64  `json:"catalogue_version"`
	IssuedAt         string  `json:"issued_at"`
	ExpiresAt        string  `json:"expires_at"`
	State            string  `json:"state"`
	ReceivedAt       string  `json:"received_at"`
	StartedAt        *string `json:"started_at"`
	FinishedAt       *string `json:"finished_at"`
	RejectionCode    string  `json:"rejection_code"`
	Result           *Result `json:"result"`
	AuditRecorded    bool    `json:"audit_recorded"`
	ResultAckedAt    *string `json:"result_acked_at"`
	// AuthorisationID and DispatchIntentAt are the issue-#41
	// additive sensitive-command fields: the operator
	// authorisation this job was admitted under (null for
	// read-only jobs, which have none) and the fsynced dispatch
	// intent timestamp written before any helper IPC (null
	// until then). Records written before this issue lack both
	// fields; decoding accepts their absence (nil here).
	AuthorisationID  *string `json:"authorisation_id"`
	DispatchIntentAt *string `json:"dispatch_intent_at"`
	// Updates retention (issue #72, updates.install ONLY):
	// the effective parameters, the operator authorisation
	// envelope and the admission context, retained so crash
	// recovery can reconstruct the identical helper
	// re-presentation and per-item proof. Always written
	// (null when absent); absent accepted on decode for old
	// records. The executor is the only writer and sets
	// them only for updates.install; validateRecord
	// enforces the triple and the command below. No other
	// command's record stores parameter values (see
	// docs/job-state.md).
	EffectiveParameters     json.RawMessage `json:"effective_parameters"`
	OperatorAuthorisation   json.RawMessage `json:"operator_authorisation"`
	UpdatesAdmissionContext json.RawMessage `json:"updates_admission_context"`
	UpdatedAt               string          `json:"updated_at"`
}

// Terminal reports whether s is a terminal state.
func Terminal(s string) bool {
	return s == StateCompleted || s == StateRejected || s == StateInterrupted
}

var recordFields = []string{
	"schema_version", "job_id", "nonce", "job_payload_sha256",
	"command_id", "machine_id", "signer_key_id", "catalogue_version",
	"issued_at", "expires_at", "state", "received_at", "started_at",
	"finished_at", "rejection_code", "result", "audit_recorded",
	"result_acked_at", "authorisation_id", "dispatch_intent_at",
	"effective_parameters", "operator_authorisation",
	"updates_admission_context", "updated_at",
}

// optionalRecordFields may be absent in records written before
// issue #41; every other pinned field is required.
var optionalRecordFields = map[string]bool{
	"authorisation_id":          true,
	"dispatch_intent_at":        true,
	"effective_parameters":      true,
	"operator_authorisation":    true,
	"updates_admission_context": true,
}

var resultFields = []string{
	"job_id", "status", "exit_code", "started_at", "finished_at",
	"stdout", "stderr", "data", "agent_version",
}

// pinnedCodes is the closed reason-code set a stored record may
// carry (19 v0.1 plus 14 phase-2 codes, plus the phase-3 codes
// a sensitive terminal result can carry since issue #41: the
// six operator_authorisation_* codes, trust_anchor_revoked,
// helper_unavailable and helper_rejected). A record's
// rejection_code, and a stored result error code, must be in
// this set.
var pinnedCodes = func() map[string]bool {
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
		rejection.CodeTrustAnchorRevoked,
		rejection.CodeHelperUnavailable,
		rejection.CodeHelperRejected,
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

func invalid(format string, args ...any) error {
	return rejection.New(rejection.CodeJobStateInvalid, format, args...)
}

// parseRecordTime parses a record timestamp: RFC 3339 UTC at
// second precision, Z suffix required, canonical form only.
func parseRecordTime(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Format(time.RFC3339) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func formatRecordTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}

func isUUIDv4(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		case 14:
			if s[i] != '4' {
				return false
			}
		case 19:
			if s[i] != '8' && s[i] != '9' && s[i] != 'a' && s[i] != 'b' {
				return false
			}
		default:
			c := s[i]
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
				return false
			}
		}
	}
	return true
}

func isCommandID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" || p[0] < 'a' || p[0] > 'z' {
			return false
		}
		for i := 1; i < len(p); i++ {
			c := p[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
				return false
			}
		}
	}
	return true
}

// decodeRecordBytes strictly decodes one record file's bytes:
// exactly the pinned fields (the two issue-#41 fields may be
// absent in pre-#41 records), no unknown fields, no duplicate
// keys at any depth, no trailing data, null only where nullable.
func decodeRecordBytes(data []byte) (*Record, error) {
	if err := scanDuplicateKeys(data); err != nil {
		return nil, err
	}
	var top map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&top); err != nil {
		return nil, invalid("record is not a JSON object")
	}
	if err := decTrailing(dec); err != nil {
		return nil, err
	}
	if len(top) < len(recordFields)-len(optionalRecordFields) || len(top) > len(recordFields) {
		return nil, invalid("record does not have exactly the pinned fields")
	}
	for name := range top {
		if !containsString(recordFields, name) {
			return nil, invalid("record has unknown field %q", name)
		}
	}
	for _, name := range recordFields {
		raw, ok := top[name]
		if !ok {
			if optionalRecordFields[name] {
				continue
			}
			return nil, invalid("record is missing field %q", name)
		}
		switch name {
		case "started_at", "finished_at", "result", "result_acked_at", "authorisation_id", "dispatch_intent_at", "effective_parameters", "operator_authorisation", "updates_admission_context":
			// Nullable.
		default:
			if string(bytes.TrimSpace(raw)) == "null" {
				return nil, invalid("record field %q must not be null", name)
			}
		}
	}
	if raw, ok := top["result"]; ok && string(bytes.TrimSpace(raw)) != "null" {
		var resTop map[string]json.RawMessage
		if err := json.Unmarshal(raw, &resTop); err != nil {
			return nil, invalid("record result is not a JSON object")
		}
		for name := range resTop {
			if name != "error" && !containsString(resultFields, name) {
				return nil, invalid("record result has unknown field %q", name)
			}
		}
		for _, name := range resultFields {
			if _, ok := resTop[name]; !ok {
				return nil, invalid("record result is missing field %q", name)
			}
		}
		if errRaw, ok := resTop["error"]; ok && string(bytes.TrimSpace(errRaw)) != "null" {
			var errTop map[string]json.RawMessage
			if err := json.Unmarshal(errRaw, &errTop); err != nil {
				return nil, invalid("record result error is not a JSON object")
			}
			if len(errTop) != 2 {
				return nil, invalid("record result error does not have exactly code and message")
			}
			if _, ok := errTop["code"]; !ok {
				return nil, invalid("record result error is missing code")
			}
			if _, ok := errTop["message"]; !ok {
				return nil, invalid("record result error is missing message")
			}
		}
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rec Record
	if err := dec.Decode(&rec); err != nil {
		return nil, invalid("record does not match the pinned schema")
	}
	if err := decTrailing(dec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func decTrailing(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return invalid("record has trailing data")
	}
	return nil
}

// scanDuplicateKeys rejects duplicate object keys at any depth
// and invalid JSON structure, mirroring the strict decoders used
// by the sibling packages.
func scanDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := scanValue(dec); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return invalid("record has trailing data")
	}
	return nil
}

func scanValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return invalid("record is not valid JSON")
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return invalid("record is not valid JSON")
			}
			key, ok := keyTok.(string)
			if !ok {
				return invalid("record object key is not a string")
			}
			if seen[key] {
				return invalid("record has duplicate key %q", key)
			}
			seen[key] = true
			if err := scanValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return invalid("record is not valid JSON")
		}
	case '[':
		for dec.More() {
			if err := scanValue(dec); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return invalid("record is not valid JSON")
		}
	default:
		return invalid("record is not valid JSON")
	}
	return nil
}

// validateRecord applies the full pinned load-validation table.
// machineID is this machine's identity; a record for another
// machine is corrupt state (the state directory was copied).
func validateRecord(rec *Record, fileStem, machineID string) error {
	if rec.SchemaVersion != SchemaVersion {
		return invalid("record schema_version is not 1")
	}
	if !isUUIDv4(rec.JobID) {
		return invalid("record job_id is not a canonical UUIDv4")
	}
	if rec.JobID != fileStem {
		return invalid("record job_id does not match its file name")
	}
	if rec.MachineID != machineID {
		return invalid("record machine_id is not this machine")
	}
	if !isUUIDv4(rec.MachineID) {
		return invalid("record machine_id is not a canonical UUIDv4")
	}
	if !isLowerHex64(rec.Nonce) {
		return invalid("record nonce is not 64 lowercase hex chars")
	}
	if !isLowerHex64(rec.JobPayloadSHA256) {
		return invalid("record job_payload_sha256 is not 64 lowercase hex chars")
	}
	if !isCommandID(rec.CommandID) {
		return invalid("record command_id is malformed")
	}
	if !isLowerHex64(rec.SignerKeyID) {
		return invalid("record signer_key_id is not 64 lowercase hex chars")
	}
	issuedAt, okI := parseRecordTime(rec.IssuedAt)
	expiresAt, okE := parseRecordTime(rec.ExpiresAt)
	if !okI || !okE {
		return invalid("record issued_at/expires_at are not RFC 3339 UTC")
	}
	if !expiresAt.After(issuedAt) {
		return invalid("record expires_at is not after issued_at")
	}
	receivedAt, okR := parseRecordTime(rec.ReceivedAt)
	updatedAt, okU := parseRecordTime(rec.UpdatedAt)
	if !okR || !okU {
		return invalid("record received_at/updated_at are not RFC 3339 UTC")
	}
	if updatedAt.Before(receivedAt) {
		return invalid("record updated_at is before received_at")
	}
	var startedAt, finishedAt *time.Time
	if rec.StartedAt != nil {
		t, ok := parseRecordTime(*rec.StartedAt)
		if !ok {
			return invalid("record started_at is not RFC 3339 UTC")
		}
		startedAt = &t
		if t.Before(receivedAt) {
			return invalid("record started_at is before received_at")
		}
		if updatedAt.Before(t) {
			return invalid("record updated_at is before started_at")
		}
	}
	if rec.FinishedAt != nil {
		t, ok := parseRecordTime(*rec.FinishedAt)
		if !ok {
			return invalid("record finished_at is not RFC 3339 UTC")
		}
		finishedAt = &t
		if t.Before(receivedAt) {
			return invalid("record finished_at is before received_at")
		}
		if updatedAt.Before(t) {
			return invalid("record updated_at is before finished_at")
		}
	}
	if startedAt != nil && finishedAt != nil && finishedAt.Before(*startedAt) {
		return invalid("record finished_at is before started_at")
	}
	if rec.ResultAckedAt != nil {
		t, ok := parseRecordTime(*rec.ResultAckedAt)
		if !ok {
			return invalid("record result_acked_at is not RFC 3339 UTC")
		}
		if !Terminal(rec.State) {
			return invalid("record result_acked_at is set on a non-terminal record")
		}
		if finishedAt != nil && t.Before(*finishedAt) {
			return invalid("record result_acked_at is before finished_at")
		}
	}
	if rec.AuthorisationID != nil && !isUUIDv4(*rec.AuthorisationID) {
		return invalid("record authorisation_id is not a canonical UUIDv4")
	}
	if rec.DispatchIntentAt != nil {
		t, ok := parseRecordTime(*rec.DispatchIntentAt)
		if !ok {
			return invalid("record dispatch_intent_at is not RFC 3339 UTC")
		}
		if t.Before(receivedAt) {
			return invalid("record dispatch_intent_at is before received_at")
		}
		if updatedAt.Before(t) {
			return invalid("record updated_at is before dispatch_intent_at")
		}
		if rec.State == StateReceived {
			return invalid("record dispatch_intent_at is set on a received record")
		}
		if startedAt == nil || !t.Equal(*startedAt) {
			return invalid("record dispatch_intent_at must equal started_at")
		}
	}
	// Updates retention triple (issue #72): the three
	// fields are present together or absent together, only
	// on updates.install records, each a JSON object; the
	// admission context must carry a parseable
	// window_ends_at, a source and at least one item with a
	// pinned admission classification.
	retained := 0
	for _, raw := range []json.RawMessage{rec.EffectiveParameters, rec.OperatorAuthorisation, rec.UpdatesAdmissionContext} {
		if len(raw) > 0 && string(bytes.TrimSpace(raw)) != "null" {
			retained++
		}
	}
	if retained != 0 && retained != 3 {
		return invalid("record updates retention fields must be present together")
	}
	if retained == 3 {
		if rec.CommandID != "updates.install" {
			return invalid("record updates retention is present for a non-updates.install command")
		}
		for _, raw := range []json.RawMessage{rec.EffectiveParameters, rec.OperatorAuthorisation, rec.UpdatesAdmissionContext} {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 || trimmed[0] != '{' {
				return invalid("record updates retention field is not an object")
			}
		}
		// Strict retained shape (issue #72 iteration 3):
		// the effective parameters must carry a bounded
		// update_ids array whose length matches the
		// admission context item count.
		var retainedParams struct {
			UpdateIDs []json.RawMessage `json:"update_ids"`
		}
		if err := json.Unmarshal(rec.EffectiveParameters, &retainedParams); err != nil ||
			len(retainedParams.UpdateIDs) < 1 || len(retainedParams.UpdateIDs) > 200 {
			return invalid("record updates effective_parameters update_ids is not a bounded array")
		}
		var ctx struct {
			WindowEndsAt string `json:"window_ends_at"`
			Source       string `json:"source"`
			Items        []struct {
				Admission string `json:"admission"`
			} `json:"items"`
		}
		if err := json.Unmarshal(rec.UpdatesAdmissionContext, &ctx); err != nil {
			return invalid("record updates admission context is malformed")
		}
		if _, ok := parseRecordTime(ctx.WindowEndsAt); !ok || ctx.Source == "" || len(ctx.Items) == 0 {
			return invalid("record updates admission context is incomplete")
		}
		if len(ctx.Items) != len(retainedParams.UpdateIDs) {
			return invalid("record updates admission context items do not match update_ids length")
		}
		for _, item := range ctx.Items {
			switch item.Admission {
			case "installable", "already_present", "not_applicable", "category_forbidden", "eula_required":
			default:
				return invalid("record updates admission context item admission is not pinned")
			}
		}
	}
	switch rec.State {
	case StateReceived:
		if startedAt != nil || finishedAt != nil || rec.Result != nil {
			return invalid("received record must have null started_at, finished_at and result")
		}
	case StateRunning:
		if startedAt == nil || finishedAt != nil || rec.Result != nil {
			return invalid("running record must have started_at set and null finished_at and result")
		}
	case StateCompleted, StateRejected, StateInterrupted:
		if finishedAt == nil || rec.Result == nil {
			return invalid("terminal record must have finished_at and result set")
		}
		if rec.Result.JobID != rec.JobID {
			return invalid("record result job_id does not match record job_id")
		}
	default:
		return invalid("record state is not a pinned value")
	}
	if rec.State == StateRejected {
		if rec.RejectionCode == "" {
			return invalid("rejected record must have a rejection_code")
		}
		if !pinnedCodes[rec.RejectionCode] {
			return invalid("rejected record rejection_code is not a pinned code")
		}
		if startedAt != nil {
			return invalid("rejected record must have null started_at")
		}
	} else if rec.RejectionCode != "" {
		return invalid("non-rejected record must have empty rejection_code")
	}
	if Terminal(rec.State) {
		if err := validateResult(rec); err != nil {
			return err
		}
	}
	return nil
}

func validateResult(rec *Record) error {
	res := rec.Result
	switch res.Status {
	case "success", "failed", "timeout", "rejected":
	default:
		return invalid("record result status is not a pinned value")
	}
	switch rec.State {
	case StateCompleted:
		if res.Status == "rejected" {
			return invalid("completed record result status must be success, failed or timeout")
		}
		if rec.StartedAt == nil {
			return invalid("completed record must have started_at set")
		}
	case StateRejected:
		if res.Status != "rejected" {
			return invalid("rejected record result status must be rejected")
		}
	case StateInterrupted:
		if res.Status != "failed" || res.Error == nil || res.Error.Code != rejection.CodeExecutionFailed {
			return invalid("interrupted record result must be failed with execution_failed")
		}
	}
	wantExit := map[string]int{"success": 0, "failed": 1, "timeout": 1, "rejected": 3}
	if res.ExitCode != wantExit[res.Status] {
		return invalid("record result exit_code does not match its status")
	}
	started, ok1 := parseRecordTime(res.StartedAt)
	finished, ok2 := parseRecordTime(res.FinishedAt)
	if !ok1 || !ok2 {
		return invalid("record result timestamps are not RFC 3339 UTC")
	}
	if finished.Before(started) {
		return invalid("record result finished_at is before started_at")
	}
	if res.Status == "success" {
		if res.Error != nil {
			return invalid("successful record result must not carry an error")
		}
		trimmed := bytes.TrimSpace(res.Data)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return invalid("successful record result data must be an object")
		}
	} else {
		if res.Error == nil {
			return invalid("non-success record result must carry an error")
		}
		if res.Error.Code == "" || res.Error.Message == "" {
			return invalid("record result error code and message must be non-empty")
		}
		if !pinnedCodes[res.Error.Code] {
			return invalid("record result error code is not a pinned code")
		}
		// A nil RawMessage marshals to null; accept both forms.
		if len(res.Data) != 0 && string(bytes.TrimSpace(res.Data)) != "null" {
			return invalid("non-success record result data must be null")
		}
	}
	if rec.State == StateRejected && res.Error != nil && res.Error.Code != rec.RejectionCode {
		return invalid("rejected record rejection_code does not match its result error code")
	}
	return nil
}

// clone returns a deep copy safe to hand across goroutines.
func (r *Record) clone() *Record {
	if r == nil {
		return nil
	}
	out := *r
	out.StartedAt = cloneStrPtr(r.StartedAt)
	out.FinishedAt = cloneStrPtr(r.FinishedAt)
	out.ResultAckedAt = cloneStrPtr(r.ResultAckedAt)
	out.AuthorisationID = cloneStrPtr(r.AuthorisationID)
	out.DispatchIntentAt = cloneStrPtr(r.DispatchIntentAt)
	out.EffectiveParameters = append(json.RawMessage(nil), r.EffectiveParameters...)
	out.OperatorAuthorisation = append(json.RawMessage(nil), r.OperatorAuthorisation...)
	out.UpdatesAdmissionContext = append(json.RawMessage(nil), r.UpdatesAdmissionContext...)
	if r.Result != nil {
		res := *r.Result
		res.Data = append(json.RawMessage(nil), r.Result.Data...)
		if r.Result.Error != nil {
			errObj := *r.Result.Error
			res.Error = &errObj
		}
		out.Result = &res
	}
	return &out
}

func cloneStrPtr(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func strPtr(s string) *string { return &s }

// MarshalRecord serialises a record in the pinned field order
// with a trailing newline, as written to disk.
func MarshalRecord(rec *Record) []byte {
	data, err := json.Marshal(rec)
	if err != nil {
		// Only statically shaped values are marshalled; failure
		// is impossible for a validated record. Return nil and
		// let the caller surface a persistence failure.
		return nil
	}
	return append(data, '\n')
}
