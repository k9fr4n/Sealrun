// The six phase-4B long-operation IPC values (issue #69):
// additive request fields (operation_id, execute_at and the
// schedule_reboot-only window_confirmed) and additive response
// fields (operation_state, phase, percent, and detail added
// by issue #70), beside the merged restart_service and
// apply_update shapes, which stay byte-identical: neither
// carries any of the new fields. The total helper operation
// enum is exactly eight values.
package helperipc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Long-operation enum values and their bound commands.
const (
	OperationStartService     = "start_service"
	OperationStopService      = "stop_service"
	OperationScheduleReboot   = "schedule_reboot"
	OperationCancelReboot     = "cancel_reboot"
	OperationTerminateProcess = "terminate_process"
	OperationInstallUpdates   = "install_updates"

	CommandServiceStart       = "service.start"
	CommandServiceStop        = "service.stop"
	CommandSystemReboot       = "system.reboot"
	CommandSystemRebootCancel = "system.reboot_cancel"
	CommandProcessTerminate   = "process.terminate"
	CommandUpdatesInstall     = "updates.install"
)

// OperationCommands binds each new helper operation to its
// command. The binding is exact in both directions.
var OperationCommands = map[string]string{
	OperationStartService:     CommandServiceStart,
	OperationStopService:      CommandServiceStop,
	OperationScheduleReboot:   CommandSystemReboot,
	OperationCancelReboot:     CommandSystemRebootCancel,
	OperationTerminateProcess: CommandProcessTerminate,
	OperationInstallUpdates:   CommandUpdatesInstall,
}

// CommandForOperation returns the command bound to a new helper
// operation.
func CommandForOperation(operation string) (string, bool) {
	cmd, ok := OperationCommands[operation]
	return cmd, ok
}

// OperationForCommand returns the helper operation bound to a
// new long-operation command.
func OperationForCommand(command string) (string, bool) {
	for op, cmd := range OperationCommands {
		if cmd == command {
			return op, true
		}
	}
	return "", false
}

// IsOperationName reports whether operation is one of the six
// new long-operation values (not restart_service/apply_update).
func IsOperationName(operation string) bool {
	_, ok := OperationCommands[operation]
	return ok
}

// OperationRequest is one decoded long-operation IPC request.
// OperatorAuthorisation is absent (nil) exactly for
// cancel_reboot; Parameters is the strict parameter object
// exactly as it appeared in the frame. WindowConfirmed is nil
// when the field is absent.
type OperationRequest struct {
	Version               int64
	RequestID             string
	Operation             string
	Parameters            json.RawMessage
	JobID                 string
	MachineID             string
	CommandID             string
	CatalogueVersion      uint64
	ParametersSHA256      string
	OperatorAuthorisation json.RawMessage
	DeadlineAt            time.Time
	DeadlineAtText        string
	OperationID           string
	ExecuteAt             time.Time
	ExecuteAtText         string
	WindowConfirmed       *bool
	// WindowEndsAt is the RFC 3339 UTC end instant of the
	// maintenance window open at admission (issue #72):
	// required iff operation is install_updates, forbidden
	// otherwise (mirroring window_confirmed). Text carries
	// the exact wire form; empty means absent.
	WindowEndsAt     time.Time
	WindowEndsAtText string
}

// Marshal serialises the request as one strict-JSON frame body
// in the pinned field order: the eleven base fields in their
// merged order, then operation_id, execute_at and (only when
// set) window_confirmed. A nil OperatorAuthorisation is
// omitted entirely (the cancel_reboot form), never null.
func (r *OperationRequest) Marshal() ([]byte, error) {
	wire := struct {
		Version               int64           `json:"version"`
		RequestID             string          `json:"request_id"`
		Operation             string          `json:"operation"`
		Parameters            json.RawMessage `json:"parameters"`
		JobID                 string          `json:"job_id"`
		MachineID             string          `json:"machine_id"`
		CommandID             string          `json:"command_id"`
		CatalogueVersion      uint64          `json:"catalogue_version"`
		ParametersSHA256      string          `json:"parameters_sha256"`
		OperatorAuthorisation json.RawMessage `json:"operator_authorisation,omitempty"`
		DeadlineAt            string          `json:"deadline_at"`
		OperationID           string          `json:"operation_id"`
		ExecuteAt             string          `json:"execute_at"`
		WindowConfirmed       *bool           `json:"window_confirmed,omitempty"`
		WindowEndsAt          string          `json:"window_ends_at,omitempty"`
	}{
		Version:               r.Version,
		RequestID:             r.RequestID,
		Operation:             r.Operation,
		Parameters:            r.Parameters,
		JobID:                 r.JobID,
		MachineID:             r.MachineID,
		CommandID:             r.CommandID,
		CatalogueVersion:      r.CatalogueVersion,
		ParametersSHA256:      r.ParametersSHA256,
		OperatorAuthorisation: r.OperatorAuthorisation,
		DeadlineAt:            r.DeadlineAt.UTC().Format(time.RFC3339),
		OperationID:           r.OperationID,
		ExecuteAt:             r.ExecuteAt.UTC().Format(time.RFC3339),
		WindowConfirmed:       r.WindowConfirmed,
		WindowEndsAt:          r.windowEndsAtWire(),
	}
	return json.Marshal(wire)
}

// windowEndsAtWire renders the window_ends_at wire value:
// the exact presented text when decoded, else the formatted
// instant, else absent (empty).
func (r *OperationRequest) windowEndsAtWire() string {
	if r.WindowEndsAtText != "" {
		return r.WindowEndsAtText
	}
	if !r.WindowEndsAt.IsZero() {
		return r.WindowEndsAt.UTC().Format(time.RFC3339)
	}
	return ""
}

var operationRequestFields = map[string]bool{
	"version":                true,
	"request_id":             true,
	"operation":              true,
	"parameters":             true,
	"job_id":                 true,
	"machine_id":             true,
	"command_id":             true,
	"catalogue_version":      true,
	"parameters_sha256":      true,
	"operator_authorisation": true,
	"deadline_at":            true,
	"operation_id":           true,
	"execute_at":             true,
	"window_confirmed":       true,
	"window_ends_at":         true,
}

// DecodeOperationRequest strictly decodes one long-operation
// frame body: the pinned field set (operator_authorisation
// required except on cancel_reboot, window_confirmed optional
// and boolean when present), correct JSON types, plain integer
// forms, a parameters object, an object operator authorisation
// when present, and strictly-UTC deadline_at/execute_at.
// Semantic rules are ValidateOperationSchema (pipeline step 3);
// every decode failure is a helper_rejected refusal.
func DecodeOperationRequest(frame []byte) (*OperationRequest, error) {
	if err := scanJSON(frame); err != nil {
		return nil, err
	}
	fields, ok := objectFields(frame, operationRequestFields)
	if !ok {
		return nil, fmt.Errorf("operation request fields are not pinned")
	}
	for _, name := range []string{
		"version", "request_id", "operation", "parameters", "job_id",
		"machine_id", "command_id", "catalogue_version",
		"parameters_sha256", "deadline_at", "operation_id", "execute_at",
	} {
		if _, present := fields[name]; !present {
			return nil, fmt.Errorf("operation request field %q is required", name)
		}
	}
	str := func(name string) (string, bool) { return strictStringField(fields[name]) }
	version, okV := strictInt64Field(fields["version"])
	requestID, ok1 := str("request_id")
	operation, ok2 := str("operation")
	jobID, ok3 := str("job_id")
	machineID, ok4 := str("machine_id")
	commandID, ok5 := str("command_id")
	digest, ok6 := str("parameters_sha256")
	deadlineText, ok7 := str("deadline_at")
	operationID, ok8 := str("operation_id")
	executeText, ok9 := str("execute_at")
	if !okV || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 || !ok9 {
		return nil, fmt.Errorf("operation request field has wrong type or form")
	}
	catalogueVersion, ok := strictUint64Field(fields["catalogue_version"])
	if !ok {
		return nil, fmt.Errorf("catalogue_version is not a plain unsigned integer")
	}
	paramsRaw := fields["parameters"]
	trimmed := bytes.TrimSpace(paramsRaw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("parameters is not an object")
	}
	var operatorAuthorisation json.RawMessage
	if raw, present := fields["operator_authorisation"]; present {
		trimmedEnv := bytes.TrimSpace(raw)
		if len(trimmedEnv) == 0 || trimmedEnv[0] != '{' {
			return nil, fmt.Errorf("operator_authorisation is not an object")
		}
		operatorAuthorisation = append(json.RawMessage(nil), raw...)
	} else if operation != OperationCancelReboot {
		return nil, fmt.Errorf("operator_authorisation is required")
	}
	var windowConfirmed *bool
	if raw, present := fields["window_confirmed"]; present {
		switch strings.TrimSpace(string(raw)) {
		case "true":
			v := true
			windowConfirmed = &v
		case "false":
			v := false
			windowConfirmed = &v
		default:
			return nil, fmt.Errorf("window_confirmed is not a boolean")
		}
	}
	deadlineAt, ok := parseStrictUTC(deadlineText)
	if !ok {
		return nil, fmt.Errorf("deadline_at is not RFC 3339 UTC")
	}
	executeAt, ok := parseStrictUTC(executeText)
	if !ok {
		return nil, fmt.Errorf("execute_at is not RFC 3339 UTC")
	}
	var windowEndsAt time.Time
	var windowEndsAtText string
	if raw, present := fields["window_ends_at"]; present {
		text, okText := strictStringField(raw)
		if !okText {
			return nil, fmt.Errorf("window_ends_at is not a string")
		}
		parsed, okParsed := parseStrictUTC(text)
		if !okParsed {
			return nil, fmt.Errorf("window_ends_at is not RFC 3339 UTC")
		}
		windowEndsAt, windowEndsAtText = parsed, text
	}
	return &OperationRequest{
		Version:               version,
		RequestID:             requestID,
		Operation:             operation,
		Parameters:            append(json.RawMessage(nil), paramsRaw...),
		JobID:                 jobID,
		MachineID:             machineID,
		CommandID:             commandID,
		CatalogueVersion:      catalogueVersion,
		ParametersSHA256:      digest,
		OperatorAuthorisation: operatorAuthorisation,
		DeadlineAt:            deadlineAt,
		DeadlineAtText:        deadlineText,
		OperationID:           operationID,
		ExecuteAt:             executeAt,
		ExecuteAtText:         executeText,
		WindowConfirmed:       windowConfirmed,
		WindowEndsAt:          windowEndsAt,
		WindowEndsAtText:      windowEndsAtText,
	}, nil
}

// ValidateOperationSchema reports whether the decoded request
// satisfies the pinned step-3 schema rules needing no local
// state: version 1, UUIDv4 identifiers (request, job, machine,
// operation), the operation-to-command binding, window_confirmed
// only on schedule_reboot, catalogue_version at least 1, a
// 64-lowercase-hex presented digest, the cancel_reboot
// authorisation absence, and the per-operation parameter
// extraction rules (start/stop carry exactly a grammar-valid
// service_name; cancel carries exactly a UUIDv4 operation_id;
// terminate_process carries the strict typed identity
// parameters; the remaining operation carries any strict
// object, its detailed schema arriving with its owning issue
// and the digest recomputed in the pipeline).
func (r *OperationRequest) ValidateOperationSchema() bool {
	if r == nil || r.Version != Version {
		return false
	}
	if !IsUUIDv4(r.RequestID) || !IsUUIDv4(r.JobID) || !IsUUIDv4(r.MachineID) || !IsUUIDv4(r.OperationID) {
		return false
	}
	bound, ok := OperationCommands[r.Operation]
	if !ok || bound != r.CommandID {
		return false
	}
	if r.WindowConfirmed != nil && r.Operation != OperationScheduleReboot {
		return false
	}
	if r.Operation == OperationInstallUpdates {
		if r.WindowEndsAtText == "" || r.WindowEndsAt.IsZero() {
			return false
		}
	} else if r.WindowEndsAtText != "" {
		return false
	}
	if r.CatalogueVersion < 1 || !IsLowerHex64(r.ParametersSHA256) {
		return false
	}
	if r.ExecuteAt.IsZero() || r.DeadlineAt.IsZero() {
		return false
	}
	switch r.Operation {
	case OperationCancelReboot:
		if len(r.OperatorAuthorisation) != 0 {
			return false
		}
		target, ok := OperationIDParam(r.Parameters)
		if !ok || !IsUUIDv4(target) {
			return false
		}
	case OperationStartService, OperationStopService:
		name, ok := OperationServiceName(r.Parameters)
		if !ok || !ServiceNameValid(name) {
			return false
		}
	case OperationScheduleReboot:
		if _, _, ok := OperationRebootParams(r.Parameters); !ok {
			return false
		}
	case OperationTerminateProcess:
		if _, ok := OperationTerminateParams(r.Parameters); !ok {
			return false
		}
	case OperationInstallUpdates:
		if _, ok := OperationUpdatesParams(r.Parameters); !ok {
			return false
		}
	}
	return true
}

// OperationRebootParams strictly extracts the typed reboot
// parameters: exactly delay_seconds (plain integer
// 60..604800) and reason_code (one of maintenance, updates,
// operator_request), both required. The agent materialises
// the pinned defaults before hashing, so a legitimate flow
// always carries both fields; anything else is refused at
// schema validation helper-side.
func OperationRebootParams(raw json.RawMessage) (delaySeconds int64, reasonCode string, ok bool) {
	fields, strictOK := strictParamsObject(raw, map[string]bool{"delay_seconds": true, "reason_code": true})
	if !strictOK || len(fields) != 2 {
		return 0, "", false
	}
	delay, intOK := strictInt64Field(fields["delay_seconds"])
	if !intOK || delay < 60 || delay > 604800 {
		return 0, "", false
	}
	reason, strOK := strictStringField(fields["reason_code"])
	if !strOK {
		return 0, "", false
	}
	switch reason {
	case "maintenance", "updates", "operator_request":
		return delay, reason, true
	}
	return 0, "", false
}

// OperationServiceName strictly extracts service_name from a
// long-operation parameter object: exactly one string field.
func OperationServiceName(raw json.RawMessage) (string, bool) {
	fields, ok := strictParamsObject(raw, map[string]bool{"service_name": true})
	if !ok || len(fields) != 1 {
		return "", false
	}
	return strictStringField(fields["service_name"])
}

// OperationIDParam strictly extracts operation_id from a
// cancel parameter object: exactly one string field.
func OperationIDParam(raw json.RawMessage) (string, bool) {
	fields, ok := strictParamsObject(raw, map[string]bool{"operation_id": true})
	if !ok || len(fields) != 1 {
		return "", false
	}
	return strictStringField(fields["operation_id"])
}

func strictParamsObject(raw json.RawMessage, allowed map[string]bool) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	fields, ok := objectFields(raw, allowed)
	if !ok {
		return nil, false
	}
	return fields, true
}

// OperationResponse is one decoded long-operation response:
// the six merged fields plus operation_state, phase, percent
// and the additive detail field (issue #70). Percent is nil
// (JSON null) when the backend cannot measure progress;
// Detail is nil (JSON null) when the backend carries no
// per-command detail token. Detail is always present on the
// wire (string token or null), mirroring the percent rule.
type OperationResponse struct {
	Version        int64
	RequestID      string
	Status         string
	ReasonCode     string
	AuditID        string
	CompletedAt    time.Time
	OperationState string
	Phase          string
	Percent        *int
	Detail         *string
	// Result is the additive terminal result object
	// (issue #72): present only for a terminal
	// install_updates record, omitted (nil) otherwise.
	Result json.RawMessage
}

// OperationResult is the client-side view of an
// OperationResponse.
type OperationResult struct {
	Status         string
	ReasonCode     string
	AuditID        string
	CompletedAt    time.Time
	OperationState string
	Phase          string
	Percent        *int
	Detail         *string
	// Result mirrors OperationResponse.Result.
	Result json.RawMessage
}

// Marshal serialises the response as one frame body: the
// ten pinned fields, plus the additive result field only
// when Result is set (terminal install_updates).
func (r *OperationResponse) Marshal() ([]byte, error) {
	wire := struct {
		Version        int64           `json:"version"`
		RequestID      string          `json:"request_id"`
		Status         string          `json:"status"`
		ReasonCode     string          `json:"reason_code"`
		AuditID        string          `json:"audit_id"`
		CompletedAt    string          `json:"completed_at"`
		OperationState string          `json:"operation_state"`
		Phase          string          `json:"phase"`
		Percent        *int            `json:"percent"`
		Detail         *string         `json:"detail"`
		Result         json.RawMessage `json:"result,omitempty"`
	}{
		Version:        r.Version,
		RequestID:      r.RequestID,
		Status:         r.Status,
		ReasonCode:     r.ReasonCode,
		AuditID:        r.AuditID,
		CompletedAt:    r.CompletedAt.UTC().Format(time.RFC3339),
		OperationState: r.OperationState,
		Phase:          r.Phase,
		Percent:        r.Percent,
		Detail:         r.Detail,
		Result:         r.Result,
	}
	return json.Marshal(wire)
}

var operationResponseFields = map[string]bool{
	"version":         true,
	"request_id":      true,
	"status":          true,
	"reason_code":     true,
	"audit_id":        true,
	"completed_at":    true,
	"operation_state": true,
	"phase":           true,
	"percent":         true,
	"detail":          true,
	"result":          true,
}

var operationStates = map[string]bool{
	"admitted": true, "scheduled": true, "running": true,
	"cancelling": true, "succeeded": true, "failed": true,
	"cancelled": true, "outcome_unknown": true,
}

// DecodeOperationResponse strictly decodes one long-operation
// response frame: exactly the ten pinned fields, the merged
// response invariants (version 1, UUIDv4 ids, status enum,
// reason empty exactly on ok and otherwise emittable,
// strictly-UTC completed_at), an operation_state in the closed
// eight-state vocabulary, a non-empty phase token, percent
// null or a plain integer 0..100, and detail null or a
// lowercase detail token.
func DecodeOperationResponse(frame []byte) (*OperationResponse, error) {
	if err := scanJSON(frame); err != nil {
		return nil, err
	}
	fields, ok := objectFields(frame, operationResponseFields)
	if !ok || (len(fields) != 10 && len(fields) != len(operationResponseFields)) {
		return nil, fmt.Errorf("operation response must contain exactly the pinned fields")
	}
	version, okV := strictInt64Field(fields["version"])
	requestID, ok1 := strictStringField(fields["request_id"])
	status, ok2 := strictStringField(fields["status"])
	reasonCode, ok3 := strictStringField(fields["reason_code"])
	auditID, ok4 := strictStringField(fields["audit_id"])
	completedText, ok5 := strictStringField(fields["completed_at"])
	state, ok6 := strictStringField(fields["operation_state"])
	phase, ok7 := strictStringField(fields["phase"])
	if !okV || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 {
		return nil, fmt.Errorf("operation response field has wrong type or form")
	}
	if version != Version {
		return nil, fmt.Errorf("operation response version is not 1")
	}
	if !IsUUIDv4(requestID) || !IsUUIDv4(auditID) {
		return nil, fmt.Errorf("operation response identifier is not UUIDv4")
	}
	switch status {
	case StatusOK:
		if reasonCode != "" {
			return nil, fmt.Errorf("ok operation response carries a reason_code")
		}
	case StatusRejected, StatusFailed:
		if !emittableReasonCodes[reasonCode] {
			return nil, fmt.Errorf("operation response reason_code is not emittable")
		}
	default:
		return nil, fmt.Errorf("operation response status is not pinned")
	}
	if !operationStates[state] {
		return nil, fmt.Errorf("operation_state is not a pinned state")
	}
	if !isPhaseToken(phase) {
		return nil, fmt.Errorf("phase is not a pinned token")
	}
	var percent *int
	if raw := fields["percent"]; strings.TrimSpace(string(raw)) != "null" {
		v, ok := strictInt64Field(raw)
		if !ok || v < 0 || v > 100 {
			return nil, fmt.Errorf("percent is not null or an integer 0..100")
		}
		iv := int(v)
		percent = &iv
	}
	var detail *string
	if raw := fields["detail"]; strings.TrimSpace(string(raw)) != "null" {
		s, ok := strictStringField(raw)
		if !ok || !isDetailTokenIPC(s) {
			return nil, fmt.Errorf("detail is not null or a detail token")
		}
		sc := s
		detail = &sc
	}
	completedAt, ok := parseStrictUTC(completedText)
	if !ok {
		return nil, fmt.Errorf("completed_at is not RFC 3339 UTC")
	}
	// Additive result (issue #72): when present it must be
	// the strictly validated five-field terminal object
	// and the operation_state must be terminal.
	var result json.RawMessage
	if raw, present := fields["result"]; present {
		if strings.TrimSpace(string(raw)) == "null" || !ValidateUpdatesTerminalResult(raw) {
			return nil, fmt.Errorf("result is not a valid terminal updates result")
		}
		if !operationStates[state] || state == "admitted" || state == "scheduled" || state == "running" || state == "cancelling" {
			return nil, fmt.Errorf("result is present on a non-terminal response")
		}
		result = append(json.RawMessage(nil), raw...)
	}
	return &OperationResponse{
		Version:        version,
		RequestID:      requestID,
		Status:         status,
		ReasonCode:     reasonCode,
		AuditID:        auditID,
		CompletedAt:    completedAt,
		OperationState: state,
		Phase:          phase,
		Percent:        percent,
		Detail:         detail,
		Result:         result,
	}, nil
}

func isDetailTokenIPC(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func isPhaseToken(s string) bool {
	if s == "" || len(s) > 32 {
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
