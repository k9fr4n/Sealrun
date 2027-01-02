// Strict request and response decoding (pipeline step 2 on
// the helper side; the response mirror on the client side).
//
// DecodeRequest enforces the structural regime only: exact
// fields, all required, correct JSON types, plain integer
// forms, a parameters object with exactly service_name, an
// object operator_authorisation, and a strictly-UTC
// deadline_at. Semantic rules (version value, UUID forms,
// enum values, grammar, digest shape) are ValidateSchema;
// deadline bounds, allowlist and authorisation binding are
// helper pipeline steps. Every failure is a framing/schema
// refusal (helper_rejected on the helper, helper_unavailable
// for a malformed response on the client).
package helperipc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

var requestFields = map[string]bool{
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
}

var requestRequired = []string{
	"version",
	"request_id",
	"operation",
	"parameters",
	"job_id",
	"machine_id",
	"command_id",
	"catalogue_version",
	"parameters_sha256",
	"operator_authorisation",
	"deadline_at",
}

var parametersFields = map[string]bool{"service_name": true}

var responseFields = map[string]bool{
	"version":      true,
	"request_id":   true,
	"status":       true,
	"reason_code":  true,
	"audit_id":     true,
	"completed_at": true,
}

// emittableReasonCodes is the set of reason codes a conforming
// helper of this protocol version can send: authorisation
// verification refusals plus helper_rejected, and (since issue
// #41 wired the real backends) execution_failed and
// execution_timeout for typed backend failures. Backend detail
// never crosses the wire; only these closed codes do.
// helper_unavailable is a client-side mapping only and never
// crosses the wire. A response carrying any other code is
// malformed.
var emittableReasonCodes = map[string]bool{
	rejection.CodeOperatorAuthorisationInvalid:    true,
	rejection.CodeOperatorAuthorisationUnknownKey: true,
	rejection.CodeOperatorAuthorisationExpired:    true,
	rejection.CodeOperatorAuthorisationMismatch:   true,
	rejection.CodeOperatorAuthorisationReplayed:   true,
	rejection.CodeTrustAnchorRevoked:              true,
	rejection.CodeHelperRejected:                  true,
	rejection.CodeExecutionFailed:                 true,
	rejection.CodeExecutionTimeout:                true,
	rejection.CodeUpdateInvalid:                   true,
	rejection.CodeAuditChainInvalid:               true,
	rejection.CodeMaintenanceWindowClosed:         true,
	rejection.CodeProcessIdentityMismatch:         true,
}

// EmittableReasonCode reports whether code is a reason code a
// helper of this protocol version may send in a response.
func EmittableReasonCode(code string) bool { return emittableReasonCodes[code] }

// DecodeRequest strictly decodes one request frame body.
func DecodeRequest(frame []byte) (*Request, error) {
	if err := scanJSON(frame); err != nil {
		return nil, err
	}
	fields, ok := objectFields(frame, requestFields)
	if !ok || len(fields) != len(requestFields) {
		return nil, fmt.Errorf("request must contain exactly the pinned fields")
	}
	for _, name := range requestRequired {
		if _, present := fields[name]; !present {
			return nil, fmt.Errorf("request field %q is required", name)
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
	if !okV || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 {
		return nil, fmt.Errorf("request field has wrong type or form")
	}
	catalogueVersion, ok := strictUint64Field(fields["catalogue_version"])
	if !ok {
		return nil, fmt.Errorf("catalogue_version is not a plain unsigned integer")
	}
	// Parameters: exactly {"service_name": <string>}.
	paramsRaw := fields["parameters"]
	trimmed := bytes.TrimSpace(paramsRaw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("parameters is not an object")
	}
	paramFields, ok := objectFields(paramsRaw, parametersFields)
	if !ok || len(paramFields) != 1 {
		return nil, fmt.Errorf("parameters must contain exactly service_name")
	}
	serviceName, ok := strictStringField(paramFields["service_name"])
	if !ok {
		return nil, fmt.Errorf("service_name is not a string")
	}
	// Operator authorisation: an object (the DSSE envelope),
	// never null or a scalar. Its internal strictness and the
	// 8192-byte cap are pipeline step 5.
	envRaw := fields["operator_authorisation"]
	trimmedEnv := bytes.TrimSpace(envRaw)
	if len(trimmedEnv) == 0 || trimmedEnv[0] != '{' {
		return nil, fmt.Errorf("operator_authorisation is not an object")
	}
	deadlineAt, ok := parseStrictUTC(deadlineText)
	if !ok {
		return nil, fmt.Errorf("deadline_at is not RFC 3339 UTC")
	}
	return &Request{
		Version:               version,
		RequestID:             requestID,
		Operation:             operation,
		Parameters:            RestartServiceParameters{ServiceName: serviceName},
		JobID:                 jobID,
		MachineID:             machineID,
		CommandID:             commandID,
		CatalogueVersion:      catalogueVersion,
		ParametersSHA256:      digest,
		OperatorAuthorisation: append(json.RawMessage(nil), envRaw...),
		DeadlineAt:            deadlineAt,
		DeadlineAtText:        deadlineText,
	}, nil
}

// DecodeResponse strictly decodes one response frame body and
// enforces the pinned response invariants: version 1, UUIDv4
// request_id and audit_id, status in the enum, reason_code
// empty exactly when status is ok and otherwise a code this
// protocol version can emit, and a strictly-UTC completed_at.
func DecodeResponse(frame []byte) (*Response, error) {
	if err := scanJSON(frame); err != nil {
		return nil, err
	}
	fields, ok := objectFields(frame, responseFields)
	if !ok || len(fields) != len(responseFields) {
		return nil, fmt.Errorf("response must contain exactly the pinned fields")
	}
	version, okV := strictInt64Field(fields["version"])
	requestID, ok1 := strictStringField(fields["request_id"])
	status, ok2 := strictStringField(fields["status"])
	reasonCode, ok3 := strictStringField(fields["reason_code"])
	auditID, ok4 := strictStringField(fields["audit_id"])
	completedText, ok5 := strictStringField(fields["completed_at"])
	if !okV || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return nil, fmt.Errorf("response field has wrong type or form")
	}
	if version != Version {
		return nil, fmt.Errorf("response version is not 1")
	}
	if !IsUUIDv4(requestID) || !IsUUIDv4(auditID) {
		return nil, fmt.Errorf("response identifier is not UUIDv4")
	}
	switch status {
	case StatusOK:
		if reasonCode != "" {
			return nil, fmt.Errorf("ok response carries a reason_code")
		}
	case StatusRejected, StatusFailed:
		if !emittableReasonCodes[reasonCode] {
			return nil, fmt.Errorf("response reason_code is not emittable")
		}
	default:
		return nil, fmt.Errorf("response status is not pinned")
	}
	completedAt, ok := parseStrictUTC(completedText)
	if !ok {
		return nil, fmt.Errorf("completed_at is not RFC 3339 UTC")
	}
	return &Response{
		Version:     version,
		RequestID:   requestID,
		Status:      status,
		ReasonCode:  reasonCode,
		AuditID:     auditID,
		CompletedAt: completedAt,
	}, nil
}

// FormatCompletedAt renders t as the pinned RFC 3339 UTC
// response timestamp (seconds precision).
func FormatCompletedAt(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
