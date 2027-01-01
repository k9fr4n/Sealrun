package helperipc

import (
	"encoding/json"
	"fmt"
	"time"
)

// OperationApplyUpdate is the second typed operation (signed
// update, amendment C): the agent asks the helper to install
// one independently verified manifest. It has its own request
// shape with no operator envelope, no job binding and no
// caller-supplied path, command line or service name; the
// helper derives every path from its own packaged
// configuration and the manifest hash.
const OperationApplyUpdate = "apply_update"

// ApplyUpdateRequest is the decoded apply_update request:
// exactly eight fields.
type ApplyUpdateRequest struct {
	Version               int64
	RequestID             string
	Operation             string
	MachineID             string
	ManifestPayloadSHA256 string
	FromBuild             uint64
	ToBuild               uint64
	DeadlineAt            time.Time
	DeadlineAtText        string
}

var applyUpdateFields = map[string]bool{
	"version":                 true,
	"request_id":              true,
	"operation":               true,
	"machine_id":              true,
	"manifest_payload_sha256": true,
	"from_build":              true,
	"to_build":                true,
	"deadline_at":             true,
}

// Marshal serialises the request as one strict-JSON frame body
// in the pinned field order.
func (r *ApplyUpdateRequest) Marshal() ([]byte, error) {
	wire := struct {
		Version               int64  `json:"version"`
		RequestID             string `json:"request_id"`
		Operation             string `json:"operation"`
		MachineID             string `json:"machine_id"`
		ManifestPayloadSHA256 string `json:"manifest_payload_sha256"`
		FromBuild             uint64 `json:"from_build"`
		ToBuild               uint64 `json:"to_build"`
		DeadlineAt            string `json:"deadline_at"`
	}{
		Version:               r.Version,
		RequestID:             r.RequestID,
		Operation:             r.Operation,
		MachineID:             r.MachineID,
		ManifestPayloadSHA256: r.ManifestPayloadSHA256,
		FromBuild:             r.FromBuild,
		ToBuild:               r.ToBuild,
		DeadlineAt:            r.DeadlineAt.UTC().Format(time.RFC3339),
	}
	return json.Marshal(wire)
}

// ValidateSchema reports whether the decoded request satisfies
// the pinned schema rules needing no local state: version 1,
// UUIDv4 identifiers, the apply_update operation, a
// 64-lowercase-hex manifest hash, and build bounds with
// to_build strictly greater than from_build.
func (r *ApplyUpdateRequest) ValidateSchema() bool {
	if r == nil || r.Version != Version {
		return false
	}
	if !IsUUIDv4(r.RequestID) || !IsUUIDv4(r.MachineID) {
		return false
	}
	if r.Operation != OperationApplyUpdate {
		return false
	}
	if !IsLowerHex64(r.ManifestPayloadSHA256) {
		return false
	}
	if r.FromBuild < 1 || r.FromBuild > 999999999 || r.ToBuild < 1 || r.ToBuild > 999999999 {
		return false
	}
	if r.ToBuild <= r.FromBuild {
		return false
	}
	return true
}

// PeekOperation extracts the operation string from a frame
// body without committing to either pinned shape, so the
// helper pipeline can discriminate before strict decoding.
// It enforces only JSON well-formedness, the union field set
// of both shapes, and a string operation.
func PeekOperation(frame []byte) (string, error) {
	if err := scanJSON(frame); err != nil {
		return "", err
	}
	fields, ok := objectFields(frame, unionRequestFields)
	if !ok {
		return "", fmt.Errorf("request shape is invalid")
	}
	op, ok := strictStringField(fields["operation"])
	if !ok {
		return "", fmt.Errorf("operation is not a string")
	}
	return op, nil
}

var unionRequestFields = map[string]bool{
	"version":                 true,
	"request_id":              true,
	"operation":               true,
	"parameters":              true,
	"job_id":                  true,
	"machine_id":              true,
	"command_id":              true,
	"catalogue_version":       true,
	"parameters_sha256":       true,
	"operator_authorisation":  true,
	"deadline_at":             true,
	"manifest_payload_sha256": true,
	"from_build":              true,
	"to_build":                true,
	"operation_id":            true,
	"execute_at":              true,
	"window_confirmed":        true,
}

// DecodeApplyUpdateRequest strictly decodes one apply_update
// frame body: exactly the eight pinned fields, correct JSON
// types, plain integer builds and a strictly-UTC deadline.
func DecodeApplyUpdateRequest(frame []byte) (*ApplyUpdateRequest, error) {
	if err := scanJSON(frame); err != nil {
		return nil, err
	}
	fields, ok := objectFields(frame, applyUpdateFields)
	if !ok || len(fields) != len(applyUpdateFields) {
		return nil, fmt.Errorf("apply_update request must contain exactly the pinned fields")
	}
	version, okV := strictInt64Field(fields["version"])
	requestID, ok1 := strictStringField(fields["request_id"])
	operation, ok2 := strictStringField(fields["operation"])
	machineID, ok3 := strictStringField(fields["machine_id"])
	hash, ok4 := strictStringField(fields["manifest_payload_sha256"])
	deadlineText, ok5 := strictStringField(fields["deadline_at"])
	if !okV || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return nil, fmt.Errorf("apply_update field has wrong type or form")
	}
	fromBuild, ok6 := strictUint64Field(fields["from_build"])
	toBuild, ok7 := strictUint64Field(fields["to_build"])
	if !ok6 || !ok7 {
		return nil, fmt.Errorf("apply_update build is not a plain unsigned integer")
	}
	deadlineAt, ok := parseStrictUTC(deadlineText)
	if !ok {
		return nil, fmt.Errorf("deadline_at is not RFC 3339 UTC")
	}
	return &ApplyUpdateRequest{
		Version:               version,
		RequestID:             requestID,
		Operation:             operation,
		MachineID:             machineID,
		ManifestPayloadSHA256: hash,
		FromBuild:             fromBuild,
		ToBuild:               toBuild,
		DeadlineAt:            deadlineAt,
		DeadlineAtText:        deadlineText,
	}, nil
}
