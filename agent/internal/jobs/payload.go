// Strict job payload decoding (pipeline step 4).
//
// The decoded payload is one JSON object with exactly the
// pinned fields (requested_timeout_seconds and the phase-3
// operator_authorisation envelope the only optional ones),
// strictly decoded: duplicate keys at any depth, unknown
// fields, trailing data, null required fields, wrong types and
// non-integer number forms all reject as job_invalid. Field
// rules: protocol_version exactly "1", UUIDv4 lowercase
// job_id/machine_id, command_id grammar at most 64 chars,
// parameters a JSON object (schema-checked only at step 12,
// never here), RFC 3339 UTC timestamps, expires_at after
// issued_at with lifetime at most 3600s, nonce 64 lowercase hex,
// catalogue_version integer at least 1, requested timeout
// 1..3600 when present. There is no script/command/shell/exec/
// argv/priority/run_as/signer field: any unlisted field,
// correctly signed or not, is job_invalid by the allowlist.
package jobs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"time"
)

type jobPayload struct {
	JobID            string
	MachineID        string
	CommandID        string
	Parameters       json.RawMessage // exact raw object bytes
	ParameterNames   []string        // sorted parameter object keys
	ParametersSHA256 string          // hex SHA-256 of Parameters (audit, steps 5-12)
	IssuedAt         time.Time
	ExpiresAt        time.Time
	Nonce            string
	CatalogueVersion uint64 // minimum catalogue version (job field)
	RequestedTimeout *int64
	// OperatorAuthorisation is the exact raw embedded envelope
	// object bytes (phase 3 additive field), present only when
	// the field was supplied. A null value never reaches here:
	// it is job_invalid at step 4 by the object-form check.
	OperatorAuthorisation        json.RawMessage
	OperatorAuthorisationPresent bool
}

var payloadFields = map[string]bool{
	"protocol_version":          true,
	"job_id":                    true,
	"machine_id":                true,
	"command_id":                true,
	"parameters":                true,
	"nonce":                     true,
	"issued_at":                 true,
	"expires_at":                true,
	"catalogue_version":         true,
	"requested_timeout_seconds": true,
	"operator_authorisation":    true,
}

var payloadRequired = []string{
	"protocol_version",
	"job_id",
	"machine_id",
	"command_id",
	"parameters",
	"nonce",
	"issued_at",
	"expires_at",
	"catalogue_version",
}

// decodePayload strictly decodes and validates payload bytes.
// ok=false is pipeline step 4 (job_invalid). Parameters are
// checked for object form only here; their contents are judged
// at step 12 against the catalogue schema.
func decodePayload(data []byte) (*jobPayload, bool) {
	if err := scanJSON(data); err != nil {
		return nil, false
	}
	fields, ok := objectFields(data, payloadFields)
	if !ok {
		return nil, false
	}
	for _, name := range payloadRequired {
		if _, present := fields[name]; !present {
			return nil, false
		}
	}
	getString := func(name string) (string, bool) {
		return strictStringField(fields[name])
	}
	version, ok1 := getString("protocol_version")
	jobID, ok2 := getString("job_id")
	machineID, ok3 := getString("machine_id")
	commandID, ok4 := getString("command_id")
	nonce, ok5 := getString("nonce")
	issuedText, ok6 := getString("issued_at")
	expiresText, ok7 := getString("expires_at")
	if !ok1 || version != "1" {
		return nil, false
	}
	if !ok2 || !isUUIDv4(jobID) {
		return nil, false
	}
	if !ok3 || !isUUIDv4(machineID) {
		return nil, false
	}
	if !ok4 || !isCommandID(commandID) {
		return nil, false
	}
	if !ok5 || !isLowerHex64(nonce) {
		return nil, false
	}
	issuedAt, okI := parseStrictUTC(issuedText)
	expiresAt, okE := parseStrictUTC(expiresText)
	if !ok6 || !okI || !ok7 || !okE {
		return nil, false
	}
	if !expiresAt.After(issuedAt) {
		return nil, false
	}
	if expiresAt.Sub(issuedAt) > time.Duration(maxJobLifetimeSeconds)*time.Second {
		return nil, false
	}
	catalogueVersion, ok := strictUint64Field(fields["catalogue_version"])
	if !ok || catalogueVersion < 1 {
		return nil, false
	}
	// Parameters: a JSON object, nothing else (null, array,
	// string, number and bool all reject at this step).
	paramsRaw := fields["parameters"]
	trimmed := bytes.TrimSpace(paramsRaw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	names, ok := parameterNames(paramsRaw)
	if !ok {
		return nil, false
	}
	// Phase-3 additive carriage: when present the value must be
	// a JSON object (the DSSE envelope). Null, arrays and scalars
	// are job_invalid here, never absence. Envelope internals
	// are judged only at pipeline steps 14-18, after signature
	// and policy checks.
	var operatorAuthorisation json.RawMessage
	operatorPresent := false
	if raw, present := fields["operator_authorisation"]; present {
		trimmedOp := bytes.TrimSpace(raw)
		if len(trimmedOp) == 0 || trimmedOp[0] != '{' {
			return nil, false
		}
		operatorAuthorisation = append(json.RawMessage(nil), raw...)
		operatorPresent = true
	}
	var requested *int64
	if raw, present := fields["requested_timeout_seconds"]; present {
		v, parsed := strictInt64Field(raw)
		if !parsed || v < 1 || v > 3600 {
			return nil, false
		}
		requested = &v
	}
	return &jobPayload{
		JobID:                        jobID,
		MachineID:                    machineID,
		CommandID:                    commandID,
		Parameters:                   append(json.RawMessage(nil), paramsRaw...),
		ParameterNames:               names,
		ParametersSHA256:             parametersSHA256(paramsRaw),
		IssuedAt:                     issuedAt,
		ExpiresAt:                    expiresAt,
		Nonce:                        nonce,
		CatalogueVersion:             catalogueVersion,
		RequestedTimeout:             requested,
		OperatorAuthorisation:        operatorAuthorisation,
		OperatorAuthorisationPresent: operatorPresent,
	}, true
}

// parametersSHA256 returns the lowercase hex SHA-256 of the raw
// parameters object bytes, as written to the audit log for
// authenticated (steps 5–12) rejections. Parameter values are
// never logged; the hash commits to them without revealing them.
func parametersSHA256(raw json.RawMessage) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// parameterNames returns the sorted keys of a JSON object value.
// Duplicate keys were already rejected by scanJSON at the
// payload level; a non-object rejects here as well.
func parameterNames(raw json.RawMessage) ([]string, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, false
	}
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, true
}
