// Strict operator-authorisation payload decoding (pipeline
// step 17).
//
// The decoded payload is one JSON object with exactly the eleven
// pinned fields, all required, strictly decoded: duplicate keys,
// unknown fields, trailing data, null required fields, wrong
// types and non-integer number forms all reject as
// operator_authorisation_invalid. Field rules:
// protocol_version exactly "1"; authorisation_id, machine_id and
// job_id lowercase hyphenated UUIDv4; command_id catalogue
// grammar at most 64 chars; parameters_sha256 and
// operator_key_id 64 lowercase hex; catalogue_version integer at
// least 1; issued_at/expires_at RFC 3339 UTC ending in Z with
// expires_at after issued_at and lifetime at most 900 seconds;
// nonce canonical standard base64 decoding to exactly 32 bytes.
// There is no operator_name, reason, ticket, scope, commands,
// machines, valid_for, reusable or max_uses field: any unlisted
// field, correctly signed or not, is invalid by the allowlist.
package operatorauth

import (
	"time"
)

// MaxLifetimeSeconds is the maximum authorisation lifetime:
// expires_at minus issued_at must be at most this many seconds
// (900 valid, 901 invalid).
const MaxLifetimeSeconds = 900

// ClockSkew is the pinned clock-skew allowance applied
// symmetrically to temporal validity and, on the issued side, to
// job-window containment.
const ClockSkew = 120 * time.Second

// Payload is one strictly decoded operator-authorisation payload.
type Payload struct {
	ProtocolVersion  string
	AuthorisationID  string
	MachineID        string
	JobID            string
	CommandID        string
	ParametersSHA256 string
	CatalogueVersion uint64
	IssuedAt         time.Time
	ExpiresAt        time.Time
	IssuedAtText     string
	ExpiresAtText    string
	Nonce            string
	OperatorKeyID    string
}

var payloadFields = map[string]bool{
	"protocol_version":  true,
	"authorisation_id":  true,
	"machine_id":        true,
	"job_id":            true,
	"command_id":        true,
	"parameters_sha256": true,
	"catalogue_version": true,
	"issued_at":         true,
	"expires_at":        true,
	"nonce":             true,
	"operator_key_id":   true,
}

var payloadRequired = []string{
	"protocol_version",
	"authorisation_id",
	"machine_id",
	"job_id",
	"command_id",
	"parameters_sha256",
	"catalogue_version",
	"issued_at",
	"expires_at",
	"nonce",
	"operator_key_id",
}

// DecodePayload strictly decodes and validates payload bytes.
// ok=false is pipeline step 17 (operator_authorisation_invalid).
// Binding and temporal checks are not evaluated here.
func DecodePayload(data []byte) (*Payload, bool) {
	if err := scanJSON(data); err != nil {
		return nil, false
	}
	fields, ok := objectFields(data, payloadFields)
	if !ok || len(fields) != len(payloadFields) {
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
	authorisationID, ok2 := getString("authorisation_id")
	machineID, ok3 := getString("machine_id")
	jobID, ok4 := getString("job_id")
	commandID, ok5 := getString("command_id")
	digest, ok6 := getString("parameters_sha256")
	issuedText, ok7 := getString("issued_at")
	expiresText, ok8 := getString("expires_at")
	nonce, ok9 := getString("nonce")
	operatorKeyID, ok10 := getString("operator_key_id")
	if !ok1 || version != "1" {
		return nil, false
	}
	if !ok2 || !isUUIDv4(authorisationID) {
		return nil, false
	}
	if !ok3 || !isUUIDv4(machineID) {
		return nil, false
	}
	if !ok4 || !isUUIDv4(jobID) {
		return nil, false
	}
	if !ok5 || !isCommandID(commandID) {
		return nil, false
	}
	if !ok6 || !isLowerHex64(digest) {
		return nil, false
	}
	if !ok10 || !isLowerHex64(operatorKeyID) {
		return nil, false
	}
	nonceBytes, err := canonicalBase64(nonce)
	if !ok9 || err != nil || len(nonceBytes) != 32 {
		return nil, false
	}
	issuedAt, okI := parseStrictUTC(issuedText)
	expiresAt, okE := parseStrictUTC(expiresText)
	if !ok7 || !okI || !ok8 || !okE {
		return nil, false
	}
	if !expiresAt.After(issuedAt) {
		return nil, false
	}
	if expiresAt.Sub(issuedAt) > time.Duration(MaxLifetimeSeconds)*time.Second {
		return nil, false
	}
	catalogueVersion, ok := strictUint64Field(fields["catalogue_version"])
	if !ok || catalogueVersion < 1 {
		return nil, false
	}
	return &Payload{
		ProtocolVersion:  version,
		AuthorisationID:  authorisationID,
		MachineID:        machineID,
		JobID:            jobID,
		CommandID:        commandID,
		ParametersSHA256: digest,
		CatalogueVersion: catalogueVersion,
		IssuedAt:         issuedAt,
		ExpiresAt:        expiresAt,
		IssuedAtText:     issuedText,
		ExpiresAtText:    expiresText,
		Nonce:            nonce,
		OperatorKeyID:    operatorKeyID,
	}, true
}
