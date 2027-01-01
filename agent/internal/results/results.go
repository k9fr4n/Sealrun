// Package results implements phase-2 result transmission: the
// protocol v1 result payload built from a terminal job record,
// DSSE/Ed25519 signing with the machine identity key, the durable
// offline queue under <state>/results/, and the idempotent
// single-in-flight transmission loop for
// POST /v1/jobs/{job_id}/result with its pinned response table,
// retry backoff, queue-full behaviour and audit correlation.
//
// Import direction is pinned: results imports rejection only (plus
// the standard library). It must not import catalogue, policy,
// commands, runner, jobstate, audit or transport: the caller (cli)
// mediates, supplying the HTTP poster, the signing key, the queue
// directory, a record source, an acknowledgement persister, a
// clock/sleeper and an audit-append function through the small
// interfaces and value types defined here, exactly as in the
// jobstate sibling. Nothing here imports os/exec, opens a listener
// or reads configuration from the environment.
//
// The job record (jobstate) is the source of truth for "a result
// exists"; the queue entry is the source of truth for "these exact
// bytes are being transmitted". A result is built once at enqueue
// time and never rebuilt: retries resend the stored envelope bytes
// verbatim and never re-sign. See docs/result-transmission.md.
package results

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// DirName is the queue directory name under the state directory.
const DirName = "results"

// Protocol constant and DSSE payload type for results.
const (
	ProtocolVersion = "1"
	PayloadType     = "application/vnd.sealrun.result.v1+json"
)

// Pinned size caps (docs/result-transmission.md).
const (
	// MaxDataBytes is the protocol cap on serialised result data
	// in managed mode. The effective managed-mode output cap is
	// min(policy max_output_bytes, MaxDataBytes); the standalone
	// cap stays the pure policy value.
	MaxDataBytes = 512 << 10 // 512 KiB
	// MaxPayloadBytes caps the serialised result payload. A
	// payload that would exceed it is never signed or queued.
	MaxPayloadBytes = 640 << 10 // 640 KiB
	// MaxEnvelopeBytes caps the serialised DSSE envelope on the
	// wire.
	MaxEnvelopeBytes = 1 << 20 // 1 MiB
	// MaxResponseBytes caps acknowledgement and error response
	// bodies. Larger responses are refused with bounded reads.
	MaxResponseBytes = 4 << 10 // 4 KiB
	// MaxEntryBytes caps one queue record file: the envelope cap
	// plus 64 KiB of queue-record overhead.
	MaxEntryBytes = MaxEnvelopeBytes + 64<<10
)

// Pinned queue bounds.
const (
	MaxQueueEntries    = 128
	MaxQueueBytes      = 64 << 20 // 64 MiB total across results/
	ResumeEntries      = 96       // fetching resumes at or below this
	ResumeBytes        = 48 << 20 // ... and this total (hysteresis)
	QueueSchemaVersion = 1
)

// Terminal record states that produce exactly one transmitted
// result. These mirror the jobstate state names without importing
// that package.
const (
	StateCompleted   = "completed"
	StateRejected    = "rejected"
	StateInterrupted = "interrupted"
)

// IsTerminal reports whether s is a terminal record state.
func IsTerminal(s string) bool {
	return s == StateCompleted || s == StateRejected || s == StateInterrupted
}

// StoredError is the stored envelope error object.
type StoredError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// StoredResult is one terminal record's stored v0.1 result
// envelope, as the caller (cli) reads it from the job store. The
// stored envelope omits error on success; payload construction
// materialises error as exactly null there.
type StoredResult struct {
	JobID        string
	Status       string
	ExitCode     int
	StartedAt    string
	FinishedAt   string
	Stdout       string
	Stderr       string
	Data         json.RawMessage
	AgentVersion string
	Error        *StoredError
}

// RecordView is the caller's snapshot of one job record, carrying
// exactly the fields result construction and reconciliation need.
// No parameter values exist here: records never store them.
type RecordView struct {
	JobID            string
	MachineID        string
	CommandID        string
	CatalogueVersion uint64
	State            string
	ResultAcked      bool
	Result           StoredResult
}

// payloadError is the error object inside the protocol payload.
type payloadError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Payload is the protocol v1 result payload: exactly 14 fields,
// serialised in this pinned struct order with no maps. Error has
// no omitempty, so it is exactly null on success and exactly
// {code, message} otherwise — never absent.
type Payload struct {
	ProtocolVersion  string          `json:"protocol_version"`
	JobID            string          `json:"job_id"`
	MachineID        string          `json:"machine_id"`
	CommandID        string          `json:"command_id"`
	CatalogueVersion uint64          `json:"catalogue_version"`
	Status           string          `json:"status"`
	ExitCode         int             `json:"exit_code"`
	StartedAt        string          `json:"started_at"`
	FinishedAt       string          `json:"finished_at"`
	Stdout           string          `json:"stdout"`
	Stderr           string          `json:"stderr"`
	Data             json.RawMessage `json:"data"`
	AgentVersion     string          `json:"agent_version"`
	Error            *payloadError   `json:"error"`
}

// ErrOversizePayload marks a payload (or envelope, or queue entry)
// that exceeds a pinned cap. Such a payload is never signed or
// queued and never truncated to fit.
var ErrOversizePayload = errors.New("results: payload exceeds its pinned cap")

// ErrQueueFull marks an enqueue refused because the queue is at a
// pinned bound. The result pends in its job record.
var ErrQueueFull = errors.New("results: queue is full")

// ErrPaused marks an operation refused because transmission is
// paused (invalid queue state or an audit-append failure). The
// result pends in its job record.
var ErrPaused = errors.New("results: transmission is paused")

// invalidState is the fail-closed job_state_invalid error.
func invalidState(format string, args ...any) error {
	return rejection.New(rejection.CodeJobStateInvalid, format, args...)
}

// invalidPayload builds a payload-build error. Build failures from
// a validated terminal record are internal errors by construction;
// they surface to the caller as job_state_invalid.
func invalidPayload(format string, args ...any) error {
	return rejection.New(rejection.CodeJobStateInvalid, format, args...)
}

// identityInvalid builds an identity refusal for a signing key
// that cannot sign results.
func identityInvalid(format string, args ...any) error {
	return rejection.New(rejection.CodeIdentityInvalid, format, args...)
}

// KeyIDOf is the DSSE keyid rule: lowercase hex SHA-256 of the raw
// 32-byte public key.
func KeyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// ValidateSigningKey checks priv is a usable Ed25519 private key
// and returns its public half and keyid. A missing or invalid
// identity key at managed-mode startup is identity_missing /
// identity_invalid before any polling; the caller maps the empty
// key case to its identity load, which already distinguishes
// missing from invalid.
func ValidateSigningKey(priv ed25519.PrivateKey) (ed25519.PublicKey, string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		if len(priv) == 0 {
			return nil, "", identityInvalid("signing key is missing")
		}
		return nil, "", identityInvalid("signing key is invalid")
	}
	// Derive the public half from the seed (priv.Public() would
	// merely return the stored second half, so a key whose halves
	// disagree must be caught by derivation, as when signing).
	derived := ed25519.NewKeyFromSeed(priv.Seed())
	pub, ok := derived.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, "", identityInvalid("signing key is invalid")
	}
	if !bytes.Equal([]byte(priv[ed25519.SeedSize:]), []byte(pub)) {
		return nil, "", identityInvalid("signing key is invalid")
	}
	return append(ed25519.PublicKey(nil), pub...), KeyIDOf(pub), nil
}

// buildPayload converts one terminal record view into the exact
// protocol v1 payload and serialises it deterministically. The
// conversion from the stored v0.1 envelope happens here, once, at
// enqueue time: machine_id, catalogue_version, protocol_version
// "1" and command_id are added and error is materialised.
func buildPayload(rec RecordView, machineID string) (Payload, []byte, error) {
	if rec.JobID == "" || !isUUIDv4(rec.JobID) {
		return Payload{}, nil, invalidPayload("record job_id is not a canonical UUIDv4")
	}
	if rec.MachineID != machineID || !isUUIDv4(rec.MachineID) {
		return Payload{}, nil, invalidPayload("record machine_id is not this machine")
	}
	if !isCommandID(rec.CommandID) {
		return Payload{}, nil, invalidPayload("record command_id is malformed")
	}
	if !IsTerminal(rec.State) {
		return Payload{}, nil, invalidPayload("record is not terminal")
	}
	res := rec.Result
	if res.JobID != rec.JobID {
		return Payload{}, nil, invalidPayload("record result job_id does not match")
	}
	switch rec.State {
	case StateCompleted:
		if res.Status != "success" && res.Status != "failed" && res.Status != "timeout" {
			return Payload{}, nil, invalidPayload("completed record result status is invalid")
		}
	case StateRejected:
		if res.Status != "rejected" {
			return Payload{}, nil, invalidPayload("rejected record result status is invalid")
		}
	case StateInterrupted:
		if res.Status != "failed" {
			return Payload{}, nil, invalidPayload("interrupted record result status is invalid")
		}
	}
	wantExit := map[string]int{"success": 0, "failed": 1, "timeout": 1, "rejected": 3}
	exit, known := wantExit[res.Status]
	if !known || res.ExitCode != exit {
		return Payload{}, nil, invalidPayload("record result exit_code does not match its status")
	}
	started, ok1 := parseStrictUTC(res.StartedAt)
	finished, ok2 := parseStrictUTC(res.FinishedAt)
	if !ok1 || !ok2 {
		return Payload{}, nil, invalidPayload("record result timestamps are not RFC 3339 UTC")
	}
	if finished.Before(started) {
		return Payload{}, nil, invalidPayload("record result finished_at is before started_at")
	}
	if len(res.AgentVersion) == 0 || len(res.AgentVersion) > 64 {
		return Payload{}, nil, invalidPayload("record result agent_version is invalid")
	}
	p := Payload{
		ProtocolVersion:  ProtocolVersion,
		JobID:            rec.JobID,
		MachineID:        rec.MachineID,
		CommandID:        rec.CommandID,
		CatalogueVersion: rec.CatalogueVersion,
		Status:           res.Status,
		ExitCode:         res.ExitCode,
		StartedAt:        res.StartedAt,
		FinishedAt:       res.FinishedAt,
		Stdout:           res.Stdout,
		Stderr:           res.Stderr,
		AgentVersion:     res.AgentVersion,
	}
	if res.Status == "success" {
		if res.Error != nil {
			return Payload{}, nil, invalidPayload("successful record result must not carry an error")
		}
		data := bytes.TrimSpace(res.Data)
		if len(data) == 0 || data[0] != '{' {
			return Payload{}, nil, invalidPayload("successful record result data must be an object")
		}
		if !json.Valid(data) {
			return Payload{}, nil, invalidPayload("record result data is not valid JSON")
		}
		p.Data = append(json.RawMessage(nil), res.Data...)
		p.Error = nil
	} else {
		if res.Error == nil || res.Error.Code == "" || res.Error.Message == "" {
			return Payload{}, nil, invalidPayload("non-success record result must carry an error")
		}
		if err := validateErrorCode(res.Error.Code); err != nil {
			return Payload{}, nil, err
		}
		trimmed := bytes.TrimSpace(res.Data)
		if len(trimmed) != 0 && string(trimmed) != "null" {
			return Payload{}, nil, invalidPayload("non-success record result data must be null")
		}
		p.Data = json.RawMessage("null")
		p.Error = &payloadError{Code: res.Error.Code, Message: res.Error.Message}
	}
	raw, err := marshalPayload(p)
	if err != nil {
		return Payload{}, nil, invalidPayload("result payload cannot be serialised")
	}
	if len(raw) > MaxPayloadBytes {
		return Payload{}, nil, fmt.Errorf("%w: payload is %d bytes, cap %d", ErrOversizePayload, len(raw), MaxPayloadBytes)
	}
	return p, raw, nil
}

// marshalPayload serialises p deterministically in pinned struct
// order. json.Marshal of a struct emits fields in declaration
// order with no insignificant whitespace.
func marshalPayload(p Payload) ([]byte, error) {
	return json.Marshal(p)
}

// validateErrorCode reports whether code is in the closed v0.1 +
// phase-2 registry, extended by issue #41 with the phase-3 codes
// a sensitive terminal result can carry (the six
// operator_authorisation_* codes, trust_anchor_revoked,
// helper_unavailable and helper_rejected). Codes are matched
// against the rejection package constants so a typo cannot
// widen the set.
func validateErrorCode(code string) error {
	if !pinnedErrorCodes[code] {
		return invalidPayload("record result error code is not a pinned code")
	}
	return nil
}

var pinnedErrorCodes = func() map[string]bool {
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
	}
	m := make(map[string]bool, len(codes))
	for _, c := range codes {
		m[c] = true
	}
	return m
}()

// --- DSSE envelope ------------------------------------------------

type dsseSignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type dsseEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []dsseSignature `json:"signatures"`
}

// pae builds the DSSE Pre-Auth-Encoding:
//
//	"DSSEv1" SP LEN(payloadType) SP payloadType SP LEN(payload) SP payload
func pae(payloadType string, payload []byte) []byte {
	out := make([]byte, 0, len("DSSEv1 ")+len(strconv.Itoa(len(payloadType)))+1+len(payloadType)+1+len(strconv.Itoa(len(payload)))+1+len(payload))
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	out = append(out, payload...)
	return out
}

// signEnvelope signs exact payload bytes with the machine identity
// key and returns the serialised DSSE envelope. Exactly one
// signature, standard padded base64, no alg field.
func signEnvelope(priv ed25519.PrivateKey, pub ed25519.PublicKey, payload []byte) ([]byte, error) {
	sig := ed25519.Sign(priv, pae(PayloadType, payload))
	env := dsseEnvelope{
		PayloadType: PayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSignature{{KeyID: KeyIDOf(pub), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return nil, invalidPayload("result envelope cannot be serialised")
	}
	if len(raw) > MaxEnvelopeBytes {
		return nil, fmt.Errorf("%w: envelope is %d bytes, cap %d", ErrOversizePayload, len(raw), MaxEnvelopeBytes)
	}
	return raw, nil
}

// decodeEnvelope strictly decodes a serialised result envelope:
// exactly payloadType/payload/signatures, exactly one signature,
// canonical standard base64, signature 64 bytes, payloadType
// exact, envelope within its cap. It returns the exact payload
// bytes, the keyid and the signature bytes.
func decodeEnvelope(raw []byte) (payload []byte, keyID string, sig []byte, err error) {
	invalid := func(format string, args ...any) ([]byte, string, []byte, error) {
		return nil, "", nil, invalidState(format, args...)
	}
	if len(raw) == 0 || len(raw) > MaxEnvelopeBytes {
		return invalid("queue envelope exceeds its size cap")
	}
	if err := scanJSONStrict(raw); err != nil {
		return invalid("queue envelope is not strict JSON")
	}
	fields, ok := objectFields(raw, envelopeFieldSet)
	if !ok || len(fields) != len(envelopeFieldSet) {
		return invalid("queue envelope does not have exactly the pinned fields")
	}
	payloadType, ok := strictString(fields["payloadType"])
	if !ok || payloadType != PayloadType {
		return invalid("queue envelope payloadType is not the result type")
	}
	payloadStr, ok := strictString(fields["payload"])
	if !ok {
		return invalid("queue envelope payload is not a string")
	}
	payloadBytes, err := canonicalBase64(payloadStr)
	if err != nil || len(payloadBytes) == 0 || len(payloadBytes) > MaxPayloadBytes {
		return invalid("queue envelope payload is not canonical base64 within its cap")
	}
	sigs, ok := splitRawArray(fields["signatures"])
	if !ok || len(sigs) != 1 {
		return invalid("queue envelope must have exactly one signature")
	}
	sigFields, ok := objectFields(sigs[0], signatureFieldSet)
	if !ok || len(sigFields) != len(signatureFieldSet) {
		return invalid("queue envelope signature does not have exactly keyid and sig")
	}
	keyID, ok = strictString(sigFields["keyid"])
	if !ok || !isLowerHex64(keyID) {
		return invalid("queue envelope keyid is not 64 lowercase hex chars")
	}
	sigStr, ok := strictString(sigFields["sig"])
	if !ok {
		return invalid("queue envelope sig is not a string")
	}
	sigBytes, err := canonicalBase64(sigStr)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return invalid("queue envelope sig is not canonical base64 of 64 bytes")
	}
	return payloadBytes, keyID, sigBytes, nil
}

var envelopeFieldSet = map[string]bool{"payloadType": true, "payload": true, "signatures": true}
var signatureFieldSet = map[string]bool{"keyid": true, "sig": true}

// verifyEnvelopeSignature checks keyid and the Ed25519 signature
// over the PAE of the exact payload bytes against the machine
// public key. A queue entry we cannot verify as ours is corrupt
// state, never transmitted.
func verifyEnvelopeSignature(pub ed25519.PublicKey, payload []byte, keyID string, sig []byte) error {
	if len(pub) != ed25519.PublicKeySize || KeyIDOf(pub) != keyID {
		return invalidState("queue envelope keyid does not match this machine")
	}
	if !ed25519.Verify(pub, pae(PayloadType, payload), sig) {
		return invalidState("queue envelope signature does not verify")
	}
	return nil
}

// payloadSHA256 is the idempotency hash: lowercase hex SHA-256 of
// the exact payload bytes. It is computed, never a payload field.
func payloadSHA256(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// decodePayload strictly decodes exact payload bytes into Payload:
// exactly the 14 pinned fields, no unknown fields, no duplicate
// keys, no trailing data, error present (null or {code,message}).
// It then applies the full payload consistency validation.
func decodePayload(raw []byte) (Payload, error) {
	var p Payload
	if err := scanJSONStrict(raw); err != nil {
		return p, invalidState("result payload is not strict JSON")
	}
	fields, ok := objectFields(raw, payloadFieldSet)
	if !ok || len(fields) != len(payloadFieldSet) {
		return p, invalidState("result payload does not have exactly the pinned fields")
	}
	// error must be present: exactly null or an object with
	// exactly code and message.
	errRaw := bytes.TrimSpace(fields["error"])
	if string(errRaw) == "null" {
		p.Error = nil
	} else {
		errFields, ok := objectFields(errRaw, errorFieldSet)
		if !ok || len(errFields) != len(errorFieldSet) {
			return p, invalidState("result payload error does not have exactly code and message")
		}
		code, ok1 := strictString(errFields["code"])
		msg, ok2 := strictString(errFields["message"])
		if !ok1 || !ok2 {
			return p, invalidState("result payload error code/message are not strings")
		}
		p.Error = &payloadError{Code: code, Message: msg}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Payload{}, invalidState("result payload does not match the pinned schema")
	}
	if err := decTrailing(dec); err != nil {
		return Payload{}, err
	}
	// Re-attach the error object decoded above (the struct decode
	// already filled it; keep explicit consistency below).
	if err := validatePayloadFields(p); err != nil {
		return Payload{}, err
	}
	return p, nil
}

var payloadFieldSet = map[string]bool{
	"protocol_version": true, "job_id": true, "machine_id": true,
	"command_id": true, "catalogue_version": true, "status": true,
	"exit_code": true, "started_at": true, "finished_at": true,
	"stdout": true, "stderr": true, "data": true,
	"agent_version": true, "error": true,
}
var errorFieldSet = map[string]bool{"code": true, "message": true}

// validatePayloadFields applies the protocol payload consistency
// rules every loaded payload must satisfy.
func validatePayloadFields(p Payload) error {
	bad := func(format string, args ...any) error {
		return invalidState(format, args...)
	}
	if p.ProtocolVersion != ProtocolVersion {
		return bad("result payload protocol_version is not \"1\"")
	}
	if !isUUIDv4(p.JobID) || !isUUIDv4(p.MachineID) {
		return bad("result payload job_id/machine_id is not a canonical UUIDv4")
	}
	if !isCommandID(p.CommandID) || len(p.CommandID) > 64 {
		return bad("result payload command_id is malformed")
	}
	wantExit := map[string]int{"success": 0, "failed": 1, "timeout": 1, "rejected": 3}
	exit, known := wantExit[p.Status]
	if !known || p.ExitCode != exit {
		return bad("result payload status/exit_code are inconsistent")
	}
	started, ok1 := parseStrictUTC(p.StartedAt)
	finished, ok2 := parseStrictUTC(p.FinishedAt)
	if !ok1 || !ok2 {
		return bad("result payload timestamps are not RFC 3339 UTC")
	}
	if finished.Before(started) {
		return bad("result payload finished_at is before started_at")
	}
	if len(p.AgentVersion) == 0 || len(p.AgentVersion) > 64 {
		return bad("result payload agent_version is invalid")
	}
	trimmed := bytes.TrimSpace(p.Data)
	if p.Status == "success" {
		if p.Error != nil {
			return bad("successful result payload must carry error exactly null")
		}
		if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
			return bad("successful result payload data must be an object")
		}
	} else {
		if p.Error == nil || p.Error.Code == "" || p.Error.Message == "" {
			return bad("non-success result payload must carry an error object")
		}
		if !pinnedErrorCodes[p.Error.Code] {
			return bad("result payload error code is not a pinned code")
		}
		if string(trimmed) != "null" {
			return bad("non-success result payload data must be null")
		}
	}
	return nil
}

// --- shared small validators (mirroring sibling packages; the
// results package imports no sibling validator) -------------------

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
	for _, part := range parts {
		if part == "" || part[0] < 'a' || part[0] > 'z' {
			return false
		}
		for i := 1; i < len(part); i++ {
			c := part[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
				return false
			}
		}
	}
	return true
}

// parseStrictUTC parses a canonical RFC 3339 UTC timestamp at
// second precision: Z suffix required and formatting round-trips.
func parseStrictUTC(s string) (time.Time, bool) {
	if !strings.HasSuffix(s, "Z") {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Format(time.RFC3339) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
}

func formatUTC(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func canonicalBase64(s string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if base64.StdEncoding.EncodeToString(decoded) != s {
		return nil, errors.New("results: non-canonical base64")
	}
	return decoded, nil
}
