// Package operatorauth implements the phase-3 operator
// authorisation specification and verification: the DSSE/Ed25519
// envelope profile, exact payload fields, canonical effective
// parameter hashing, locally provisioned operator trust anchors
// by role, binding and temporal checks, and the persistent
// single-use replay store, in the exact pipeline order pinned in
// docs/operator-authorisation.md (steps 14-21 of the extended
// job verification pipeline; steps 11a-13 live in the jobs
// package, which owns policy, catalogue and parameter-schema
// order).
//
// This package executes nothing and contains no signing code, no
// key generation, no sensitive command, no helper/IPC, no
// listener, no shell and no os/exec. Anchors are read only from
// the local trust store file; no server message can create,
// replace or delete one. A verified authorisation is handed to
// the caller's precisely defined NextStage; production wiring
// supplies no sensitive executor in this issue, so production
// sealrun serve still executes no sensitive command.
package operatorauth

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Binding carries the authenticated job-side values an
// authorisation must match exactly (pipeline step 18).
type Binding struct {
	MachineID           string
	JobID               string
	CommandID           string
	ParametersSHA256    string // canonical effective-parameter digest
	CatalogueVersion    uint64 // catalogue snapshot version
	JobCatalogueVersion uint64 // job payload catalogue_version field
	JobIssuedAt         time.Time
	JobExpiresAt        time.Time
}

// Verified is a payload that passed steps 14-19: strict envelope,
// known non-revoked operator anchor, valid Ed25519 signature,
// strict payload, key-id consistency, exact binding and temporal
// validity. Reservation (steps 20-21) is separate so callers can
// distinguish a replay from a binding failure.
type Verified struct {
	Payload *Payload
	KeyID   string
}

// Failure is a step 14-21 refusal: a pinned code, an optional
// stderr-only detail distinguishing the two expired directions
// (never a new code, never a parameter value), and the operator
// key id when the envelope shell decoded far enough to know it.
type Failure struct {
	Code          string
	Detail        string
	OperatorKeyID string
}

// VerifiedSensitive is one fully verified, reserved sensitive
// job handed to the next stage (step 21). It carries the pinned
// fields the helper sibling will re-verify independently:
// job/command identity, raw and canonical parameters, both
// digests' source, the exact catalogue versions, the
// authorisation identity and window, the job window, and the
// exact operator-authorisation envelope bytes (copied) so the
// privileged helper can re-verify the envelope from scratch over
// typed IPC. Carrying the envelope is transport only: it is not
// a verdict, carries no signature credit of its own, and the
// helper accepts nothing from this struct except the typed
// values paired with it. It carries no job envelope and no job
// signature.
type VerifiedSensitive struct {
	JobID string
	// JobNonce is the authenticated job payload nonce (64
	// lowercase hex), carried so the sensitive admission record
	// can apply the same job-nonce uniqueness index as
	// read-only jobs (issue #41). It is transport only.
	JobNonce               string
	MachineID              string
	CommandID              string
	Parameters             json.RawMessage // exact raw object bytes, copied
	OperatorAuthorisation  json.RawMessage // exact envelope object bytes, copied
	CanonicalParameters    []byte          // pinned canonical bytes (never log)
	ParametersSHA256       string          // hex SHA-256 of CanonicalParameters
	CatalogueVersion       uint64          // snapshot version
	JobCatalogueVersion    uint64          // job field (minimum semantics)
	AuthorisationID        string
	Nonce                  string
	OperatorKeyID          string
	AuthorisationIssuedAt  time.Time
	AuthorisationExpiresAt time.Time
	JobIssuedAt            time.Time
	JobExpiresAt           time.Time
	SignerKeyID            string // pinned job-signing keyid
	PayloadSHA256          string // hex SHA-256 of exact job payload bytes
	EffectiveTimeout       time.Duration
	ReceivedAt             time.Time
	// OperationExecuteAt is the long-operation execute_at
	// computed by the jobs pipeline for operation-family
	// commands (phase 4B step 20e): admission time for
	// immediate operations, admission plus delay_seconds
	// for a scheduled reboot. Zero for non-long commands.
	OperationExecuteAt time.Time
	// UpdatesWindowEndsAt and UpdatesContext are the
	// updates.install admission facts (issue #72): the RFC
	// 3339 UTC end instant of the maintenance window open
	// at admission, and the admission context object
	// {window_ends_at, source, items} built by the jobs
	// hook. Empty for every other command.
	UpdatesWindowEndsAt string
	UpdatesContext      json.RawMessage
}

// NextStage is the precisely defined sink for a verified,
// reserved sensitive job (pipeline step 21). The privileged
// helper sibling consumes this interface through typed IPC; in
// this issue tests supply a fake. An implementation must not
// dispatch work it cannot audit: acceptance auditing belongs to
// the executing sibling (see docs/operator-authorisation.md).
// Production wiring supplies no NextStage in this issue.
type NextStage interface {
	ReceiveSensitive(ctx context.Context, job VerifiedSensitive) error
}

// Verify runs pipeline steps 14-19 and returns the verified
// payload or the pinned failure. It spends no signature work on
// an envelope over the size caps, resolves the keyid only
// against provisioned operator anchors, and never parses payload
// semantics before the signature verifies.
func Verify(raw []byte, anchors *AnchorStore, binding Binding, now time.Time) (*Verified, *Failure) {
	return verify(raw, anchors, binding, now, true, true, nil)
}

// VerifyWithRevocation is Verify with the amendment J
// revocation check: unknown key and signature-invalid beat
// revoked; revoked (bootstrap flag or the supplied checker,
// typically the revocation store's signed+emergency union)
// is judged after the signature verifies and before every
// later check. A nil checker keeps the bootstrap-flag rule.
func VerifyWithRevocation(raw []byte, anchors *AnchorStore, binding Binding, now time.Time, revoked func(keyID string) bool) (*Verified, *Failure) {
	return verify(raw, anchors, binding, now, true, true, revoked)
}

// VerifyBindingOnlyWithRevocation is the phase-4B step-20c
// redelivery verification: the shared steps 14-18 core with
// anchor validity at now, the revocation checker and the
// static job-window containment, but WITHOUT step-19 temporal
// validity against the current clock and without the
// revocation-freshness gate. It runs only on the
// proven-identical redelivery path, where no authorisation is
// consumed and no helper is contacted; every fresh job keeps
// the full VerifyWithRevocation.
func VerifyBindingOnlyWithRevocation(raw []byte, anchors *AnchorStore, binding Binding, now time.Time, revoked func(keyID string) bool) (*Verified, *Failure) {
	return verify(raw, anchors, binding, now, true, false, revoked)
}

// VerifyBindingOnly is VerifyBindingOnlyWithRevocation with a
// nil revocation checker (bootstrap-flag rule only).
func VerifyBindingOnly(raw []byte, anchors *AnchorStore, binding Binding, now time.Time) (*Verified, *Failure) {
	return verify(raw, anchors, binding, now, true, false, nil)
}

// HelperBinding carries the request-side values the privileged
// helper binds an authorisation against (issue #40 pipeline
// step 9). It is the helper-side counterpart of Binding without
// the job window: the helper cannot know the job's issued_at /
// expires_at containment window or distinguish a catalogue
// snapshot version from the job's minimum catalogue version, so
// its single request catalogue_version must equal the payload's
// exactly (checked against both Binding slots).
type HelperBinding struct {
	MachineID        string
	JobID            string
	CommandID        string
	ParametersSHA256 string // digest recomputed by the helper from typed parameters
	CatalogueVersion uint64 // request catalogue_version
}

// VerifyHelper runs the same steps 14-19 core as Verify, minus
// job-window containment, for the privileged helper's
// independent re-verification. Codes and order are identical:
// strict envelope, known non-revoked operator anchor, signature,
// strict payload, operator_key_id consistency, exact binding
// against the helper-supplied values, and temporal validity
// against the helper clock with 120-second skew. Agent-side
// Verify is unchanged; the helper must not accept an agent
// verdict, and this entry point takes none.
func VerifyHelper(raw []byte, anchors *AnchorStore, binding HelperBinding, now time.Time) (*Verified, *Failure) {
	return verify(raw, anchors, Binding{
		MachineID:           binding.MachineID,
		JobID:               binding.JobID,
		CommandID:           binding.CommandID,
		ParametersSHA256:    binding.ParametersSHA256,
		CatalogueVersion:    binding.CatalogueVersion,
		JobCatalogueVersion: binding.CatalogueVersion,
	}, now, false, true, nil)
}

// VerifyHelperWithRevocation is VerifyHelper with the
// amendment J revocation check against the helper's
// mirrored operator list plus its own emergency file.
func VerifyHelperWithRevocation(raw []byte, anchors *AnchorStore, binding HelperBinding, now time.Time, revoked func(keyID string) bool) (*Verified, *Failure) {
	return verify(raw, anchors, Binding{
		MachineID:           binding.MachineID,
		JobID:               binding.JobID,
		CommandID:           binding.CommandID,
		ParametersSHA256:    binding.ParametersSHA256,
		CatalogueVersion:    binding.CatalogueVersion,
		JobCatalogueVersion: binding.CatalogueVersion,
	}, now, false, true, revoked)
}

// VerifyHelperBindingOnlyWithRevocation is the helper-side
// step-20c counterpart: VerifyHelper's core minus step-19
// temporal validity, for idempotent status re-presentations
// of an already-recorded operation (issue #69 amendment F).
// The anchor window is still judged at now and the revocation
// checker still applies; only the 900-second authorisation
// lifetime is not re-applied, because a re-presentation
// authorises no new effect.
func VerifyHelperBindingOnlyWithRevocation(raw []byte, anchors *AnchorStore, binding HelperBinding, now time.Time, revoked func(keyID string) bool) (*Verified, *Failure) {
	return verify(raw, anchors, Binding{
		MachineID:           binding.MachineID,
		JobID:               binding.JobID,
		CommandID:           binding.CommandID,
		ParametersSHA256:    binding.ParametersSHA256,
		CatalogueVersion:    binding.CatalogueVersion,
		JobCatalogueVersion: binding.CatalogueVersion,
	}, now, false, false, revoked)
}

// VerifyHelperBindingOnly is
// VerifyHelperBindingOnlyWithRevocation with a nil checker.
func VerifyHelperBindingOnly(raw []byte, anchors *AnchorStore, binding HelperBinding, now time.Time) (*Verified, *Failure) {
	return VerifyHelperBindingOnlyWithRevocation(raw, anchors, binding, now, nil)
}

// verify is the shared steps 14-19 core. enforceJobWindow adds
// the agent-only containment check (payload issued_at not
// earlier than job issued_at minus skew, expires_at not later
// than job expires_at); the helper passes false because it has
// no job window. enforceTemporal adds step 19 (temporal
// validity against now); the phase-4B binding-only paths pass
// false (see VerifyBindingOnlyWithRevocation).
func verify(raw []byte, anchors *AnchorStore, binding Binding, now time.Time, enforceJobWindow, enforceTemporal bool, revokedCheck func(keyID string) bool) (*Verified, *Failure) {
	// Step 14: envelope strict decoding and caps.
	env, ok := DecodeEnvelope(raw)
	if !ok {
		return nil, &Failure{Code: codeInvalid}
	}
	fail := func(code, detail string) *Failure {
		return &Failure{Code: code, Detail: detail, OperatorKeyID: env.KeyID}
	}
	// Step 15: keyid names a provisioned operator anchor. A nil
	// or invalid store names nothing. Amendment E window: an
	// anchor not yet valid, past not_after, or retiring past
	// its retire_after authorises nothing (zero grace,
	// unknown-key surface) — unknown beats revoked (amendment
	// J). The helper enforces the identical rule through this
	// shared core.
	anchor, found := anchors.Lookup(env.KeyID)
	if !found {
		return nil, fail(codeUnknownKey, "")
	}
	// Window-invalid (not-yet-valid, past not_after, retiring
	// past retire_after) is unknown-key surface — but a
	// revoked anchor is not: it proceeds to the signature
	// check so signature-invalid still beats revoked.
	if !anchor.Revoked && !anchor.ValidAt(now) {
		return nil, fail(codeUnknownKey, "")
	}
	// Step 16: Ed25519 over the PAE of the exact decoded
	// payload. Signature-invalid beats revoked (amendment J):
	// an unverified signer identity is attacker-controlled.
	if len(anchor.PublicKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(anchor.PublicKey, PAE(env.PayloadType, env.Payload), env.Signature) {
		return nil, fail(codeInvalid, "")
	}
	// Step 16b (amendment J): revoked — the bootstrap anchor
	// flag or the supplied signed/emergency checker — judged
	// only now that the signature is verified, before every
	// later check (payload, binding, temporal, replay).
	if anchor.Revoked || (revokedCheck != nil && revokedCheck(env.KeyID)) {
		return nil, fail(codeTrustAnchorRevoked, "")
	}
	// Step 17: payload strict decoding and field rules.
	payload, ok := DecodePayload(env.Payload)
	if !ok {
		return nil, fail(codeInvalid, "")
	}
	// Step 18: key-id consistency, then exact binding.
	if payload.OperatorKeyID != env.KeyID {
		return nil, fail(codeInvalid, "")
	}
	if payload.MachineID != binding.MachineID ||
		payload.JobID != binding.JobID ||
		payload.CommandID != binding.CommandID ||
		payload.ParametersSHA256 != binding.ParametersSHA256 ||
		payload.CatalogueVersion != binding.CatalogueVersion ||
		payload.CatalogueVersion != binding.JobCatalogueVersion {
		return nil, fail(codeMismatch, "")
	}
	if enforceJobWindow &&
		(payload.IssuedAt.Before(binding.JobIssuedAt.Add(-ClockSkew)) ||
			payload.ExpiresAt.After(binding.JobExpiresAt)) {
		return nil, fail(codeMismatch, "")
	}
	// Step 19 (skipped on the binding-only paths): temporal
	// validity against the local clock only, 120-second skew
	// applied symmetrically. server_time is never consulted.
	if enforceTemporal {
		if now.After(payload.ExpiresAt.Add(ClockSkew)) {
			return nil, fail(codeExpired, "authorisation expired")
		}
		if payload.IssuedAt.After(now.Add(ClockSkew)) {
			return nil, fail(codeExpired, "authorisation not yet valid")
		}
	}
	return &Verified{Payload: payload, KeyID: env.KeyID}, nil
}

// VerifyAndReserve runs steps 14-21: Verify, the replay check
// (step 20) and the atomic reservation (step 21). A nil replay
// store, a corrupt store or a persistence failure fails closed
// with the existing state code (job_state_invalid); nothing is
// dispatched by this package in any case.
func VerifyAndReserve(raw []byte, anchors *AnchorStore, replay *ReplayStore, binding Binding, now time.Time) (*Verified, *Failure) {
	return VerifyAndReserveWithRevocation(raw, anchors, replay, binding, now, nil)
}

// VerifyAndReserveWithRevocation is VerifyAndReserve with
// the amendment J revocation checker in the verify stage.
func VerifyAndReserveWithRevocation(raw []byte, anchors *AnchorStore, replay *ReplayStore, binding Binding, now time.Time, revoked func(keyID string) bool) (*Verified, *Failure) {
	verified, failure := VerifyWithRevocation(raw, anchors, binding, now, revoked)
	if failure != nil {
		return nil, failure
	}
	if f := ReserveVerified(verified, replay, now); f != nil {
		return nil, f
	}
	return verified, nil
}

// ReserveVerified applies steps 20–21 (replay check and
// atomic reservation) to an already-verified payload.
// Callers that must interpose a gate between verification
// and reservation (the revocation freshness gate, issue
// #45 amendment J) use VerifyWithRevocation + this directly.
func ReserveVerified(verified *Verified, replay *ReplayStore, now time.Time) *Failure {
	p := verified.Payload
	fail := func(code, detail string) *Failure {
		return &Failure{Code: code, Detail: detail, OperatorKeyID: verified.KeyID}
	}
	// Step 20: neither authorisation_id nor nonce may already be
	// reserved.
	replayed, corrupt := replay.Check(p.AuthorisationID, p.Nonce)
	if corrupt {
		return fail(codeJobStateInvalid, "replay store unavailable")
	}
	if replayed {
		return fail(codeReplayed, "")
	}
	// Step 21: atomically reserve before any dispatch.
	reserved, err := replay.Reserve(RecordFor(p, now))
	if err != nil {
		return fail(codeJobStateInvalid, "replay store could not persist reservation")
	}
	if reserved {
		return fail(codeReplayed, "")
	}
	return nil
}

const (
	codeInvalid            = rejection.CodeOperatorAuthorisationInvalid
	codeUnknownKey         = rejection.CodeOperatorAuthorisationUnknownKey
	codeExpired            = rejection.CodeOperatorAuthorisationExpired
	codeMismatch           = rejection.CodeOperatorAuthorisationMismatch
	codeReplayed           = rejection.CodeOperatorAuthorisationReplayed
	codeTrustAnchorRevoked = rejection.CodeTrustAnchorRevoked
	codeJobStateInvalid    = rejection.CodeJobStateInvalid
)
