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

	"github.com/k9fr4n/sealrun/agent/internal/rejection"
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
// authorisation identity and window, and the job window. It
// carries no envelope and no signature.
type VerifiedSensitive struct {
	JobID                  string
	MachineID              string
	CommandID              string
	Parameters             json.RawMessage // exact raw object bytes, copied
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
	// Step 14: envelope strict decoding and caps.
	env, ok := DecodeEnvelope(raw)
	if !ok {
		return nil, &Failure{Code: codeInvalid}
	}
	fail := func(code, detail string) *Failure {
		return &Failure{Code: code, Detail: detail, OperatorKeyID: env.KeyID}
	}
	// Step 15: keyid names a provisioned operator anchor; revoked
	// anchors are refused before signature verification. A nil or
	// invalid store names nothing.
	anchor, found := anchors.Lookup(env.KeyID)
	if !found {
		return nil, fail(codeUnknownKey, "")
	}
	if anchor.Revoked {
		return nil, fail(codeTrustAnchorRevoked, "")
	}
	// Step 16: Ed25519 over the PAE of the exact decoded payload.
	if len(anchor.PublicKey) != ed25519.PublicKeySize ||
		!ed25519.Verify(anchor.PublicKey, PAE(env.PayloadType, env.Payload), env.Signature) {
		return nil, fail(codeInvalid, "")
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
		payload.CatalogueVersion != binding.JobCatalogueVersion ||
		payload.IssuedAt.Before(binding.JobIssuedAt.Add(-ClockSkew)) ||
		payload.ExpiresAt.After(binding.JobExpiresAt) {
		return nil, fail(codeMismatch, "")
	}
	// Step 19: temporal validity against the local clock only,
	// 120-second skew applied symmetrically. server_time is
	// never consulted.
	if now.After(payload.ExpiresAt.Add(ClockSkew)) {
		return nil, fail(codeExpired, "authorisation expired")
	}
	if payload.IssuedAt.After(now.Add(ClockSkew)) {
		return nil, fail(codeExpired, "authorisation not yet valid")
	}
	return &Verified{Payload: payload, KeyID: env.KeyID}, nil
}

// VerifyAndReserve runs steps 14-21: Verify, the replay check
// (step 20) and the atomic reservation (step 21). A nil replay
// store, a corrupt store or a persistence failure fails closed
// with the existing state code (job_state_invalid); nothing is
// dispatched by this package in any case.
func VerifyAndReserve(raw []byte, anchors *AnchorStore, replay *ReplayStore, binding Binding, now time.Time) (*Verified, *Failure) {
	verified, failure := Verify(raw, anchors, binding, now)
	if failure != nil {
		return nil, failure
	}
	p := verified.Payload
	fail := func(code, detail string) *Failure {
		return &Failure{Code: code, Detail: detail, OperatorKeyID: verified.KeyID}
	}
	// Step 20: neither authorisation_id nor nonce may already be
	// reserved.
	replayed, corrupt := replay.Check(p.AuthorisationID, p.Nonce)
	if corrupt {
		return nil, fail(codeJobStateInvalid, "replay store unavailable")
	}
	if replayed {
		return nil, fail(codeReplayed, "")
	}
	// Step 21: atomically reserve before any dispatch.
	reserved, err := replay.Reserve(RecordFor(p, now))
	if err != nil {
		return nil, fail(codeJobStateInvalid, "replay store could not persist reservation")
	}
	if reserved {
		return nil, fail(codeReplayed, "")
	}
	return verified, nil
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
