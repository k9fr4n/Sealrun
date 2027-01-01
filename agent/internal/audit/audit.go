// Package audit implements the local audit log: one JSON
// Lines entry per runner pipeline outcome, appended to a
// local file with fsync-per-entry durability, size-based
// rotation, and the phase-3 SHA-256 hash chain (schema
// version 2: seq, prev_hash, checkpoint_signature,
// entry_hash) with signed checkpoints and a persisted head
// anchor. The chain engine lives in
// agent/internal/auditchain, shared with the helper log; this
// package owns the agent schema, the Event shape validation,
// and the Log API the rest of the agent uses.
//
// The runner builds each Event; this package only validates,
// serialises, chains, appends and rotates. It must not import
// policy, catalogue, runner or cli. Policy carries its own
// copy of the audit bounds constants (see the policy
// package): the bounds values are cross-referenced in
// comments on both sides and tested on both sides,
// deliberately without an import either way.
package audit

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
)

// Audit rotation bounds, inclusive. The policy package carries the
// identical values (min/max size 65536..1073741824, files 1..50) and
// validates them at policy load; keep the two sides in sync.
const (
	minMaxSizeBytes = 65536      // 64 KiB
	maxMaxSizeBytes = 1073741824 // 1 GiB
	minMaxFiles     = 1
	maxMaxFiles     = 50

	defaultMaxSizeBytes = 10 << 20 // 10 MiB
	defaultMaxFiles     = 5

	// SchemaVersion is the current audit schema version.
	SchemaVersion = 2
	schemaVersion = SchemaVersion
)

// Audit event values. The v0.1 runner uses execution and
// rejection; enrolment, result transmission, certificate
// renewal / trust rotation (phase 3) and revocation (phase 3)
// extend the enum within schema version 2 as pinned in
// docs/audit-log.md. Phase-3 audit-log protection adds
// exactly one more value, audit_checkpoint, carried by
// writer-generated checkpoint entries (never by outcome
// builders). The literals below mirror the rejection package
// codes of the same names where applicable (this package
// does not import policy/runner/cli; the cross-reference is
// maintained by tests).
const (
	EventExecution        = "execution"
	EventRejection        = "rejection"
	EventEnrolmentSuccess = "enrolment_success"
	EventEnrolmentFailure = "enrolment_failure"
	// EventResultTransmission: exactly one value added by the
	// result-transmission sibling, schema unchanged at the
	// time. Its entries carry the machine signer fingerprint
	// in signer_key_id.
	EventResultTransmission = "result_transmission"
	// Certificate renewal and trust-anchor rotation events
	// (phase 3): exactly these seven values. They require
	// empty job_id/command_id; catalogue_version stays 0.
	EventCertificateRenewal      = "certificate_renewal"
	EventIdentityRotation        = "identity_rotation"
	EventTrustRotationCatalogue  = "trust_rotation_catalogue"
	EventTrustRotationJobSigning = "trust_rotation_job_signing"
	EventTrustRotationOperator   = "trust_rotation_operator"
	EventTrustRotationUpdate     = "trust_rotation_update"
	EventTrustRotationCA         = "trust_rotation_ca"
	// Revocation events (phase 3): exactly these six values.
	// They require empty job_id/command_id and
	// catalogue_version 0.
	EventRevocationCatalogue  = "revocation_catalogue"
	EventRevocationJobSigning = "revocation_job_signing"
	EventRevocationOperator   = "revocation_operator"
	EventRevocationUpdate     = "revocation_update"
	EventRevocationCA         = "revocation_ca"
	EventRevocationEmergency  = "revocation_emergency"
	// EventAuditCheckpoint is the writer-generated checkpoint
	// entry class (genesis, migration, rotation, startup),
	// additional to outcome entries, never instead of them.
	EventAuditCheckpoint = "audit_checkpoint"
	// EventCheckLifecycle is the local-checks entry class
	// (issue #68, amended pin I): jobless entries whose
	// command_id is a check id (empty for aggregates) and
	// whose first parameter_names token is the pinned kind
	// (auditchain.CheckLifecycleKinds). Counts ride in later
	// tokens; no target identifier or metric value is audited.
	EventCheckLifecycle = "check_lifecycle"
	// Signed-update events (amendment E): exactly these eight
	// values, carried with the pinned update command grammar.
	EventUpdateOffered    = "update_offered"
	EventUpdateRejected   = "update_rejected"
	EventUpdateStaged     = "update_staged"
	EventUpdateHeld       = "update_held"
	EventUpdateInstalling = "update_installing"
	EventUpdateCommitted  = "update_committed"
	EventUpdateRolledBack = "update_rolled_back"
	EventUpdateFailed     = "update_failed"
	// Long-operation events (phase 4B, issue #69 amendment
	// E): exactly these three, writer-side mirror of the
	// auditchain verifier. Status is drawn only from the
	// merged vocabulary; never a cancelled status token.
	EventOperationAdmitted  = "operation_admitted"
	EventOperationTerminal  = "operation_terminal"
	EventOperationCancelled = "operation_cancelled"
)

// ChainError is the auditchain verification failure type,
// aliased so every caller extracts the same typed error.
type ChainError = auditchain.Error

// IsChainInvalid reports whether err is a chain failure
// (audit_chain_invalid class), as opposed to an I/O failure.
func IsChainInvalid(err error) bool {
	return auditchain.IsInvalid(err)
}

// AsChainError extracts the typed chain failure, or nil.
func AsChainError(err error) *ChainError {
	if err == nil {
		return nil
	}
	if ce, ok := err.(*auditchain.Error); ok {
		return ce
	}
	return nil
}

// Config carries the rotation limits for a Log.
type Config struct {
	MaxSizeBytes int64 // rotation threshold, bytes
	MaxFiles     int   // rotated files kept (audit.log.1 .. .N)
}

// DefaultConfig returns the v0.1 default rotation limits:
// 10 MiB (10485760 bytes) and 5 rotated files.
func DefaultConfig() Config {
	return Config{MaxSizeBytes: defaultMaxSizeBytes, MaxFiles: defaultMaxFiles}
}

// Validate reports whether c is within the pinned bounds
// (max_size_bytes 65536..1073741824, max_files 1..50). It returns a
// plain error naming the field and range, never a rejection error
// and never the offending value.
func (c Config) Validate() error {
	if c.MaxSizeBytes < minMaxSizeBytes || c.MaxSizeBytes > maxMaxSizeBytes {
		return errors.New("audit: max_size_bytes is outside 65536..1073741824")
	}
	if c.MaxFiles < minMaxFiles || c.MaxFiles > maxMaxFiles {
		return errors.New("audit: max_files is outside 1..50")
	}
	return nil
}

// Event is one audit log entry. Field order is the pinned
// on-disk JSON order; no field uses omitempty, so every field
// is always present (0 / "" / [] when not applicable). The
// runner guarantees the values; Write re-validates
// defensively and stamps the four chain fields (seq,
// prev_hash, checkpoint_signature, entry_hash) itself —
// builders leave them zero.
type Event struct {
	SchemaVersion       int      `json:"schema_version"`
	TS                  string   `json:"ts"`
	JobID               string   `json:"job_id"`
	Event               string   `json:"event"`
	CommandID           string   `json:"command_id"`
	CatalogueVersion    uint64   `json:"catalogue_version"`
	SignerKeyID         string   `json:"signer_key_id"`
	ParameterNames      []string `json:"parameter_names"`
	ParametersSHA256    string   `json:"parameters_sha256"`
	Status              string   `json:"status"`
	ReasonCode          string   `json:"reason_code"`
	ExitCode            int      `json:"exit_code"`
	DurationMs          int64    `json:"duration_ms"`
	AgentVersion        string   `json:"agent_version"`
	Seq                 uint64   `json:"seq"`
	PrevHash            string   `json:"prev_hash"`
	CheckpointSignature string   `json:"checkpoint_signature"`
	EntryHash           string   `json:"entry_hash"`
}

// eventValues converts an Event to auditchain typed values.
func eventValues(ev Event) map[string]any {
	return map[string]any{
		"schema_version":       int64(ev.SchemaVersion),
		"ts":                   ev.TS,
		"job_id":               ev.JobID,
		"event":                ev.Event,
		"command_id":           ev.CommandID,
		"catalogue_version":    ev.CatalogueVersion,
		"signer_key_id":        ev.SignerKeyID,
		"parameter_names":      append([]string{}, ev.ParameterNames...),
		"parameters_sha256":    ev.ParametersSHA256,
		"status":               ev.Status,
		"reason_code":          ev.ReasonCode,
		"exit_code":            int64(ev.ExitCode),
		"duration_ms":          ev.DurationMs,
		"agent_version":        ev.AgentVersion,
		"seq":                  ev.Seq,
		"prev_hash":            ev.PrevHash,
		"checkpoint_signature": ev.CheckpointSignature,
		"entry_hash":           ev.EntryHash,
	}
}

// emptyShapeRejectionCodes are the only rejection reason codes
// allowed the pinned empty job_id/command_id shape. Adding a
// code here is adding an audit-shape decision, never a silent
// widening. Mirrored by the auditchain verifier semantics;
// keep in sync.
var emptyShapeRejectionCodes = map[string]bool{
	"server_untrusted":                   true,
	"identity_invalid":                   true,
	"catalogue_invalid":                  true,
	"catalogue_signature_invalid":        true,
	"catalogue_unknown_key":              true,
	"catalogue_rollback":                 true,
	"catalogue_state_invalid":            true,
	"trust_store_invalid":                true,
	"job_invalid":                        true,
	"job_unknown_key":                    true,
	"job_signature_invalid":              true,
	"trust_anchor_revoked":               true,
	"certificate_revoked":                true,
	"operator_authorisation_unknown_key": true,
	"operator_authorisation_invalid":     true,
	"update_invalid":                     true,
	"update_rollback":                    true,
}

// validateUpdateEvent enforces the pinned signed-update
// carriage (amendment E) on the writer side, mirroring the
// auditchain verifier: the command_id grammar names the
// transition, builds and mode; the parameter-name list is
// exact; hash and signer fields are empty or 64 lowercase hex.
func validateUpdateEvent(ev Event) error {
	transition, _, _, _, ok := auditchain.ParseUpdateCommandID(ev.CommandID)
	if !ok {
		return errors.New("audit: update command_id grammar is invalid")
	}
	if "update_"+transition != ev.Event {
		return errors.New("audit: update command_id transition does not match event")
	}
	if ev.JobID != "" {
		return errors.New("audit: job_id must be empty for update events")
	}
	if ev.CatalogueVersion != 0 {
		return errors.New("audit: catalogue_version must be 0 for update events")
	}
	if len(ev.ParameterNames) != len(auditchain.UpdateParameterNames) {
		return errors.New("audit: update parameter_names are invalid")
	}
	for i, want := range auditchain.UpdateParameterNames {
		if ev.ParameterNames[i] != want {
			return errors.New("audit: update parameter_names are invalid")
		}
	}
	if ev.ParametersSHA256 != "" && !auditchain.IsLowerHex64(ev.ParametersSHA256) {
		return errors.New("audit: update parameters_sha256 is invalid")
	}
	if ev.SignerKeyID != "" && !auditchain.IsLowerHex64(ev.SignerKeyID) {
		return errors.New("audit: update signer_key_id is invalid")
	}
	switch transition {
	case "offered", "staged", "held", "installing", "committed":
		if ev.Status != "success" || ev.ReasonCode != "" {
			return errors.New("audit: update event status or reason_code is invalid")
		}
	case "rejected":
		if ev.Status != "rejected" || ev.ReasonCode == "" {
			return errors.New("audit: update_rejected status or reason_code is invalid")
		}
	case "rolled_back":
		if ev.Status != "failed" || ev.ReasonCode != "update_rollback" {
			return errors.New("audit: update_rolled_back status or reason_code is invalid")
		}
	case "failed":
		if ev.Status != "failed" || ev.ReasonCode == "" {
			return errors.New("audit: update_failed status or reason_code is invalid")
		}
	}
	return nil
}

// UpdateCommandID builds the pinned signed-update command_id
// carriage: update:<transition>:<from_build>-><to_build>:<mode>.
// The grammar itself lives in auditchain (shared leaf).
func UpdateCommandID(transition string, fromBuild, toBuild uint64, mode string) string {
	return auditchain.UpdateCommandID(transition, fromBuild, toBuild, mode)
}

// validateOperationEvent enforces the pinned phase-4B
// operation_* carriage (amendment E) on the writer side,
// mirroring the auditchain verifier (OperationEventValid):
// admitted = success + empty reason; terminal = succeeded
// (success, empty) or failed/outcome_unknown (failed, a
// closed-57 reason code); cancelled = success + empty.
// signer_key_id empty, exit_code and duration_ms 0,
// catalogue_version at least 1, digest 64 lowercase hex,
// sorted unique property tokens (empty allowed).
func validateOperationEvent(ev Event) error {
	// Jobless aggregate form (iteration 2, major 1): the only
	// operation event permitted empty job_id/command_id, in
	// the exact aggregate shape the auditchain verifier
	// mirrors (OperationAggregateValid).
	if ev.Event == EventOperationTerminal && ev.JobID == "" {
		if ev.CommandID != "" || ev.CatalogueVersion != 0 || ev.Status != "failed" ||
			ev.ReasonCode != "operation_channel_unavailable" || ev.SignerKeyID != "" ||
			ev.ExitCode != 0 || ev.DurationMs != 0 || ev.ParametersSHA256 != "" ||
			!auditchain.OperationAggregateTokensValid(ev.ParameterNames) {
			return errors.New("audit: operation aggregate shape is invalid")
		}
		return nil
	}
	if ev.JobID == "" {
		return errors.New("audit: job_id must not be empty for operation events")
	}
	if !auditchain.CommandIDValid(ev.CommandID) {
		return errors.New("audit: command_id is outside the command grammar for operation events")
	}
	if ev.CatalogueVersion < 1 {
		return errors.New("audit: catalogue_version must be at least 1 for operation events")
	}
	if ev.SignerKeyID != "" || ev.ExitCode != 0 || ev.DurationMs != 0 {
		return errors.New("audit: signer_key_id, exit_code and duration_ms must be empty/0 for operation events")
	}
	if !auditchain.IsLowerHex64(ev.ParametersSHA256) {
		return errors.New("audit: parameters_sha256 is invalid for operation events")
	}
	if ev.ParameterNames == nil {
		return errors.New("audit: parameter_names must not be nil for operation events")
	}
	for i, name := range ev.ParameterNames {
		if !isAuditPropertyToken(name) {
			return errors.New("audit: parameter_names contains a non-token entry for operation events")
		}
		if i > 0 && ev.ParameterNames[i-1] >= name {
			return errors.New("audit: parameter_names must be sorted and unique for operation events")
		}
	}
	switch ev.Event {
	case EventOperationAdmitted:
		if ev.Status != "success" || ev.ReasonCode != "" {
			return errors.New("audit: operation_admitted status or reason_code is invalid")
		}
	case EventOperationTerminal:
		switch ev.Status {
		case "success":
			if ev.ReasonCode != "" {
				return errors.New("audit: operation_terminal success carries a reason_code")
			}
		case "failed":
			if !auditchain.OperationReasonCodes[ev.ReasonCode] {
				return errors.New("audit: operation_terminal reason_code is outside the closed registry")
			}
		default:
			return errors.New("audit: operation_terminal status is invalid")
		}
	case EventOperationCancelled:
		if ev.Status != "success" || ev.ReasonCode != "" {
			return errors.New("audit: operation_cancelled status or reason_code is invalid")
		}
	}
	return nil
}

func isAuditPropertyToken(s string) bool {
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

// validateEvent is the defence-in-depth check pinned for Write.
func validateEvent(ev Event) error {
	if ev.SchemaVersion != schemaVersion {
		return errors.New("audit: schema_version must be 2")
	}
	if !auditchain.IsUpdateEvent(ev.Event) && strings.HasPrefix(ev.CommandID, "update:") {
		return errors.New("audit: update carriage on a non-update event")
	}
	switch ev.Event {
	case EventExecution:
		if ev.JobID == "" {
			return errors.New("audit: job_id must not be empty")
		}
		if ev.CommandID == "" {
			return errors.New("audit: command_id must not be empty")
		}
	case EventResultTransmission:
		if ev.JobID == "" {
			return errors.New("audit: job_id must not be empty")
		}
		if ev.CommandID == "" {
			return errors.New("audit: command_id must not be empty")
		}
	case EventRejection:
		emptyShape := ev.JobID == "" && ev.CommandID == "" &&
			ev.Status == "rejected" &&
			emptyShapeRejectionCodes[ev.ReasonCode]
		if emptyShape {
			break
		}
		if ev.JobID == "" {
			return errors.New("audit: job_id must not be empty")
		}
		if ev.CommandID == "" {
			return errors.New("audit: command_id must not be empty")
		}
	case EventEnrolmentSuccess, EventEnrolmentFailure:
		if ev.JobID != "" {
			return errors.New("audit: job_id must be empty for enrolment events")
		}
		if ev.CommandID != "" {
			return errors.New("audit: command_id must be empty for enrolment events")
		}
	case EventCertificateRenewal, EventIdentityRotation,
		EventTrustRotationCatalogue, EventTrustRotationJobSigning,
		EventTrustRotationOperator, EventTrustRotationUpdate,
		EventTrustRotationCA:
		if ev.JobID != "" {
			return errors.New("audit: job_id must be empty for rotation events")
		}
		if ev.CommandID != "" {
			return errors.New("audit: command_id must be empty for rotation events")
		}
	case EventRevocationCatalogue, EventRevocationJobSigning,
		EventRevocationOperator, EventRevocationUpdate,
		EventRevocationCA, EventRevocationEmergency:
		if ev.JobID != "" {
			return errors.New("audit: job_id must be empty for revocation events")
		}
		if ev.CommandID != "" {
			return errors.New("audit: command_id must be empty for revocation events")
		}
	case EventUpdateOffered, EventUpdateRejected, EventUpdateStaged,
		EventUpdateHeld, EventUpdateInstalling, EventUpdateCommitted,
		EventUpdateRolledBack, EventUpdateFailed:
		if err := validateUpdateEvent(ev); err != nil {
			return err
		}
	case EventOperationAdmitted, EventOperationTerminal, EventOperationCancelled:
		if err := validateOperationEvent(ev); err != nil {
			return err
		}
	case EventCheckLifecycle:
		if ev.JobID != "" {
			return errors.New("audit: job_id must be empty for check lifecycle entries")
		}
		if !auditchain.CheckLifecycleCommandIDValid(ev.CommandID) {
			return errors.New("audit: command_id must be empty or a check id")
		}
		if len(ev.ParameterNames) == 0 || !auditchain.CheckLifecycleKindValid(ev.ParameterNames[0]) {
			return errors.New("audit: parameter_names must start with a check lifecycle kind")
		}
	case EventAuditCheckpoint:
		if _, ok := auditchain.CheckpointKindSuffix(ev.CommandID); !ok {
			return errors.New("audit: command_id must be a checkpoint kind")
		}
		if ev.JobID != "" || ev.ParametersSHA256 != "" || ev.Status != "success" ||
			ev.ReasonCode != "" || ev.ExitCode != 0 || ev.CatalogueVersion != 0 ||
			ev.DurationMs != 0 {
			return errors.New("audit: checkpoint entry shape is invalid")
		}
	default:
		return errors.New("audit: event is not a known value")
	}
	switch ev.Status {
	case "success", "failed", "timeout", "rejected":
	default:
		return errors.New("audit: status is not a known value")
	}
	if ev.ParameterNames == nil {
		return errors.New("audit: parameter_names must not be nil")
	}
	if _, err := time.Parse(time.RFC3339Nano, ev.TS); err != nil {
		return errors.New("audit: ts must parse as RFC 3339")
	}
	return nil
}

// OpenOptions carries the chain-writer inputs beyond the log
// path and rotation limits. The zero value is an unsigned
// writer (standalone use before any identity exists) with the
// buildinfo agent version.
type OpenOptions struct {
	// Signer is the snapshot checkpoint-signing key.
	Signer ed25519.PrivateKey
	// SignerFingerprint is informational; the writer derives
	// the fingerprint from Signer.
	SignerFingerprint string
	// ReloadSigner, when set, is consulted before every
	// checkpoint so identity rotation mid-run signs with the
	// current key. ok=false means no identity exists.
	ReloadSigner func() (priv ed25519.PrivateKey, fingerprint string, ok bool)
	// RequireSigner makes an unsignable checkpoint a chain
	// failure instead of an unsigned checkpoint (managed
	// mode).
	RequireSigner bool
	// Keys is the Open-scan verification keyring (current and
	// retired generation public keys). Nil means signed
	// retained checkpoints cannot verify.
	Keys map[string]ed25519.PublicKey
	// AgentVersion stamps writer-generated checkpoints.
	AgentVersion string
	// Now supplies checkpoint and anchor timestamps (tests).
	Now func() time.Time
}

// Log is an open chained audit log with size-based rotation.
// A Log is safe for concurrent use: the underlying writer's
// mutex serialises writes (including rotation), SetLimits,
// Check and Close.
type Log struct {
	w    *auditchain.Writer
	path string
	// mu serialises SetLimits calls so concurrent callers
	// (the runner applies policy limits per execution, and
	// executions may run concurrently) cannot race the cfg
	// replacement below; the writer's own mutex continues to
	// serialise writes and its internal limit fields.
	mu  sync.Mutex
	cfg Config
}

// Open validates cfg, opens/creates the file at path with
// O_CREATE|O_APPEND|O_WRONLY, mode 0600 at creation, verifies
// the retained chain and head anchor, migrates a legacy v1
// set by appending its binding checkpoint, and returns a
// ready log or an error; it never returns a half-usable log
// and never creates parent directories. A broken chain
// returns a *ChainError and appends nothing. Genesis is
// deferred to the first write.
func Open(path string, cfg Config) (*Log, error) {
	return OpenWithOptions(path, cfg, OpenOptions{})
}

// OpenWithOptions is Open with chain-writer options.
func OpenWithOptions(path string, cfg Config, opts OpenOptions) (*Log, error) {
	if path == "" {
		return nil, errors.New("audit: path must not be empty")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	version := opts.AgentVersion
	if version == "" {
		version = buildinfo.Version
	}
	w, err := auditchain.OpenWriter(auditchain.WriterConfig{
		Schema:            auditchain.AgentSchema(),
		LogPath:           path,
		MaxSizeBytes:      cfg.MaxSizeBytes,
		MaxFiles:          cfg.MaxFiles,
		Keys:              opts.Keys,
		Signer:            opts.Signer,
		SignerFingerprint: opts.SignerFingerprint,
		ReloadSigner:      opts.ReloadSigner,
		RequireSigner:     opts.RequireSigner,
		Version:           version,
		Now:               opts.Now,
	})
	if err != nil {
		return nil, err
	}
	return &Log{w: w, path: path, cfg: cfg}, nil
}

// Check reports whether the log is still open and its tail
// is exactly where the writer left it (size and last-entry
// hash). It writes nothing. A mismatch is a *ChainError
// (external modification); other failures are plain errors.
func (l *Log) Check() error {
	if l == nil || l.w == nil {
		return errors.New("audit: log is nil")
	}
	return l.w.Check()
}

// Write validates ev, stamps the chain fields, serialises it
// as one LF-terminated canonical JSON line, rotates first if
// needed (writing the signed rotation checkpoint as the new
// file's first entry), appends, fsyncs, and updates the head
// anchor. An invalid event is an error and nothing is
// written (no partial line, no rotation triggered). A broken
// external tail is a *ChainError and nothing is appended.
func (l *Log) Write(ev Event) error {
	if l == nil || l.w == nil {
		return errors.New("audit: log is nil")
	}
	if err := validateEvent(ev); err != nil {
		return err
	}
	return l.w.Write(eventValues(ev))
}

// WriteCheckpoint appends one checkpoint entry of the given
// kind (audit.checkpoint.genesis / .migration / .rotation /
// .startup), writing any required genesis or
// rotation-resume checkpoint first. Managed serve startup
// uses it for the once-per-start startup checkpoint.
func (l *Log) WriteCheckpoint(kind string) error {
	if l == nil || l.w == nil {
		return errors.New("audit: log is nil")
	}
	if _, ok := auditchain.CheckpointKindSuffix(kind); !ok {
		return errors.New("audit: command_id must be a checkpoint kind")
	}
	return l.w.WriteCheckpoint(kind)
}

// Head returns the writer's in-memory chain head.
func (l *Log) Head() (uint64, string) {
	if l == nil || l.w == nil {
		return 0, auditchain.ZeroHash
	}
	return l.w.Head()
}

// SetLimits validates cfg and replaces the rotation limits
// under the same mutex that serialises writes. On error the
// prior limits are kept. Used once by the runner after
// policy load.
func (l *Log) SetLimits(cfg Config) error {
	if l == nil || l.w == nil {
		return errors.New("audit: log is nil")
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.w.SetLimits(cfg.MaxSizeBytes, cfg.MaxFiles); err != nil {
		return err
	}
	l.cfg = cfg
	return nil
}

// Close closes the underlying file. It is idempotent: a
// second Close is a no-op returning nil. Write and SetLimits
// after Close return an error and write nothing.
func (l *Log) Close() error {
	if l == nil || l.w == nil {
		return nil
	}
	return l.w.Close()
}
