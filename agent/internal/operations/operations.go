// Package operations implements the phase-4B long-operation
// contract (issue #69): the operation state machine, the
// persistent operation state and outbound update queue, the
// signed updates channel, crash recovery, and the step-21
// executor that admits long operations and presents them to
// the privileged helper.
//
// An operation is one typed, bounded action with a lifecycle,
// never a programme: four closed families, eight states with
// absorbing terminals, per-family progress phases, family
// locks and ceilings, and a persistent outbound queue whose
// terminal updates are never dropped. A compromised server can
// neither widen, replay, duplicate, silently cancel nor force
// re-execution of an operation; a crash after the persisted
// dispatch intention yields outcome_unknown, never a blind
// retry. This package executes nothing itself: privileged
// effects happen only inside the helper (helperclient /
// helperipc); the agent process holds digests and lock hashes,
// never raw target identities.
package operations

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Wire and persistence constants (issue #69).
const (
	OperationsPath        = "/v1/operations"
	OperationsPayloadType = "application/vnd.sealrun.operation-update.v1+json"
	ProtocolVersion       = "1"

	MaxOperations   = 64
	MaxStateBytes   = 4 << 20
	MaxQueueUpdates = 256
	MaxQueueBytes   = 4 << 20
	MaxBatchUpdates = 20
	MaxBatchBytes   = 262144
	MaxAckBytes     = 65536

	OperationsStateFileName   = "operations-state.json"
	OperationsUpdatesFileName = "operations-updates.json"
)

// Families (closed set).
const (
	FamilyServiceControl   = "service_control"
	FamilySystemReboot     = "system_reboot"
	FamilyProcessTerminate = "process_terminate"
	FamilyUpdatesInstall   = "updates_install"
)

// States (closed set). The last four are terminal and absorbing.
const (
	StateAdmitted       = "admitted"
	StateScheduled      = "scheduled"
	StateRunning        = "running"
	StateCancelling     = "cancelling"
	StateSucceeded      = "succeeded"
	StateFailed         = "failed"
	StateCancelled      = "cancelled"
	StateOutcomeUnknown = "outcome_unknown"
)

// Family duration ceilings. Exceeding a ceiling never triggers
// re-execution: failed only on helper proof of non-effect,
// otherwise outcome_unknown.
const (
	ServiceControlCeiling   = 300 * time.Second
	ProcessTerminateCeiling = 180 * time.Second
	UpdatesInstallCeiling   = 12 * time.Hour
	RebootProofWindow       = 1800 * time.Second
	UpdatesCompletionGrace  = 120 * time.Minute
)

// familyPhases is the closed per-family phase set (terminal is
// carried by every family for terminal states).
var familyPhases = map[string][]string{
	FamilyServiceControl:   {"queued", "dispatching", "waiting_state", "verifying", "terminal"},
	FamilySystemReboot:     {"scheduled", "initiating", "awaiting_return", "verifying_boot", "terminal"},
	FamilyProcessTerminate: {"queued", "signalling", "waiting_exit", "forcing", "terminal"},
	FamilyUpdatesInstall:   {"queued", "preparing", "downloading", "installing", "verifying", "terminal"},
}

// FamilyPhases returns a copy of the closed phase set.
func familyPhaseSet(family string) map[string]bool {
	out := map[string]bool{}
	for _, p := range familyPhases[family] {
		out[p] = true
	}
	return out
}

func validFamily(f string) bool {
	_, ok := familyPhases[f]
	return ok
}

func validState(s string) bool {
	switch s {
	case StateAdmitted, StateScheduled, StateRunning, StateCancelling,
		StateSucceeded, StateFailed, StateCancelled, StateOutcomeUnknown:
		return true
	}
	return false
}

// IsTerminalState reports whether s is one of the four
// absorbing terminal states.
func IsTerminalState(s string) bool {
	switch s {
	case StateSucceeded, StateFailed, StateCancelled, StateOutcomeUnknown:
		return true
	}
	return false
}

func validPhaseFor(family, phase string) bool {
	return familyPhaseSet(family)[phase]
}

// InitialRunningPhase is the phase a newly running operation
// of the family starts in.
func InitialRunningPhase(family string) string {
	switch family {
	case FamilySystemReboot:
		return "initiating"
	default:
		return "queued"
	}
}

// CeilingFor returns the family duration ceiling measured
// from execute_at. For system_reboot it is the proof window
// after execute_at.
func CeilingFor(family string) time.Duration {
	switch family {
	case FamilyServiceControl:
		return ServiceControlCeiling
	case FamilyProcessTerminate:
		return ProcessTerminateCeiling
	case FamilyUpdatesInstall:
		return UpdatesInstallCeiling
	case FamilySystemReboot:
		return RebootProofWindow
	}
	return 0
}

// legalTransitions is the complete transition table. Anything
// not listed is impossible by construction: the store refuses
// to persist it. (none -> admitted/scheduled happens only at
// creation.)
var legalTransitions = map[string][]string{
	// admitted -> failed/outcome_unknown are pinned by the
	// admission-refusal and crash-recovery rules (a helper
	// refusal at registration, or a no-intention record at
	// recovery, ends the operation failed from admitted);
	// the table's admitted row omits them, so they are recorded
	// here as the coherent completion of those pins.
	StateAdmitted:   {StateRunning, StateFailed, StateOutcomeUnknown},
	StateScheduled:  {StateRunning, StateCancelling, StateFailed, StateOutcomeUnknown},
	StateRunning:    {StateCancelling, StateSucceeded, StateFailed, StateOutcomeUnknown},
	StateCancelling: {StateCancelled, StateOutcomeUnknown},
}

func legalTransition(from, to string) bool {
	for _, t := range legalTransitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// outcomeResultForState maps a terminal state to its outcome
// result value.
func outcomeResultForState(state string) string {
	switch state {
	case StateSucceeded:
		return "succeeded"
	case StateFailed:
		return "failed"
	case StateCancelled:
		return "cancelled"
	case StateOutcomeUnknown:
		return "outcome_unknown"
	}
	return ""
}

// closedReasonCodes is the closed 57-code registry, built from
// the rejection constants so a typo cannot compile.
var closedReasonCodes = func() map[string]bool {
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
		rejection.CodeHelperUnavailable, rejection.CodeHelperRejected,
		rejection.CodeTrustAnchorRevoked, rejection.CodeCertificateRevoked,
		rejection.CodeUpdateInvalid, rejection.CodeUpdateRollback,
		rejection.CodeAuditChainInvalid,
		rejection.CodePolicyDataNotAllowed,
		rejection.CodePolicyOperateNotAuthorised,
		rejection.CodeCommandRateLimited, rejection.CodeEventInvalid,
		rejection.CodeEventQueueFull,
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

// IsReasonCode reports whether code is in the closed registry.
func IsReasonCode(code string) bool { return closedReasonCodes[code] }

// LockKeyFor returns the raw family lock key for the given
// effective parameters (issue #69): service_control per exact
// service name, system_reboot and updates_install singletons,
// process_terminate per PID plus the optional start-time
// identity when the parameters carry one (the process issue
// pins the exact identity; until then a bare PID is the key).
func LockKeyFor(family string, params json.RawMessage) string {
	switch family {
	case FamilyServiceControl:
		name, _ := helperipc.OperationServiceName(params)
		return FamilyServiceControl + ":" + name
	case FamilyProcessTerminate:
		key := FamilyProcessTerminate + ":"
		if pid, ok := helperipc.OperationPID(params); ok {
			key += int64String(pid)
		} else {
			key += "?"
		}
		if start, ok := helperipc.OperationStartTime(params); ok && start != "" {
			key += ":" + start
		}
		return key
	case FamilySystemReboot:
		return FamilySystemReboot
	case FamilyUpdatesInstall:
		return FamilyUpdatesInstall
	}
	return family
}

func int64String(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	var buf [20]byte
	i := len(buf)
	u := uint64(v)
	if neg {
		u = uint64(-v)
	}
	for u > 0 {
		i--
		buf[i] = byte('0' + u%10)
		u /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// LockKeySHA256 hashes a raw lock key (SHA-256 of the exact
// UTF-8 bytes, lowercase hex). The raw identity is never
// stored agent-side.
func LockKeySHA256(lockKey string) string {
	sum := sha256.Sum256([]byte(lockKey))
	return hex.EncodeToString(sum[:])
}

// formatTime renders t as RFC 3339 UTC at second precision.
func formatTime(t time.Time) string {
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// parseStrictSeconds parses a canonical RFC 3339 UTC timestamp
// at second precision (Z suffix, formatting round-trips).
func parseStrictSeconds(s string) (time.Time, bool) {
	if len(s) == 0 || s[len(s)-1] != 'Z' {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.Format(time.RFC3339) != s {
		return time.Time{}, false
	}
	return t.UTC(), true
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

// isCommandID is the widened command-ID grammar (amendment I):
// ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$ at most 64 chars.
func isCommandID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	segments := splitDot(s)
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments {
		if segment == "" || segment[0] < 'a' || segment[0] > 'z' {
			return false
		}
		for i := 1; i < len(segment); i++ {
			c := segment[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
				return false
			}
		}
	}
	return true
}

func splitDot(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

func isDetailToken(s string) bool {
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

func cloneIntPtr(p *int) *int {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func strPtr(s string) *string { return &s }

func intPtr(v int) *int { return &v }
