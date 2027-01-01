// Package rejection defines typed rejection errors with stable reason codes.
//
// Every refusal in the Sealrun trust chain is a rejection.Error carrying a
// machine-readable snake_case code. Later issues surface the code in result
// envelopes and write it to the audit log without reinterpreting free-text
// messages. Codes are never renamed once shipped; new codes may be added.
package rejection

import (
	"errors"
	"fmt"
)

// Reason codes for the full trust chain. All codes are defined here, even
// those first used by later issues, so later code cannot typo them.
const (
	CodeCatalogueMissing             = "catalogue_missing"
	CodeCatalogueInvalid             = "catalogue_invalid"
	CodeTrustStoreInvalid            = "trust_store_invalid"
	CodeCatalogueStateInvalid        = "catalogue_state_invalid"
	CodeCatalogueSignatureInvalid    = "catalogue_signature_invalid"
	CodeCatalogueUnknownKey          = "catalogue_unknown_key"
	CodeCatalogueRollback            = "catalogue_rollback"
	CodeCommandNotInCatalogue        = "command_not_in_catalogue"
	CodeCommandNotImplemented        = "command_not_implemented"
	CodePlatformNotSupported         = "platform_not_supported"
	CodePolicyMissing                = "policy_missing"
	CodePolicyInvalid                = "policy_invalid"
	CodePolicyCommandNotAllowed      = "policy_command_not_allowed"
	CodePolicySensitiveNotAuthorised = "policy_sensitive_not_authorised"
	CodeParametersInvalid            = "parameters_invalid"
	CodeAuditUnavailable             = "audit_unavailable"
	CodeExecutionFailed              = "execution_failed"
	CodeExecutionTimeout             = "execution_timeout"
	CodeOutputTooLarge               = "output_too_large"

	// Phase-2 codes, exactly as registered in the protocol
	// specification (spec/protocol/README.md section 10). All 14 are
	// defined now so later issues cannot typo them; defining a
	// constant is not implementing the feature. The agent
	// configuration and machine identity issue produces only
	// config_missing, config_invalid, identity_missing and
	// identity_invalid; the remaining codes are reserved for their
	// owning sibling issues.
	CodeConfigMissing       = "config_missing"
	CodeConfigInvalid       = "config_invalid"
	CodeIdentityMissing     = "identity_missing"
	CodeIdentityInvalid     = "identity_invalid"
	CodeEnrolmentRejected   = "enrolment_rejected"
	CodeServerUntrusted     = "server_untrusted"
	CodeJobInvalid          = "job_invalid"
	CodeJobSignatureInvalid = "job_signature_invalid"
	CodeJobUnknownKey       = "job_unknown_key"
	CodeJobWrongTarget      = "job_wrong_target"
	CodeJobExpired          = "job_expired"
	CodeJobReplay           = "job_replay"
	CodeJobStateInvalid     = "job_state_invalid"
	CodeResultQueueFull     = "result_queue_full"

	// Phase-3 codes, registered now as the complete closed set (46
	// total) exactly as pinned in spec/protocol/README.md section 10.
	// Defining a constant is not implementing the feature: the first
	// producer of helper_unavailable/helper_rejected (privileged
	// helper sibling), certificate_revoked (revocation sibling),
	// update_invalid/update_rollback (signed-update sibling) and
	// audit_chain_invalid (audit-chain sibling) is a later phase-3
	// issue; this issue produces the six operator_authorisation_*
	// codes and trust_anchor_revoked.
	CodeOperatorAuthorisationMissing    = "operator_authorisation_missing"
	CodeOperatorAuthorisationInvalid    = "operator_authorisation_invalid"
	CodeOperatorAuthorisationUnknownKey = "operator_authorisation_unknown_key"
	CodeOperatorAuthorisationExpired    = "operator_authorisation_expired"
	CodeOperatorAuthorisationMismatch   = "operator_authorisation_mismatch"
	CodeOperatorAuthorisationReplayed   = "operator_authorisation_replayed"
	CodeHelperUnavailable               = "helper_unavailable"
	CodeHelperRejected                  = "helper_rejected"
	CodeTrustAnchorRevoked              = "trust_anchor_revoked"
	CodeCertificateRevoked              = "certificate_revoked"
	CodeUpdateInvalid                   = "update_invalid"
	CodeUpdateRollback                  = "update_rollback"
	CodeAuditChainInvalid               = "audit_chain_invalid"

	// Phase-4A codes: the closed set of five, 51 total. event_invalid
	// and event_queue_full have no producer until the local checks and
	// events issue.
	CodePolicyDataNotAllowed       = "policy_data_not_allowed"
	CodePolicyOperateNotAuthorised = "policy_operate_not_authorised"
	CodeCommandRateLimited         = "command_rate_limited"
	CodeEventInvalid               = "event_invalid"
	CodeEventQueueFull             = "event_queue_full"

	// Phase-4B codes: the closed set of six, 57 total. The first
	// three have producers in the long-operation contract issue;
	// operation_not_found and operation_not_cancellable are
	// produced by the 4B.1 operations mapping layer (executor);
	// the system.reboot_cancel command surface arrives in 4B.2.
	// process_identity_mismatch is first produced by the process
	// termination issue (4B.3).
	CodeOperationConflict           = "operation_conflict"
	CodeOperationChannelUnavailable = "operation_channel_unavailable"
	CodeMaintenanceWindowClosed     = "maintenance_window_closed"
	CodeOperationNotFound           = "operation_not_found"
	CodeOperationNotCancellable     = "operation_not_cancellable"
	CodeProcessIdentityMismatch     = "process_identity_mismatch"
)

// Error is a typed rejection carrying a stable reason code.
type Error struct {
	Code    string // stable machine-readable reason code
	Message string // human-readable detail; contains no secrets or values
}

// Error returns exactly "<code>: <message>".
func (e *Error) Error() string {
	if e == nil {
		return ": "
	}
	return e.Code + ": " + e.Message
}

// New creates a rejection error with the given code, formatting the message
// with fmt.Sprintf.
func New(code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// CodeOf returns the reason code of err, unwrapping with errors.As, or ""
// for nil or non-rejection errors.
func CodeOf(err error) string {
	if err == nil {
		return ""
	}
	var target *Error
	if errors.As(err, &target) && target != nil {
		return target.Code
	}
	return ""
}
