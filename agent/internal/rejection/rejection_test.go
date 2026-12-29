package rejection

import (
	"fmt"
	"strings"
	"testing"
)

func TestCodes(t *testing.T) {
	tests := []struct {
		name string
		code string
		want string
	}{
		{"catalogue missing", CodeCatalogueMissing, "catalogue_missing"},
		{"catalogue invalid", CodeCatalogueInvalid, "catalogue_invalid"},
		{"trust store invalid", CodeTrustStoreInvalid, "trust_store_invalid"},
		{"catalogue state invalid", CodeCatalogueStateInvalid, "catalogue_state_invalid"},
		{"signature invalid", CodeCatalogueSignatureInvalid, "catalogue_signature_invalid"},
		{"unknown key", CodeCatalogueUnknownKey, "catalogue_unknown_key"},
		{"rollback", CodeCatalogueRollback, "catalogue_rollback"},
		{"command not in catalogue", CodeCommandNotInCatalogue, "command_not_in_catalogue"},
		{"command not implemented", CodeCommandNotImplemented, "command_not_implemented"},
		{"platform not supported", CodePlatformNotSupported, "platform_not_supported"},
		{"policy missing", CodePolicyMissing, "policy_missing"},
		{"policy invalid", CodePolicyInvalid, "policy_invalid"},
		{"policy command not allowed", CodePolicyCommandNotAllowed, "policy_command_not_allowed"},
		{"policy sensitive not authorised", CodePolicySensitiveNotAuthorised, "policy_sensitive_not_authorised"},
		{"parameters invalid", CodeParametersInvalid, "parameters_invalid"},
		{"audit unavailable", CodeAuditUnavailable, "audit_unavailable"},
		{"execution failed", CodeExecutionFailed, "execution_failed"},
		{"execution timeout", CodeExecutionTimeout, "execution_timeout"},
		{"output too large", CodeOutputTooLarge, "output_too_large"},
		{"config missing", CodeConfigMissing, "config_missing"},
		{"config invalid", CodeConfigInvalid, "config_invalid"},
		{"identity missing", CodeIdentityMissing, "identity_missing"},
		{"identity invalid", CodeIdentityInvalid, "identity_invalid"},
		{"enrolment rejected", CodeEnrolmentRejected, "enrolment_rejected"},
		{"server untrusted", CodeServerUntrusted, "server_untrusted"},
		{"job invalid", CodeJobInvalid, "job_invalid"},
		{"job signature invalid", CodeJobSignatureInvalid, "job_signature_invalid"},
		{"job unknown key", CodeJobUnknownKey, "job_unknown_key"},
		{"job wrong target", CodeJobWrongTarget, "job_wrong_target"},
		{"job expired", CodeJobExpired, "job_expired"},
		{"job replay", CodeJobReplay, "job_replay"},
		{"job state invalid", CodeJobStateInvalid, "job_state_invalid"},
		{"result queue full", CodeResultQueueFull, "result_queue_full"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.code != tc.want {
				t.Errorf("code = %q, want %q", tc.code, tc.want)
			}
		})
	}
}

func TestErrorFormat(t *testing.T) {
	err := New(CodeCatalogueInvalid, "field %q is %d", "version", 0)
	if err.Code != CodeCatalogueInvalid {
		t.Errorf("Code = %q, want %q", err.Code, CodeCatalogueInvalid)
	}
	if err.Message != `field "version" is 0` {
		t.Errorf("Message = %q", err.Message)
	}
	if err.Error() != "catalogue_invalid: field \"version\" is 0" {
		t.Errorf("Error() = %q", err.Error())
	}
}

func TestCodeOf(t *testing.T) {
	base := New(CodeCatalogueRollback, "version %d is below %d", 1, 2)
	tests := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"direct", base, CodeCatalogueRollback},
		{"wrapped once", fmt.Errorf("verify: %w", base), CodeCatalogueRollback},
		{"wrapped twice", fmt.Errorf("outer: %w", fmt.Errorf("inner: %w", base)), CodeCatalogueRollback},
		{"non-rejection", fmt.Errorf("boom"), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := CodeOf(tc.err); got != tc.want {
				t.Errorf("CodeOf = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestErrorStringContainsCodeAndMessage(t *testing.T) {
	err := New(CodeTrustStoreInvalid, "file %s", "x.pub")
	if !strings.HasPrefix(err.Error(), "trust_store_invalid: ") {
		t.Errorf("Error() = %q", err.Error())
	}
}
