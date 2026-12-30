package audit

import "testing"

// Issue #44 amendment G: new rotation events, merged
// status vocabulary, completed empty-shape code set.
func TestRotationEventsValidate(t *testing.T) {
	events := []string{
		EventCertificateRenewal, EventIdentityRotation,
		EventTrustRotationCatalogue, EventTrustRotationJobSigning,
		EventTrustRotationOperator, EventTrustRotationUpdate,
		EventTrustRotationCA,
	}
	for _, event := range events {
		ev := Event{
			SchemaVersion: 1, TS: "2026-12-30T10:00:00Z",
			Event: event, Status: "success",
			ParameterNames: []string{},
		}
		if err := validateEvent(ev); err != nil {
			t.Errorf("%s success rejected: %v", event, err)
		}
		ev.Status = "accepted"
		if err := validateEvent(ev); err == nil {
			t.Errorf("%s accepted status validated, want merged vocabulary rejection", event)
		}
		ev.Status = "rejected"
		ev.JobID = "job"
		if err := validateEvent(ev); err == nil {
			t.Errorf("%s with job_id validated, want empty-shape rejection", event)
		}
	}
}

func TestRotationEmptyShapeCodes(t *testing.T) {
	codes := []string{
		"trust_anchor_revoked", "certificate_revoked",
		"operator_authorisation_unknown_key",
		"operator_authorisation_invalid", "update_invalid",
		"server_untrusted", "identity_invalid",
	}
	for _, code := range codes {
		ev := Event{
			SchemaVersion: 1, TS: "2026-12-30T10:00:00Z",
			Event: EventRejection, Status: "rejected",
			ReasonCode: code, ParameterNames: []string{},
		}
		if err := validateEvent(ev); err != nil {
			t.Errorf("empty-shape rejection %s rejected: %v", code, err)
		}
	}
	// A code outside the empty-shape set keeps the
	// non-empty job/command rule.
	ev := Event{
		SchemaVersion: 1, TS: "2026-12-30T10:00:00Z",
		Event: EventRejection, Status: "rejected",
		ReasonCode: "catalogue_rollback", ParameterNames: []string{},
	}
	// catalogue_rollback IS in the merged empty-shape set.
	if err := validateEvent(ev); err != nil {
		t.Errorf("catalogue_rollback empty shape: %v", err)
	}
	ev.ReasonCode = "policy_invalid"
	if err := validateEvent(ev); err == nil {
		t.Error("policy_invalid empty shape validated, want job_id required")
	}
}
