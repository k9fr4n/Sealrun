package jobs

// Issue #72 jobs pipeline tests: 12b typed parameters and
// policy bounds, step-20f admission hook ordering (window
// and channel beat the hook; hook refusals consume no
// authorisation), and the retained window/context facts on
// the verified job.

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatesinstall"
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func updatesPolicy(extra string) string {
	return "version: 3\nmode: operate\nallowed_commands: [updates.install]\ndata:\n  max_sensitivity: operational\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"09:00\"\n      end: \"12:00\"\nupdates:\n  allowed_categories: [security]\n  allow_reboot: false\n  max_updates_per_operation: 50\n" + extra
}

func updatesParams(ids string, policy string) string {
	return fmt.Sprintf(`{"update_ids":[%s],"reboot_policy":%q,"max_duration_minutes":240}`, ids, policy)
}

func setupUpdates(t *testing.T, e *env, policyYAML string, optedIn bool, hook func(ctx context.Context, in updatesinstall.AdmissionInput) updatesinstall.AdmissionResult) *longSetup {
	t.Helper()
	setup := setupLong(t, e, policyYAML, optedIn)
	e.updatesAdmissionCheck = hook
	return setup
}

func installableHook(calls *int) func(ctx context.Context, in updatesinstall.AdmissionInput) updatesinstall.AdmissionResult {
	return func(_ context.Context, in updatesinstall.AdmissionInput) updatesinstall.AdmissionResult {
		*calls++
		res := updatesinstall.AdmissionResult{Outcome: updatesinstall.OutcomeInstallable, Source: "apt"}
		for _, id := range in.Params.UpdateIDs {
			res.Items = append(res.Items, updatesinstall.AdmissionItem{
				UpdateID: id, Category: "security", CandidateVersion: "3.0.0",
				Admission: updatesinstall.AdmissionInstallable,
			})
			res.InstallableIDs = append(res.InstallableIDs, id)
		}
		return res
	}
}

func TestUpdatesInstallPipeline(t *testing.T) {
	t.Run("happy path carries window and context to next stage", func(t *testing.T) {
		e := newEnv(t)
		calls := 0
		setup := setupUpdates(t, e, updatesPolicy(""), true, installableHook(&calls))
		now := e.nowFn()
		params := updatesParams(`"openssl"`, "never")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-1", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if len(setup.next.jobs) != 1 {
			t.Fatalf("next jobs = %d, audit=%v", len(setup.next.jobs), e.faudit.snapshot())
		}
		vs := setup.next.jobs[0]
		if vs.UpdatesWindowEndsAt != "2026-12-29T12:00:00Z" {
			t.Fatalf("window ends = %q", vs.UpdatesWindowEndsAt)
		}
		if len(vs.UpdatesContext) == 0 {
			t.Fatal("admission context missing")
		}
		if calls != 1 {
			t.Fatalf("hook calls = %d, want 1", calls)
		}
	})

	t.Run("grammar invalid refused parameters_invalid", func(t *testing.T) {
		e := newEnv(t)
		calls := 0
		setupUpdates(t, e, updatesPolicy(""), true, installableHook(&calls))
		now := e.nowFn()
		params := updatesParams(`"has space"`, "never")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-2", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeParametersInvalid {
			t.Fatalf("code = %s", code)
		}
		if calls != 0 {
			t.Fatal("hook must not run")
		}
	})

	t.Run("list over policy maximum refused before re-collection", func(t *testing.T) {
		e := newEnv(t)
		calls := 0
		policy := updatesPolicy("")
		policy = replaceMax50(policy)
		setupUpdates(t, e, policy, true, installableHook(&calls))
		now := e.nowFn()
		params := updatesParams(`"a","b"`, "never")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-3", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s", code)
		}
		if calls != 0 {
			t.Fatal("hook must not run before policy bounds pass")
		}
		authUnconsumed(t, e, longTestAuthID, "ui-3")
	})

	t.Run("reboot policy without allow_reboot refused and never downgraded", func(t *testing.T) {
		e := newEnv(t)
		calls := 0
		setupUpdates(t, e, updatesPolicy(""), true, installableHook(&calls))
		now := e.nowFn()
		params := updatesParams(`"openssl"`, "schedule_separately")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-4", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s", code)
		}
		if calls != 0 {
			t.Fatal("hook must not run")
		}
	})

	t.Run("category forbidden refuses whole before reservation", func(t *testing.T) {
		e := newEnv(t)
		forbidden := func(context.Context, updatesinstall.AdmissionInput) updatesinstall.AdmissionResult {
			return updatesinstall.AdmissionResult{Outcome: updatesinstall.OutcomeCategoryForbidden, Source: "apt"}
		}
		setupUpdates(t, e, updatesPolicy(""), true, forbidden)
		now := e.nowFn()
		params := updatesParams(`"openssl"`, "never")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-5", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s", code)
		}
		authUnconsumed(t, e, longTestAuthID, "ui-5")
	})

	t.Run("source unavailable refuses execution_failed and consumes nothing", func(t *testing.T) {
		e := newEnv(t)
		unavailable := func(context.Context, updatesinstall.AdmissionInput) updatesinstall.AdmissionResult {
			return updatesinstall.AdmissionResult{Outcome: updatesinstall.OutcomeSourceUnavailable, Source: "unknown"}
		}
		setupUpdates(t, e, updatesPolicy(""), true, unavailable)
		now := e.nowFn()
		params := updatesParams(`"openssl"`, "never")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-6", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeExecutionFailed {
			t.Fatalf("code = %s", code)
		}
		authUnconsumed(t, e, longTestAuthID, "ui-6")
	})

	t.Run("no server opt-in refuses before the hook", func(t *testing.T) {
		e := newEnv(t)
		calls := 0
		setupUpdates(t, e, updatesPolicy(""), false, installableHook(&calls))
		now := e.nowFn()
		params := updatesParams(`"openssl"`, "never")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-7", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeOperationChannelUnavailable {
			t.Fatalf("code = %s", code)
		}
		if calls != 0 {
			t.Fatal("hook must not run without opt-in")
		}
		authUnconsumed(t, e, longTestAuthID, "ui-7")
	})

	t.Run("nil hook fails closed", func(t *testing.T) {
		e := newEnv(t)
		setupUpdates(t, e, updatesPolicy(""), true, nil)
		now := e.nowFn()
		params := updatesParams(`"openssl"`, "never")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-8", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeExecutionFailed {
			t.Fatalf("code = %s, want execution_failed", code)
		}
	})

	t.Run("empty categories refuse at policy bounds", func(t *testing.T) {
		e := newEnv(t)
		calls := 0
		policy := "version: 3\nmode: operate\nallowed_commands: [updates.install]\ndata:\n  max_sensitivity: operational\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"09:00\"\n      end: \"12:00\"\n"
		setupUpdates(t, e, policy, true, installableHook(&calls))
		now := e.nowFn()
		params := updatesParams(`"openssl"`, "never")
		auth := longAuth(t, e, jobID(1), "updates.install", params, longTestAuthID, "ui-9", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s", code)
		}
		if calls != 0 {
			t.Fatal("hook must not run")
		}
	})
}

// createActiveUpdatesRecord admits one non-terminal
// updates_install operation directly into the manager
// (cross-family lock tests, iteration 3).
func createActiveUpdatesRecord(t *testing.T, e *env, setup *longSetup) {
	t.Helper()
	digest, _, err := operatorauth.ParametersDigest(json.RawMessage(`{"update_ids":["openssl"],"reboot_policy":"never","max_duration_minutes":240}`))
	if err != nil {
		t.Fatal(err)
	}
	now := e.nowFn()
	if _, err := setup.manager.CreateRecord(operations.CreateInput{
		OperationID:      jobID(9101),
		Family:           operations.FamilyUpdatesInstall,
		CommandID:        "updates.install",
		JobID:            jobID(9102),
		CatalogueVersion: 1,
		ParametersSHA256: digest,
		AuthorisationID:  jobID(9103),
		State:            operations.StateAdmitted,
		Phase:            "queued",
		ExecuteAt:        now,
		AdmittedAt:       now,
		LockKeySHA256:    operations.LockKeySHA256(operations.LockKeyFor(operations.FamilyUpdatesInstall, nil)),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestUpdatesInstallCrossFamilyAdmission(t *testing.T) {
	policy := "version: 3\nmode: operate\nallowed_commands: [service.restart, service.start, updates.install]\ndata:\n  max_sensitivity: operational\nsensitive_services: [sshd]\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"09:00\"\n      end: \"12:00\"\nupdates:\n  allowed_categories: [security]\n"
	t.Run("restart refused during updates at step 12", func(t *testing.T) {
		e := newEnv(t)
		setup := setupLong(t, e, policy, true)
		createActiveUpdatesRecord(t, e, setup)
		now := e.nowFn()
		params := `{"service_name":"sshd"}`
		auth := longAuth(t, e, jobID(1), "service.restart", params, longTestAuthID, "ui-x1", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.restart", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeOperationConflict {
			t.Fatalf("code = %s, want operation_conflict", code)
		}
		authUnconsumed(t, e, longTestAuthID, "ui-x1")
	})
	t.Run("service start refused at the long-operation gate during updates", func(t *testing.T) {
		e := newEnv(t)
		setup := setupLong(t, e, policy, true)
		createActiveUpdatesRecord(t, e, setup)
		now := e.nowFn()
		params := `{"service_name":"sshd"}`
		auth := longAuth(t, e, jobID(2), "service.start", params, longTestAuthID, "ui-x2", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(2), "service.start", params, auth, 2))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeOperationConflict {
			t.Fatalf("code = %s, want operation_conflict", code)
		}
		if len(setup.next.jobs) != 0 {
			t.Fatal("service.start must not reach the next stage during updates")
		}
		authUnconsumed(t, e, longTestAuthID, "ui-x2")
	})
}

func replaceMax50(policy string) string {
	return replaceStringOnce(policy, "max_updates_per_operation: 50", "max_updates_per_operation: 1")
}

func replaceStringOnce(s, old, new string) string {
	for i := 0; i+len(old) <= len(s); i++ {
		if s[i:i+len(old)] == old {
			return s[:i] + new + s[i+len(old):]
		}
	}
	return s
}

// TestUpdatesInstallAuthorisationBindsExactList proves the
// operator authorisation digest binds the exact ordered
// update_ids list: a reordered or substituted list fails
// operator_authorisation_mismatch, and a duplicated id
// fails the typed grammar at step 12 (parameters_invalid)
// before any authorisation check. No row reaches the
// admission re-collection hook or the next stage.
func TestUpdatesInstallAuthorisationBindsExactList(t *testing.T) {
	authorised := updatesParams(`"openssl","curl"`, "never")
	cases := []struct {
		name   string
		params string
		code   string
	}{
		{"reordered list", updatesParams(`"curl","openssl"`, "never"), rejection.CodeOperatorAuthorisationMismatch},
		{"substituted id", updatesParams(`"openssl","wget"`, "never"), rejection.CodeOperatorAuthorisationMismatch},
		{"duplicated id", updatesParams(`"openssl","openssl"`, "never"), rejection.CodeParametersInvalid},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			calls := 0
			setup := setupUpdates(t, e, updatesPolicy(""), true, installableHook(&calls))
			now := e.nowFn()
			nonce := fmt.Sprintf("ui-bind-%d", i)
			auth := longAuth(t, e, jobID(1), "updates.install", authorised, longTestAuthID, nonce, now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "updates.install", tc.params, auth, 1))
			pollOnceExpect(t, e)
			if code := lastRejectionCode(t, e); code != tc.code {
				t.Fatalf("code = %s, want %s (audit=%v)", code, tc.code, e.faudit.snapshot())
			}
			if calls != 0 {
				t.Fatal("admission hook must not run for a list the authorisation does not bind")
			}
			if len(setup.next.jobs) != 0 {
				t.Fatal("mutated list must not reach the next stage")
			}
			authUnconsumed(t, e, longTestAuthID, nonce)
		})
	}
}
