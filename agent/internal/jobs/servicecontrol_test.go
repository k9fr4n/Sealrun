package jobs

// Issue #70 service-control and reboot pipeline tests:
// start/stop allowlist + denylist ordering, restart
// denylist asymmetry and conflict, reboot defaults and
// bounds, and the cancel pipeline gates. All jobs here are
// signed with the (stolen) job-signing key by construction
// of the fixture; hostile authorisation cases bind wrong
// parameters explicitly.

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// fakeOperateNext records operate-stage calls (iteration 2).
type fakeOperateNext struct {
	mu      sync.Mutex
	calls   []operations.OperateCancelInput
	outcome operations.CancelOutcome
}

func (f *fakeOperateNext) ReceiveOperateCancel(_ context.Context, in operations.OperateCancelInput) (operations.CancelOutcome, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, in)
	return f.outcome, nil
}

func (f *fakeOperateNext) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestServiceControlPipeline(t *testing.T) {
	t.Run("start happy path reaches next stage", func(t *testing.T) {
		e := newEnv(t)
		setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [sshd]\n", true)
		now := e.nowFn()
		auth := longAuth(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, longTestAuthID, "sc-1", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, auth, 1))
		pollOnceExpect(t, e)
		if len(setup.next.jobs) != 1 {
			t.Fatalf("next jobs = %d, audit=%v", len(setup.next.jobs), e.faudit.snapshot())
		}
	})
	t.Run("start not allowlisted refused before auth check", func(t *testing.T) {
		e := newEnv(t)
		setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [ntpd]\n", true)
		now := e.nowFn()
		auth := longAuth(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, longTestAuthID, "sc-2", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s", code)
		}
		authUnconsumed(t, e, longTestAuthID, "sc-2")
		if len(setup.next.jobs) != 0 {
			t.Fatal("refused job reached next stage")
		}
	})
	t.Run("start grammar suffix refused parameters_invalid", func(t *testing.T) {
		e := newEnv(t)
		setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [sshd]\n", true)
		now := e.nowFn()
		auth := longAuth(t, e, jobID(1), "service.start", `{"service_name":"sshd.service"}`, longTestAuthID, "sc-3", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.start", `{"service_name":"sshd.service"}`, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeParametersInvalid {
			t.Fatalf("code = %s, want parameters_invalid", code)
		}
		authUnconsumed(t, e, longTestAuthID, "sc-3")
	})
	t.Run("stop denylised sealrun refused despite allowlist", func(t *testing.T) {
		e := newEnv(t)
		setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.stop]\nsensitive_services: [sealrun]\n", true)
		now := e.nowFn()
		auth := longAuth(t, e, jobID(1), "service.stop", `{"service_name":"sealrun"}`, longTestAuthID, "sc-4", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.stop", `{"service_name":"sealrun"}`, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s", code)
		}
		authUnconsumed(t, e, longTestAuthID, "sc-4")
	})
	t.Run("restart denylisted still allowed asymmetry", func(t *testing.T) {
		e := newEnv(t)
		setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.restart]\nsensitive_services: [sealrun]\n", true)
		now := e.nowFn()
		auth := longAuth(t, e, jobID(1), "service.restart", `{"service_name":"sealrun"}`, longTestAuthID, "sc-5", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.restart", `{"service_name":"sealrun"}`, auth, 1))
		pollOnceExpect(t, e)
		// The denylist does not apply to restart (documented
		// asymmetry): the job reaches the sensitive stage.
		if len(setup.next.jobs) != 1 {
			t.Fatalf("next jobs = %d, audit=%v; restart must not be denylist-refused", len(setup.next.jobs), e.faudit.snapshot())
		}
	})
	t.Run("transplanted authorisation refused mismatch", func(t *testing.T) {
		e := newEnv(t)
		setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [sshd, other]\n", true)
		now := e.nowFn()
		// Authorisation binds "other" (validly signed); the
		// stolen-key job asks for sshd.
		auth := longAuth(t, e, jobID(1), "service.start", `{"service_name":"other"}`, longTestAuthID, "sc-6", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeOperatorAuthorisationMismatch {
			t.Fatalf("code = %s, want operator_authorisation_mismatch", code)
		}
		if len(setup.next.jobs) != 0 {
			t.Fatal("transplanted job reached next stage")
		}
	})
	t.Run("reboot defaults materialised into digest and execute_at", func(t *testing.T) {
		e := newEnv(t)
		setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"02:00\"\n      end: \"23:00\"\n", true)
		now := e.nowFn()
		// Empty parameters: effective defaults 300/operator_request.
		auth := longAuth(t, e, jobID(1), "system.reboot", `{"delay_seconds":300,"reason_code":"operator_request"}`, longTestAuthID, "sc-7", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot", `{}`, auth, 1))
		pollOnceExpect(t, e)
		if len(setup.next.jobs) != 1 {
			t.Fatalf("next jobs = %d, audit=%v", len(setup.next.jobs), e.faudit.snapshot())
		}
		job := setup.next.jobs[0]
		wantExecute := now.UTC().Truncate(time.Second).Add(300 * time.Second)
		if !job.OperationExecuteAt.Equal(wantExecute) {
			t.Fatalf("execute_at = %v, want %v (default 300)", job.OperationExecuteAt, wantExecute)
		}
		// Canonical parameters carry the materialised defaults.
		var eff map[string]json.RawMessage
		if err := json.Unmarshal(job.CanonicalParameters, &eff); err != nil {
			t.Fatal(err)
		}
		if string(eff["delay_seconds"]) != "300" || string(eff["reason_code"]) != `"operator_request"` {
			t.Fatalf("effective params = %s", job.CanonicalParameters)
		}
	})
	t.Run("reboot delay below minimum parameters_invalid", func(t *testing.T) {
		e := newEnv(t)
		setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"02:00\"\n      end: \"23:00\"\n", true)
		now := e.nowFn()
		auth := longAuth(t, e, jobID(1), "system.reboot", `{"delay_seconds":30,"reason_code":"updates"}`, longTestAuthID, "sc-8", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot", `{"delay_seconds":30,"reason_code":"updates"}`, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeParametersInvalid {
			t.Fatalf("code = %s, want parameters_invalid", code)
		}
		authUnconsumed(t, e, longTestAuthID, "sc-8")
	})
	t.Run("reboot singleton conflict", func(t *testing.T) {
		e := newEnv(t)
		setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"02:00\"\n      end: \"23:00\"\n  max_concurrent: 4\n", true)
		now := e.nowFn()
		params := `{"delay_seconds":3600,"reason_code":"operator_request"}`
		digest, _, _ := operatorauth.ParametersDigest(json.RawMessage(params))
		if _, err := setup.manager.CreateRecord(operations.CreateInput{
			OperationID: "88888888-8888-4888-8888-888888888888", Family: operations.FamilySystemReboot,
			CommandID: "system.reboot", JobID: "99999999-9999-4999-8999-999999999999",
			CatalogueVersion: 1, ParametersSHA256: digest,
			AuthorisationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			State:           operations.StateScheduled, Phase: "scheduled",
			ExecuteAt: now.Add(time.Hour), AdmittedAt: now,
			LockKeySHA256: operations.LockKeySHA256(operations.FamilySystemReboot),
		}); err != nil {
			t.Fatal(err)
		}
		// Note: scheduled singleton lock is held by the admitted record.
		auth := longAuth(t, e, jobID(1), "system.reboot", params, longTestAuthID, "sc-9", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeOperationConflict {
			t.Fatalf("code = %s, want operation_conflict (audit=%v)", code, e.faudit.snapshot())
		}
		authUnconsumed(t, e, longTestAuthID, "sc-9")
	})
	t.Run("cancel with authorisation refused mismatch", func(t *testing.T) {
		e := newEnv(t)
		setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot_cancel]\n", true)
		now := e.nowFn()
		opID := "11111111-1111-4111-8111-111111111111"
		params := fmt.Sprintf(`{"operation_id":%q}`, opID)
		auth := longAuth(t, e, jobID(1), "system.reboot_cancel", params, longTestAuthID, "sc-10", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot_cancel", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeOperatorAuthorisationMismatch {
			t.Fatalf("code = %s, want operator_authorisation_mismatch", code)
		}
	})
	t.Run("cancel in read-only mode refused operate gate", func(t *testing.T) {
		e := newEnv(t)
		setupLong(t, e, "version: 3\nmode: read-only\nallowed_commands: [system.reboot_cancel]\n", true)
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot_cancel", `{"operation_id":"11111111-1111-4111-8111-111111111111"}`, nil, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicyOperateNotAuthorised {
			t.Fatalf("code = %s, want policy_operate_not_authorised", code)
		}
	})
	t.Run("cancel happy path handed to operate stage", func(t *testing.T) {
		e := newEnv(t)
		hook := &fakeOperateNext{outcome: operations.CancelOutcome{Kind: operations.CancelOutcomeCancelled}}
		setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot_cancel]\n", true)
		e.operateNext = hook
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot_cancel", `{"operation_id":"11111111-1111-4111-8111-111111111111"}`, nil, 1))
		pollOnceExpect(t, e)
		if hook.count() != 1 {
			t.Fatalf("operate stage calls = %d, want 1", hook.count())
		}
		if got := len(e.store.admittedJobs()); got != 0 {
			t.Fatalf("store admitted = %d, want 0 (hook owns persistence, registry path bypassed)", got)
		}
		if len(e.faudit.snapshot()) != 0 {
			t.Fatalf("success must audit via executor only, poller audit = %v", e.faudit.snapshot())
		}
	})
	t.Run("cancel burst five then rate limited", func(t *testing.T) {
		e := newEnv(t)
		hook := &fakeOperateNext{outcome: operations.CancelOutcome{Kind: operations.CancelOutcomeCancelled}}
		setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot_cancel]\n", true)
		e.operateNext = hook
		p := e.buildPoller(t)
		for i := 1; i <= 6; i++ {
			envJob := longJob(t, e, jobID(i), "system.reboot_cancel", `{"operation_id":"11111111-1111-4111-8111-111111111111"}`, nil, i)
			e.serveEnvelopes(t, envJob)
			if outcome := mustPoll(t, p); outcome != outcomeSuccess {
				t.Fatalf("poll %d outcome=%q", i, outcome)
			}
		}
		if code := lastRejectionCode(t, e); code != rejection.CodeCommandRateLimited {
			t.Fatalf("sixth cancel code = %s, want command_rate_limited (audit=%v)", code, e.faudit.snapshot())
		}
		if got := hook.count(); got != 5 {
			t.Fatalf("operate stage calls = %d, want burst 5", got)
		}
	})
}
