package jobs

// Issue #71 jobs pipeline tests: 12b grammar + sensitive
// processes + force gates, identity-hook ordering (lock and
// channel beat identity; identity refusal consumes no
// authorisation), explicit-null session, and digest equality
// for omitted vs spelled force defaults.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/processterminate"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func termStartedAt(now time.Time) string {
	return now.Add(-time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
}

func termParamsJSON(now time.Time, pid int64, name string, force bool) string {
	return fmt.Sprintf(`{"pid":%d,"process_name":%q,"started_at":%q,"force":%v}`,
		pid, name, termStartedAt(now), force)
}

const termTestSchema = `{"type":"object","properties":{"pid":{"type":"integer","minimum":2,"maximum":4194304},"process_name":{"type":"string","min_length":1,"max_length":256},"started_at":{"type":"string","min_length":20,"max_length":20},"session_id":{"type":"integer","minimum":0,"maximum":4294967295},"force":{"type":"boolean"}},"required":["pid","process_name","started_at"],"additional_properties":false}`

func setupTerminate(t *testing.T, e *env, policyYAML string, optedIn bool, checker func(helperipc.TerminateParams) processterminate.Classification) *longSetup {
	t.Helper()
	// termTestSchema is byte-shaped exactly like the
	// production contract schema (Consistent() must hold).
	oldRaw := longCommandsRaw()
	termRow := longFormat2Command("process.terminate", "sensitive", "sensitive-data", termTestSchema, 60, 16384)
	commands := strings.TrimSuffix(strings.TrimPrefix(oldRaw, "["), "]") + "," + termRow
	entries := catalogue.FutureContracts()
	for _, id := range catalogue.ProductionContracts().IDs() {
		c, _ := catalogue.ProductionContracts().Lookup(id)
		entries = append(entries, c)
	}
	contracts, err := catalogue.NewContracts(entries...)
	if err != nil {
		t.Fatal(err)
	}
	e.contracts = contracts
	for _, id := range []string{"service.start", "service.stop", "service.restart", "system.reboot", "system.reboot_cancel", "updates.install", "process.terminate"} {
		if _, ok := e.registry.Lookup(id); !ok {
			if err := e.registry.Register(fakeCommand{id: id}); err != nil {
				t.Fatal(err)
			}
		}
	}
	payload := []byte(fmt.Sprintf(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[%s]}`, commands))
	e.publishPayload(t, payload)
	if err := os.WriteFile(e.policyPath, []byte(policyYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	e.operatorAnchors = operatorauth.NewAnchorStore([]operatorauth.Anchor{
		{Role: "operator", KeyID: keyIDOf(operatorTestKey()), PublicKey: pubOf(operatorTestKey())},
	})
	replay, err := operatorauth.OpenReplayStore(e.stateDir, e.nowFn)
	if err != nil {
		t.Fatal(err)
	}
	e.operatorReplay = replay
	next := &fakeNextStage{}
	e.sensitiveNext = next
	manager := operations.NewManager(operations.ManagerConfig{
		StateDir: e.stateDir, MachineID: e.id.MachineID, Now: e.nowFn,
	})
	manager.SetOptedIn(optedIn)
	e.operations = manager
	e.processIdentityCheck = checker
	setup := &longSetup{next: next, manager: manager}
	e.operationRedelivered = func(_ context.Context, _ string) error {
		setup.redelivered++
		return nil
	}
	setup.next = next
	setup.manager = manager
	return setup
}

func okChecker(helperipc.TerminateParams) processterminate.Classification {
	return processterminate.ClassificationOK
}

func TestProcessTerminatePipeline(t *testing.T) {
	allowPolicy := func(extra string) string {
		return "version: 3\nmode: operate\nallowed_commands: [process.terminate]\ndata:\n  max_sensitivity: sensitive-data\nsensitive_processes: [sshd]\n" + extra
	}
	t.Run("happy path reaches next stage", func(t *testing.T) {
		e := newEnv(t)
		setup := setupTerminate(t, e, allowPolicy(""), true, okChecker)
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "sshd", false)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-1", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if len(setup.next.jobs) != 1 {
			t.Fatalf("next jobs = %d, audit=%v", len(setup.next.jobs), e.faudit.snapshot())
		}
	})
	t.Run("name not allowlisted refused before auth", func(t *testing.T) {
		e := newEnv(t)
		setupTerminate(t, e, allowPolicy(""), true, okChecker)
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "bash", false)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-2", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s", code)
		}
		authUnconsumed(t, e, longTestAuthID, "pt-2")
	})
	t.Run("force without allow_force refused", func(t *testing.T) {
		e := newEnv(t)
		setupTerminate(t, e, allowPolicy("process:\n  allow_force: false\n"), true, okChecker)
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "sshd", true)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-3", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s", code)
		}
		authUnconsumed(t, e, longTestAuthID, "pt-3")
	})
	t.Run("force with allow_force admitted", func(t *testing.T) {
		e := newEnv(t)
		setup := setupTerminate(t, e, allowPolicy("process:\n  allow_force: true\n"), true, okChecker)
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "sshd", true)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-4", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if len(setup.next.jobs) != 1 {
			t.Fatalf("next jobs = %d, audit=%v", len(setup.next.jobs), e.faudit.snapshot())
		}
	})
	t.Run("explicit null session parameters_invalid", func(t *testing.T) {
		e := newEnv(t)
		setupTerminate(t, e, allowPolicy(""), true, okChecker)
		now := e.nowFn()
		params := fmt.Sprintf(`{"pid":4242,"process_name":"sshd","started_at":%q,"force":false,"session_id":null}`, termStartedAt(now))
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-5", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeParametersInvalid {
			t.Fatalf("code = %s, want parameters_invalid", code)
		}
	})
	t.Run("pid bounds parameters_invalid", func(t *testing.T) {
		for _, pid := range []int64{0, 1, -5, 4194305} {
			e := newEnv(t)
			setupTerminate(t, e, allowPolicy(""), true, okChecker)
			now := e.nowFn()
			params := termParamsJSON(now, pid, "sshd", false)
			auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-6", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
			pollOnceExpect(t, e)
			if code := lastRejectionCode(t, e); code != rejection.CodeParametersInvalid {
				t.Fatalf("pid %d code = %s, want parameters_invalid", pid, code)
			}
		}
	})
	t.Run("identity mismatch consumes no authorisation", func(t *testing.T) {
		e := newEnv(t)
		setupTerminate(t, e, allowPolicy(""), true, func(helperipc.TerminateParams) processterminate.Classification {
			return processterminate.ClassificationMismatch
		})
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "sshd", false)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-7", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeProcessIdentityMismatch {
			t.Fatalf("code = %s, want process_identity_mismatch", code)
		}
		authUnconsumed(t, e, longTestAuthID, "pt-7")
	})
	t.Run("identity critical policy refusal", func(t *testing.T) {
		e := newEnv(t)
		setupTerminate(t, e, allowPolicy(""), true, func(helperipc.TerminateParams) processterminate.Classification {
			return processterminate.ClassificationCritical
		})
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "sshd", false)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-8", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s, want policy_sensitive_not_authorised", code)
		}
		authUnconsumed(t, e, longTestAuthID, "pt-8")
	})
	t.Run("nil checker fails closed mismatch", func(t *testing.T) {
		e := newEnv(t)
		setupTerminate(t, e, allowPolicy(""), true, nil)
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "sshd", false)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-9", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeProcessIdentityMismatch {
			t.Fatalf("code = %s, want process_identity_mismatch (nil hook fails closed)", code)
		}
		authUnconsumed(t, e, longTestAuthID, "pt-9")
	})
	t.Run("channel beats identity", func(t *testing.T) {
		e := newEnv(t)
		setupTerminate(t, e, allowPolicy(""), false, func(helperipc.TerminateParams) processterminate.Classification {
			return processterminate.ClassificationMismatch
		})
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "sshd", false)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-10", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeOperationChannelUnavailable {
			t.Fatalf("code = %s, want operation_channel_unavailable (gate before identity)", code)
		}
		authUnconsumed(t, e, longTestAuthID, "pt-10")
	})
	t.Run("lock conflict beats identity", func(t *testing.T) {
		e := newEnv(t)
		setup := setupTerminate(t, e, "version: 3\nmode: operate\nallowed_commands: [process.terminate]\ndata:\n  max_sensitivity: sensitive-data\nsensitive_processes: [sshd]\noperations:\n  max_concurrent: 4\n", true, func(helperipc.TerminateParams) processterminate.Classification {
			return processterminate.ClassificationMismatch
		})
		now := e.nowFn()
		params := termParamsJSON(now, 4242, "sshd", false)
		digest, _, _ := operatorauth.ParametersDigest(json.RawMessage(params))
		if _, err := setup.manager.CreateRecord(operations.CreateInput{
			OperationID: "88888888-8888-4888-8888-888888888888", Family: operations.FamilyProcessTerminate,
			CommandID: "process.terminate", JobID: "99999999-9999-4999-8999-999999999999",
			CatalogueVersion: 1, ParametersSHA256: digest,
			AuthorisationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
			State:           operations.StateAdmitted, Phase: "queued",
			ExecuteAt: now, AdmittedAt: now,
			LockKeySHA256: operations.LockKeySHA256(operations.LockKeyFor(operations.FamilyProcessTerminate, json.RawMessage(params))),
		}); err != nil {
			t.Fatal(err)
		}
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-11", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodeOperationConflict {
			t.Fatalf("code = %s, want operation_conflict (lock before identity)", code)
		}
		authUnconsumed(t, e, longTestAuthID, "pt-11")
	})
	t.Run("omitted force equals spelled false digest", func(t *testing.T) {
		e := newEnv(t)
		setup := setupTerminate(t, e, allowPolicy(""), true, okChecker)
		now := e.nowFn()
		omitted := fmt.Sprintf(`{"pid":4242,"process_name":"sshd","started_at":%q}`, termStartedAt(now))
		// The authorisation binds the EFFECTIVE parameters
		// (force materialised false), as with reboot defaults.
		effective := termParamsJSON(now, 4242, "sshd", false)
		authOmitted := longAuth(t, e, jobID(1), "process.terminate", effective, longTestAuthID, "pt-12", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", omitted, authOmitted, 1))
		pollOnceExpect(t, e)
		if len(setup.next.jobs) != 1 {
			t.Fatalf("omitted-force job not admitted, audit=%v", e.faudit.snapshot())
		}
		// The verified digest must equal the spelled-false one.
		spelled := termParamsJSON(now, 4242, "sshd", false)
		wantDigest, _, _ := operatorauth.ParametersDigest(json.RawMessage(spelled))
		if setup.next.jobs[0].ParametersSHA256 != wantDigest {
			t.Fatalf("digest = %s, want spelled-false %s", setup.next.jobs[0].ParametersSHA256, wantDigest)
		}
	})
	t.Run("grammar refuses slash space and fractional", func(t *testing.T) {
		for _, tc := range []struct{ name, params string }{
			{"slash name", `{"pid":4242,"process_name":"a/b","started_at":"STARTED","force":false}`},
			{"trailing space", `{"pid":4242,"process_name":"sshd ","started_at":"STARTED","force":false}`},
			{"dotdot", `{"pid":4242,"process_name":"..","started_at":"STARTED","force":false}`},
			{"fractional started", `{"pid":4242,"process_name":"sshd","started_at":"2026-12-29T09:05:00.500Z","force":false}`},
		} {
			e := newEnv(t)
			setupTerminate(t, e, allowPolicy(""), true, okChecker)
			now := e.nowFn()
			params := strings.ReplaceAll(tc.params, "STARTED", termStartedAt(now))
			auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-13", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
			pollOnceExpect(t, e)
			if code := lastRejectionCode(t, e); code != rejection.CodeParametersInvalid {
				t.Fatalf("%s: code = %s, want parameters_invalid", tc.name, code)
			}
		}
	})
	_ = runtime.GOOS
}

// TestProcessTerminateAuthorisationFlipsRefused issues a
// valid authorisation for parameters P, then flips each
// digest-bound field in the presented job parameters. Every
// flip must refuse operator_authorisation_mismatch at the
// digest binding (both spellings pass the earlier schema,
// sensitive_processes and allow_force gates by construction
// of the policy) with nothing admitted and the authorisation
// unconsumed.
func TestProcessTerminateAuthorisationFlipsRefused(t *testing.T) {
	policyYAML := "version: 3\nmode: operate\nallowed_commands: [process.terminate]\ndata:\n  max_sensitivity: sensitive-data\nsensitive_processes: [sshd, sshd2]\nprocess:\n  allow_force: true\n"
	makeParams := func(now time.Time, pid int64, name, started string, force bool, session *int64) string {
		if session != nil {
			return fmt.Sprintf(`{"pid":%d,"process_name":%q,"started_at":%q,"force":%v,"session_id":%d}`,
				pid, name, started, force, *session)
		}
		return fmt.Sprintf(`{"pid":%d,"process_name":%q,"started_at":%q,"force":%v}`,
			pid, name, started, force)
	}
	session := int64(777)
	cases := []struct {
		name    string
		build   func(now time.Time) (authorised, presented string)
		seedKey string
	}{
		{
			name: "force flip",
			build: func(now time.Time) (string, string) {
				started := termStartedAt(now)
				return makeParams(now, 424242, "sshd", started, true, nil),
					makeParams(now, 424242, "sshd", started, false, nil)
			},
			seedKey: "flip-force",
		},
		{
			name: "pid flip",
			build: func(now time.Time) (string, string) {
				started := termStartedAt(now)
				return makeParams(now, 424242, "sshd", started, false, nil),
					makeParams(now, 424243, "sshd", started, false, nil)
			},
			seedKey: "flip-pid",
		},
		{
			name: "process_name flip",
			build: func(now time.Time) (string, string) {
				started := termStartedAt(now)
				return makeParams(now, 424242, "sshd", started, false, nil),
					makeParams(now, 424242, "sshd2", started, false, nil)
			},
			seedKey: "flip-name",
		},
		{
			name: "started_at flip",
			build: func(now time.Time) (string, string) {
				started := termStartedAt(now)
				alt := now.Add(-time.Hour).Add(60 * time.Second).UTC().Truncate(time.Second).Format(time.RFC3339)
				return makeParams(now, 424242, "sshd", started, false, nil),
					makeParams(now, 424242, "sshd", alt, false, nil)
			},
			seedKey: "flip-started",
		},
		{
			name: "session_id added after issuance",
			build: func(now time.Time) (string, string) {
				started := termStartedAt(now)
				return makeParams(now, 424242, "sshd", started, false, nil),
					makeParams(now, 424242, "sshd", started, false, &session)
			},
			seedKey: "flip-session-add",
		},
		{
			name: "session_id removed after issuance",
			build: func(now time.Time) (string, string) {
				started := termStartedAt(now)
				return makeParams(now, 424242, "sshd", started, false, &session),
					makeParams(now, 424242, "sshd", started, false, nil)
			},
			seedKey: "flip-session-remove",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			setup := setupTerminate(t, e, policyYAML, true, okChecker)
			now := e.nowFn()
			authorised, presented := tc.build(now)
			auth := longAuth(t, e, jobID(1), "process.terminate", authorised, longTestAuthID, tc.seedKey, now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", presented, auth, 1))
			pollOnceExpect(t, e)
			if code := lastRejectionCode(t, e); code != rejection.CodeOperatorAuthorisationMismatch {
				t.Fatalf("code = %s, want operator_authorisation_mismatch (audit=%v)", code, e.faudit.snapshot())
			}
			if len(setup.next.jobs) != 0 {
				t.Fatalf("flipped job admitted: %d next-stage jobs", len(setup.next.jobs))
			}
			authUnconsumed(t, e, longTestAuthID, tc.seedKey)
		})
	}
}

// TestProcessTerminatePolicyV1V2Refused proves pre-v3 policy
// files refuse process.terminate even when the command is
// catalogued, allowlisted by command id and validly
// authorised. A v2 file can raise the data cap but cannot
// carry sensitive_processes (a version-3 field), so the
// empty allowlist refuses policy_sensitive_not_authorised. A
// v1 file cannot carry either field and its operational data
// default refuses sensitive-data at step 11c first — the
// same pinned v1 refusal as process.list (see
// processlist_test.go "policy v1 refuses outright").
func TestProcessTerminatePolicyV1V2Refused(t *testing.T) {
	t.Run("policy v1 refuses outright", func(t *testing.T) {
		e := newEnv(t)
		setup := setupTerminate(t, e, "version: 1\nmode: operate\nallowed_commands: [process.terminate]\n", true, okChecker)
		now := e.nowFn()
		params := termParamsJSON(now, 424242, "sshd", false)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-v1", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicyDataNotAllowed {
			t.Fatalf("code = %s, want policy_data_not_allowed (audit=%v)", code, e.faudit.snapshot())
		}
		if len(setup.next.jobs) != 0 {
			t.Fatal("v1 policy admitted a terminate job")
		}
		authUnconsumed(t, e, longTestAuthID, "pt-v1")
	})
	t.Run("policy v2 empty sensitive_processes refuses", func(t *testing.T) {
		e := newEnv(t)
		setup := setupTerminate(t, e, "version: 2\nmode: operate\nallowed_commands: [process.terminate]\ndata:\n  max_sensitivity: sensitive-data\n", true, okChecker)
		now := e.nowFn()
		params := termParamsJSON(now, 424242, "sshd", false)
		auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-v2", now.Add(-30*time.Second), now.Add(300*time.Second))
		e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
		pollOnceExpect(t, e)
		if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
			t.Fatalf("code = %s, want policy_sensitive_not_authorised (audit=%v)", code, e.faudit.snapshot())
		}
		if len(setup.next.jobs) != 0 {
			t.Fatal("v2 policy admitted a terminate job")
		}
		authUnconsumed(t, e, longTestAuthID, "pt-v2")
	})
}

// TestProcessTerminateRefusalAuditMinimisation drives one
// refusal with distinctive sentinel values and asserts the
// rejection audit entry contains none of them — only
// parameter names and the digest (the admitted/terminal
// entries are pinned in the operations package).
func TestProcessTerminateRefusalAuditMinimisation(t *testing.T) {
	e := newEnv(t)
	setupTerminate(t, e, "version: 3\nmode: operate\nallowed_commands: [process.terminate]\ndata:\n  max_sensitivity: sensitive-data\nsensitive_processes: [sshd]\nprocess:\n  allow_force: true\n", true, okChecker)
	now := e.nowFn()
	started := termStartedAt(now)
	params := fmt.Sprintf(`{"pid":424242,"process_name":"sentinelproc","started_at":%q,"force":false,"session_id":987654321}`, started)
	auth := longAuth(t, e, jobID(1), "process.terminate", params, longTestAuthID, "pt-auditmin", now.Add(-30*time.Second), now.Add(300*time.Second))
	e.serveEnvelopes(t, longJob(t, e, jobID(1), "process.terminate", params, auth, 1))
	pollOnceExpect(t, e)
	if code := lastRejectionCode(t, e); code != rejection.CodePolicySensitiveNotAuthorised {
		t.Fatalf("code = %s, want policy_sensitive_not_authorised", code)
	}
	sentinels := []string{"sentinelproc", "424242", started, "987654321"}
	wantDigest, _, err := operatorauth.ParametersDigest(json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	events := e.faudit.snapshot()
	if len(events) == 0 {
		t.Fatal("no audit events recorded")
	}
	for _, ev := range events {
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		for _, sentinel := range sentinels {
			if strings.Contains(string(raw), sentinel) {
				t.Fatalf("audit event %s leaks sentinel %q: %s", ev.Event, sentinel, raw)
			}
		}
	}
	last := events[len(events)-1]
	if last.ParametersSHA256 != wantDigest {
		t.Fatalf("refusal digest = %q, want %q (digest only, never values)", last.ParametersSHA256, wantDigest)
	}
	names := map[string]bool{}
	for _, name := range last.ParameterNames {
		names[name] = true
	}
	for _, want := range []string{"pid", "process_name", "started_at", "force", "session_id"} {
		if !names[want] {
			t.Fatalf("refusal parameter names = %v, want names only including %q", last.ParameterNames, want)
		}
	}
}
