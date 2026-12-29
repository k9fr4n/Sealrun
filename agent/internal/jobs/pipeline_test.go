package jobs

// Pipeline behaviour beyond the single-fault negative table:
// temporal boundaries, policy modes, catalogue snapshot and
// version-minimum handling, in-batch duplicates, store outcomes
// and multi-fault earliest-step determinism.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/policy"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

func TestTemporalBoundaries(t *testing.T) {
	cases := []struct {
		name                  string
		issuedOff, expiresOff time.Duration
		wantCode              string // "" = admitted
		wantDetail            string
	}{
		{"expires exactly now-120s is valid", -719 * time.Second, -120 * time.Second, "", ""},
		{"expires now-121s is expired", -721 * time.Second, -121 * time.Second, rejection.CodeJobExpired, "job expired"},
		{"issued exactly now+120s is valid", 120 * time.Second, 720 * time.Second, "", ""},
		{"issued now+121s is not yet valid", 121 * time.Second, 721 * time.Second, rejection.CodeJobExpired, "job not yet valid"},
		{"lifetime exactly 3600s valid", -3600 * time.Second, 0, "", ""},
		{"lifetime 3601s invalid", -3601 * time.Second, 0, rejection.CodeJobInvalid, ""},
		{"expires exactly now valid", -60 * time.Second, 0, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.publishStandard(t, 1)
			envBytes := e.validEnvelope(t, func(m map[string]any) { timeMut(e, tc.issuedOff, tc.expiresOff)(m) })
			e.serveEnvelopes(t, envBytes)
			p := e.buildPoller(t)
			if outcome := mustPoll(t, p); outcome != outcomeSuccess {
				t.Fatalf("outcome = %q", outcome)
			}
			events := e.faudit.snapshot()
			if tc.wantCode == "" {
				if len(e.store.admittedJobs()) != 1 {
					t.Fatalf("admissions = %d, want 1 (events %+v)", len(e.store.admittedJobs()), events)
				}
				if len(events) != 0 {
					t.Fatalf("audit events = %+v, want none", events)
				}
				return
			}
			if len(e.store.admittedJobs()) != 0 || len(events) != 1 {
				t.Fatalf("admissions/events = %d/%d, want 0/1", len(e.store.admittedJobs()), len(events))
			}
			if tc.wantCode == rejection.CodeJobInvalid {
				assertStep4(t, events[0], tc.wantCode)
			} else {
				assertAuthenticated(t, events[0], tc.wantCode, jobID(1), "system.info", 0, []string{}, sha256Hex([]byte("{}")))
			}
			if tc.wantDetail != "" && !strings.Contains(e.stderr.String(), tc.wantDetail) {
				t.Errorf("stderr = %q, want detail %q", e.stderr.String(), tc.wantDetail)
			}
		})
	}
}

func TestWrongTargetAndServerTimeIgnored(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	otherMachine := "11111111-2222-4333-8444-555555555555"
	envBytes := e.validEnvelope(t, mutateMap(nil, "machine_id", otherMachine))
	e.serveEnvelopes(t, envBytes)
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q", outcome)
	}
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	// Authenticated (step 5) but no catalogue version yet (step 8 not reached).
	assertAuthenticated(t, events[0], rejection.CodeJobWrongTarget, jobID(1), "system.info", 0, []string{}, sha256Hex([]byte("{}")))

	// server_time skew never drives expiry: a wildly skewed
	// server_time with a locally-valid job still admits.
	e2 := newEnv(t)
	e2.publishStandard(t, 1)
	e2.serveEnvelopes(t, e2.validEnvelope(t, nil))
	// Rewrite server_time in the served body to a skewed value.
	e2.fx.mu.Lock()
	body := append([]byte(nil), e2.fx.body...)
	e2.fx.mu.Unlock()
	skewed := strings.Replace(string(body), testNowText, "2030-01-01T00:00:00Z", 1)
	e2.fx.serveJobsBody([]byte(skewed))
	p2 := e2.buildPoller(t)
	if outcome := mustPoll(t, p2); outcome != outcomeSuccess {
		t.Fatalf("skewed outcome = %q", outcome)
	}
	if len(e2.store.admittedJobs()) != 1 {
		t.Fatalf("skewed server_time admissions = %d, want 1 (server_time is status only)", len(e2.store.admittedJobs()))
	}
}

func TestPolicyCases(t *testing.T) {
	cases := []negCase{
		{
			name: "policy forbidden command",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				e.writePolicy(t, "read-only", []string{"system.info"}, "")
			},
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.echo"))
			},
			code: rejection.CodePolicyCommandNotAllowed, shape: "auth", catVer: 1, commandID: "test.echo",
		},
		{
			name: "sensitive listed read-only",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.sensitive"))
			},
			code: rejection.CodePolicySensitiveNotAuthorised, shape: "auth", catVer: 1, commandID: "test.sensitive",
		},
		{
			name: "sensitive listed operate",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				e.writePolicy(t, "operate", []string{"system.info", "test.sensitive"}, "")
			},
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.sensitive"))
			},
			// Phase-3 pin (steps 11a-13): operate + allowlisted
			// passes policy, then absence is missing.
			code: rejection.CodeOperatorAuthorisationMissing, shape: "auth", catVer: 1, commandID: "test.sensitive",
		},
		{
			name: "sensitive unlisted read-only",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				e.writePolicy(t, "read-only", []string{"system.info"}, "")
			},
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.sensitive"))
			},
			code: rejection.CodePolicyCommandNotAllowed, shape: "auth", catVer: 1, commandID: "test.sensitive",
		},
		{
			name: "sensitive unlisted operate",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				e.writePolicy(t, "operate", []string{"system.info"}, "")
			},
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.sensitive"))
			},
			code: rejection.CodePolicyCommandNotAllowed, shape: "auth", catVer: 1, commandID: "test.sensitive",
		},
		{
			name: "policy missing",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				if err := os.Remove(e.policyPath); err != nil {
					t.Fatal(err)
				}
			},
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, nil) },
			code:     rejection.CodePolicyMissing, shape: "auth", catVer: 1,
		},
		{
			name: "policy invalid",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				if err := os.WriteFile(e.policyPath, []byte("::: not yaml [\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, nil) },
			code:     rejection.CodePolicyInvalid, shape: "auth", catVer: 1,
		},
		{
			name: "bad parameters unknown property",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "parameters", map[string]any{"bogus": "PARAMSECRET-unknown-1"}))
			},
			code: rejection.CodeParametersInvalid, shape: "auth", catVer: 1,
			params: `{"bogus":"PARAMSECRET-unknown-1"}`, names: []string{"bogus"},
			extra: func(t *testing.T, e *env) { assertNoSecrets(t, e, "PARAMSECRET-unknown-1") },
		},
		{
			name: "bad parameters wrong type",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "parameters", map[string]any{"count": "PARAMSECRET-type-2"}))
			},
			code: rejection.CodeParametersInvalid, shape: "auth", catVer: 1,
			params: `{"count":"PARAMSECRET-type-2"}`, names: []string{"count"},
			extra: func(t *testing.T, e *env) { assertNoSecrets(t, e, "PARAMSECRET-type-2") },
		},
		{
			name: "bad parameters missing required",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, combine(
					mutateMap(nil, "command_id", "test.echo"),
					mutateMap(nil, "parameters", map[string]any{}),
				))
			},
			code: rejection.CodeParametersInvalid, shape: "auth", catVer: 1, commandID: "test.echo",
			extra: func(t *testing.T, e *env) { assertNoSecrets(t, e, "PARAMSECRET") },
		},
	}
	runNegCases(t, cases)
}

func TestPolicyLoadedFreshPerBatch(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	p := e.buildPoller(t)
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("first outcome = %q", outcome)
	}
	if len(e.store.admittedJobs()) != 1 {
		t.Fatalf("first admissions = %d, want 1", len(e.store.admittedJobs()))
	}
	// Tighten policy without rebuilding the poller: the next poll
	// must refuse. No cross-poll memory is involved (distinct job).
	e.writePolicy(t, "read-only", []string{"test.echo"}, "")
	e.serveEnvelopes(t, e.validEnvelope(t, combine(
		mutateMap(nil, "job_id", jobID(2)),
		mutateMap(nil, "nonce", nonceFor(2)),
	)))
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("second outcome = %q", outcome)
	}
	if len(e.store.admittedJobs()) != 1 {
		t.Fatalf("admissions after tightening = %d, want still 1", len(e.store.admittedJobs()))
	}
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("events = %d, want 1", len(events))
	}
	assertAuthenticated(t, events[0], rejection.CodePolicyCommandNotAllowed, jobID(2), "system.info", 1, []string{}, sha256Hex([]byte("{}")))
}

func TestCatalogueMissingThenPublished(t *testing.T) {
	e := newEnv(t)
	p := e.buildPoller(t)
	env1 := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(1)), mutateMap(nil, "nonce", nonceFor(1))))
	env2 := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(2)), mutateMap(nil, "nonce", nonceFor(2))))
	e.serveEnvelopes(t, env1, env2)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q", outcome)
	}
	events := e.faudit.snapshot()
	if len(events) != 2 || len(e.store.admittedJobs()) != 0 {
		t.Fatalf("events/admissions = %d/%d, want 2/0", len(events), len(e.store.admittedJobs()))
	}
	for i, ev := range events {
		assertAuthenticated(t, ev, rejection.CodeCatalogueMissing, jobID(i+1), "system.info", 0, []string{}, sha256Hex([]byte("{}")))
	}
	if e.trigger.callCount() != 0 {
		t.Errorf("sync trigger calls = %d, want 0 with no snapshot", e.trigger.callCount())
	}
	// Publish through the real verification path; the same batch
	// now verifies against the snapshot in force.
	e.publishStandard(t, 1)
	e.serveEnvelopes(t, env1, env2)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("second outcome = %q", outcome)
	}
	if len(e.store.admittedJobs()) != 2 {
		t.Fatalf("admissions after publish = %d, want 2", len(e.store.admittedJobs()))
	}
	if len(e.faudit.snapshot()) != 2 {
		t.Errorf("events after publish = %d, want still 2", len(e.faudit.snapshot()))
	}
}

func TestCatalogueVersionMinimumTrigger(t *testing.T) {
	t.Run("trigger publishes newer snapshot then job admits", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		e.trigger.onTrigger = func() { e.publishStandard(t, 2) }
		envBytes := e.validEnvelope(t, mutateMap(nil, "catalogue_version", 2))
		e.serveEnvelopes(t, envBytes)
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if e.trigger.callCount() != 1 {
			t.Errorf("trigger calls = %d, want exactly 1", e.trigger.callCount())
		}
		admitted := e.store.admittedJobs()
		if len(admitted) != 1 {
			t.Fatalf("admissions = %d, want 1 (%+v)", len(admitted), e.faudit.snapshot())
		}
		if admitted[0].CatalogueVersion != 2 || admitted[0].CatalogueVersionMin != 2 {
			t.Errorf("versions = %d/%d, want 2/2", admitted[0].CatalogueVersion, admitted[0].CatalogueVersionMin)
		}
	})
	t.Run("trigger without newer snapshot rejects command_not_in_catalogue", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		envBytes := e.validEnvelope(t, mutateMap(nil, "catalogue_version", 2))
		e.serveEnvelopes(t, envBytes)
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if e.trigger.callCount() != 1 {
			t.Errorf("trigger calls = %d, want exactly 1", e.trigger.callCount())
		}
		events := e.faudit.snapshot()
		if len(events) != 1 || len(e.store.admittedJobs()) != 0 {
			t.Fatalf("events/admissions = %d/%d, want 1/0", len(events), len(e.store.admittedJobs()))
		}
		assertAuthenticated(t, events[0], rejection.CodeCommandNotInCatalogue, jobID(1), "system.info", 1, []string{}, sha256Hex([]byte("{}")))
	})
	t.Run("no trigger when snapshot satisfies minimum", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 3)
		e.serveEnvelopes(t, e.validEnvelope(t, mutateMap(nil, "catalogue_version", 2)))
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if e.trigger.callCount() != 0 {
			t.Errorf("trigger calls = %d, want 0", e.trigger.callCount())
		}
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admissions = %d, want 1", len(e.store.admittedJobs()))
		}
	})
}

func TestInBatchDuplicates(t *testing.T) {
	t.Run("duplicate job_id second occurrence replay first proceeds", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		first := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(1)), mutateMap(nil, "nonce", nonceFor(1))))
		second := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(1)), mutateMap(nil, "nonce", nonceFor(2))))
		e.serveEnvelopes(t, first, second)
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admissions = %d, want 1", len(e.store.admittedJobs()))
		}
		events := e.faudit.snapshot()
		if len(events) != 1 {
			t.Fatalf("events = %d, want 1", len(events))
		}
		assertAuthenticated(t, events[0], rejection.CodeJobReplay, jobID(1), "system.info", 0, []string{}, sha256Hex([]byte("{}")))
		if dup := p.Snapshot().JobsDuplicate; dup != 1 {
			t.Errorf("jobs_duplicate = %d, want 1", dup)
		}
	})
	t.Run("duplicate nonce under different job_id", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		first := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(1)), mutateMap(nil, "nonce", nonceFor(1))))
		second := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(2)), mutateMap(nil, "nonce", nonceFor(1))))
		e.serveEnvelopes(t, first, second)
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admissions = %d, want 1", len(e.store.admittedJobs()))
		}
		events := e.faudit.snapshot()
		if len(events) != 1 {
			t.Fatalf("events = %d, want 1", len(events))
		}
		assertAuthenticated(t, events[0], rejection.CodeJobReplay, jobID(2), "system.info", 0, []string{}, sha256Hex([]byte("{}")))
	})
	t.Run("exact duplicate envelope", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		envBytes := e.validEnvelope(t, nil)
		e.serveEnvelopes(t, envBytes, envBytes)
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if len(e.store.admittedJobs()) != 1 || len(e.faudit.snapshot()) != 1 {
			t.Fatalf("admissions/events = %d/%d, want 1/1", len(e.store.admittedJobs()), len(e.faudit.snapshot()))
		}
		assertAuthenticated(t, e.faudit.snapshot()[0], rejection.CodeJobReplay, jobID(1), "system.info", 0, []string{}, sha256Hex([]byte("{}")))
	})
}

func TestStoreOutcomes(t *testing.T) {
	setup := func(t *testing.T, script func(job VerifiedJob) (Admission, error), n int) (*env, *Poller) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		e.store.script = script
		var envs [][]byte
		for i := 1; i <= n; i++ {
			envs = append(envs, e.validEnvelope(t, combine(
				mutateMap(nil, "job_id", jobID(i)),
				mutateMap(nil, "nonce", nonceFor(i)),
			)))
		}
		e.serveEnvelopes(t, envs...)
		return e, e.buildPoller(t)
	}

	t.Run("DuplicateKnown audits job_replay once and does not re-admit", func(t *testing.T) {
		e, p := setup(t, func(VerifiedJob) (Admission, error) { return DuplicateKnown, nil }, 1)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if e.store.callCount() != 1 || len(e.store.admittedJobs()) != 0 {
			t.Fatalf("calls/admissions = %d/%d, want 1/0", e.store.callCount(), len(e.store.admittedJobs()))
		}
		events := e.faudit.snapshot()
		if len(events) != 1 {
			t.Fatalf("events = %d, want exactly 1 per delivery attempt", len(events))
		}
		assertAuthenticated(t, events[0], rejection.CodeJobReplay, jobID(1), "system.info", 1, []string{}, sha256Hex([]byte("{}")))
		snap := p.Snapshot()
		if snap.JobsDuplicate != 1 || snap.JobsAccepted != 0 {
			t.Errorf("status duplicate/accepted = %d/%d, want 1/0", snap.JobsDuplicate, snap.JobsAccepted)
		}
		// Redelivery across polls audits once per attempt.
		_ = mustPoll(t, p)
		if len(e.faudit.snapshot()) != 2 {
			t.Errorf("events after redelivery = %d, want 2 (one per attempt)", len(e.faudit.snapshot()))
		}
	})
	t.Run("DuplicateConflict audits job_replay once original unaffected", func(t *testing.T) {
		e, p := setup(t, func(VerifiedJob) (Admission, error) { return DuplicateConflict, nil }, 1)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		events := e.faudit.snapshot()
		if len(events) != 1 {
			t.Fatalf("events = %d, want 1", len(events))
		}
		assertAuthenticated(t, events[0], rejection.CodeJobReplay, jobID(1), "system.info", 1, []string{}, sha256Hex([]byte("{}")))
		if len(e.store.admittedJobs()) != 0 {
			t.Errorf("admissions = %d, want 0", len(e.store.admittedJobs()))
		}
	})
	t.Run("QueueFull defers without audit and stops batch in order", func(t *testing.T) {
		e, p := setup(t, func(VerifiedJob) (Admission, error) { return QueueFull, nil }, 3)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q, want success (processed exchange)", outcome)
		}
		if e.store.callCount() != 1 {
			t.Errorf("store calls = %d, want 1 (batch stops at full point)", e.store.callCount())
		}
		if len(e.faudit.snapshot()) != 0 {
			t.Errorf("events = %+v, want none for deferred jobs", e.faudit.snapshot())
		}
		if deferred := p.Snapshot().JobsDeferred; deferred != 3 {
			t.Errorf("jobs_deferred = %d, want 3 (queue-full job + unprocessed remainder)", deferred)
		}
	})
	t.Run("store error defers stops batch and backs off", func(t *testing.T) {
		e, p := setup(t, func(VerifiedJob) (Admission, error) {
			return Admitted, rejection.New(rejection.CodeJobStateInvalid, "job state is invalid")
		}, 2)
		outcome := mustPoll(t, p)
		if outcome != outcomeStoreError {
			t.Fatalf("outcome = %q, want store_error", outcome)
		}
		if e.store.callCount() != 1 {
			t.Errorf("store calls = %d, want 1 (batch stops)", e.store.callCount())
		}
		if len(e.faudit.snapshot()) != 0 {
			t.Errorf("events = %+v, want none (deferred, not rejected)", e.faudit.snapshot())
		}
		if !strings.Contains(e.stderr.String(), rejection.CodeJobStateInvalid) {
			t.Errorf("stderr = %q, want job_state_invalid code", e.stderr.String())
		}
		snap := p.Snapshot()
		if snap.JobsDeferred != 2 {
			t.Errorf("jobs_deferred = %d, want 2", snap.JobsDeferred)
		}
		if snap.ConsecutiveFailures != 1 {
			t.Errorf("consecutive failures = %d, want 1 (backs off)", snap.ConsecutiveFailures)
		}
	})
	t.Run("unknown admission value treated as store error deferral", func(t *testing.T) {
		e, p := setup(t, func(VerifiedJob) (Admission, error) { return Admission(99), nil }, 1)
		if outcome := mustPoll(t, p); outcome != outcomeStoreError {
			t.Fatalf("outcome = %q, want store_error", outcome)
		}
		if len(e.faudit.snapshot()) != 0 {
			t.Errorf("events = %+v, want none", e.faudit.snapshot())
		}
	})
}

func TestMultiFaultEarliestStep(t *testing.T) {
	otherMachine := "11111111-2222-4333-8444-555555555555"
	cases := []negCase{
		{
			name: "wrong target and policy forbidden reports wrong target",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				e.writePolicy(t, "read-only", []string{"system.info"}, "")
			},
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, combine(
					mutateMap(nil, "machine_id", otherMachine),
					mutateMap(nil, "command_id", "test.echo"),
				))
			},
			code: rejection.CodeJobWrongTarget, shape: "auth", catVer: 0, commandID: "test.echo",
		},
		{
			name: "expired and unknown command reports expired",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, combine(
					mutateMap(nil, "command_id", "test.invented"),
					func(m map[string]any) { timeMut(e, -3600*time.Second, -3000*time.Second)(m) },
					// expires now-3000 is beyond skew; lifetime 600
				))
			},
			code: rejection.CodeJobExpired, shape: "auth", catVer: 0, commandID: "test.invented",
		},
		{
			name: "sensitive and bad parameters reports sensitive",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, combine(
					mutateMap(nil, "command_id", "test.sensitive"),
					mutateMap(nil, "parameters", map[string]any{"bogus": 1}),
				))
			},
			code: rejection.CodePolicySensitiveNotAuthorised, shape: "auth", catVer: 1, commandID: "test.sensitive",
			params: `{"bogus":1}`, names: []string{"bogus"},
		},
		{
			name: "unknown key and expired reports unknown key",
			envelope: func(t *testing.T, e *env) []byte {
				return e.jobEnvelope(t, func(m map[string]any) { timeMut(e, -3600*time.Second, -3000*time.Second)(m) }, unknownTestKey())
			},
			code: rejection.CodeJobUnknownKey, shape: "unauth",
		},
		{
			name: "wrong target and expired reports wrong target",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, combine(
					mutateMap(nil, "machine_id", otherMachine),
					func(m map[string]any) { timeMut(e, -3600*time.Second, -3000*time.Second)(m) },
				))
			},
			code: rejection.CodeJobWrongTarget, shape: "auth", catVer: 0,
		},
		{
			name: "lifetime invalid and wrong target reports job_invalid",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, combine(
					mutateMap(nil, "machine_id", otherMachine),
					func(m map[string]any) { timeMut(e, -3601*time.Second, 0)(m) },
				))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		{
			name: "invented (absent and unimplemented) reports not in catalogue",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.invented"))
			},
			code: rejection.CodeCommandNotInCatalogue, shape: "auth", catVer: 1, commandID: "test.invented",
		},
		{
			name: "declared unimplemented and policy forbidden reports not implemented",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				e.writePolicy(t, "read-only", []string{"system.info"}, "")
			},
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.pending"))
			},
			code: rejection.CodeCommandNotImplemented, shape: "auth", catVer: 1, commandID: "test.pending",
		},
		{
			name: "platform mismatch and bad parameters reports platform",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, combine(
					mutateMap(nil, "command_id", "test.windows"),
					mutateMap(nil, "parameters", map[string]any{"bogus": 1}),
				))
			},
			code: rejection.CodePlatformNotSupported, shape: "auth", catVer: 1, commandID: "test.windows", params: `{"bogus":1}`, names: []string{"bogus"},
		},
		{
			name: "catalogue missing and policy missing reports catalogue missing",
			setup: func(t *testing.T, e *env) {
				if err := os.Remove(e.policyPath); err != nil {
					t.Fatal(err)
				}
			},
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, nil) },
			code:     rejection.CodeCatalogueMissing, shape: "auth", catVer: 0,
		},
		{
			name: "policy missing and bad parameters reports policy missing",
			setup: func(t *testing.T, e *env) {
				e.publishStandard(t, 1)
				if err := os.Remove(e.policyPath); err != nil {
					t.Fatal(err)
				}
			},
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "parameters", map[string]any{"bogus": 1}))
			},
			code: rejection.CodePolicyMissing, shape: "auth", catVer: 1, params: `{"bogus":1}`, names: []string{"bogus"},
		},
		{
			name: "payloadType wrong and unknown key reports job_invalid",
			envelope: func(t *testing.T, e *env) []byte {
				return signEnvelopeRaw(unknownTestKey(), "application/vnd.sealrun.catalogue.v1+json", e.payloadBytes(t, nil))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
	}
	runNegCases(t, cases)

	// Tampered payload that is also broken JSON: signature step
	// (3) precedes payload parsing (4).
	t.Run("tampered broken JSON reports signature invalid", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		raw := e.validEnvelope(t, nil)
		var envMap map[string]any
		if err := json.Unmarshal(raw, &envMap); err != nil {
			t.Fatal(err)
		}
		envMap["payload"] = base64.StdEncoding.EncodeToString([]byte("{broken json"))
		broken, err := json.Marshal(envMap)
		if err != nil {
			t.Fatal(err)
		}
		e.serveEnvelopes(t, broken)
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		events := e.faudit.snapshot()
		if len(events) != 1 {
			t.Fatalf("events = %d, want 1", len(events))
		}
		assertUnauthenticated(t, events[0], rejection.CodeJobSignatureInvalid)
	})

	// In-batch duplicate where the second copy is expired:
	// temporal (6) precedes in-batch replay (7).
	t.Run("duplicate second copy expired reports expired", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		first := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(1)), mutateMap(nil, "nonce", nonceFor(1))))
		second := e.validEnvelope(t, combine(
			mutateMap(nil, "job_id", jobID(1)),
			mutateMap(nil, "nonce", nonceFor(2)),
			func(m map[string]any) { timeMut(e, -3600*time.Second, -3000*time.Second)(m) },
		))
		e.serveEnvelopes(t, first, second)
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if len(e.store.admittedJobs()) != 1 {
			t.Fatalf("admissions = %d, want 1", len(e.store.admittedJobs()))
		}
		events := e.faudit.snapshot()
		if len(events) != 1 {
			t.Fatalf("events = %d, want 1", len(events))
		}
		assertAuthenticated(t, events[0], rejection.CodeJobExpired, jobID(1), "system.info", 0, []string{}, sha256Hex([]byte("{}")))
	})
}

func TestPolicyLoaderSeamCountsFreshLoads(t *testing.T) {
	// A counting loader proves policy is loaded fresh per batch
	// (once per batch on first step-11 use, never cached across
	// polls) through the same policy.Authorize path.
	e := newEnv(t)
	e.publishStandard(t, 1)
	loads := 0
	p, err := NewPoller(Deps{
		Client:              e.client,
		Store:               e.store,
		Audit:               e.faudit,
		MachineID:           e.id.MachineID,
		JobSigningPublicKey: pubOf(jobSigningTestKey()),
		JobSigningKeyID:     keyIDOf(jobSigningTestKey()),
		Holder:              e.source,
		Registry:            e.registry,
		PolicyLoader: func() (*policy.Policy, error) {
			loads++
			return policy.Load(e.policyPath)
		},
		Config: e.cfg,
		Stderr: e.stderr,
		Now:    e.nowFn,
		GOOS:   "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		e.serveEnvelopes(t, e.validEnvelope(t, combine(
			mutateMap(nil, "job_id", jobID(i)),
			mutateMap(nil, "nonce", nonceFor(i)),
		)))
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("poll %d outcome = %q", i, outcome)
		}
	}
	if loads != 3 {
		t.Errorf("policy loads = %d, want 3 (fresh per batch)", loads)
	}
	if len(e.store.admittedJobs()) != 3 {
		t.Errorf("admissions = %d, want 3", len(e.store.admittedJobs()))
	}
	// Context sanity: a cancelled context admits nothing further.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := e.store.callCount()
	out := p.PollOnce(ctx)
	if out == outcomeSuccess && e.store.callCount() != before {
		t.Errorf("cancelled poll admitted jobs")
	}
}
