package jobs

// Phase-4B long-operation pipeline tests (issue #69 steps
// 20c-20f): a fake long command wired through injected future
// contracts proves refusal ordering (channel/window/conflict
// consume no authorisation), burst-1 sensitive rate limiting,
// execute_at computation, and the step-20c binding-only
// redelivery short-circuit. Scenario names and codes execute
// the pipeline rows of spec/contracts/operations-vectors.json.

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
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
)

const longServiceSchema = `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":128}},"required":["service_name"],"additional_properties":false}`
const longRebootSchema = `{"type":"object","properties":{"delay_seconds":{"type":"integer","minimum":60,"maximum":604800},"reason_code":{"type":"string","enum":["maintenance","updates","operator_request"]}},"required":[],"additional_properties":false}`

func longFormat2Command(id, risk, sensitivity, schema string, timeout, output int) string {
	return fmt.Sprintf(`{"id":%q,"platforms":["linux","windows"],"risk":%q,"max_timeout_seconds":%d,"parameters":%s,"schema_version":1,"data_sensitivity":%q,"max_output_bytes":%d}`,
		id, risk, timeout, schema, sensitivity, output)
}

const longCancelSchema = `{"type":"object","properties":{"operation_id":{"type":"string","min_length":1,"max_length":36}},"required":["operation_id"],"additional_properties":false}`

const longUpdatesSchema = `{"type":"object","properties":{"update_ids":{"type":"array","items":{"type":"string","min_length":1,"max_length":256},"min_items":1,"max_items":200},"reboot_policy":{"type":"string","enum":["never","if_required_in_window","schedule_separately"]},"max_duration_minutes":{"type":"integer","minimum":15,"maximum":720}},"required":["update_ids"],"additional_properties":false}`

func longCommandsRaw() string {
	return "[" + strings.Join([]string{
		longFormat2Command("service.start", "sensitive", "operational", longServiceSchema, 120, 16384),
		longFormat2Command("service.stop", "sensitive", "operational", longServiceSchema, 120, 16384),
		longFormat2Command("service.restart", "sensitive", "operational", longServiceSchema, 120, 16384),
		longFormat2Command("system.reboot", "sensitive", "operational", longRebootSchema, 30, 16384),
		longFormat2Command("system.reboot_cancel", "operate", "operational", longCancelSchema, 30, 16384),
		longFormat2Command("updates.install", "sensitive", "operational", longUpdatesSchema, 120, 131072),
	}, ",") + "]"
}

type longSetup struct {
	next        *fakeNextStage
	manager     *operations.Manager
	redelivered int
}

func setupLong(t *testing.T, e *env, policyYAML string, optedIn bool) *longSetup {
	t.Helper()
	// Issue #70: service.start/system.reboot are production
	// contracts now; combine production with the remaining
	// future entries so updates.install stays available.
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
	for _, id := range []string{"service.start", "service.stop", "service.restart", "system.reboot", "system.reboot_cancel", "updates.install"} {
		if _, ok := e.registry.Lookup(id); !ok {
			if err := e.registry.Register(fakeCommand{id: id}); err != nil {
				t.Fatal(err)
			}
		}
	}
	payload := []byte(fmt.Sprintf(`{"format_version":2,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":%s}`, longCommandsRaw()))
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
	setup := &longSetup{next: next, manager: manager}
	e.operationRedelivered = func(_ context.Context, _ string) error {
		setup.redelivered++
		return nil
	}
	return setup
}

func longAuth(t *testing.T, e *env, jobID, command, params, authID, nonceSeed string, issuedAt, expiresAt time.Time) []byte {
	t.Helper()
	digest, _, err := operatorauth.ParametersDigest(json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  authID,
		"machine_id":        e.id.MachineID,
		"job_id":            jobID,
		"command_id":        command,
		"parameters_sha256": digest,
		"catalogue_version": 1,
		"issued_at":         issuedAt.UTC().Format(time.RFC3339),
		"expires_at":        expiresAt.UTC().Format(time.RFC3339),
		"nonce":             authNonce(nonceSeed),
		"operator_key_id":   keyIDOf(operatorTestKey()),
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return signEnvelopeRaw(operatorTestKey(), operatorauth.PayloadType, raw)
}

func longJob(t *testing.T, e *env, jobID, command, params string, authEnv []byte, n int) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = command
		m["job_id"] = jobID
		m["nonce"] = fmt.Sprintf("%064x", n+7000)
		m["parameters"] = json.RawMessage(params)
		if authEnv != nil {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}
	})
}

func authUnconsumed(t *testing.T, e *env, authID, nonceSeed string) {
	t.Helper()
	replayed, corrupt := e.operatorReplay.Check(authID, authNonce(nonceSeed))
	if corrupt || replayed {
		t.Fatalf("authorisation must be unconsumed (replayed=%v corrupt=%v)", replayed, corrupt)
	}
}

func lastRejectionCode(t *testing.T, e *env) string {
	t.Helper()
	events := e.faudit.snapshot()
	if len(events) == 0 {
		return ""
	}
	return events[len(events)-1].ReasonCode
}

const longTestAuthID = "66666666-6666-4666-8666-666666666666"
const longTestAuthID2 = "77777777-7777-4777-8777-777777777777"

func TestLongOperationPipelineVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../spec/contracts/operations-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Pipeline []struct {
			Name string `json:"name"`
			Code string `json:"code"`
		} `json:"pipeline"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("vectors: %v", err)
	}
	if len(file.Pipeline) == 0 {
		t.Fatal("operations vectors missing pipeline rows")
	}
	scenarios := map[string]func(t *testing.T) string{
		"fresh-no-optin": func(t *testing.T) string {
			e := newEnv(t)
			setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [sshd, other]\n", false)
			now := e.nowFn()
			auth := longAuth(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, longTestAuthID, "long-nonce-1", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, auth, 1))
			pollOnceExpect(t, e)
			authUnconsumed(t, e, longTestAuthID, "long-nonce-1")
			if len(setup.next.jobs) != 0 {
				t.Fatal("refused job must not reach the next stage")
			}
			return lastRejectionCode(t, e)
		},
		"fresh-window-closed": func(t *testing.T) string {
			e := newEnv(t)
			// Env now is Tuesday 10:05 UTC; the only window is
			// Tuesday 02:00-04:00, so execute_at (now) is closed.
			setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"02:00\"\n      end: \"04:00\"\n", true)
			now := e.nowFn()
			auth := longAuth(t, e, jobID(1), "system.reboot", `{"delay_seconds":3600,"reason_code":"operator_request"}`, longTestAuthID, "long-nonce-1", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot", `{"delay_seconds":3600,"reason_code":"operator_request"}`, auth, 1))
			pollOnceExpect(t, e)
			authUnconsumed(t, e, longTestAuthID, "long-nonce-1")
			return lastRejectionCode(t, e)
		},
		"fresh-delay-over-policy": func(t *testing.T) string {
			e := newEnv(t)
			setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"02:00\"\n      end: \"23:00\"\nreboot:\n  max_delay_seconds: 3600\n", true)
			now := e.nowFn()
			auth := longAuth(t, e, jobID(1), "system.reboot", `{"delay_seconds":7200,"reason_code":"operator_request"}`, longTestAuthID, "long-nonce-1", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot", `{"delay_seconds":7200,"reason_code":"operator_request"}`, auth, 1))
			pollOnceExpect(t, e)
			authUnconsumed(t, e, longTestAuthID, "long-nonce-1")
			return lastRejectionCode(t, e)
		},
		"fresh-conflict": func(t *testing.T) string {
			e := newEnv(t)
			setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [sshd, other]\noperations:\n  max_concurrent: 4\n", true)
			now := e.nowFn()
			// A running operation on the same service holds the lock.
			params := `{"service_name":"sshd"}`
			digest, _, _ := operatorauth.ParametersDigest(json.RawMessage(params))
			rec, err := setup.manager.CreateRecord(operations.CreateInput{
				OperationID: "88888888-8888-4888-8888-888888888888", Family: operations.FamilyServiceControl,
				CommandID: "service.start", JobID: "99999999-9999-4999-8999-999999999999",
				CatalogueVersion: 1, ParametersSHA256: digest,
				AuthorisationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
				State:           operations.StateAdmitted, Phase: "queued",
				ExecuteAt: now, AdmittedAt: now,
				LockKeySHA256: operations.LockKeySHA256(operations.LockKeyFor(operations.FamilyServiceControl, json.RawMessage(params))),
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := setup.manager.Transition(rec.OperationID, operations.StateRunning, "queued", nil, nil, now); err != nil {
				t.Fatal(err)
			}
			auth := longAuth(t, e, jobID(1), "service.start", params, longTestAuthID, "long-nonce-1", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.start", params, auth, 1))
			pollOnceExpect(t, e)
			authUnconsumed(t, e, longTestAuthID, "long-nonce-1")
			return lastRejectionCode(t, e)
		},
		"fresh-rate-limited": func(t *testing.T) string {
			e := newEnv(t)
			setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [sshd, other]\n", true)
			now := e.nowFn()
			p := e.buildPoller(t)
			auth1 := longAuth(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, longTestAuthID, "long-nonce-1", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.start", `{"service_name":"sshd"}`, auth1, 1))
			if outcome := mustPoll(t, p); outcome != outcomeSuccess {
				t.Fatalf("first poll outcome=%q", outcome)
			}
			if len(setup.next.jobs) != 1 {
				t.Fatalf("first job must be admitted, next=%d", len(setup.next.jobs))
			}
			auth2 := longAuth(t, e, jobID(2), "service.start", `{"service_name":"other"}`, longTestAuthID2, "long-nonce-2", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(2), "service.start", `{"service_name":"other"}`, auth2, 2))
			if outcome := mustPoll(t, p); outcome != outcomeSuccess {
				t.Fatalf("second poll outcome=%q", outcome)
			}
			// Burst 1 (phase 4B sensitive tightening): the
			// second admission inside the refill interval is
			// rate limited and keeps its authorisation.
			authUnconsumed(t, e, longTestAuthID2, "long-nonce-2")
			return lastRejectionCode(t, e)
		},
		"redelivery-identical": func(t *testing.T) string {
			_, _ = setupRedelivery(t, `{"service_name":"sshd"}`, `{"service_name":"sshd"}`)
			return ""
		},
		"redelivery-differing": func(t *testing.T) string {
			e, _ := setupRedelivery(t, `{"service_name":"sshd"}`, `{"service_name":"other"}`)
			return lastRejectionCode(t, e)
		},
		"service-start-denylisted": func(t *testing.T) string {
			e := newEnv(t)
			// The named service is allowlisted in policy but
			// denylisted compiled-in for this GOOS (dbus on
			// Linux, RpcSs on Windows; sealrun elsewhere):
			// the denylist wins (issue #70).
			deniedName := "sealrun"
			if runtime.GOOS == "linux" {
				deniedName = "dbus"
			} else if runtime.GOOS == "windows" {
				deniedName = "RpcSs"
			}
			setupLong(t, e, fmt.Sprintf("version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [%s]\n", deniedName), true)
			now := e.nowFn()
			params := fmt.Sprintf(`{"service_name":%q}`, deniedName)
			auth := longAuth(t, e, jobID(1), "service.start", params, longTestAuthID, "long-nonce-1", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.start", params, auth, 1))
			pollOnceExpect(t, e)
			authUnconsumed(t, e, longTestAuthID, "long-nonce-1")
			return lastRejectionCode(t, e)
		},
		"reboot-cancel-bad-operation-id": func(t *testing.T) string {
			e := newEnv(t)
			setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot_cancel]\n", true)
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot_cancel", `{"operation_id":"not-a-uuid"}`, nil, 1))
			pollOnceExpect(t, e)
			return lastRejectionCode(t, e)
		},
		"service-restart-conflict": func(t *testing.T) string {
			e := newEnv(t)
			setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.restart]\nsensitive_services: [sshd]\noperations:\n  max_concurrent: 4\n", true)
			now := e.nowFn()
			params := `{"service_name":"sshd"}`
			digest, _, _ := operatorauth.ParametersDigest(json.RawMessage(params))
			rec, err := setup.manager.CreateRecord(operations.CreateInput{
				OperationID: "88888888-8888-4888-8888-888888888888", Family: operations.FamilyServiceControl,
				CommandID: "service.start", JobID: "99999999-9999-4999-8999-999999999999",
				CatalogueVersion: 1, ParametersSHA256: digest,
				AuthorisationID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
				State:           operations.StateAdmitted, Phase: "queued",
				ExecuteAt: now, AdmittedAt: now,
				LockKeySHA256: operations.LockKeySHA256(operations.LockKeyFor(operations.FamilyServiceControl, json.RawMessage(params))),
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := setup.manager.Transition(rec.OperationID, operations.StateRunning, "queued", nil, nil, now); err != nil {
				t.Fatal(err)
			}
			auth := longAuth(t, e, jobID(1), "service.restart", params, longTestAuthID, "long-nonce-1", now.Add(-30*time.Second), now.Add(300*time.Second))
			e.serveEnvelopes(t, longJob(t, e, jobID(1), "service.restart", params, auth, 1))
			pollOnceExpect(t, e)
			authUnconsumed(t, e, longTestAuthID, "long-nonce-1")
			if len(setup.next.jobs) != 0 {
				t.Fatal("conflicted restart must not reach the next stage")
			}
			return lastRejectionCode(t, e)
		},
	}
	for _, row := range file.Pipeline {
		scenario, ok := scenarios[row.Name]
		if !ok {
			t.Fatalf("pipeline vector %q has no executing scenario", row.Name)
		}
		t.Run(row.Name, func(t *testing.T) {
			if got := scenario(t); got != row.Code {
				t.Fatalf("observed code %q, want %q", got, row.Code)
			}
		})
	}
}

// setupRedelivery builds the step-20c environment: a stored
// operation for jobID(1) bound to storedParams, its
// authorisation already reserved, and a redelivered job
// carrying presentedParams with an EXPIRED authorisation
// (step-19 temporal validity must be skipped; the static
// job-window containment still holds) and a stale freshness
// gate (must not be re-applied). It polls once.
func setupRedelivery(t *testing.T, storedParams, presentedParams string) (*env, *longSetup) {
	t.Helper()
	e := newEnv(t)
	setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [service.start]\nsensitive_services: [sshd, other]\n", true)
	now := e.nowFn()
	storedDigest, _, _ := operatorauth.ParametersDigest(json.RawMessage(storedParams))
	opID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	if _, err := setup.manager.CreateRecord(operations.CreateInput{
		OperationID: opID, Family: operations.FamilyServiceControl,
		CommandID: "service.start", JobID: jobID(1),
		CatalogueVersion: 1, ParametersSHA256: storedDigest,
		AuthorisationID: longTestAuthID,
		State:           operations.StateAdmitted, Phase: "queued",
		ExecuteAt: now, AdmittedAt: now,
		LockKeySHA256: operations.LockKeySHA256(operations.LockKeyFor(operations.FamilyServiceControl, json.RawMessage(storedParams))),
	}); err != nil {
		t.Fatal(err)
	}
	// The authorisation was consumed at first admission.
	if _, err := e.operatorReplay.Reserve(operatorauth.Record{
		AuthorisationID: longTestAuthID, Nonce: authNonce("long-nonce-1"),
		JobID: jobID(1), OperatorKeyID: keyIDOf(operatorTestKey()),
		ExpiresAt:    now.Add(-100 * time.Second).UTC().Format(time.RFC3339),
		ReservedAt:   now.Add(-300 * time.Second).UTC().Format(time.RFC3339),
		OutcomeStage: operatorauth.OutcomeReserved,
	}); err != nil {
		t.Fatal(err)
	}
	e.sensitiveFresh = func() bool { return false }
	// Expired-but-contained authorisation for the presented job.
	auth := longAuth(t, e, jobID(1), "service.start", presentedParams, longTestAuthID, "long-nonce-1",
		now.Add(-300*time.Second), now.Add(-100*time.Second))
	job := e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "service.start"
		m["job_id"] = jobID(1)
		m["nonce"] = fmt.Sprintf("%064x", 7001)
		m["parameters"] = json.RawMessage(presentedParams)
		m["operator_authorisation"] = json.RawMessage(auth)
		m["issued_at"] = now.Add(-400 * time.Second).UTC().Format(time.RFC3339)
		m["expires_at"] = now.Add(600 * time.Second).UTC().Format(time.RFC3339)
	})
	e.serveEnvelopes(t, job)
	pollOnceExpect(t, e)
	if presentedParams == storedParams {
		if setup.redelivered != 1 {
			t.Fatalf("redelivery hook calls=%d want 1", setup.redelivered)
		}
		if len(setup.next.jobs) != 0 {
			t.Fatal("redelivery must not reach the next stage (no second reservation/registration)")
		}
	} else {
		if setup.redelivered != 0 {
			t.Fatal("differing redelivery must not call the hook")
		}
	}
	return e, setup
}

func TestLongOperationFreshAdmissionExecuteAt(t *testing.T) {
	e := newEnv(t)
	setup := setupLong(t, e, "version: 3\nmode: operate\nallowed_commands: [system.reboot]\noperations:\n  maintenance_windows:\n    - days: [tue]\n      start: \"02:00\"\n      end: \"23:00\"\n", true)
	now := e.nowFn()
	auth := longAuth(t, e, jobID(1), "system.reboot", `{"delay_seconds":3600,"reason_code":"operator_request"}`, longTestAuthID, "long-nonce-1", now.Add(-30*time.Second), now.Add(300*time.Second))
	e.serveEnvelopes(t, longJob(t, e, jobID(1), "system.reboot", `{"delay_seconds":3600,"reason_code":"operator_request"}`, auth, 1))
	pollOnceExpect(t, e)
	if len(setup.next.jobs) != 1 {
		t.Fatalf("next stage jobs=%d, audit=%v", len(setup.next.jobs), e.faudit.snapshot())
	}
	got := setup.next.jobs[0].OperationExecuteAt
	want := now.UTC().Truncate(time.Second).Add(time.Hour)
	if !got.Equal(want) {
		t.Fatalf("OperationExecuteAt=%v want %v", got, want)
	}
}
