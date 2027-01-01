package jobs

// Issue #41 pipeline tests for service.restart through the
// real poller: steps 11a/11b/12/12b/13-21. The fake next stage
// stands at the helper boundary: every refusal asserts it
// received zero jobs (in production wiring that is zero
// helper requests), exactly one audit entry with the pinned
// code, and that no read-only admission happened.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const serviceRestartSchema = `{"type":"object","properties":{"service_name":{"type":"string","min_length":1,"max_length":128}},"required":["service_name"],"additional_properties":false}`

func serviceRestartCommandsRaw() string {
	return "[" + strings.Join([]string{
		commandRaw("test.info", `["linux","windows"]`, "read-only", 30, schemaSysInfo),
		commandRaw("service.restart", `["linux","windows"]`, "sensitive", 30, serviceRestartSchema),
	}, ",") + "]"
}

func writeServiceRestartPolicy(t *testing.T, e *env, mode string, allowed, services []string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 1\nmode: " + mode + "\nallowed_commands:\n")
	for _, id := range allowed {
		b.WriteString("  - " + id + "\n")
	}
	if services != nil {
		b.WriteString("sensitive_services:\n")
		for _, name := range services {
			fmt.Fprintf(&b, "  - %s\n", name)
		}
	}
	b.WriteString("limits:\n  max_parallel_jobs: 1\n  default_timeout_seconds: 10\n  max_timeout_seconds: 20\n  max_output_bytes: 1048576\n")
	if err := os.WriteFile(e.policyPath, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// setupServiceRestart wires the exact catalogue declaration,
// operate policy allowing sshd, operator anchors and a fresh
// replay store, with a fake next stage at the helper boundary.
func setupServiceRestart(t *testing.T, e *env) *fakeNextStage {
	t.Helper()
	if _, ok := e.registry.Lookup("service.restart"); !ok {
		if err := e.registry.Register(fakeCommand{id: "service.restart"}); err != nil {
			t.Fatal(err)
		}
	}
	e.publishCatalogue(t, 1, serviceRestartCommandsRaw())
	writeServiceRestartPolicy(t, e, "operate",
		[]string{"test.info", "service.restart"}, []string{"sshd", "Spooler"})
	e.operatorAnchors = operatorauth.NewAnchorStore([]operatorauth.Anchor{
		{Role: "operator", KeyID: keyIDOf(operatorTestKey()), PublicKey: pubOf(operatorTestKey())},
	})
	replay, err := operatorauth.OpenReplayStore(e.stateDir, e.nowFn)
	if err != nil {
		t.Fatal(err)
	}
	e.operatorReplay = replay
	fake := &fakeNextStage{}
	e.sensitiveNext = fake
	return fake
}

func serviceRestartDigest(t *testing.T, name string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"service_name": name})
	if err != nil {
		t.Fatal(err)
	}
	digest, _, err := operatorauth.ParametersDigest(raw)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

// restartAuthPayloadMap builds a correctly bound authorisation
// payload for jobID(1)/sshd at catalogue 1.
func restartAuthPayloadMap(t *testing.T, e *env) map[string]any {
	t.Helper()
	now := e.nowFn()
	return map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  "00000000-0000-4000-8000-0000000000d1",
		"machine_id":        e.id.MachineID,
		"job_id":            jobID(1),
		"command_id":        "service.restart",
		"parameters_sha256": serviceRestartDigest(t, "sshd"),
		"catalogue_version": 1,
		"issued_at":         now.Add(-30 * time.Second).UTC().Format(time.RFC3339),
		"expires_at":        now.Add(300 * time.Second).UTC().Format(time.RFC3339),
		"nonce":             authNonce("restart-nonce-1"),
		"operator_key_id":   keyIDOf(operatorTestKey()),
	}
}

func signRestartAuth(t *testing.T, e *env, priv ed25519.PrivateKey, mutate func(map[string]any)) []byte {
	t.Helper()
	m := restartAuthPayloadMap(t, e)
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return signEnvelopeRaw(priv, operatorauth.PayloadType, raw)
}

// restartJobEnvelope builds a signed service.restart job for
// the given service name (authEnv nil = field absent).
func restartJobEnvelope(t *testing.T, e *env, name string, authEnv []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "service.restart"
		m["parameters"] = map[string]any{"service_name": name}
		if authEnv != nil {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}
		if mutate != nil {
			mutate(m)
		}
	})
}

func assertRestartRejection(t *testing.T, e *env, fake *fakeNextStage, wantCode string) {
	t.Helper()
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1: %+v", len(events), events)
	}
	if events[0].ReasonCode != wantCode {
		t.Fatalf("audit code = %q, want %q", events[0].ReasonCode, wantCode)
	}
	assertNothingDispatched(t, e, fake)
}

func TestServiceRestartHappyPathHandsToNextStage(t *testing.T) {
	e := newEnv(t)
	fake := setupServiceRestart(t, e)
	authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
	pollOnceExpect(t, e)
	got := fake.received()
	if len(got) != 1 {
		t.Fatalf("next stage received %d, want 1", len(got))
	}
	job := got[0]
	if job.CommandID != "service.restart" || job.JobID != jobID(1) || job.MachineID != e.id.MachineID {
		t.Errorf("handed identity = %+v", job)
	}
	if job.ParametersSHA256 != serviceRestartDigest(t, "sshd") {
		t.Errorf("digest = %q", job.ParametersSHA256)
	}
	if !bytes.Equal(job.OperatorAuthorisation, authEnv) {
		t.Error("envelope bytes not transported byte-identical")
	}
	if job.JobNonce != nonceFor(1) {
		t.Errorf("job nonce = %q, want %q", job.JobNonce, nonceFor(1))
	}
	if job.AuthorisationID != "00000000-0000-4000-8000-0000000000d1" {
		t.Errorf("authorisation_id = %q", job.AuthorisationID)
	}
	if events := e.faudit.snapshot(); len(events) != 0 {
		t.Errorf("audit events = %d, want 0 (accepted hand-over)", len(events))
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Error("sensitive job reached the read-only store")
	}
}

func TestServiceRestartAuthorisationNegatives(t *testing.T) {
	t.Run("missing authorisation, helper untouched, name nowhere", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		const secretName = "svc-secret-9"
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, []string{secretName})
		e.serveEnvelopes(t, restartJobEnvelope(t, e, secretName, nil, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationMissing)
		assertNoSecrets(t, e, secretName)
		if e.operatorReplay.Count() != 0 {
			t.Error("missing case reserved something")
		}
	})
	t.Run("read-only job carrying authorisation is mismatch", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, e.validEnvelope(t, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationMismatch)
	})
	t.Run("null authorisation is job_invalid", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", nil, func(m map[string]any) {
			m["operator_authorisation"] = nil
		}))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeJobInvalid)
	})
	roots := []struct {
		name string
		key  func(t *testing.T, e *env) ed25519.PrivateKey
	}{
		{"job-signing key", func(t *testing.T, e *env) ed25519.PrivateKey { return jobSigningTestKey() }},
		{"catalogue key", func(t *testing.T, e *env) ed25519.PrivateKey { return catalogueTestKey() }},
		{"machine identity key", func(t *testing.T, e *env) ed25519.PrivateKey { return e.id.PrivateKey }},
		{"unknown key", func(t *testing.T, e *env) ed25519.PrivateKey { return unknownTestKey() }},
	}
	for _, root := range roots {
		t.Run("signed by "+root.name+" is unknown_key", func(t *testing.T) {
			e := newEnv(t)
			fake := setupServiceRestart(t, e)
			priv := root.key(t, e)
			authEnv := signRestartAuth(t, e, priv, func(m map[string]any) {
				m["operator_key_id"] = keyIDOf(priv)
			})
			e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
			pollOnceExpect(t, e)
			assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationUnknownKey)
		})
	}
	t.Run("tampered payload byte is invalid", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		raw := signRestartAuth(t, e, operatorTestKey(), nil)
		var envMap map[string]any
		if err := json.Unmarshal(raw, &envMap); err != nil {
			t.Fatal(err)
		}
		payload, _ := base64.StdEncoding.DecodeString(envMap["payload"].(string))
		payload[len(payload)-3] ^= 0x01
		envMap["payload"] = base64.StdEncoding.EncodeToString(payload)
		tampered, _ := json.Marshal(envMap)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", tampered, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationInvalid)
	})
	t.Run("two signatures is invalid", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		raw := signRestartAuth(t, e, operatorTestKey(), nil)
		var envMap map[string]any
		if err := json.Unmarshal(raw, &envMap); err != nil {
			t.Fatal(err)
		}
		sigs := envMap["signatures"].([]any)
		envMap["signatures"] = append(sigs, sigs[0])
		two, _ := json.Marshal(envMap)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", two, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationInvalid)
	})
	t.Run("bad base64 payload is invalid", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		raw := signRestartAuth(t, e, operatorTestKey(), nil)
		var envMap map[string]any
		if err := json.Unmarshal(raw, &envMap); err != nil {
			t.Fatal(err)
		}
		envMap["payload"] = "!!!not-base64!!!"
		bad, _ := json.Marshal(envMap)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", bad, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationInvalid)
	})
	t.Run("lifetime 901s is invalid however valid the signature", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		now := e.nowFn()
		authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
			m["issued_at"] = now.Add(-30 * time.Second).UTC().Format(time.RFC3339)
			m["expires_at"] = now.Add(871 * time.Second).UTC().Format(time.RFC3339)
		})
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationInvalid)
	})
	t.Run("lifetime exactly 900s verifies", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		now := e.nowFn()
		authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
			m["issued_at"] = now.Add(-30 * time.Second).UTC().Format(time.RFC3339)
			m["expires_at"] = now.Add(870 * time.Second).UTC().Format(time.RFC3339)
		})
		// Wider job window so containment holds at 900s.
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, func(m map[string]any) {
			m["expires_at"] = now.Add(1000 * time.Second).UTC().Format(time.RFC3339)
		}))
		pollOnceExpect(t, e)
		if len(fake.received()) != 1 {
			t.Fatalf("900s lifetime received %d, want 1", len(fake.received()))
		}
	})
}

func TestServiceRestartBindingMismatches(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(m map[string]any)
	}{
		{"wrong machine", func(m map[string]any) { m["machine_id"] = "00000000-0000-4000-8000-000000000099" }},
		{"wrong job", func(m map[string]any) { m["job_id"] = jobID(9) }},
		{"wrong command", func(m map[string]any) { m["command_id"] = "test.other" }},
		{"stale catalogue version", func(m map[string]any) { m["catalogue_version"] = 2 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			fake := setupServiceRestart(t, e)
			authEnv := signRestartAuth(t, e, operatorTestKey(), tc.mutate)
			e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
			pollOnceExpect(t, e)
			assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationMismatch)
			if e.operatorReplay.Count() != 0 {
				t.Error("mismatch reserved an authorisation")
			}
		})
	}
	t.Run("altered service name digest mismatch", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, []string{"sshd", "other1"})
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil) // digest for sshd
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "other1", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationMismatch)
	})
	t.Run("snapshot advanced past authorised catalogue", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		e.publishCatalogue(t, 2, serviceRestartCommandsRaw())
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil) // pins catalogue 1
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationMismatch)
	})
	t.Run("re-serialised same effective parameters still verify", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		now := e.nowFn()
		// Hand-built payload: parameters object with internal
		// whitespace — the same effective value, hence the
		// same canonical digest and the same authorisation.
		rawPayload := fmt.Sprintf(`{"protocol_version":"1","job_id":%q,"machine_id":%q,"command_id":"service.restart","parameters":{"service_name":  "sshd" },"nonce":%q,"issued_at":%q,"expires_at":%q,"catalogue_version":1,"operator_authorisation":%s}`,
			jobID(1), e.id.MachineID, nonceFor(1),
			now.Add(-60*time.Second).UTC().Format(time.RFC3339),
			now.Add(540*time.Second).UTC().Format(time.RFC3339), string(authEnv))
		e.serveEnvelopes(t, signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(rawPayload)))
		pollOnceExpect(t, e)
		if len(fake.received()) != 1 {
			t.Fatalf("re-serialised parameters received %d, want 1", len(fake.received()))
		}
		// Known-answer canonical digest, computed independently.
		sum := sha256.Sum256([]byte(`{"service_name":"sshd"}`))
		if got := fake.received()[0].ParametersSHA256; got != hex.EncodeToString(sum[:]) {
			t.Errorf("digest = %q, want canonical %q", got, hex.EncodeToString(sum[:]))
		}
	})
	t.Run("transplanted authorisation under another job is mismatch", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil) // bound to job 1
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, func(m map[string]any) {
			m["job_id"] = jobID(2)
			m["nonce"] = nonceFor(2)
		}))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationMismatch)
	})
}

func TestServiceRestartTemporalBoundaries(t *testing.T) {
	t.Run("expired beyond skew", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil) // expires now+300
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		e.setNow(e.nowFn().Add(421 * time.Second)) // past expiry+120, job still valid
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationExpired)
	})
	t.Run("exactly at expiry+120s still verifies", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		e.setNow(e.nowFn().Add(420 * time.Second))
		pollOnceExpect(t, e)
		if len(fake.received()) != 1 {
			t.Fatalf("at expiry+120 received %d, want 1", len(fake.received()))
		}
	})
	t.Run("future issued beyond skew", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		now := e.nowFn()
		authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
			m["issued_at"] = now.Add(121 * time.Second).UTC().Format(time.RFC3339)
			m["expires_at"] = now.Add(500 * time.Second).UTC().Format(time.RFC3339)
		})
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeOperatorAuthorisationExpired)
	})
	t.Run("future issued exactly at skew verifies", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		now := e.nowFn()
		authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
			m["issued_at"] = now.Add(120 * time.Second).UTC().Format(time.RFC3339)
			m["expires_at"] = now.Add(500 * time.Second).UTC().Format(time.RFC3339)
		})
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		if len(fake.received()) != 1 {
			t.Fatalf("at issued+120 received %d, want 1", len(fake.received()))
		}
	})
}

func TestServiceRestartPolicyVetoesAndPrecedence(t *testing.T) {
	t.Run("read-only mode with fully valid authorisation", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "read-only", []string{"test.info", "service.restart"}, []string{"sshd"})
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodePolicySensitiveNotAuthorised)
		if e.operatorReplay.Count() != 0 {
			t.Error("policy veto still reserved the authorisation")
		}
	})
	t.Run("command not in allowed_commands", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info"}, []string{"sshd"})
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodePolicyCommandNotAllowed)
	})
	t.Run("service absent from sensitive_services", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, []string{"ntpd"})
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodePolicySensitiveNotAuthorised)
		if e.operatorReplay.Count() != 0 {
			t.Error("12b veto still reserved the authorisation")
		}
	})
	t.Run("absent sensitive_services allows no service", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, nil)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodePolicySensitiveNotAuthorised)
	})
	t.Run("case variant of allowlisted service", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		// Policy allows Spooler; the job names spooler. The
		// authorisation binds spooler exactly, so only the
		// exact-match allowlist can refuse it (step 12b,
		// before any authorisation work).
		authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
			m["parameters_sha256"] = serviceRestartDigest(t, "spooler")
		})
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "spooler", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodePolicySensitiveNotAuthorised)
	})
	t.Run("template instance of allowlisted template", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, []string{"name"})
		authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
			m["parameters_sha256"] = serviceRestartDigest(t, "name@instance")
		})
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "name@instance", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodePolicySensitiveNotAuthorised)
	})
	t.Run("malformed sensitive_services is policy_invalid", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, []string{"ssh*"})
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodePolicyInvalid)
	})
	t.Run("12b precedes authorisation presence", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, []string{"ntpd"})
		// No authorisation at all; the 12b veto must win.
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", nil, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodePolicySensitiveNotAuthorised)
	})
	t.Run("grammar precedes authorisation presence", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "a/b", nil, nil))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeParametersInvalid)
	})
}

func TestServiceRestartGrammarAndSchema(t *testing.T) {
	invalid := []string{
		"sshd.service", "../sshd", "a/b", `a\b`, "-sshd", "", strings.Repeat("x", 129),
		"é", "a b", "a:b", ".sshd", "@sshd", "svc;rm", "svc*",
	}
	for _, name := range invalid {
		t.Run(fmt.Sprintf("grammar %q", name), func(t *testing.T) {
			e := newEnv(t)
			fake := setupServiceRestart(t, e)
			authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
				m["parameters_sha256"] = serviceRestartDigest(t, name)
			})
			e.serveEnvelopes(t, restartJobEnvelope(t, e, name, authEnv, nil))
			pollOnceExpect(t, e)
			assertRestartRejection(t, e, fake, rejection.CodeParametersInvalid)
			if name != "" {
				assertNoSecrets(t, e, name)
			}
		})
	}
	t.Run("extra parameter", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, func(m map[string]any) {
			m["parameters"] = map[string]any{"service_name": "sshd", "force": true}
		}))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeParametersInvalid)
		assertNoSecrets(t, e, "sshd")
	})
	t.Run("missing service_name", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, func(m map[string]any) {
			m["parameters"] = map[string]any{}
		}))
		pollOnceExpect(t, e)
		assertRestartRejection(t, e, fake, rejection.CodeParametersInvalid)
	})
	t.Run("128 char name passes grammar and is judged by allowlist", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		name := strings.Repeat("x", 128)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, []string{name})
		authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
			m["parameters_sha256"] = serviceRestartDigest(t, name)
		})
		e.serveEnvelopes(t, restartJobEnvelope(t, e, name, authEnv, nil))
		pollOnceExpect(t, e)
		if len(fake.received()) != 1 {
			t.Fatalf("128-char name received %d, want 1", len(fake.received()))
		}
		assertNoSecrets(t, e, name)
	})
	t.Run("template instance judged by exact allowlist", func(t *testing.T) {
		e := newEnv(t)
		fake := setupServiceRestart(t, e)
		writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"}, []string{"name@instance"})
		authEnv := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
			m["parameters_sha256"] = serviceRestartDigest(t, "name@instance")
		})
		e.serveEnvelopes(t, restartJobEnvelope(t, e, "name@instance", authEnv, nil))
		pollOnceExpect(t, e)
		if len(fake.received()) != 1 {
			t.Fatalf("allowlisted template instance received %d, want 1", len(fake.received()))
		}
	})
}

func TestServiceRestartReplayAtAgent(t *testing.T) {
	e := newEnv(t)
	fake := setupServiceRestart(t, e)
	authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
	pollOnceExpect(t, e)
	if len(fake.received()) != 1 {
		t.Fatalf("first delivery received %d, want 1", len(fake.received()))
	}
	// Restart: fresh replay store over the same dir, same delivery.
	reopened, err := operatorauth.OpenReplayStore(e.stateDir, e.nowFn)
	if err != nil {
		t.Fatal(err)
	}
	e.operatorReplay = reopened
	e.faudit.events = nil
	p2 := e.buildPoller(t)
	if outcome := mustPoll(t, p2); outcome != outcomeSuccess {
		t.Fatalf("restart poll outcome = %q", outcome)
	}
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeOperatorAuthorisationReplayed {
		t.Fatalf("after restart audit = %+v, want replayed", events)
	}
	if len(fake.received()) != 1 {
		t.Errorf("next stage received %d after replay, want still 1", len(fake.received()))
	}
}

func TestServiceRestartCatalogueDivergenceRefusedAtJob(t *testing.T) {
	// A catalogue accepted under an older binary (hand-built
	// snapshot, bypassing acceptance) declaring the command
	// read-only or with an over-cap timeout: the job is
	// refused at the catalogue step and never dispatched.
	minLen, maxLen := 1, 128
	exactSchema := catalogue.Schema{
		Type: "object",
		Properties: map[string]catalogue.Property{
			"service_name": {Type: "string", MinLength: &minLen, MaxLength: &maxLen},
		},
		Required:             []string{"service_name"},
		AdditionalProperties: false,
	}
	cases := []struct {
		name string
		cmd  catalogue.Command
	}{
		{"declared read-only", catalogue.Command{
			ID: "service.restart", Platforms: []string{"linux", "windows"},
			Risk: "read-only", MaxTimeoutSeconds: 30, Parameters: exactSchema,
		}},
		{"timeout above registry cap", catalogue.Command{
			ID: "service.restart", Platforms: []string{"linux", "windows"},
			Risk: "sensitive", MaxTimeoutSeconds: 121, Parameters: exactSchema,
		}},
		{"extra platform", catalogue.Command{
			ID: "service.restart", Platforms: []string{"linux", "windows", "darwin"},
			Risk: "sensitive", MaxTimeoutSeconds: 30, Parameters: exactSchema,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			fake := setupServiceRestart(t, e)
			e.source.publish(&cataloguesync.Snapshot{
				Catalogue: &catalogue.Catalogue{
					FormatVersion: 1, Version: 1, Commands: []catalogue.Command{tc.cmd},
				},
				Version: 1, AcceptedAt: e.nowFn(),
			})
			authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
			e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
			pollOnceExpect(t, e)
			assertRestartRejection(t, e, fake, rejection.CodeCommandNotInCatalogue)
			if e.operatorReplay.Count() != 0 {
				t.Error("divergent declaration reserved an authorisation")
			}
		})
	}
}

func TestServiceRestartStolenJobKeyWithoutOperator(t *testing.T) {
	// The compromised-server floor: a genuinely validly
	// job-signed sensitive job (the fixture signs with the
	// real pinned job key) naming an allowlisted service, but
	// no operator key behind it, dies at step 13 and never
	// reaches the helper boundary. Repeated for several
	// services (flood shape): bounded, one audit per refusal.
	e := newEnv(t)
	fake := setupServiceRestart(t, e)
	writeServiceRestartPolicy(t, e, "operate", []string{"test.info", "service.restart"},
		[]string{"sshd", "Spooler", "ntpd"})
	var envs [][]byte
	for i, name := range []string{"sshd", "Spooler", "ntpd"} {
		envs = append(envs, restartJobEnvelope(t, e, name, nil, func(m map[string]any) {
			m["job_id"] = jobID(i + 1)
			m["nonce"] = nonceFor(i + 1)
		}))
	}
	e.serveEnvelopes(t, envs...)
	pollOnceExpect(t, e)
	events := e.faudit.snapshot()
	if len(events) != 3 {
		t.Fatalf("audit events = %d, want 3 (one per refusal): %+v", len(events), events)
	}
	for _, ev := range events {
		if ev.ReasonCode != rejection.CodeOperatorAuthorisationMissing {
			t.Errorf("code = %q, want operator_authorisation_missing", ev.ReasonCode)
		}
	}
	assertNothingDispatched(t, e, fake)
}
