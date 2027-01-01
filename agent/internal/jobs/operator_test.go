package jobs

// Phase-3 operator-authorisation pipeline integration tests:
// steps 11a-21 through the real poller, catalogue publication
// and policy loading paths, asserting per case the reason code,
// exactly-one audit accounting, replay-store state and that
// nothing was dispatched to the read-only Store or the fake
// sensitive next stage unless the case verifies.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systeminfo"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type fakeNextStage struct {
	mu   sync.Mutex
	jobs []operatorauth.VerifiedSensitive
	err  error
}

func (f *fakeNextStage) ReceiveSensitive(_ context.Context, job operatorauth.VerifiedSensitive) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	job.Parameters = append(json.RawMessage(nil), job.Parameters...)
	job.OperatorAuthorisation = append(json.RawMessage(nil), job.OperatorAuthorisation...)
	job.CanonicalParameters = append([]byte(nil), job.CanonicalParameters...)
	f.jobs = append(f.jobs, job)
	return nil
}

func (f *fakeNextStage) received() []operatorauth.VerifiedSensitive {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]operatorauth.VerifiedSensitive(nil), f.jobs...)
}

func revokedOperatorKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-operator-revoked-key-v1")
}

const sensitiveWriteSchema = `{"type":"object","properties":{"name":{"type":"string"},"count":{"type":"integer"},"flag":{"type":"boolean"}},"required":["name"],"additional_properties":false}`

func sensitiveCommandsRaw() string {
	return "[" + strings.Join([]string{
		commandRaw("test.info", `["linux","windows"]`, "read-only", 30, schemaSysInfo),
		commandRaw("test.write", `["linux","windows"]`, "sensitive", 30, sensitiveWriteSchema),
		commandRaw("test.sensitive", `["linux","windows"]`, "sensitive", 30, schemaEmpty),
	}, ",") + "]"
}

// setupSensitive wires a full operator-authorisation env:
// test.write sensitive in the catalogue (published through the
// real verification path), operate policy listing it, operator
// anchors (one live, one revoked), a replay store under the env
// state dir, and a fake next stage.
func setupSensitive(t *testing.T, e *env) *fakeNextStage {
	t.Helper()
	if _, ok := e.registry.Lookup("test.write"); !ok {
		if err := e.registry.Register(fakeCommand{id: "test.write"}); err != nil {
			t.Fatal(err)
		}
	}
	e.publishCatalogue(t, 1, sensitiveCommandsRaw())
	e.writePolicy(t, "operate", []string{"test.info", "test.write", "test.sensitive"}, "")
	e.operatorAnchors = operatorauth.NewAnchorStore([]operatorauth.Anchor{
		{Role: "operator", KeyID: keyIDOf(operatorTestKey()), PublicKey: pubOf(operatorTestKey())},
		{Role: "operator", KeyID: keyIDOf(revokedOperatorKey()), PublicKey: pubOf(revokedOperatorKey()), Revoked: true},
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

// canonicalWriteDigest is the SHA-256 of the canonical bytes of
// {"count":3,"name":"svc"} computed here from the literal.
func canonicalWriteDigest() string {
	sum := sha256.Sum256([]byte(`{"count":3,"name":"svc"}`))
	return hex.EncodeToString(sum[:])
}

func authNonce(seed string) string {
	raw := sha256.Sum256([]byte(seed))
	return base64.StdEncoding.EncodeToString(raw[:])
}

// authPayloadMap builds a correctly bound authorisation payload
// for a test.write job at env now (job_id/jobID(1), catalogue 1).
func authPayloadMap(e *env) map[string]any {
	now := e.nowFn()
	return map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  "00000000-0000-4000-8000-0000000000a1",
		"machine_id":        e.id.MachineID,
		"job_id":            jobID(1),
		"command_id":        "test.write",
		"parameters_sha256": canonicalWriteDigest(),
		"catalogue_version": 1,
		"issued_at":         now.Add(-30 * time.Second).UTC().Format(time.RFC3339),
		"expires_at":        now.Add(300 * time.Second).UTC().Format(time.RFC3339),
		"nonce":             authNonce("job-suite-nonce"),
		"operator_key_id":   keyIDOf(operatorTestKey()),
	}
}

// signAuthBound signs an env-bound authorisation payload.
func signAuthBound(t *testing.T, e *env, priv ed25519.PrivateKey, mutate func(map[string]any)) []byte {
	t.Helper()
	m := authPayloadMap(e)
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return signEnvelopeRaw(priv, operatorauth.PayloadType, raw)
}

// sensitiveJobEnvelope builds a signed test.write job carrying
// the given authorisation envelope (nil = field absent).
func sensitiveJobEnvelope(t *testing.T, e *env, authEnv []byte, mutate func(map[string]any)) []byte {
	t.Helper()
	params := map[string]any{"name": "svc", "count": 3}
	return e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "test.write"
		m["parameters"] = params
		if authEnv != nil {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		}
		if mutate != nil {
			mutate(m)
		}
	})
}

func pollOnceExpect(t *testing.T, e *env) *Poller {
	t.Helper()
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("poll outcome = %q, want success", outcome)
	}
	return p
}

func assertNothingDispatched(t *testing.T, e *env, fake *fakeNextStage) {
	t.Helper()
	if got := len(fake.received()); got != 0 {
		t.Errorf("next stage received %d jobs, want 0", got)
	}
	if got := len(e.store.admittedJobs()); got != 0 {
		t.Errorf("read-only store admitted %d jobs, want 0", got)
	}
}

func assertSingleSensitiveRejection(t *testing.T, e *env, wantCode, wantJobID, wantCommand string, wantDigest string, wantNames []string) {
	t.Helper()
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1: %+v", len(events), events)
	}
	assertAuthenticated(t, events[0], wantCode, wantJobID, wantCommand, 1, wantNames, wantDigest)
}

func TestOperatorValidVerifiesReservedAndHandedToNextStage(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	authEnv := signAuthBound(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
	pollOnceExpect(t, e)

	got := fake.received()
	if len(got) != 1 {
		t.Fatalf("next stage received %d jobs, want 1", len(got))
	}
	job := got[0]
	if job.JobID != jobID(1) || job.MachineID != e.id.MachineID || job.CommandID != "test.write" {
		t.Errorf("handed identity = %q/%q/%q", job.JobID, job.MachineID, job.CommandID)
	}
	if job.ParametersSHA256 != canonicalWriteDigest() {
		t.Errorf("digest = %q, want canonical %q", job.ParametersSHA256, canonicalWriteDigest())
	}
	if string(job.CanonicalParameters) != `{"count":3,"name":"svc"}` {
		t.Errorf("canonical = %q", job.CanonicalParameters)
	}
	if string(job.Parameters) != `{"count":3,"name":"svc"}` {
		t.Errorf("raw parameters = %q", job.Parameters)
	}
	// Envelope transport (issue #40): the fake NextStage must
	// receive the exact envelope bytes the job carried, so the
	// privileged helper can re-verify from scratch over IPC.
	if !bytes.Equal(job.OperatorAuthorisation, authEnv) {
		t.Errorf("operator authorisation envelope = %q, want byte-identical %q", job.OperatorAuthorisation, authEnv)
	}
	if job.CatalogueVersion != 1 || job.JobCatalogueVersion != 1 {
		t.Errorf("catalogue versions snapshot/job = %d/%d, want 1/1", job.CatalogueVersion, job.JobCatalogueVersion)
	}
	if job.AuthorisationID != "00000000-0000-4000-8000-0000000000a1" {
		t.Errorf("authorisation_id = %q", job.AuthorisationID)
	}
	if job.Nonce != authNonce("job-suite-nonce") || job.OperatorKeyID != keyIDOf(operatorTestKey()) {
		t.Errorf("nonce/key = %q/%q", job.Nonce, job.OperatorKeyID)
	}
	if !job.AuthorisationIssuedAt.Equal(testNowForOperator().Add(-30*time.Second)) ||
		!job.AuthorisationExpiresAt.Equal(testNowForOperator().Add(300*time.Second)) {
		t.Errorf("authorisation window = %v..%v", job.AuthorisationIssuedAt, job.AuthorisationExpiresAt)
	}
	if !job.JobIssuedAt.Equal(testNowForOperator().Add(-60*time.Second)) ||
		!job.JobExpiresAt.Equal(testNowForOperator().Add(540*time.Second)) {
		t.Errorf("job window = %v..%v", job.JobIssuedAt, job.JobExpiresAt)
	}
	wantPayloadSHA := sha256Hex(e.payloadBytes(t, func(m map[string]any) {
		m["command_id"] = "test.write"
		m["parameters"] = map[string]any{"name": "svc", "count": 3}
		m["operator_authorisation"] = json.RawMessage(authEnv)
	}))
	if job.PayloadSHA256 != wantPayloadSHA {
		t.Errorf("payload sha = %q, want %q", job.PayloadSHA256, wantPayloadSHA)
	}
	if job.EffectiveTimeout != 10*time.Second {
		t.Errorf("effective timeout = %v, want 10s (fixture policy default)", job.EffectiveTimeout)
	}
	if job.SignerKeyID != keyIDOf(jobSigningTestKey()) {
		t.Errorf("signer = %q, want job signer (audit field rule)", job.SignerKeyID)
	}
	if e.operatorReplay.Count() != 1 {
		t.Errorf("replay records = %d, want 1 (reserved once)", e.operatorReplay.Count())
	}
	if events := e.faudit.snapshot(); len(events) != 0 {
		t.Errorf("audit events = %d, want 0 for an accepted sensitive job in this issue", len(events))
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Error("sensitive job reached the read-only store")
	}
}

func TestOperatorPresenceRules(t *testing.T) {
	t.Run("sensitive without authorisation is missing", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, nil, nil))
		pollOnceExpect(t, e)
		assertSingleSensitiveRejection(t, e, rejection.CodeOperatorAuthorisationMissing, jobID(1), "test.write", canonicalWriteDigest(), []string{"count", "name"})
		assertNothingDispatched(t, e, fake)
		if e.operatorReplay.Count() != 0 {
			t.Error("missing case reserved something")
		}
	})
	t.Run("read-only with authorisation present is mismatch", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		authEnv := signAuthBound(t, e, operatorTestKey(), nil)
		// system.info read-only job (params {}) carrying an envelope.
		envBytes := e.validEnvelope(t, func(m map[string]any) {
			m["operator_authorisation"] = json.RawMessage(authEnv)
		})
		e.serveEnvelopes(t, envBytes)
		pollOnceExpect(t, e)
		// Audit digest for read-only stays the phase-2 raw hash.
		assertSingleSensitiveRejection(t, e, rejection.CodeOperatorAuthorisationMismatch, jobID(1), "test.info", sha256Hex([]byte("{}")), []string{})
		assertNothingDispatched(t, e, fake)
	})
	t.Run("null authorisation is job_invalid", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		envBytes := e.validEnvelope(t, func(m map[string]any) {
			m["command_id"] = "test.write"
			m["parameters"] = map[string]any{"name": "svc", "count": 3}
			m["operator_authorisation"] = nil
		})
		e.serveEnvelopes(t, envBytes)
		pollOnceExpect(t, e)
		events := e.faudit.snapshot()
		if len(events) != 1 {
			t.Fatalf("audit events = %d, want 1", len(events))
		}
		assertStep4(t, events[0], rejection.CodeJobInvalid)
		assertNothingDispatched(t, e, fake)
	})
}

func TestOperatorTamperAndEnvelopeNegatives(t *testing.T) {
	cases := []struct {
		name string
		auth func(t *testing.T, e *env) []byte
		want string
	}{
		{
			name: "tampered authorisation signature",
			auth: func(t *testing.T, e *env) []byte {
				raw := signAuthBound(t, e, operatorTestKey(), nil)
				var env map[string]any
				if err := json.Unmarshal(raw, &env); err != nil {
					t.Fatal(err)
				}
				sigs := env["signatures"].([]any)
				s0 := sigs[0].(map[string]any)
				sig, _ := base64.StdEncoding.DecodeString(s0["sig"].(string))
				sig[0] ^= 0xff
				s0["sig"] = base64.StdEncoding.EncodeToString(sig)
				out, _ := json.Marshal(env)
				return out
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "tampered authorisation payload",
			auth: func(t *testing.T, e *env) []byte {
				raw := signAuthBound(t, e, operatorTestKey(), nil)
				var env map[string]any
				if err := json.Unmarshal(raw, &env); err != nil {
					t.Fatal(err)
				}
				payload, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
				payload[len(payload)-3] ^= 0x01
				env["payload"] = base64.StdEncoding.EncodeToString(payload)
				out, _ := json.Marshal(env)
				return out
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "catalogue envelope as authorisation",
			auth: func(t *testing.T, e *env) []byte {
				m := authPayloadMap(e)
				raw, _ := json.Marshal(m)
				return signEnvelopeRaw(operatorTestKey(), "application/vnd.sealrun.catalogue.v1+json", raw)
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
		{
			name: "unknown key",
			auth: func(t *testing.T, e *env) []byte {
				return signAuthBound(t, e, unknownTestKey(), func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(unknownTestKey())
				})
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "catalogue key as operator",
			auth: func(t *testing.T, e *env) []byte {
				return signAuthBound(t, e, catalogueTestKey(), func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(catalogueTestKey())
				})
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "job-signing key as operator",
			auth: func(t *testing.T, e *env) []byte {
				return signAuthBound(t, e, jobSigningTestKey(), func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(jobSigningTestKey())
				})
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "machine identity key as operator",
			auth: func(t *testing.T, e *env) []byte {
				return signAuthBound(t, e, e.id.PrivateKey, func(m map[string]any) {
					m["operator_key_id"] = KeyIDOfPub(e.id.PublicKey)
				})
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "CA key as operator",
			auth: func(t *testing.T, e *env) []byte {
				return signAuthBound(t, e, e.ca.key, func(m map[string]any) {
					m["operator_key_id"] = KeyIDOfPub(e.ca.key.Public().(ed25519.PublicKey))
				})
			},
			want: rejection.CodeOperatorAuthorisationUnknownKey,
		},
		{
			name: "revoked operator anchor",
			auth: func(t *testing.T, e *env) []byte {
				return signAuthBound(t, e, revokedOperatorKey(), func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(revokedOperatorKey())
				})
			},
			want: rejection.CodeTrustAnchorRevoked,
		},
		{
			name: "operator_key_id disagrees with keyid",
			auth: func(t *testing.T, e *env) []byte {
				return signAuthBound(t, e, operatorTestKey(), func(m map[string]any) {
					m["operator_key_id"] = keyIDOf(unknownTestKey())
				})
			},
			want: rejection.CodeOperatorAuthorisationInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			fake := setupSensitive(t, e)
			e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, tc.auth(t, e), nil))
			pollOnceExpect(t, e)
			assertSingleSensitiveRejection(t, e, tc.want, jobID(1), "test.write", canonicalWriteDigest(), []string{"count", "name"})
			assertNothingDispatched(t, e, fake)
			if e.operatorReplay.Count() != 0 {
				t.Errorf("replay records = %d, want 0", e.operatorReplay.Count())
			}
		})
	}
}

// KeyIDOfPub is a tiny local alias used by the identity-key case.
func KeyIDOfPub(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

func TestOperatorBindingMismatches(t *testing.T) {
	cases := []struct {
		name     string
		authMut  func(m map[string]any)
		jobMut   func(m map[string]any)
		version  int
		wantCode string
	}{
		{"wrong machine", func(m map[string]any) { m["machine_id"] = "00000000-0000-4000-8000-000000000099" }, nil, 1, rejection.CodeOperatorAuthorisationMismatch},
		{"wrong job", func(m map[string]any) { m["job_id"] = jobID(9) }, nil, 1, rejection.CodeOperatorAuthorisationMismatch},
		{"wrong command", func(m map[string]any) { m["command_id"] = "test.other" }, nil, 1, rejection.CodeOperatorAuthorisationMismatch},
		{"digest mismatch extra optional not authorised", func(m map[string]any) {
			// Operator authorised {"name":"svc"} only; the job
			// also carries count=3, so the effective digest
			// differs (the optional-parameter binding case;
			// the catalogue schema declares no defaults).
			sum := sha256.Sum256([]byte(`{"name":"svc"}`))
			m["parameters_sha256"] = hex.EncodeToString(sum[:])
		}, nil, 1, rejection.CodeOperatorAuthorisationMismatch},
		{"catalogue version differs from job field", func(m map[string]any) { m["catalogue_version"] = 2 }, nil, 1, rejection.CodeOperatorAuthorisationMismatch},
		{"catalogue version differs from snapshot", nil, nil, 2, rejection.CodeOperatorAuthorisationMismatch},
		{"window not contained start", func(m map[string]any) {
			now := time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC)
			m["issued_at"] = now.Add(-181 * time.Second).UTC().Format(time.RFC3339)
			m["expires_at"] = now.Add(540 * time.Second).UTC().Format(time.RFC3339)
		}, nil, 1, rejection.CodeOperatorAuthorisationMismatch},
		{"window not contained end", func(m map[string]any) {
			now := time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC)
			m["expires_at"] = now.Add(541 * time.Second).UTC().Format(time.RFC3339)
		}, nil, 1, rejection.CodeOperatorAuthorisationMismatch},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			fake := setupSensitive(t, e)
			if tc.version == 2 {
				// Snapshot advances to 2; auth and job pin 1.
				e.publishCatalogue(t, 2, sensitiveCommandsRaw())
			}
			authEnv := signAuthBound(t, e, operatorTestKey(), tc.authMut)
			jobEnv := sensitiveJobEnvelope(t, e, authEnv, tc.jobMut)
			e.serveEnvelopes(t, jobEnv)
			pollOnceExpect(t, e)
			events := e.faudit.snapshot()
			if len(events) != 1 || events[0].ReasonCode != tc.wantCode {
				t.Fatalf("audit = %+v, want one %q", events, tc.wantCode)
			}
			if tc.version == 2 && events[0].CatalogueVersion != 2 {
				t.Errorf("audit catalogue_version = %d, want snapshot 2", events[0].CatalogueVersion)
			}
			assertNothingDispatched(t, e, fake)
			if e.operatorReplay.Count() != 0 {
				t.Error("mismatch reserved an authorisation")
			}
		})
	}
}

func TestOperatorTemporalRules(t *testing.T) {
	t.Run("expired beyond skew", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		authEnv := signAuthBound(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
		// Job expiry also moves with now: issued testNow-60,
		// expires testNow+540 (+120 skew) so at testNow+500 the
		// job is still valid while the authorisation
		// (expires testNow+300 +120 = testNow+420) is expired.
		e.setNow(testNowForOperator().Add(421 * time.Second))
		pollOnceExpect(t, e)
		events := e.faudit.snapshot()
		if len(events) != 1 || events[0].ReasonCode != rejection.CodeOperatorAuthorisationExpired {
			t.Fatalf("audit = %+v, want expired", events)
		}
		assertNothingDispatched(t, e, fake)
	})
	t.Run("future issued beyond skew", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		now := e.nowFn()
		authEnv := signAuthBound(t, e, operatorTestKey(), func(m map[string]any) {
			m["issued_at"] = now.Add(121 * time.Second).UTC().Format(time.RFC3339)
			m["expires_at"] = now.Add(500 * time.Second).UTC().Format(time.RFC3339)
		})
		e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
		pollOnceExpect(t, e)
		events := e.faudit.snapshot()
		if len(events) != 1 || events[0].ReasonCode != rejection.CodeOperatorAuthorisationExpired {
			t.Fatalf("audit = %+v, want expired (not yet valid)", events)
		}
		assertNothingDispatched(t, e, fake)
	})
	t.Run("lying server_time has no effect", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		authEnv := signAuthBound(t, e, operatorTestKey(), nil)
		jobEnv := sensitiveJobEnvelope(t, e, authEnv, nil)
		// Batch claims server_time a day in the future; the
		// authorisation verifies against the local clock only.
		body := fmt.Sprintf(`{"protocol_version":"1","server_time":%q,"jobs":[%s]}`,
			e.nowFn().Add(24*time.Hour).UTC().Format(time.RFC3339), string(jobEnv))
		e.fx.serveJobsBody([]byte(body))
		pollOnceExpect(t, e)
		if len(fake.received()) != 1 {
			t.Fatalf("next stage received %d, want 1 (server_time ignored)", len(fake.received()))
		}
	})
}

func testNowForOperator() time.Time {
	now, _ := time.Parse(time.RFC3339, testNowText)
	return now
}

func TestOperatorPolicyPrecedence(t *testing.T) {
	t.Run("not allowlisted beats valid authorisation", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		e.writePolicy(t, "operate", []string{"test.info"}, "")
		authEnv := signAuthBound(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
		pollOnceExpect(t, e)
		assertSingleSensitiveRejection(t, e, rejection.CodePolicyCommandNotAllowed, jobID(1), "test.write", canonicalWriteDigest(), []string{"count", "name"})
		assertNothingDispatched(t, e, fake)
	})
	t.Run("read-only mode beats valid authorisation", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		e.writePolicy(t, "read-only", []string{"test.info", "test.write"}, "")
		authEnv := signAuthBound(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
		pollOnceExpect(t, e)
		assertSingleSensitiveRejection(t, e, rejection.CodePolicySensitiveNotAuthorised, jobID(1), "test.write", canonicalWriteDigest(), []string{"count", "name"})
		assertNothingDispatched(t, e, fake)
	})
	t.Run("bad parameters beat authorisation checks", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		authEnv := signAuthBound(t, e, operatorTestKey(), func(m map[string]any) {
			m["parameters_sha256"] = strings.Repeat("0", 64)
		})
		jobEnv := sensitiveJobEnvelope(t, e, authEnv, func(m map[string]any) {
			m["parameters"] = map[string]any{"name": "svc", "bogus": 1}
		})
		e.serveEnvelopes(t, jobEnv)
		pollOnceExpect(t, e)
		events := e.faudit.snapshot()
		if len(events) != 1 || events[0].ReasonCode != rejection.CodeParametersInvalid {
			t.Fatalf("audit = %+v, want parameters_invalid", events)
		}
		assertNothingDispatched(t, e, fake)
	})
	t.Run("non-integer sensitive parameter refused", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		authEnv := signAuthBound(t, e, operatorTestKey(), nil)
		jobEnv := sensitiveJobEnvelope(t, e, authEnv, func(m map[string]any) {
			m["parameters"] = map[string]any{"name": "svc", "count": 1.5}
		})
		e.serveEnvelopes(t, jobEnv)
		pollOnceExpect(t, e)
		events := e.faudit.snapshot()
		if len(events) != 1 || events[0].ReasonCode != rejection.CodeParametersInvalid {
			t.Fatalf("audit = %+v, want parameters_invalid", events)
		}
		assertNothingDispatched(t, e, fake)
	})
	t.Run("multi-fault missing authorisation and bad parameters reports parameters first", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		jobEnv := sensitiveJobEnvelope(t, e, nil, func(m map[string]any) {
			m["parameters"] = map[string]any{"bogus": 1}
		})
		e.serveEnvelopes(t, jobEnv)
		pollOnceExpect(t, e)
		events := e.faudit.snapshot()
		if len(events) != 1 || events[0].ReasonCode != rejection.CodeParametersInvalid {
			t.Fatalf("audit = %+v, want parameters_invalid (step 12 before 13)", events)
		}
		assertNothingDispatched(t, e, fake)
	})
}

func TestOperatorReplayAcrossRestartAndNewJob(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	authEnv := signAuthBound(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
	pollOnceExpect(t, e)
	if len(fake.received()) != 1 {
		t.Fatalf("first delivery received %d, want 1", len(fake.received()))
	}
	// Restart: fresh replay store over the same state dir and a
	// fresh poller; the same authorisation is replayed.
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
		t.Errorf("next stage received %d after restart replay, want still 1", len(fake.received()))
	}

	// Same authorisation_id+nonce bound to a different job_id is
	// still a replay (indexes, not job identity, decide).
	e.faudit.events = nil
	auth2 := signAuthBound(t, e, operatorTestKey(), func(m map[string]any) {
		m["job_id"] = jobID(2)
	})
	job2 := e.validEnvelope(t, func(m map[string]any) {
		m["job_id"] = jobID(2)
		m["command_id"] = "test.write"
		m["parameters"] = map[string]any{"name": "svc", "count": 3}
		m["nonce"] = nonceFor(77)
		m["operator_authorisation"] = json.RawMessage(auth2)
	})
	e.serveEnvelopes(t, job2)
	pollOnceExpect(t, e)
	events = e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeOperatorAuthorisationReplayed {
		t.Fatalf("different-job replay audit = %+v, want replayed", events)
	}
	if len(fake.received()) != 1 {
		t.Errorf("next stage received %d, want still 1", len(fake.received()))
	}
}

func TestOperatorConcurrentDuplicatePollsReserveOnce(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	authEnv := signAuthBound(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
	p := e.buildPoller(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = mustPoll(t, p)
		}()
	}
	wg.Wait()
	if len(fake.received()) != 1 {
		t.Errorf("next stage received %d concurrent duplicates, want exactly 1", len(fake.received()))
	}
	if e.operatorReplay.Count() != 1 {
		t.Errorf("replay records = %d, want 1", e.operatorReplay.Count())
	}
}

func TestOperatorCorruptReplayStoreFailsClosedReadOnlyContinues(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	// Corrupt the store file after the (empty) store opened, then
	// reopen so the poller sees the corrupt flag.
	path := filepath.Join(e.stateDir, "operator-authorisation-replay.json")
	garbage := []byte(`{"records":[{`)
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt, err := operatorauth.OpenReplayStore(e.stateDir, e.nowFn)
	if err == nil {
		t.Fatal("corrupt store opened cleanly")
	}
	e.operatorReplay = corrupt
	authEnv := signAuthBound(t, e, operatorTestKey(), nil)
	sensitive := sensitiveJobEnvelope(t, e, authEnv, nil)
	readonly := e.validEnvelope(t, func(m map[string]any) {
		m["job_id"] = jobID(3)
		m["nonce"] = nonceFor(55)
	})
	e.serveEnvelopes(t, sensitive, readonly)
	pollOnceExpect(t, e)
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeJobStateInvalid {
		t.Fatalf("audit = %+v, want one job_state_invalid", events)
	}
	if len(fake.received()) != 0 {
		t.Error("sensitive job dispatched despite corrupt replay store")
	}
	if len(e.store.admittedJobs()) != 1 {
		t.Errorf("read-only sibling admitted %d, want 1 (read-only continues)", len(e.store.admittedJobs()))
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(garbage) {
		t.Errorf("corrupt replay store was modified: %q", after)
	}
	if !strings.Contains(e.stderr.String(), rejection.CodeJobStateInvalid) {
		t.Errorf("stderr lacks job_state_invalid: %q", e.stderr.String())
	}
}

func TestOperatorCorruptTrustStoreAndAbsentAnchors(t *testing.T) {
	t.Run("malformed trust store refuses sensitive as unknown key", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		path := filepath.Join(e.configDir, "operator-trust.json")
		if err := os.WriteFile(path, []byte(`{"anchors":[{"role":"operator","key_id":"bogus"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		store, err := operatorauth.LoadAnchors(path)
		if err == nil {
			t.Fatal("malformed trust store loaded cleanly")
		}
		e.operatorAnchors = store
		authEnv := signAuthBound(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
		pollOnceExpect(t, e)
		events := e.faudit.snapshot()
		if len(events) != 1 || events[0].ReasonCode != rejection.CodeOperatorAuthorisationUnknownKey {
			t.Fatalf("audit = %+v, want unknown_key", events)
		}
		assertNothingDispatched(t, e, fake)
		if pollerAdvertised(t, e) {
			t.Error("capability advertised with malformed trust store")
		}
	})
	t.Run("absent anchors refuse unknown and missing", func(t *testing.T) {
		e := newEnv(t)
		fake := setupSensitive(t, e)
		e.operatorAnchors = nil
		authEnv := signAuthBound(t, e, operatorTestKey(), nil)
		e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
		pollOnceExpect(t, e)
		events := e.faudit.snapshot()
		if len(events) != 1 || events[0].ReasonCode != rejection.CodeOperatorAuthorisationUnknownKey {
			t.Fatalf("audit = %+v, want unknown_key", events)
		}
		assertNothingDispatched(t, e, fake)
	})
}

func pollerAdvertised(t *testing.T, e *env) bool {
	t.Helper()
	return e.buildPoller(t).OperatorAuthorisationAdvertised()
}

func TestOperatorCapabilityMatrix(t *testing.T) {
	live := operatorauth.NewAnchorStore([]operatorauth.Anchor{
		{Role: "operator", KeyID: keyIDOf(operatorTestKey()), PublicKey: pubOf(operatorTestKey())},
	})
	revokedOnly := operatorauth.NewAnchorStore([]operatorauth.Anchor{
		{Role: "operator", KeyID: keyIDOf(revokedOperatorKey()), PublicKey: pubOf(revokedOperatorKey()), Revoked: true},
	})
	cases := []struct {
		name    string
		anchors *operatorauth.AnchorStore
		mode    string
		want    bool
	}{
		{"live anchor + operate", live, "operate", true},
		{"live anchor + read-only", live, "read-only", false},
		{"revoked only + operate", revokedOnly, "operate", false},
		{"no anchors + operate", nil, "operate", false},
		{"live anchor + policy missing", live, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.operatorAnchors = tc.anchors
			if tc.mode == "" {
				if err := os.Remove(e.policyPath); err != nil {
					t.Fatal(err)
				}
			} else {
				e.writePolicy(t, tc.mode, []string{"test.info"}, "")
			}
			p := e.buildPoller(t)
			if got := p.OperatorAuthorisationAdvertised(); got != tc.want {
				t.Errorf("advertised = %v, want %v", got, tc.want)
			}
			if got := p.Snapshot().OperatorCapabilityAdvertised; got != tc.want {
				t.Errorf("status capability = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestOperatorServerDeliveredAnchorNeverInstalled(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	// A job carrying anchor-like extra fields is job_invalid at
	// step 4; a catalogue carrying them is catalogue_invalid.
	jobEnv := e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "test.write"
		m["parameters"] = map[string]any{"name": "svc", "count": 3}
		m["operator_public_key"] = base64.StdEncoding.EncodeToString(pubOf(unknownTestKey()))
	})
	e.serveEnvelopes(t, jobEnv)
	pollOnceExpect(t, e)
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeJobInvalid {
		t.Fatalf("audit = %+v, want job_invalid", events)
	}
	assertNothingDispatched(t, e, fake)
	provisioned, _ := e.operatorAnchors.Counts()
	if provisioned != 2 {
		t.Errorf("anchor count changed to %d, want 2 (nothing installed)", provisioned)
	}
	// Signed catalogue smuggling an anchor field: real-path
	// publication must refuse.
	badCommands := `[{"id":"test.write","platforms":["linux","windows"],"risk":"sensitive","max_timeout_seconds":30,"operator_anchor":"x","parameters":` + sensitiveWriteSchema + `}]`
	trustStore, err := catalogue.LoadTrustStore(e.trustDir)
	if err != nil {
		t.Fatal(err)
	}
	envBytes := signCatalogueEnvelope(t, e.catKey, e.cataloguePayload(9, badCommands))
	if _, err := catalogue.Verify(envBytes, trustStore); err == nil {
		t.Error("catalogue with anchor field verified, want catalogue_invalid")
	}
}

func TestOperatorMixedBatchAuditExactlyOnceNoValues(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	secret := "sensitive-secret-value"
	authEnv := signAuthBound(t, e, operatorTestKey(), func(m map[string]any) {
		m["parameters_sha256"] = sha256HexOfCanonical(secret)
	})
	validSensitive := sensitiveJobEnvelope(t, e, authEnv, func(m map[string]any) {
		m["parameters"] = map[string]any{"name": secret, "count": 3}
	})
	missingSensitive := sensitiveJobEnvelope(t, e, nil, func(m map[string]any) {
		m["job_id"] = jobID(2)
		m["nonce"] = nonceFor(2)
	})
	// Distinct job ids/nonces for the later jobs.
	readonly := e.validEnvelope(t, func(m map[string]any) {
		m["job_id"] = jobID(3)
		m["nonce"] = nonceFor(3)
	})
	readonlyWithAuth := e.validEnvelope(t, func(m map[string]any) {
		m["job_id"] = jobID(4)
		m["nonce"] = nonceFor(4)
		m["operator_authorisation"] = json.RawMessage(authEnv)
	})
	e.serveEnvelopes(t, validSensitive, missingSensitive, readonly, readonlyWithAuth)
	poller := pollOnceExpect(t, e)

	if len(fake.received()) != 1 {
		t.Fatalf("next stage received %d, want 1", len(fake.received()))
	}
	if len(e.store.admittedJobs()) != 1 {
		t.Fatalf("read-only admitted %d, want 1", len(e.store.admittedJobs()))
	}
	events := e.faudit.snapshot()
	if len(events) != 2 {
		t.Fatalf("audit events = %d, want exactly 2 (one per refusal): %+v", len(events), events)
	}
	wantCodes := []string{rejection.CodeOperatorAuthorisationMissing, rejection.CodeOperatorAuthorisationMismatch}
	for i, want := range wantCodes {
		if events[i].ReasonCode != want {
			t.Errorf("event %d code = %q, want %q", i, events[i].ReasonCode, want)
		}
		// Pinned sensitive-audit fields on the missing entry:
		// job signer, snapshot version, sorted names, canonical
		// digest, exit 3/rejected (assertAuthenticated checks).
	}
	assertAuthenticated(t, events[0], rejection.CodeOperatorAuthorisationMissing, jobID(2), "test.write", 1, []string{"count", "name"}, canonicalWriteDigest())
	if e.operatorReplay.Count() != 1 {
		t.Errorf("replay records = %d, want 1 (only the valid auth)", e.operatorReplay.Count())
	}
	// Status snapshot: anchor counts, capability, sensitive
	// refusal counters by code, sensitive hand-overs.
	snap := poller.Snapshot()
	if snap.OperatorAnchorsProvisioned != 2 || snap.OperatorAnchorsRevoked != 1 {
		t.Errorf("status anchors = %d/%d, want 2/1", snap.OperatorAnchorsProvisioned, snap.OperatorAnchorsRevoked)
	}
	if !snap.OperatorCapabilityAdvertised {
		t.Error("status capability = false, want true (live anchor + operate)")
	}
	if snap.SensitiveRefusals[rejection.CodeOperatorAuthorisationMissing] != 1 ||
		snap.SensitiveRefusals[rejection.CodeOperatorAuthorisationMismatch] != 1 {
		t.Errorf("sensitive refusals = %v, want missing=1 mismatch=1", snap.SensitiveRefusals)
	}
	if snap.SensitiveAccepted != 1 {
		t.Errorf("sensitive accepted = %d, want 1", snap.SensitiveAccepted)
	}
	assertNoSecrets(t, e, secret)
}

func sha256HexOfCanonical(secret string) string {
	// Canonical bytes built directly (sorted keys, compact);
	// the secret is JSON-marshalled for exact string quoting.
	raw, _ := json.Marshal(secret)
	canon := `{"count":3,"name":` + string(raw) + `}`
	sum := sha256.Sum256([]byte(canon))
	return hex.EncodeToString(sum[:])
}

func TestOperatorProductionRegistryExecutesNoSensitive(t *testing.T) {
	// Production shape: registry implements only system.info,
	// no next stage wired. A fully authorised sensitive job for
	// a catalogue-declared sensitive command refuses at step 9
	// (not implemented) before any authorisation work, reserves
	// nothing and executes nothing.
	e := newEnv(t)
	fake := setupSensitive(t, e)
	_ = fake
	prodRegistry := commands.NewRegistry()
	if err := prodRegistry.Register(systeminfo.New()); err != nil {
		t.Fatal(err)
	}
	e.registry = prodRegistry
	e.sensitiveNext = nil
	authEnv := signAuthBound(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
	pollOnceExpect(t, e)
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeCommandNotImplemented {
		t.Fatalf("audit = %+v, want command_not_implemented", events)
	}
	if e.operatorReplay.Count() != 0 {
		t.Error("authorisation reserved for unimplemented command")
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Error("read-only store admitted a sensitive job")
	}
}

func TestOperatorSensitiveAuditDigestIsCanonicalNotRaw(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	// Hand-built payload bytes: parameters object with internal
	// whitespace and unsorted keys; raw hash differs from the
	// canonical digest, and the missing-authorisation audit
	// entry must carry the canonical digest.
	now := e.nowFn()
	rawPayload := fmt.Sprintf(`{"protocol_version":"1","job_id":%q,"machine_id":%q,"command_id":"test.write","parameters":{"name": "svc",  "count":3},"nonce":%q,"issued_at":%q,"expires_at":%q,"catalogue_version":1}`,
		jobID(1), e.id.MachineID, nonceFor(1),
		now.Add(-60*time.Second).UTC().Format(time.RFC3339),
		now.Add(540*time.Second).UTC().Format(time.RFC3339))
	envBytes := signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(rawPayload))
	e.serveEnvelopes(t, envBytes)
	pollOnceExpect(t, e)
	assertSingleSensitiveRejection(t, e, rejection.CodeOperatorAuthorisationMissing, jobID(1), "test.write", canonicalWriteDigest(), []string{"count", "name"})
	_ = fake
}

// TestOperatorProductionValidAuthorisationExecutesNothing is the
// production-shaped valid-authorisation path: the production
// registry (system.info only), system.info declared sensitive in
// the catalogue, operate + allowlisted, a fully valid operator
// authorisation, anchors and replay wired — and no next stage.
// The job must execute nothing: it is not admitted to the
// read-only store, produces no audit rejection (the authorisation
// verified), is counted deferred, and its authorisation is
// reserved (burned) exactly once.
func TestOperatorProductionValidAuthorisationExecutesNothing(t *testing.T) {
	e := newEnv(t)
	// No next stage is wired, as in production.
	prodRegistry := commands.NewRegistry()
	if err := prodRegistry.Register(systeminfo.New()); err != nil {
		t.Fatal(err)
	}
	if err := prodRegistry.Register(fakeCommand{id: "test.info"}); err != nil {
		t.Fatal(err)
	}
	e.registry = prodRegistry
	commandsRaw := "[" + commandRaw("test.info", `["linux","windows"]`, "sensitive", 30, schemaEmpty) + "]"
	e.publishCatalogue(t, 1, commandsRaw)
	e.writePolicy(t, "operate", []string{"test.info"}, "")
	e.operatorAnchors = operatorauth.NewAnchorStore([]operatorauth.Anchor{
		{Role: "operator", KeyID: keyIDOf(operatorTestKey()), PublicKey: pubOf(operatorTestKey())},
	})
	replay, err := operatorauth.OpenReplayStore(e.stateDir, e.nowFn)
	if err != nil {
		t.Fatal(err)
	}
	e.operatorReplay = replay
	e.sensitiveNext = nil

	now := e.nowFn()
	emptyDigest := sha256Hex([]byte("{}"))
	authMap := map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  "00000000-0000-4000-8000-0000000000b1",
		"machine_id":        e.id.MachineID,
		"job_id":            jobID(1),
		"command_id":        "test.info",
		"parameters_sha256": emptyDigest,
		"catalogue_version": 1,
		"issued_at":         now.Add(-30 * time.Second).UTC().Format(time.RFC3339),
		"expires_at":        now.Add(300 * time.Second).UTC().Format(time.RFC3339),
		"nonce":             authNonce("prod-nonce"),
		"operator_key_id":   keyIDOf(operatorTestKey()),
	}
	authRaw, _ := json.Marshal(authMap)
	authEnv := signEnvelopeRaw(operatorTestKey(), operatorauth.PayloadType, authRaw)
	jobEnv := e.validEnvelope(t, func(m map[string]any) {
		m["operator_authorisation"] = json.RawMessage(authEnv)
	})
	e.serveEnvelopes(t, jobEnv)
	p := pollOnceExpect(t, e)

	if len(e.store.admittedJobs()) != 0 {
		t.Error("production poller admitted a sensitive job to the read-only store")
	}
	if events := e.faudit.snapshot(); len(events) != 0 {
		t.Errorf("audit events = %d, want 0 (authorisation verified; nothing executed, no refusal)", len(events))
	}
	if replay.Count() != 1 {
		t.Errorf("replay records = %d, want 1 (verified then burned with no next stage)", replay.Count())
	}
	if got := p.Snapshot().JobsDeferred; got != 1 {
		t.Errorf("jobs deferred = %d, want 1 (verified but not dispatched)", got)
	}
	if got := p.Snapshot().SensitiveAccepted; got != 0 {
		t.Errorf("sensitive accepted = %d, want 0", got)
	}
	// And capability advertising still works with the live anchor.
	if !p.OperatorAuthorisationAdvertised() {
		t.Error("capability not advertised for live anchor + operate")
	}
}

// TestOperatorAnchorReloadAppliesRevocation pins per-batch anchor
// reload: after the loader starts returning the operator anchor
// as revoked, the next batch refuses trust_anchor_revoked.
func TestOperatorAnchorReloadAppliesRevocation(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	e.operatorAnchorLoader = nil
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, signAuthBound(t, e, operatorTestKey(), nil), nil))
	pollOnceExpect(t, e)
	if len(fake.received()) != 1 {
		t.Fatalf("first batch received %d, want 1", len(fake.received()))
	}
	e.operatorAnchorLoader = func() *operatorauth.AnchorStore {
		return operatorauth.NewAnchorStore([]operatorauth.Anchor{
			{Role: "operator", KeyID: keyIDOf(operatorTestKey()), PublicKey: pubOf(operatorTestKey()), Revoked: true},
		})
	}
	e.faudit.events = nil
	auth2 := signAuthBound(t, e, operatorTestKey(), func(m map[string]any) {
		m["authorisation_id"] = "00000000-0000-4000-8000-0000000000c1"
		m["job_id"] = jobID(2)
		m["nonce"] = authNonce("reload-nonce")
	})
	job2 := e.validEnvelope(t, func(m map[string]any) {
		m["job_id"] = jobID(2)
		m["nonce"] = nonceFor(88)
		m["command_id"] = "test.write"
		m["parameters"] = map[string]any{"name": "svc", "count": 3}
		m["operator_authorisation"] = json.RawMessage(auth2)
	})
	e.serveEnvelopes(t, job2)
	pollOnceExpect(t, e)
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeTrustAnchorRevoked {
		t.Fatalf("audit after reload = %+v, want trust_anchor_revoked", events)
	}
	if len(fake.received()) != 1 {
		t.Errorf("next stage received %d, want still 1", len(fake.received()))
	}
}
