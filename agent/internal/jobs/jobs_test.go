package jobs

// Pipeline tests: the mandatory negative table from issue #26,
// each case asserting reason code, audit count and fields,
// admissions, and that nothing executed (the fake store is the
// only sink; there is no executor in this package).

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func mustPoll(t *testing.T, p *Poller) string {
	t.Helper()
	return p.PollOnce(context.Background())
}

func TestValidJobAdmittedExactlyOnce(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	payload := e.payloadBytes(t, func(m map[string]any) {
		m["parameters"] = map[string]any{"mode": "full", "count": 2}
	})
	e.serveEnvelopes(t, signEnvelopeRaw(jobSigningTestKey(), PayloadType, payload))
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q, want success", outcome)
	}
	admitted := e.store.admittedJobs()
	if len(admitted) != 1 {
		t.Fatalf("admissions = %d, want exactly 1", len(admitted))
	}
	job := admitted[0]
	if job.JobID != jobID(1) || job.MachineID != e.id.MachineID || job.CommandID != "test.info" {
		t.Errorf("job identity = %q/%q/%q", job.JobID, job.MachineID, job.CommandID)
	}
	if string(job.Parameters) != `{"count":2,"mode":"full"}` {
		t.Errorf("parameters = %s, want exact raw object", job.Parameters)
	}
	if job.PayloadSHA256 != sha256Hex(payload) {
		t.Errorf("payload sha = %q, want %q", job.PayloadSHA256, sha256Hex(payload))
	}
	if job.CatalogueVersion != 1 || job.CatalogueVersionMin != 1 {
		t.Errorf("catalogue versions = %d/%d, want 1/1", job.CatalogueVersion, job.CatalogueVersionMin)
	}
	if job.SignerKeyID != keyIDOf(jobSigningTestKey()) {
		t.Errorf("signer = %q", job.SignerKeyID)
	}
	if job.Nonce != nonceFor(1) {
		t.Errorf("nonce = %q", job.Nonce)
	}
	if !job.ReceivedAt.Equal(e.nowFn()) {
		t.Errorf("received_at = %v, want injected now %v", job.ReceivedAt, e.nowFn())
	}
	// No requested timeout: min(catalogue 30, policy max 20,
	// policy default 10) = 10s.
	if job.EffectiveTimeout != 10*time.Second {
		t.Errorf("effective timeout = %v, want 10s", job.EffectiveTimeout)
	}
	if events := e.faudit.snapshot(); len(events) != 0 {
		t.Errorf("audit events = %+v, want none for an accepted job", events)
	}
	snap := p.Snapshot()
	if snap.JobsAccepted != 1 || snap.BatchesProcessed != 1 || len(snap.JobsRejected) != 0 {
		t.Errorf("status = %+v, want 1 accepted / 1 batch / 0 rejected", snap)
	}
	// Request shape: GET /v1/jobs, no query, no body, pinned headers.
	e.fx.mu.Lock()
	method := e.fx.methods[len(e.fx.methods)-1]
	path := e.fx.paths[len(e.fx.paths)-1]
	query := e.fx.queries[len(e.fx.queries)-1]
	bodyLen := e.fx.bodyLens[len(e.fx.bodyLens)-1]
	e.fx.mu.Unlock()
	if method != "GET" || path != "/v1/jobs" || query != "" || bodyLen != 0 {
		t.Errorf("request = %s %s?%q body %d bytes, want GET /v1/jobs no query/body", method, path, query, bodyLen)
	}
	if got := e.fx.lastJobsHeader("Accept"); got != "application/json" {
		t.Errorf("Accept = %q", got)
	}
	if ua := e.fx.lastJobsHeader("User-Agent"); !strings.HasPrefix(ua, "sealrun/") {
		t.Errorf("User-Agent = %q, want sealrun/<version>", ua)
	}
}

func TestEffectiveTimeoutComputation(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1) // system.info catalogue max 30s
	// Policy defaults from writePolicy: max 20s, default 10s.
	cases := []struct {
		name      string
		requested *int64
		want      time.Duration
	}{
		{"absent uses policy default", nil, 10 * time.Second},
		{"requested 15", int64p(15), 15 * time.Second},
		{"requested 25 capped by policy max", int64p(25), 20 * time.Second},
		{"requested 5 shortens", int64p(5), 5 * time.Second},
		{"requested 3600 capped by policy max", int64p(3600), 20 * time.Second},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := i + 1
			envBytes := e.validEnvelope(t, func(m map[string]any) {
				m["job_id"] = jobID(n)
				m["nonce"] = nonceFor(n)
				if tc.requested != nil {
					m["requested_timeout_seconds"] = *tc.requested
				}
			})
			e.serveEnvelopes(t, envBytes)
			p := e.buildPoller(t)
			if outcome := mustPoll(t, p); outcome != outcomeSuccess {
				t.Fatalf("outcome = %q", outcome)
			}
			admitted := e.store.admittedJobs()
			last := admitted[len(admitted)-1]
			if last.EffectiveTimeout != tc.want {
				t.Errorf("effective timeout = %v, want %v", last.EffectiveTimeout, tc.want)
			}
		})
	}
}

func int64p(v int64) *int64 { return &v }

func TestParametersRawBytesPreservedExactly(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	now := e.nowFn()
	rawPayload := fmt.Sprintf(
		`{"protocol_version":"1","job_id":%q,"machine_id":%q,"command_id":"test.info","parameters":{ "mode" : "full", "count" : 2 },"nonce":%q,"issued_at":%q,"expires_at":%q,"catalogue_version":1}`,
		jobID(7), e.id.MachineID, nonceFor(7),
		now.Add(-60*time.Second).UTC().Format(time.RFC3339),
		now.Add(540*time.Second).UTC().Format(time.RFC3339))
	e.serveEnvelopes(t, signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(rawPayload)))
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q", outcome)
	}
	admitted := e.store.admittedJobs()
	if len(admitted) != 1 {
		t.Fatalf("admissions = %d, want 1", len(admitted))
	}
	if string(admitted[0].Parameters) != `{ "mode" : "full", "count" : 2 }` {
		t.Errorf("parameters = %q, want exact spaced raw object", admitted[0].Parameters)
	}
	if admitted[0].PayloadSHA256 != sha256Hex([]byte(rawPayload)) {
		t.Errorf("payload sha mismatch")
	}
	// Mutating the admitted copy must not affect a second admission
	// (copied, never aliased).
	admitted[0].Parameters[2] = 'X'
	e.serveEnvelopes(t, signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(rawPayload)))
	_ = mustPoll(t, p)
	again := e.store.admittedJobs()
	if len(again) != 2 || string(again[1].Parameters) != `{ "mode" : "full", "count" : 2 }` {
		t.Errorf("second admission parameters = %q, want pristine copy", again[1].Parameters)
	}
}

func TestNewPollerRefusals(t *testing.T) {
	e := newEnv(t)
	goodDeps := func() Deps {
		return Deps{
			Client:              e.client,
			Store:               e.store,
			Audit:               e.faudit,
			MachineID:           e.id.MachineID,
			JobSigningPublicKey: pubOf(jobSigningTestKey()),
			JobSigningKeyID:     keyIDOf(jobSigningTestKey()),
			Holder:              e.source,
			Registry:            e.registry,
			PolicyPath:          e.policyPath,
			Config:              e.cfg,
			GOOS:                "linux",
		}
	}
	cases := []struct {
		name   string
		mutate func(*Deps)
	}{
		{"nil store refused", func(d *Deps) { d.Store = nil }},
		{"nil client", func(d *Deps) { d.Client = nil }},
		{"nil audit", func(d *Deps) { d.Audit = nil }},
		{"bad machine id", func(d *Deps) { d.MachineID = "not-a-uuid" }},
		{"short job key", func(d *Deps) { d.JobSigningPublicKey = ed25519.PublicKey(make([]byte, 16)) }},
		{"keyid mismatch", func(d *Deps) { d.JobSigningKeyID = keyIDOf(unknownTestKey()) }},
		{"keyid malformed", func(d *Deps) { d.JobSigningKeyID = "XYZ" }},
		{"nil holder", func(d *Deps) { d.Holder = nil }},
		{"nil registry", func(d *Deps) { d.Registry = nil }},
		{"empty policy path", func(d *Deps) { d.PolicyPath = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := goodDeps()
			tc.mutate(&d)
			p, err := NewPoller(d)
			if err == nil {
				t.Fatalf("NewPoller succeeded (p=%v), want refusal error", p != nil)
			}
		})
	}
}

// --- mandatory negative table -----------------------------------

type negCase struct {
	name      string
	setup     func(t *testing.T, e *env) // optional pre-poll setup; default publishes standard v1
	envelope  func(t *testing.T, e *env) []byte
	jobID     string // expected authenticated job_id (default jobID(1))
	commandID string // expected authenticated command_id (default system.info)
	code      string
	shape     string // "unauth" | "step4" | "auth"
	catVer    uint64 // for auth shape: expected catalogue_version (steps>=8); 0 for steps 5-7
	params    string // raw parameters object for auth sha; default "{}"
	names     []string
	extra     func(t *testing.T, e *env)
}

func runNegCases(t *testing.T, cases []negCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if tc.setup != nil {
				tc.setup(t, e)
			} else {
				e.publishStandard(t, 1)
			}
			e.serveEnvelopes(t, tc.envelope(t, e))
			p := e.buildPoller(t)
			if outcome := mustPoll(t, p); outcome != outcomeSuccess {
				t.Fatalf("outcome = %q, want success (processed batch)", outcome)
			}
			if admitted := e.store.admittedJobs(); len(admitted) != 0 {
				t.Fatalf("admissions = %d, want 0", len(admitted))
			}
			events := e.faudit.snapshot()
			if len(events) != 1 {
				t.Fatalf("audit events = %d, want exactly 1: %+v", len(events), events)
			}
			ev := events[0]
			params := tc.params
			if params == "" {
				params = "{}"
			}
			switch tc.shape {
			case "unauth":
				assertUnauthenticated(t, ev, tc.code)
			case "step4":
				assertStep4(t, ev, tc.code)
			case "auth":
				assertAuthenticated(t, ev, tc.code, tc.envelopeJobID(tc, e), tc.envelopeCommand(tc, e), tc.catVer, tc.names, sha256Hex([]byte(params)))
			default:
				t.Fatalf("unknown shape %q", tc.shape)
			}
			if tc.extra != nil {
				tc.extra(t, e)
			}
		})
	}
}

// envelopeJobID/envelopeCommand let auth cases keep the default
// job identity unless a case overrides via env fields below.
func (tc negCase) envelopeJobID(_ negCase, e *env) string {
	if tc.jobID != "" {
		return tc.jobID
	}
	return jobID(1)
}

func (tc negCase) envelopeCommand(_ negCase, _ *env) string {
	if tc.commandID != "" {
		return tc.commandID
	}
	return "test.info"
}

func mutateMap(m map[string]any, key string, value any) func(map[string]any) {
	return func(mm map[string]any) { mm[key] = value }
}

func combine(muts ...func(map[string]any)) func(map[string]any) {
	return func(m map[string]any) {
		for _, f := range muts {
			f(m)
		}
	}
}

func timeMut(e *env, issuedOff, expiresOff time.Duration) func(map[string]any) {
	return func(m map[string]any) {
		now := e.nowFn()
		m["issued_at"] = now.Add(issuedOff).UTC().Format(time.RFC3339)
		m["expires_at"] = now.Add(expiresOff).UTC().Format(time.RFC3339)
	}
}

func TestNegativeTableCommandsAndKeys(t *testing.T) {
	cases := []negCase{
		{
			name: "invented command absent from catalogue",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.invented"))
			},
			code: rejection.CodeCommandNotInCatalogue, shape: "auth", catVer: 1, commandID: "test.invented",
		},
		{
			name: "declared but not implemented",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.pending"))
			},
			code: rejection.CodeCommandNotImplemented, shape: "auth", catVer: 1, commandID: "test.pending",
		},
		{
			name: "platform mismatch",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "test.windows"))
			},
			code: rejection.CodePlatformNotSupported, shape: "auth", catVer: 1, commandID: "test.windows",
		},
		{
			name: "tampered payload",
			envelope: func(t *testing.T, e *env) []byte {
				raw := e.validEnvelope(t, nil)
				var envMap map[string]any
				if err := json.Unmarshal(raw, &envMap); err != nil {
					t.Fatal(err)
				}
				other := e.payloadBytes(t, mutateMap(nil, "job_id", jobID(99)))
				envMap["payload"] = base64.StdEncoding.EncodeToString(other)
				out, err := json.Marshal(envMap)
				if err != nil {
					t.Fatal(err)
				}
				return out
			},
			code: rejection.CodeJobSignatureInvalid, shape: "unauth",
		},
		{
			name: "unknown key signer",
			envelope: func(t *testing.T, e *env) []byte {
				return e.jobEnvelope(t, nil, unknownTestKey())
			},
			code: rejection.CodeJobUnknownKey, shape: "unauth",
		},
		{
			name: "catalogue key as job signer",
			envelope: func(t *testing.T, e *env) []byte {
				return e.jobEnvelope(t, nil, catalogueTestKey())
			},
			code: rejection.CodeJobUnknownKey, shape: "unauth",
		},
		{
			name: "CA key as job signer",
			envelope: func(t *testing.T, e *env) []byte {
				return e.jobEnvelope(t, nil, e.ca.key)
			},
			code: rejection.CodeJobUnknownKey, shape: "unauth",
		},
		{
			name: "identity key as job signer",
			envelope: func(t *testing.T, e *env) []byte {
				return e.jobEnvelope(t, nil, e.id.PrivateKey)
			},
			code: rejection.CodeJobUnknownKey, shape: "unauth",
		},
		{
			name: "operator key as job signer",
			envelope: func(t *testing.T, e *env) []byte {
				return e.jobEnvelope(t, nil, operatorTestKey())
			},
			code: rejection.CodeJobUnknownKey, shape: "unauth",
		},
		{
			name: "catalogue payloadType",
			envelope: func(t *testing.T, e *env) []byte {
				return signEnvelopeRaw(jobSigningTestKey(), "application/vnd.sealrun.catalogue.v1+json", e.payloadBytes(t, nil))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "result payloadType",
			envelope: func(t *testing.T, e *env) []byte {
				return signEnvelopeRaw(jobSigningTestKey(), "application/vnd.sealrun.result.v1+json", e.payloadBytes(t, nil))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "v2 payloadType",
			envelope: func(t *testing.T, e *env) []byte {
				return signEnvelopeRaw(jobSigningTestKey(), "application/vnd.sealrun.job.v2+json", e.payloadBytes(t, nil))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "payloadType wrong case",
			envelope: func(t *testing.T, e *env) []byte {
				return signEnvelopeRaw(jobSigningTestKey(), "Application/vnd.sealrun.job.v1+json", e.payloadBytes(t, nil))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "two signatures",
			envelope: func(t *testing.T, e *env) []byte {
				payload := e.payloadBytes(t, nil)
				sig := ed25519.Sign(jobSigningTestKey(), paeForTest(PayloadType, payload))
				sigB64 := base64.StdEncoding.EncodeToString(sig)
				return []byte(fmt.Sprintf(
					`{"payloadType":%q,"payload":%q,"signatures":[{"keyid":%q,"sig":%q},{"keyid":%q,"sig":%q}]}`,
					PayloadType, base64.StdEncoding.EncodeToString(payload), keyIDOf(jobSigningTestKey()), sigB64, keyIDOf(jobSigningTestKey()), sigB64))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "zero signatures",
			envelope: func(t *testing.T, e *env) []byte {
				payload := e.payloadBytes(t, nil)
				return []byte(fmt.Sprintf(
					`{"payloadType":%q,"payload":%q,"signatures":[]}`,
					PayloadType, base64.StdEncoding.EncodeToString(payload)))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "non-canonical base64 signature padding",
			envelope: func(t *testing.T, e *env) []byte {
				payload := e.payloadBytes(t, nil)
				sig := ed25519.Sign(jobSigningTestKey(), paeForTest(PayloadType, payload))
				sigB64 := strings.TrimRight(base64.StdEncoding.EncodeToString(sig), "=")
				return []byte(fmt.Sprintf(
					`{"payloadType":%q,"payload":%q,"signatures":[{"keyid":%q,"sig":%q}]}`,
					PayloadType, base64.StdEncoding.EncodeToString(payload), keyIDOf(jobSigningTestKey()), sigB64))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "malformed base64 payload",
			envelope: func(t *testing.T, e *env) []byte {
				sig := make([]byte, 64)
				return []byte(fmt.Sprintf(
					`{"payloadType":%q,"payload":"!!!not-base64!!!","signatures":[{"keyid":%q,"sig":%q}]}`,
					PayloadType, keyIDOf(jobSigningTestKey()), base64.StdEncoding.EncodeToString(sig)))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "signature wrong length",
			envelope: func(t *testing.T, e *env) []byte {
				payload := e.payloadBytes(t, nil)
				sig := make([]byte, 63)
				return []byte(fmt.Sprintf(
					`{"payloadType":%q,"payload":%q,"signatures":[{"keyid":%q,"sig":%q}]}`,
					PayloadType, base64.StdEncoding.EncodeToString(payload), keyIDOf(jobSigningTestKey()), base64.StdEncoding.EncodeToString(sig)))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "keyid malformed uppercase",
			envelope: func(t *testing.T, e *env) []byte {
				payload := e.payloadBytes(t, nil)
				sig := ed25519.Sign(jobSigningTestKey(), paeForTest(PayloadType, payload))
				return []byte(fmt.Sprintf(
					`{"payloadType":%q,"payload":%q,"signatures":[{"keyid":%q,"sig":%q}]}`,
					PayloadType, base64.StdEncoding.EncodeToString(payload), strings.ToUpper(keyIDOf(jobSigningTestKey())), base64.StdEncoding.EncodeToString(sig)))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "oversized payload over 32KiB cap validly signed",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "parameters", map[string]any{"data": strings.Repeat("x", 40000)}))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
		{
			name: "oversized envelope over 64KiB serialised",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "parameters", map[string]any{"data": strings.Repeat("x", 60000)}))
			},
			code: rejection.CodeJobInvalid, shape: "unauth",
		},
	}
	runNegCases(t, cases)
}

func TestNegativeTablePayloadFields(t *testing.T) {
	extraFields := []string{"script", "shell", "command", "exec", "argv", "priority", "run_as", "signer", "timeout_seconds", "anything_else"}
	var cases []negCase
	for _, field := range extraFields {
		field := field
		cases = append(cases, negCase{
			name: "forbidden/unknown payload field " + field,
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, func(m map[string]any) { m[field] = "x" })
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		})
	}
	cases = append(cases,
		negCase{
			name:     "protocol_version 2",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "protocol_version", "2")) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "job_id uppercase",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "job_id", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "job_id not v4",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "job_id", "00000000-0000-1000-8000-000000000001"))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "machine_id malformed",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "machine_id", "machine-1"))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "command_id no dot",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "systeminfo"))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "command_id uppercase segment",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", "System.info"))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "command_id over 64 chars",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "command_id", strings.Repeat("a", 63)+".b"))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name:     "nonce short",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "nonce", "abcd")) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "nonce uppercase",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "nonce", strings.Repeat("AB", 32)))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name:     "catalogue_version zero",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "catalogue_version", 0)) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name:     "catalogue_version string",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "catalogue_version", "1")) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name:     "catalogue_version float",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "catalogue_version", 1.5)) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "requested timeout zero",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "requested_timeout_seconds", 0))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "requested timeout 3601",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "requested_timeout_seconds", 3601))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name:     "parameters null",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "parameters", nil)) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name:     "parameters array",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "parameters", []any{1})) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name:     "parameters string",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "parameters", "x")) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "issued_at offset form",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, mutateMap(nil, "issued_at", "2026-12-29T11:00:00+01:00"))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "lifetime 3601s",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, func(m map[string]any) { timeMut(e, -3601*time.Second, 0)(m) })
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "expires equals issued",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, func(m map[string]any) { timeMut(e, -60*time.Second, -60*time.Second)(m) })
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "expires before issued",
			envelope: func(t *testing.T, e *env) []byte {
				return e.validEnvelope(t, func(m map[string]any) { timeMut(e, 0, -60*time.Second)(m) })
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "duplicate payload key validly signed",
			envelope: func(t *testing.T, e *env) []byte {
				raw := string(e.payloadBytes(t, nil))
				dup := strings.Replace(raw, `"job_id":`, `"job_id":"00000000-0000-4000-8000-000000000099","job_id":`, 1)
				return signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(dup))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "trailing data after payload validly signed",
			envelope: func(t *testing.T, e *env) []byte {
				raw := string(e.payloadBytes(t, nil)) + " {}"
				return signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(raw))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name: "non-integer catalogue_version 1.0 validly signed",
			envelope: func(t *testing.T, e *env) []byte {
				raw := string(e.payloadBytes(t, nil))
				raw = strings.Replace(raw, `"catalogue_version":1,`, `"catalogue_version":1.0,`, 1)
				if !strings.Contains(raw, "1.0,") {
					t.Fatalf("replacement failed: %s", raw)
				}
				return signEnvelopeRaw(jobSigningTestKey(), PayloadType, []byte(raw))
			},
			code: rejection.CodeJobInvalid, shape: "step4",
		},
		negCase{
			name:     "null job_id validly signed",
			envelope: func(t *testing.T, e *env) []byte { return e.validEnvelope(t, mutateMap(nil, "job_id", nil)) },
			code:     rejection.CodeJobInvalid, shape: "step4",
		},
	)
	runNegCases(t, cases)
}
