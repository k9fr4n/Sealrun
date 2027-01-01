package jobs

// Batch framing, HTTP classification, mixed-batch accounting,
// audit-failure handling, poll scheduling/backoff/hint
// discipline, single-flight and race behaviour, the merged
// protocol job vectors, real-audit-log field shapes, and the
// production no-execution guarantee.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/x509"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

func TestBatchTooManyJobsWholeBatch(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	var envs [][]byte
	for i := 1; i <= 11; i++ {
		envs = append(envs, e.validEnvelope(t, combine(
			mutateMap(nil, "job_id", jobID(i)),
			mutateMap(nil, "nonce", nonceFor(i)),
		)))
	}
	e.serveEnvelopes(t, envs...)
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q, want success (processed exchange)", outcome)
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Fatalf("admissions = %d, want 0 (no partial acceptance)", len(e.store.admittedJobs()))
	}
	events := e.faudit.snapshot()
	assertSingleUnauthenticated(t, events, rejection.CodeJobInvalid)
	if snap := p.Snapshot(); snap.BatchesProcessed != 1 || snap.JobsRejected[rejection.CodeJobInvalid] != 1 {
		t.Errorf("status = %+v, want 1 batch / 1 job_invalid", snap)
	}
}

func TestBatchBodyOverCapWholeBatch(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.fx.serveJobsBody([]byte(strings.Repeat("x", 300<<10)))
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q, want success (batch rejection is processed)", outcome)
	}
	if len(e.store.admittedJobs()) != 0 {
		t.Fatalf("admissions = %d, want 0", len(e.store.admittedJobs()))
	}
	assertSingleUnauthenticated(t, e.faudit.snapshot(), rejection.CodeJobInvalid)
}

func TestBatchMalformedFramingWholeBatch(t *testing.T) {
	cases := []struct {
		name string
		body func(t *testing.T, e *env) []byte
	}{
		{"unknown batch field", func(t *testing.T, e *env) []byte {
			envBytes := string(e.validEnvelope(t, nil))
			return []byte(fmt.Sprintf(`{"protocol_version":"1","server_time":%q,"jobs":[%s],"extra":1}`, testNowText, envBytes))
		}},
		{"duplicate top-level key", func(t *testing.T, e *env) []byte {
			envBytes := string(e.validEnvelope(t, nil))
			return []byte(fmt.Sprintf(`{"protocol_version":"1","protocol_version":"1","server_time":%q,"jobs":[%s]}`, testNowText, envBytes))
		}},
		{"jobs not array", func(t *testing.T, e *env) []byte {
			return []byte(fmt.Sprintf(`{"protocol_version":"1","server_time":%q,"jobs":{}}`, testNowText))
		}},
		{"jobs null", func(t *testing.T, e *env) []byte {
			return []byte(fmt.Sprintf(`{"protocol_version":"1","server_time":%q,"jobs":null}`, testNowText))
		}},
		{"protocol_version 2", func(t *testing.T, e *env) []byte {
			envBytes := string(e.validEnvelope(t, nil))
			return []byte(fmt.Sprintf(`{"protocol_version":"2","server_time":%q,"jobs":[%s]}`, testNowText, envBytes))
		}},
		{"server_time offset form", func(t *testing.T, e *env) []byte {
			envBytes := string(e.validEnvelope(t, nil))
			return []byte(fmt.Sprintf(`{"protocol_version":"1","server_time":"2026-12-29T11:05:00+01:00","jobs":[%s]}`, envBytes))
		}},
		{"missing jobs field", func(t *testing.T, e *env) []byte {
			return []byte(fmt.Sprintf(`{"protocol_version":"1","server_time":%q}`, testNowText))
		}},
		{"trailing data after batch", func(t *testing.T, e *env) []byte {
			return append(e.batchBody(t, e.validEnvelope(t, nil)), []byte(" {}")...)
		}},
		{"batch is array not object", func(t *testing.T, e *env) []byte {
			return []byte(`[]`)
		}},
		{"valid first job then batch framing broken by unknown field", func(t *testing.T, e *env) []byte {
			envBytes := string(e.validEnvelope(t, nil))
			return []byte(fmt.Sprintf(`{"protocol_version":"1","server_time":%q,"jobs":[%s,42],"extra":true}`, testNowText, envBytes))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.publishStandard(t, 1)
			e.fx.serveJobsBody(tc.body(t, e))
			p := e.buildPoller(t)
			if outcome := mustPoll(t, p); outcome != outcomeSuccess {
				t.Fatalf("outcome = %q, want success (processed batch rejection)", outcome)
			}
			if len(e.store.admittedJobs()) != 0 {
				t.Fatalf("admissions = %d, want 0 including of a valid first job", len(e.store.admittedJobs()))
			}
			events := e.faudit.snapshot()
			assertSingleUnauthenticated(t, events, rejection.CodeJobInvalid)
		})
	}
}

func TestEmptyBatchSuccessResetsBackoff(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.fx.serveJobsStatus(500, []byte(`{"protocol_version":"1"}`))
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeTransportFailure {
		t.Fatalf("failure outcome = %q", outcome)
	}
	if p.Snapshot().ConsecutiveFailures != 1 {
		t.Fatalf("failures = %d, want 1", p.Snapshot().ConsecutiveFailures)
	}
	// Empty batch is the normal no-work success.
	e.serveEnvelopes(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("empty outcome = %q, want success", outcome)
	}
	snap := p.Snapshot()
	if snap.ConsecutiveFailures != 0 || snap.BatchesProcessed != 1 {
		t.Errorf("status = %+v, want failures reset and 1 batch", snap)
	}
	if len(e.faudit.snapshot()) != 0 || len(e.store.admittedJobs()) != 0 {
		t.Errorf("events/admissions = %d/%d, want 0/0", len(e.faudit.snapshot()), len(e.store.admittedJobs()))
	}
}

func TestHTTPClassificationTable(t *testing.T) {
	cases := []struct {
		status      int
		wantOutcome string
		retryAfter  string
		wantRetry   time.Duration
	}{
		{401, outcomeTransportFailure, "", 0},
		{403, outcomeTransportFailure, "", 0},
		{429, outcomeTransportFailure, "10", 30 * time.Second},
		{429, outcomeTransportFailure, "9999", 300 * time.Second},
		{500, outcomeTransportFailure, "", 0},
		{503, outcomeTransportFailure, "", 0},
		{302, outcomeTransportFailure, "", 0},
		{404, outcomeProtocolViolation, "", 0},
		{400, outcomeProtocolViolation, "", 0},
		{418, outcomeProtocolViolation, "", 0},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("status %d", tc.status), func(t *testing.T) {
			e := newEnv(t)
			e.publishStandard(t, 1)
			e.fx.serveJobsStatus(tc.status, []byte(`{"protocol_version":"1"}`))
			if tc.retryAfter != "" {
				e.fx.setJobsHeader("Retry-After", tc.retryAfter)
			}
			p := e.buildPoller(t)
			out := p.runPoll(context.Background())
			if out.outcome != tc.wantOutcome {
				t.Errorf("outcome = %q, want %q", out.outcome, tc.wantOutcome)
			}
			if out.retryAfter != tc.wantRetry {
				t.Errorf("retryAfter = %v, want %v (clamped)", out.retryAfter, tc.wantRetry)
			}
			if len(e.faudit.snapshot()) != 0 {
				t.Errorf("audit events = %+v, want none for transport/protocol failures", e.faudit.snapshot())
			}
			if p.Snapshot().ConsecutiveFailures != 1 {
				t.Errorf("failures = %d, want 1 (backoff)", p.Snapshot().ConsecutiveFailures)
			}
		})
	}
	// Wrong Content-Type on a complete 200 is the whole-batch
	// job_invalid rejection (catalogue-endpoint analogue).
	t.Run("200 wrong content type is whole-batch job_invalid", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		e.serveEnvelopes(t, e.validEnvelope(t, nil))
		e.fx.setJobsContentType("text/plain")
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q, want success (processed batch rejection)", outcome)
		}
		if len(e.store.admittedJobs()) != 0 {
			t.Errorf("admissions = %d, want 0", len(e.store.admittedJobs()))
		}
		assertSingleUnauthenticated(t, e.faudit.snapshot(), rejection.CodeJobInvalid)
	})
	t.Run("200 charset utf-8 content type accepted", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		e.serveEnvelopes(t, e.validEnvelope(t, nil))
		e.fx.setJobsContentType("application/json; charset=utf-8")
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeSuccess {
			t.Fatalf("outcome = %q", outcome)
		}
		if len(e.store.admittedJobs()) != 1 {
			t.Errorf("admissions = %d, want 1", len(e.store.admittedJobs()))
		}
	})
}

func TestServerUntrustedAddsNoAuditEntry(t *testing.T) {
	e := newEnv(t)
	otherCA := makeTestCA(t)
	der, cert := mintClientCert(t, e.ca, e.id)
	material := transport.Material{
		Identity: e.id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  e.id.PrivateKey,
			Leaf:        cert,
		},
		Leaf:                cert,
		Bundle:              []*x509.Certificate{otherCA.cert},
		JobSigningPublicKey: pubOf(jobSigningTestKey()),
		JobSigningKeyID:     keyIDOf(jobSigningTestKey()),
	}
	badClient, err := transport.NewClient(e.cfg, material)
	if err != nil {
		t.Fatal(err)
	}
	p := e.buildPollerClient(t, badClient)
	outcome := mustPoll(t, p)
	if outcome != outcomeServerUntrusted {
		t.Fatalf("outcome = %q, want server_untrusted", outcome)
	}
	if len(e.faudit.snapshot()) != 0 {
		t.Errorf("audit events = %+v, want none added by jobs (transport keeps its own)", e.faudit.snapshot())
	}
	if !strings.Contains(e.stderr.String(), "server_untrusted") {
		t.Errorf("stderr = %q, want server_untrusted line", e.stderr.String())
	}
}

func TestMixedBatchExactAccounting(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	// test.echo forbidden by policy in this env.
	e.writePolicy(t, "read-only", []string{"test.info"}, "")
	valid1 := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(1)), mutateMap(nil, "nonce", nonceFor(1))))
	// Forged: signed by unknown key.
	forged := e.jobEnvelope(t, combine(mutateMap(nil, "job_id", jobID(2)), mutateMap(nil, "nonce", nonceFor(2))), unknownTestKey())
	forbidden := e.validEnvelope(t, combine(
		mutateMap(nil, "job_id", jobID(3)), mutateMap(nil, "nonce", nonceFor(3)),
		mutateMap(nil, "command_id", "test.echo"),
	))
	valid2 := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(5)), mutateMap(nil, "nonce", nonceFor(5))))
	valid3 := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(6)), mutateMap(nil, "nonce", nonceFor(6))))
	e.store.script = func(job VerifiedJob) (Admission, error) {
		if job.JobID == jobID(5) {
			return QueueFull, nil
		}
		return Admitted, nil
	}
	// Batch: valid, forged, forbidden, exact duplicate of valid,
	// queue-full valid, trailing valid (never reached).
	e.serveEnvelopes(t, valid1, forged, forbidden, valid1, valid2, valid3)
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q", outcome)
	}
	if len(e.store.admittedJobs()) != 1 || e.store.admittedJobs()[0].JobID != jobID(1) {
		t.Fatalf("admissions = %+v, want only job 1", e.store.admittedJobs())
	}
	events := e.faudit.snapshot()
	if len(events) != 3 {
		t.Fatalf("audit events = %d, want exactly 3 (forged, forbidden, duplicate): %+v", len(events), events)
	}
	assertUnauthenticated(t, events[0], rejection.CodeJobUnknownKey)
	assertAuthenticated(t, events[1], rejection.CodePolicyCommandNotAllowed, jobID(3), "test.echo", 1, []string{}, sha256Hex([]byte("{}")))
	assertAuthenticated(t, events[2], rejection.CodeJobReplay, jobID(1), "test.info", 0, []string{}, sha256Hex([]byte("{}")))
	snap := p.Snapshot()
	if snap.JobsAccepted != 1 || snap.JobsDuplicate != 1 || snap.JobsDeferred != 2 {
		t.Errorf("status accepted/duplicate/deferred = %d/%d/%d, want 1/1/2", snap.JobsAccepted, snap.JobsDuplicate, snap.JobsDeferred)
	}
	wantRejected := map[string]uint64{
		rejection.CodeJobUnknownKey:           1,
		rejection.CodePolicyCommandNotAllowed: 1,
		rejection.CodeJobReplay:               1,
	}
	for code, want := range wantRejected {
		if snap.JobsRejected[code] != want {
			t.Errorf("jobs_rejected[%s] = %d, want %d", code, snap.JobsRejected[code], want)
		}
	}
	if snap.BatchesProcessed != 1 {
		t.Errorf("batches = %d, want 1", snap.BatchesProcessed)
	}
}

func TestPureRejectionBatchNoBackoffPenalty(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	p := e.buildPoller(t)
	e.fx.serveJobsStatus(500, []byte(`{}`))
	_ = mustPoll(t, p)
	if p.Snapshot().ConsecutiveFailures != 1 {
		t.Fatalf("failures after 500 = %d, want 1", p.Snapshot().ConsecutiveFailures)
	}
	// A batch of pure rejections is a successful exchange: no
	// backoff penalty (a forger must not delay legitimate jobs).
	forged := e.jobEnvelope(t, nil, unknownTestKey())
	e.serveEnvelopes(t, forged)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q, want success", outcome)
	}
	if p.Snapshot().ConsecutiveFailures != 0 {
		t.Errorf("failures after rejection batch = %d, want 0 (reset)", p.Snapshot().ConsecutiveFailures)
	}
}

func TestAuditWriteFailureStopsBatch(t *testing.T) {
	t.Run("failure on second rejection stops batch nothing further admitted", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		e.faudit.failAtCall = 2
		forged1 := e.jobEnvelope(t, combine(mutateMap(nil, "job_id", jobID(1))), unknownTestKey())
		forged2 := e.jobEnvelope(t, combine(mutateMap(nil, "job_id", jobID(2))), unknownTestKey())
		valid := e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(3))))
		e.serveEnvelopes(t, forged1, forged2, valid)
		p := e.buildPoller(t)
		outcome := mustPoll(t, p)
		if outcome != outcomeAuditUnavailable {
			t.Fatalf("outcome = %q, want audit_unavailable", outcome)
		}
		if len(e.faudit.snapshot()) != 1 {
			t.Errorf("audit events = %d, want 1 (first rejection written)", len(e.faudit.snapshot()))
		}
		if len(e.store.admittedJobs()) != 0 || e.store.callCount() != 0 {
			t.Errorf("admissions/calls = %d/%d, want 0/0 (batch stopped)", len(e.store.admittedJobs()), e.store.callCount())
		}
		if !strings.Contains(e.stderr.String(), "audit_unavailable") {
			t.Errorf("stderr = %q, want audit_unavailable", e.stderr.String())
		}
		snap := p.Snapshot()
		if snap.ConsecutiveFailures != 1 {
			t.Errorf("failures = %d, want 1 (backs off)", snap.ConsecutiveFailures)
		}
		if snap.JobsDeferred != 1 {
			t.Errorf("deferred = %d, want 1 (unprocessed remainder)", snap.JobsDeferred)
		}
	})
	t.Run("whole batch audit failure backs off with nothing admitted", func(t *testing.T) {
		e := newEnv(t)
		e.publishStandard(t, 1)
		e.faudit.failNow = true
		var envs [][]byte
		for i := 1; i <= 11; i++ {
			envs = append(envs, e.validEnvelope(t, combine(mutateMap(nil, "job_id", jobID(i)), mutateMap(nil, "nonce", nonceFor(i)))))
		}
		e.serveEnvelopes(t, envs...)
		p := e.buildPoller(t)
		if outcome := mustPoll(t, p); outcome != outcomeAuditUnavailable {
			t.Fatalf("outcome = %q, want audit_unavailable", outcome)
		}
		if len(e.store.admittedJobs()) != 0 {
			t.Errorf("admissions = %d, want 0", len(e.store.admittedJobs()))
		}
	})
}

func TestPAEKnownAnswer(t *testing.T) {
	if len(PayloadType) != 35 {
		t.Fatalf("job payloadType = %d bytes, want 35", len(PayloadType))
	}
	payload := []byte(`{"a":1}`)
	want := []byte("DSSEv1 35 application/vnd.sealrun.job.v1+json 7 {\"a\":1}")
	if got := pae(PayloadType, payload); !bytes.Equal(got, want) {
		t.Fatalf("pae = %q, want independently computed %q", got, want)
	}
	// A signature made over the independently built PAE verifies
	// through the pipeline (valid job admitted).
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	p := e.buildPoller(t)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q", outcome)
	}
	if len(e.store.admittedJobs()) != 1 {
		t.Fatalf("admissions = %d, want 1 with independent PAE signature", len(e.store.admittedJobs()))
	}
}

func TestRealAuditLogFieldShapesPerStage(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	auditPath := filepath.Join(e.stateDir, paths.AuditLogFileName)
	log, err := audit.Open(auditPath, audit.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	e.auditOverride = log
	p := e.buildPoller(t)
	// Steps 1 (bad envelope shape), 2 (unknown key), 4 (script
	// field), 5 (wrong target) in one batch.
	badEnv := []byte(`{"payloadType":"application/vnd.sealrun.job.v1+json","payload":"","signatures":[]}`)
	unknown := e.jobEnvelope(t, combine(mutateMap(nil, "job_id", jobID(2))), unknownTestKey())
	script := e.validEnvelope(t, func(m map[string]any) {
		m["job_id"] = jobID(3)
		m["script"] = "evil"
	})
	wrongTarget := e.validEnvelope(t, func(m map[string]any) {
		m["job_id"] = jobID(4)
		m["machine_id"] = "11111111-2222-4333-8444-555555555555"
		m["parameters"] = map[string]any{"mode": "full"}
	})
	e.serveEnvelopes(t, badEnv, unknown, script, wrongTarget)
	if outcome := mustPoll(t, p); outcome != outcomeSuccess {
		t.Fatalf("outcome = %q", outcome)
	}
	_ = log.Close()
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(raw))
	if len(lines) != 5 {
		t.Fatalf("audit lines = %d, want 5 (genesis + 4 outcomes)\n%s", len(lines), raw)
	}
	var events []audit.Event
	for _, line := range lines {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatal(err)
		}
		if len(fields) != 18 {
			t.Fatalf("audit entry has %d fields, want exactly 18: %s", len(fields), line)
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	if events[0].Event != audit.EventAuditCheckpoint || events[0].CommandID != "audit.checkpoint.genesis" {
		t.Fatalf("first entry = %+v, want genesis checkpoint", events[0])
	}
	assertUnauthenticated(t, events[1], rejection.CodeJobInvalid)
	assertUnauthenticated(t, events[2], rejection.CodeJobUnknownKey)
	assertStep4(t, events[3], rejection.CodeJobInvalid)
	assertAuthenticated(t, events[4], rejection.CodeJobWrongTarget, jobID(4), "test.info", 0,
		[]string{"mode"}, sha256Hex([]byte(`{"mode":"full"}`)))
}

// --- scheduling --------------------------------------------------

func zeroReader() *bytes.Reader { return bytes.NewReader(make([]byte, 8192)) }

func TestPollFloorDelayCalculation(t *testing.T) {
	e := newEnv(t)
	p := e.buildPoller(t)
	// Shorten the configured interval so jitter alone would fire
	// before the floor; the floor must win.
	p.interval = time.Second
	p.jitterRand = zeroReader()
	backoff, err := transport.NewBackoff(5*time.Second, 300*time.Second, zeroReader())
	if err != nil {
		t.Fatal(err)
	}
	p.backoff = backoff
	started := e.nowFn()
	now := started.Add(time.Second)
	if got := p.successDelay(started, now); got != 4*time.Second {
		t.Errorf("success delay = %v, want 4s floor remainder", got)
	}
	if got := p.failureDelay(1, 0, started, now); got != 4*time.Second {
		t.Errorf("failure delay = %v, want 4s floor remainder over 2.5s backoff", got)
	}
	// After the floor has elapsed the jittered/backoff value stands.
	later := started.Add(10 * time.Second)
	if got := p.successDelay(started, later); got != 900*time.Millisecond {
		t.Errorf("success delay after floor = %v, want 0.9s (jitter low bound for 1s)", got)
	}
	if got := p.failureDelay(1, 0, started, later); got != 2500*time.Millisecond {
		t.Errorf("failure delay after floor = %v, want 2.5s backoff low bound", got)
	}
	// Retry-After (already clamped by transport) wins over both.
	if got := p.failureDelay(1, 60*time.Second, started, now); got != 60*time.Second {
		t.Errorf("retry-after delay = %v, want 60s", got)
	}
	if p.minInterval != 5*time.Second {
		t.Errorf("default poll floor = %v, want 5s", p.minInterval)
	}
	if p.interval != time.Second {
		// (already overridden above; configuration default check
		// lives in TestConfiguredDefaultsClamped)
		_ = p
	}
}

func TestConfiguredDefaultsClamped(t *testing.T) {
	e := newEnv(t)
	e.cfg.Polling.JobPollIntervalSeconds = 0
	e.cfg.Polling.BackoffInitialSeconds = 0
	e.cfg.Polling.BackoffMaxSeconds = 0
	p := e.buildPoller(t)
	if p.interval != 30*time.Second {
		t.Errorf("default interval = %v, want 30s", p.interval)
	}
	e.cfg.Polling.JobPollIntervalSeconds = 2 // below bound: clamp to 5
	p2 := e.buildPoller(t)
	if p2.interval != 5*time.Second {
		t.Errorf("clamped interval = %v, want 5s floor of config bounds", p2.interval)
	}
	e.cfg.Polling.JobPollIntervalSeconds = 99999
	p3 := e.buildPoller(t)
	if p3.interval != 3600*time.Second {
		t.Errorf("clamped interval = %v, want 3600s", p3.interval)
	}
}

func TestRunImmediateFirstPollAndHintFloor(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.serveEnvelopes(t) // empty success forever
	p := e.buildPoller(t)
	p.interval = 20 * time.Millisecond
	p.minInterval = 60 * time.Millisecond
	p.jitterRand = zeroReader()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		p.Run(ctx)
		close(done)
	}()
	// First poll immediate.
	waitFor(t, "first immediate poll", func() bool { return e.fx.jobsCount() >= 1 })
	// Hint storm: many triggers must coalesce and honour the floor.
	deadline := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(deadline) {
		p.NotifyJobsAvailable()
		time.Sleep(2 * time.Millisecond)
	}
	waitFor(t, "at least 3 polls under storm", func() bool { return e.fx.jobsCount() >= 3 })
	cancel()
	<-done
	times := e.fx.jobsTimes()
	if len(times) < 3 {
		t.Fatalf("polls = %d, want >=3", len(times))
	}
	for i := 1; i < len(times); i++ {
		gap := times[i].Sub(times[i-1])
		if gap < 50*time.Millisecond {
			t.Errorf("poll gap %d = %v, want >= ~60ms floor (5s in production)", i, gap)
		}
	}
	// A storm every 2ms for 250ms without a floor would produce
	// dozens of polls; the floor bounds it to a handful.
	if len(times) > 12 {
		t.Errorf("polls under hint storm = %d, want bounded by floor", len(times))
	}
}

func TestRunTransportBackoffThenRecovery(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.serveEnvelopes(t)
	e.fx.setFailJobs(2)
	p := e.buildPoller(t)
	p.interval = 20 * time.Millisecond
	p.minInterval = 10 * time.Millisecond
	p.jitterRand = zeroReader()
	backoff, err := transport.NewBackoff(30*time.Millisecond, 200*time.Millisecond, zeroReader())
	if err != nil {
		t.Fatal(err)
	}
	p.backoff = backoff
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	start := time.Now()
	go func() {
		p.Run(ctx)
		close(done)
	}()
	waitFor(t, "recovery after two 500s (third poll succeeds)", func() bool {
		return e.fx.jobsCount() >= 3 && p.Snapshot().ConsecutiveFailures == 0 && p.Snapshot().BatchesProcessed >= 1
	})
	if time.Since(start) > 5*time.Second {
		t.Errorf("recovery took too long")
	}
	cancel()
	<-done
}

func TestRunCancelledStartsNothing(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	p := e.buildPoller(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.Run(ctx)
	if e.fx.jobsCount() != 0 || len(e.store.admittedJobs()) != 0 {
		t.Errorf("cancelled run polled/admitted: requests %d admissions %d, want 0/0", e.fx.jobsCount(), len(e.store.admittedJobs()))
	}
}

func TestSingleFlightConcurrentPollOnce(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	block := make(chan struct{})
	e.fx.setBlock(block)
	p := e.buildPoller(t)
	var wg sync.WaitGroup
	outcomes := make([]string, 3)
	for i := range outcomes {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			outcomes[slot] = p.PollOnce(context.Background())
		}(i)
	}
	// Let the first poll reach the blocked handler, then release.
	waitFor(t, "first poll in flight", func() bool { return e.fx.jobsCount() >= 1 })
	time.Sleep(50 * time.Millisecond)
	close(block)
	wg.Wait()
	e.fx.setBlock(nil)
	for i, outcome := range outcomes {
		if outcome != outcomeSuccess {
			t.Errorf("poll %d outcome = %q, want success", i, outcome)
		}
	}
	if max := e.fx.maxConcurrentSeen(); max != 1 {
		t.Errorf("max concurrent polls = %d, want single-flight 1", max)
	}
}

func TestRacePollerHolderStoreConcurrent(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	// Real catalogue Syncer as holder+trigger: its Run publishes
	// snapshots through the real holder while the poller reads.
	syncer, err := cataloguesync.New(transport.ServeDeps{
		Client:    e.client,
		Audit:     e.faudit,
		Config:    e.cfg,
		StateDir:  e.stateDir,
		ConfigDir: e.configDir,
		Stderr:    e.stderr,
		Now:       e.nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPoller(Deps{
		Client:              e.client,
		Store:               e.store,
		Audit:               e.faudit,
		MachineID:           e.id.MachineID,
		JobSigningPublicKey: pubOf(jobSigningTestKey()),
		JobSigningKeyID:     keyIDOf(jobSigningTestKey()),
		Holder:              syncer,
		SyncTrigger:         syncer,
		Registry:            e.registry,
		PolicyPath:          e.policyPath,
		Config:              e.cfg,
		Stderr:              e.stderr,
		Now:                 e.nowFn,
		GOOS:                "linux",
	})
	if err != nil {
		t.Fatal(err)
	}
	p.minInterval = 5 * time.Millisecond
	p.interval = 10 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		syncer.Run(ctx)
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		p.Run(ctx)
	}()
	// Concurrent snapshot reads, status reads, triggers and
	// direct polls while both loops run.
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		_ = syncer.Current()
		_ = p.Snapshot()
		_, _, _ = p.JobCounters()
		p.NotifyJobsAvailable()
		_ = p.PollOnce(context.Background())
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	wg.Wait()
	if e.fx.maxConcurrentSeen() > 2 {
		// Catalogue sync and job poll may overlap each other (2),
		// but polls never overlap themselves.
		t.Errorf("max concurrent server requests = %d, want <=2 (one catalogue + one job)", e.fx.maxConcurrentSeen())
	}
}

func TestProductionServeExecutesNothingFromNetwork(t *testing.T) {
	// The production proof is structural and pinned in this
	// issue: no Store is wired in sealrun serve, so the poller
	// cannot even be constructed there. A nil Store is refused
	// at construction (never a panic, never a silent executor),
	// and a cancelled-context poller performs no request and no
	// admission. The unchanged serve behaviour itself is proven
	// by the transport/catalogue-sync/cli suites in CI; this
	// package adds no serve wiring at all (see the PR diff).
	e := newEnv(t)
	_, err := NewPoller(Deps{
		Client:              e.client,
		Store:               nil,
		Audit:               e.faudit,
		MachineID:           e.id.MachineID,
		JobSigningPublicKey: pubOf(jobSigningTestKey()),
		JobSigningKeyID:     keyIDOf(jobSigningTestKey()),
		Holder:              e.source,
		Registry:            e.registry,
		PolicyPath:          e.policyPath,
		Config:              e.cfg,
		GOOS:                "linux",
	})
	if err == nil {
		t.Fatal("NewPoller with nil Store succeeded, want refusal (production passes no store)")
	}
}
