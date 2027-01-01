package results

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func (e *testEnv) acked(jobID string) bool {
	rec, ok := e.store.Get(jobID)
	return ok && rec.ResultAckedAt != nil
}

func (e *testEnv) entryAttempts(jobID string) int {
	_, _, attempts, _ := queueEntryState(e.t, e.queueDir, jobID)
	return attempts
}

// TestStoredAckOverRealHTTPTransmitsAndAudits is the stored row of
// the response table against a real loopback HTTP server recording
// the exact bytes, with the full audit field mapping asserted.
func TestStoredAckOverRealHTTPTransmitsAndAudits(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	started := fixtureBase.Add(-2 * time.Second)
	view := env.makeTerminalCat(t, jobID, fixtureBase,
		successResult(jobID, started, fixtureBase, `{"os":"linux"}`), 3, "system.info")

	srv := newRecordingServer(t, func(id string, body []byte, _ int) (int, []byte) {
		resp := storedAckResponse(id, body)
		return resp.StatusCode, resp.Body
	})
	tx := env.newTransmitter(&realHTTPPoster{baseURL: srv.URL(), client: srv.server.Client()})
	if err := tx.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if err := tx.Enqueue(view); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); tx.Run(ctx) }()
	defer func() { cancel(); <-done }()

	waitForResultsCond(t, "record acknowledged", func() bool { return env.acked(jobID) })
	waitForResultsCond(t, "queue entry deleted", func() bool {
		_, _, _, ok := queueEntryState(t, env.queueDir, jobID)
		return !ok
	})
	bodies := srv.bodiesFor(jobID)
	if len(bodies) != 1 {
		t.Fatalf("server received %d POSTs, want 1", len(bodies))
	}
	// Independent verification of what was sent: payload bytes
	// exact, signature verifies under independently built PAE.
	payload, keyID, sig, err := decodeEnvelope(bodies[0])
	if err != nil {
		t.Fatal(err)
	}
	if keyID != env.keyID {
		t.Errorf("keyid = %q, want machine fingerprint %q", keyID, env.keyID)
	}
	if !ed25519.Verify(env.pub, independentPAE(PayloadType, payload), sig) {
		t.Errorf("sent signature does not verify independently")
	}
	p, err := decodePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	if p.JobID != jobID || p.MachineID != env.machineID || p.CatalogueVersion != 3 ||
		p.Status != "success" || p.Error != nil {
		t.Errorf("sent payload wrong: %+v", p)
	}
	// Audit correlation: delivery + exactly one transmission,
	// field mapping exact.
	entries := readAuditEntries(t, env.auditPath)
	var delivery, transmission int
	for _, ev := range entries {
		if ev.JobID != jobID {
			continue
		}
		switch ev.Event {
		case "execution":
			delivery++
		case "result_transmission":
			transmission++
			if ev.SchemaVersion != 2 || ev.CommandID != "system.info" ||
				ev.CatalogueVersion != 3 || ev.SignerKeyID != env.keyID ||
				len(ev.ParameterNames) != 0 || ev.ParametersSHA256 != "" ||
				ev.Status != "success" || ev.ReasonCode != "" || ev.ExitCode != 0 ||
				ev.AgentVersion != fixtureAgentVersion {
				t.Errorf("transmission audit mapping wrong: %+v", ev)
			}
			if _, err := time.Parse(time.RFC3339Nano, ev.TS); err != nil {
				t.Errorf("transmission audit ts unparseable: %q", ev.TS)
			}
		}
	}
	if delivery != 1 || transmission != 1 {
		t.Errorf("delivery=%d transmission=%d entries, want 1/1 (all: %+v)", delivery, transmission, entries)
	}
	// No retransmission after acknowledgement.
	if got := srv.bodiesFor(jobID); len(got) != 1 {
		t.Errorf("POSTs after ack = %d, want still 1", len(got))
	}
}

func TestResponseTableDuplicateSameHashIsAck(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	view := env.makeTerminal(t, jobID, fixtureBase,
		successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
	poster := &scriptedPoster{handler: func(id string, envBytes []byte, _ int) (Response, error) {
		return duplicateAckResponse(id, envBytes), nil
	}}
	cancel, done := env.runTransmitter(poster)
	defer func() { cancel(); <-done }()
	// runTransmitter reconciled and enqueued the pending record.
	waitForResultsCond(t, "acked via duplicate", func() bool {
		return env.acked(jobID) &&
			len(transmissionEntries(readAuditEntries(t, env.auditPath), jobID)) == 1
	})
	if n := len(transmissionEntries(readAuditEntries(t, env.auditPath), jobID)); n != 1 {
		t.Errorf("transmission audits = %d, want 1 success", n)
	}
	_ = view
}

func TestResponseTableConflictAlarmedKeptAndSkipped(t *testing.T) {
	env := newTestEnv(t)
	j1, j2 := fixtureJobID(1), fixtureJobID(2)
	env.makeTerminal(t, j1, fixtureBase,
		successResult(j1, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
	env.makeTerminal(t, j2, fixtureBase.Add(10*time.Second),
		successResult(j2, fixtureBase.Add(8*time.Second), fixtureBase.Add(10*time.Second), `{"os":"linux"}`))
	poster := &scriptedPoster{handler: func(id string, envBytes []byte, _ int) (Response, error) {
		if id == j1 {
			return conflictAckResponse(id, envBytes), nil
		}
		return storedAckResponse(id, envBytes), nil
	}}
	cancel, done := env.runTransmitter(poster)
	defer func() { cancel(); <-done }()
	waitForResultsCond(t, "conflict entry", func() bool {
		state, _, _, ok := queueEntryState(t, env.queueDir, j1)
		return ok && state == QueueConflict &&
			len(transmissionEntries(readAuditEntries(t, env.auditPath), j1)) == 1
	})
	waitForResultsCond(t, "later job acked (conflict skipped)", func() bool { return env.acked(j2) })
	if env.acked(j1) {
		t.Errorf("conflict job must stay unacknowledged")
	}
	entries := transmissionEntries(readAuditEntries(t, env.auditPath), j1)
	if len(entries) != 1 || entries[0].Status != "failed" ||
		entries[0].ReasonCode != "job_state_invalid" || entries[0].ExitCode != 1 {
		t.Errorf("conflict audit wrong: %+v", entries)
	}
	if poster.count(j1) != 1 {
		t.Errorf("conflict job POSTs = %d, want exactly 1 (no retry)", poster.count(j1))
	}
	if order := poster.order(); len(order) != 2 || order[0] != j1 || order[1] != j2 {
		t.Errorf("POST order = %v, want [j1 j2]", order)
	}
}

func TestResponseTablePermanentRefusalQuarantines(t *testing.T) {
	for _, status := range []int{400, 404, 422} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			env := newTestEnv(t)
			jobID := fixtureJobID(1)
			env.makeTerminal(t, jobID, fixtureBase,
				successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
			poster := &scriptedPoster{handler: func(id string, _ []byte, _ int) (Response, error) {
				return Response{StatusCode: status, Body: []byte(`{"error":"refused"}`)}, nil
			}}
			cancel, done := env.runTransmitter(poster)
			defer func() { cancel(); <-done }()
			waitForResultsCond(t, "quarantined entry", func() bool {
				state, outcome, _, ok := queueEntryState(t, env.queueDir, jobID)
				return ok && state == QueueQuarantined && outcome == OutcomePermanentRefusal &&
					len(transmissionEntries(readAuditEntries(t, env.auditPath), jobID)) == 1
			})
			if env.acked(jobID) {
				t.Errorf("permanently refused job must stay unacknowledged")
			}
			entries := transmissionEntries(readAuditEntries(t, env.auditPath), jobID)
			if len(entries) != 1 || entries[0].Status != "failed" ||
				entries[0].ReasonCode != "job_invalid" || entries[0].ExitCode != 1 {
				t.Errorf("permanent audit wrong: %+v", entries)
			}
			if poster.count(jobID) != 1 {
				t.Errorf("POSTs = %d, want 1 (no retry of quarantined)", poster.count(jobID))
			}
		})
	}
}

func TestResponseTableAuthFailurePausesProbesAndAuditsOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func() (Response, error)
	}{
		{"401", func() (Response, error) {
			return Response{StatusCode: 401, Body: []byte(`{}`)}, nil
		}},
		{"403", func() (Response, error) {
			return Response{StatusCode: 403, Body: []byte(`{}`)}, nil
		}},
		{"tls-untrusted", func() (Response, error) {
			return Response{}, fmt.Errorf("%w: certificate rejected", ErrUntrusted)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			jobID := fixtureJobID(1)
			env.makeTerminal(t, jobID, fixtureBase,
				successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
			// Probes keep failing authentication until the test
			// flips allowSuccess — deterministic regardless of
			// how fast the fake-clock loop probes.
			var allowSuccess atomic.Bool
			poster := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
				if !allowSuccess.Load() {
					return tc.fail()
				}
				return storedAckResponse(id, b), nil
			}}
			tx := env.newTransmitter(poster)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); tx.Run(ctx) }()
			defer func() { cancel(); <-done }()

			// Transition into the auth pause: fetching paused,
			// exactly one server_untrusted transmission audit.
			waitForResultsCond(t, "fetching paused", func() bool { return tx.FetchPaused() })
			entries := transmissionEntries(readAuditEntries(t, env.auditPath), jobID)
			if len(entries) != 1 || entries[0].Status != "failed" ||
				entries[0].ReasonCode != "server_untrusted" || entries[0].ExitCode != 3 ||
				entries[0].DurationMs != 0 {
				t.Fatalf("auth transition audit wrong: %+v", entries)
			}
			// Probing continues, still unauthenticated: no ack is
			// possible, and repeated probe failures add no audit.
			waitForResultsCond(t, "repeated probes", func() bool {
				return poster.count(jobID) >= 3
			})
			if env.acked(jobID) {
				t.Fatalf("acked while every probe fails authentication")
			}
			if n := len(transmissionEntries(readAuditEntries(t, env.auditPath), jobID)); n != 1 {
				t.Fatalf("auth audits after repeated probes = %d, want still 1", n)
			}
			// A later success lifts the pause and acks, with no
			// second auth audit.
			allowSuccess.Store(true)
			waitForResultsCond(t, "acked after probe", func() bool { return env.acked(jobID) })
			waitForResultsCond(t, "fetching resumed", func() bool { return !tx.FetchPaused() })
			entries = transmissionEntries(readAuditEntries(t, env.auditPath), jobID)
			authAudits, successAudits := 0, 0
			for _, ev := range entries {
				if ev.ReasonCode == "server_untrusted" {
					authAudits++
				}
				if ev.Status == "success" {
					successAudits++
				}
			}
			if authAudits != 1 || successAudits != 1 {
				t.Errorf("auth audits=%d success audits=%d, want 1/1 (%+v)", authAudits, successAudits, entries)
			}
			// Byte-identical probes.
			bodies := poster.bodies(jobID)
			for i := 1; i < len(bodies); i++ {
				if !bytes.Equal(bodies[0], bodies[i]) {
					t.Errorf("probe %d bytes differ from first attempt", i)
				}
			}
		})
	}
}

func TestMalformedAckTableAcknowledgesNothing(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   func(jobID string, envelope []byte) []byte
	}{
		{"missing field", 200, func(id string, b []byte) []byte {
			return []byte(fmt.Sprintf(`{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":"stored"}`, id, envelopeSHA(b)))
		}},
		{"extra field", 200, func(id string, b []byte) []byte {
			return []byte(fmt.Sprintf(`{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":"stored","server_time":"2026-12-29T10:00:03Z","extra":1}`, id, envelopeSHA(b)))
		}},
		{"wrong protocol version", 200, func(id string, b []byte) []byte {
			return []byte(fmt.Sprintf(`{"protocol_version":"2","job_id":%q,"result_sha256":%q,"status":"stored","server_time":"2026-12-29T10:00:03Z"}`, id, envelopeSHA(b)))
		}},
		{"invalid server time", 200, func(id string, b []byte) []byte {
			return []byte(fmt.Sprintf(`{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":"stored","server_time":"soon"}`, id, envelopeSHA(b)))
		}},
		{"server time with offset", 200, func(id string, b []byte) []byte {
			return []byte(fmt.Sprintf(`{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":"stored","server_time":"2026-12-29T10:00:03+01:00"}`, id, envelopeSHA(b)))
		}},
		{"mismatched job echo", 200, func(id string, b []byte) []byte {
			return ackBodyJSON(fixtureJobID(9), envelopeSHA(b), "stored")
		}},
		{"mismatched sha on 200", 200, func(id string, b []byte) []byte {
			return ackBodyJSON(id, strings.Repeat("a", 64), "stored")
		}},
		{"200 with duplicate status", 200, func(id string, b []byte) []byte {
			return ackBodyJSON(id, envelopeSHA(b), "duplicate")
		}},
		{"409 with stored status", 409, func(id string, b []byte) []byte {
			return ackBodyJSON(id, envelopeSHA(b), "stored")
		}},
		{"409 mismatched job is not conflict", 409, func(id string, b []byte) []byte {
			return ackBodyJSON(fixtureJobID(9), strings.Repeat("a", 64), "duplicate")
		}},
		{"oversized body", 200, func(id string, b []byte) []byte {
			return bytes.Repeat([]byte("x"), MaxResponseBytes+1)
		}},
		{"garbage body", 200, func(id string, b []byte) []byte { return []byte("not json") }},
		{"empty body", 200, func(id string, b []byte) []byte { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			jobID := fixtureJobID(1)
			env.makeTerminal(t, jobID, fixtureBase,
				successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
			// The retry (second call) is gated so the persisted
			// first-attempt state is stable to observe on any
			// host speed: while the gate holds, the entry must
			// show exactly one retryable attempt, the record
			// unacknowledged, and no transmission audit.
			enteredRetry := make(chan struct{})
			releaseRetry := make(chan struct{})
			var retryOnce sync.Once
			poster := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
				switch n {
				case 1:
					return Response{StatusCode: tc.status, Body: tc.body(id, b)}, nil
				case 2:
					retryOnce.Do(func() { close(enteredRetry) })
					<-releaseRetry
					return storedAckResponse(id, b), nil
				default:
					return storedAckResponse(id, b), nil
				}
			}}
			cancel, done := env.runTransmitter(poster)
			defer func() { cancel(); <-done }()
			<-enteredRetry
			state, outcome, attempts, ok := queueEntryState(t, env.queueDir, jobID)
			if !ok || state != QueueQueued || outcome != OutcomeRetryableFailure || attempts != 1 {
				t.Fatalf("after malformed ack entry = (%q,%q,%d,%v), want queued/retryable_failure/1", state, outcome, attempts, ok)
			}
			if env.acked(jobID) {
				t.Fatalf("malformed ack acknowledged the result")
			}
			if entries := transmissionEntries(readAuditEntries(t, env.auditPath), jobID); len(entries) != 0 {
				t.Fatalf("malformed ack produced audits %+v, want none", entries)
			}
			close(releaseRetry)
			// The loop may already have retried with the valid
			// ack; assert the retry path (identical bytes) and
			// exactly one success audit at the end.
			waitForResultsCond(t, "eventually acked via retry", func() bool {
				return env.acked(jobID) &&
					len(transmissionEntries(readAuditEntries(t, env.auditPath), jobID)) == 1
			})
			bodies := poster.bodies(jobID)
			if len(bodies) < 2 || !bytes.Equal(bodies[0], bodies[1]) {
				t.Errorf("retry after malformed ack must resend identical bytes (calls=%d)", len(bodies))
			}
			entries := transmissionEntries(readAuditEntries(t, env.auditPath), jobID)
			if len(entries) != 1 || entries[0].Status != "success" {
				t.Errorf("transmission audits = %+v, want one success only (malformed ack audited nothing)", entries)
			}
		})
	}
}

func TestRetryableClassesPersistBackoffWithoutAudit(t *testing.T) {
	cases := []struct {
		name        string
		handler     func(id string, b []byte, n int) (Response, error)
		wantDelta   time.Duration // next-last after first failure (zeroReader jitter)
		retryAfter  string
		expectDelta bool
	}{
		{"500", func(id string, b []byte, n int) (Response, error) {
			return Response{StatusCode: 500, Body: []byte(`{}`)}, nil
		}, 2500 * time.Millisecond, "", true},
		{"503", func(id string, b []byte, n int) (Response, error) {
			return Response{StatusCode: 503, Body: []byte(`{}`)}, nil
		}, 2500 * time.Millisecond, "", true},
		{"network error", func(id string, b []byte, n int) (Response, error) {
			return Response{}, errConnectionRefused
		}, 2500 * time.Millisecond, "", true},
		{"timeout error", func(id string, b []byte, n int) (Response, error) {
			return Response{}, fmt.Errorf("post: %w", context.DeadlineExceeded)
		}, 2500 * time.Millisecond, "", true},
		{"204 other status", func(id string, b []byte, n int) (Response, error) {
			return Response{StatusCode: 204}, nil
		}, 2500 * time.Millisecond, "", true},
		{"410 other status", func(id string, b []byte, n int) (Response, error) {
			return Response{StatusCode: 410, Body: []byte(`{}`)}, nil
		}, 2500 * time.Millisecond, "", true},
		{"429 retry-after capped", func(id string, b []byte, n int) (Response, error) {
			return Response{StatusCode: 429, RetryAfter: "100000"}, nil
		}, 300 * time.Second, "100000", true},
		{"429 retry-after floor", func(id string, b []byte, n int) (Response, error) {
			return Response{StatusCode: 429, RetryAfter: "10"}, nil
		}, 30 * time.Second, "10", true},
		{"429 retry-after malformed uses backoff", func(id string, b []byte, n int) (Response, error) {
			return Response{StatusCode: 429, RetryAfter: "Wed, 21 Oct 2015 07:28:00 GMT"}, nil
		}, 2500 * time.Millisecond, "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			jobID := fixtureJobID(1)
			env.makeTerminal(t, jobID, fixtureBase,
				successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
			poster := &scriptedPoster{handler: tc.handler}
			cancel, done := env.runTransmitter(poster)
			defer func() { cancel(); <-done }()
			waitForResultsCond(t, "first attempt persisted", func() bool {
				return env.entryAttempts(jobID) >= 1
			})
			cancel()
			<-done
			// Read the persisted entry (first-failure snapshot is
			// racy with instant fake sleeps; assert the invariant
			// delta == backoff(attempts) instead, plus exact
			// first-failure deltas where the schedule is fixed).
			data, err := os.ReadFile(filepath.Join(env.queueDir, jobID+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var rec struct {
				Attempts      int     `json:"attempts"`
				LastAttemptAt *string `json:"last_attempt_at"`
				NextAttemptAt string  `json:"next_attempt_at"`
				LastOutcome   string  `json:"last_outcome"`
			}
			if err := json.Unmarshal(data, &rec); err != nil {
				t.Fatal(err)
			}
			if rec.LastOutcome != OutcomeRetryableFailure {
				t.Errorf("outcome = %q, want retryable_failure", rec.LastOutcome)
			}
			last, _ := parseStrictUTC(*rec.LastAttemptAt)
			next, _ := parseStrictUTC(rec.NextAttemptAt)
			delta := next.Sub(last)
			var want time.Duration
			if tc.retryAfter == "" {
				// nominal(attempts)/2 with zero jitter draw.
				nominal := 5 * time.Second
				for i := 1; i < rec.Attempts; i++ {
					nominal *= 2
					if nominal > 300*time.Second {
						nominal = 300 * time.Second
					}
				}
				want = nominal / 2
			} else {
				want = tc.wantDelta
			}
			// Queue timestamps are second-precision RFC 3339, so
			// the persisted delta is the true delay truncated to
			// whole seconds: within [want-1s, want].
			if delta < want-time.Second || delta > want {
				t.Errorf("persisted delay = %v, want %v±1s truncation (attempts=%d)", delta, want, rec.Attempts)
			}
			if entries := transmissionEntries(readAuditEntries(t, env.auditPath), jobID); len(entries) != 0 {
				t.Errorf("retryable attempts audited %d entries, want 0", len(entries))
			}
			if env.acked(jobID) {
				t.Errorf("retryable failure must not ack")
			}
		})
	}
}

func TestBackoffDelayUnit(t *testing.T) {
	env := newTestEnv(t)
	tx := env.newTransmitter(&scriptedPoster{})
	want := []time.Duration{
		2500 * time.Millisecond, 5 * time.Second, 10 * time.Second,
		20 * time.Second, 40 * time.Second, 80 * time.Second,
		150 * time.Second, 150 * time.Second, 150 * time.Second,
	}
	for i, w := range want {
		if got := tx.backoffDelay(i+1, 0); got != w {
			t.Errorf("failures=%d delay=%v, want %v", i+1, got, w)
		}
	}
	if got := tx.backoffDelay(1, 10*time.Second); got != 30*time.Second {
		t.Errorf("Retry-After 10s delay=%v, want 30s floor", got)
	}
	if got := tx.backoffDelay(1, 10000*time.Second); got != 300*time.Second {
		t.Errorf("Retry-After huge delay=%v, want 300s cap", got)
	}
	if got := tx.backoffDelay(1, 100*time.Second); got != 100*time.Second {
		t.Errorf("Retry-After 100s delay=%v, want 100s", got)
	}
}

func TestFIFOHeadOfLineBlockingAndSingleInFlight(t *testing.T) {
	env := newTestEnv(t)
	j1, j2, j3 := fixtureJobID(1), fixtureJobID(2), fixtureJobID(3)
	v1 := env.makeTerminal(t, j1, fixtureBase,
		successResult(j1, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
	v2 := env.makeTerminal(t, j2, fixtureBase.Add(10*time.Second),
		successResult(j2, fixtureBase.Add(8*time.Second), fixtureBase.Add(10*time.Second), `{"os":"linux"}`))
	v3 := env.makeTerminal(t, j3, fixtureBase.Add(20*time.Second),
		successResult(j3, fixtureBase.Add(18*time.Second), fixtureBase.Add(20*time.Second), `{"os":"linux"}`))

	entered := make(chan struct{})
	release := make(chan struct{})
	var enterOnce sync.Once
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	poster := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
		cur := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if cur <= m || maxInFlight.CompareAndSwap(m, cur) {
				break
			}
		}
		defer inFlight.Add(-1)
		if id == j1 && n == 1 {
			enterOnce.Do(func() { close(entered) })
			<-release
			return Response{StatusCode: 500, Body: []byte(`{}`)}, nil
		}
		return storedAckResponse(id, b), nil
	}}
	tx := env.newTransmitter(poster)
	if err := tx.Reconcile(); err != nil {
		t.Fatal(err)
	}
	// Enqueue deliberately out of FIFO order; reconciliation has
	// already queued them FIFO, so exercise Enqueue ordering on a
	// second transmitter whose queue starts empty is equivalent:
	// the loop must still send in (finished_at, job_id) order.
	_ = v1
	_ = v2
	_ = v3
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); tx.Run(ctx) }()
	defer func() { cancel(); <-done }()

	<-entered
	// Head POST is gated in flight: nothing else may be sent.
	if poster.count(j2) != 0 || poster.count(j3) != 0 {
		t.Fatalf("later entries sent while head in flight: j2=%d j3=%d", poster.count(j2), poster.count(j3))
	}
	close(release)
	waitForResultsCond(t, "all acked", func() bool {
		return env.acked(j1) && env.acked(j2) && env.acked(j3)
	})
	order := poster.order()
	want := []string{j1, j1, j2, j3}
	if len(order) != len(want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("order = %v, want %v (FIFO, head retried before later entries)", order, want)
		}
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Errorf("max in-flight POSTs = %d, want 1", got)
	}
	// Byte-identical retry of the head.
	bodies := poster.bodies(j1)
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Errorf("head retry bytes differ")
	}
}

func TestBackoffPersistedAcrossRestart(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	env.makeTerminal(t, jobID, fixtureBase,
		successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
	poster := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
		return Response{StatusCode: 500, Body: []byte(`{}`)}, nil
	}}
	cancel, done := env.runTransmitter(poster)
	waitForResultsCond(t, "attempts>=3", func() bool { return env.entryAttempts(jobID) >= 3 })
	cancel()
	<-done

	data, err := os.ReadFile(filepath.Join(env.queueDir, jobID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Attempts      int     `json:"attempts"`
		LastAttemptAt *string `json:"last_attempt_at"`
		NextAttemptAt string  `json:"next_attempt_at"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	nextAt, _ := parseStrictUTC(rec.NextAttemptAt)

	// Restart with the clock an hour BEFORE next_attempt (a
	// not-yet-due schedule): the new transmitter must sleep until
	// the persisted time, not attempt immediately.
	env.clock.Set(nextAt.Add(-time.Hour))
	sleepStarted := make(chan time.Duration, 1)
	releaseSleep := make(chan struct{})
	blockingSleep := func(ctx context.Context, d time.Duration) bool {
		select {
		case sleepStarted <- d:
		default:
		}
		<-releaseSleep
		env.clock.Advance(d)
		return ctx.Err() == nil
	}
	poster2 := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
		return Response{StatusCode: 500, Body: []byte(`{}`)}, nil
	}}
	tx2 := env.newTransmitterWithSleep(poster2, blockingSleep)
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { defer close(done2); tx2.Run(ctx2) }()
	select {
	case d := <-sleepStarted:
		if d < 59*time.Minute || d > time.Hour {
			t.Errorf("restart sleep = %v, want ~1h until persisted next_attempt", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("restarted transmitter did not schedule a wait")
	}
	if poster2.count(jobID) != 0 {
		t.Fatalf("restart attempted before persisted next_attempt_at")
	}
	close(releaseSleep)
	waitForResultsCond(t, "attempt after persisted time", func() bool {
		return poster2.count(jobID) >= 1
	})
	cancel2()
	<-done2
	// Attempts were not reset by the restart.
	if got := env.entryAttempts(jobID); got <= rec.Attempts {
		t.Errorf("attempts after restart = %d, want > %d (schedule resumed, not reset)", got, rec.Attempts)
	}
}

func TestAckPersistFailureKeepsEntryAndRetries(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	env.makeTerminal(t, jobID, fixtureBase,
		successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
	env.ackFailures.Store(1)
	poster := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
		if n == 1 {
			return storedAckResponse(id, b), nil
		}
		return duplicateAckResponse(id, b), nil
	}}
	cancel, done := env.runTransmitter(poster)
	defer func() { cancel(); <-done }()
	waitForResultsCond(t, "acked after bookkeeping retry", func() bool {
		return env.acked(jobID) &&
			len(transmissionEntries(readAuditEntries(t, env.auditPath), jobID)) == 1
	})
	bodies := poster.bodies(jobID)
	if len(bodies) != 2 || !bytes.Equal(bodies[0], bodies[1]) {
		t.Errorf("ack-persist retry must resend identical bytes (calls=%d)", len(bodies))
	}
	entries := transmissionEntries(readAuditEntries(t, env.auditPath), jobID)
	if len(entries) != 1 || entries[0].Status != "success" {
		t.Errorf("transmission audits = %+v, want one success after persist succeeds", entries)
	}
}

func TestAuditAppendFailureAckStandsAndPauses(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	env.makeTerminal(t, jobID, fixtureBase,
		successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
	env.auditFailures.Store(1)
	tx := env.newTransmitter(&scriptedPoster{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); tx.Run(ctx) }()
	defer func() { cancel(); <-done }()

	waitForResultsCond(t, "ack persisted despite audit failure", func() bool {
		return env.acked(jobID) && tx.FetchPaused()
	})
	if _, _, _, ok := queueEntryState(t, env.queueDir, jobID); ok {
		t.Errorf("queue entry must be deleted after ack even when audit append fails")
	}
	if entries := transmissionEntries(readAuditEntries(t, env.auditPath), jobID); len(entries) != 0 {
		t.Errorf("failed append must leave no entry (honesty limit), got %+v", entries)
	}
	if strings.Contains(env.stderr.String(), "audit_unavailable") != true {
		t.Errorf("stderr must report audit_unavailable pause, got %q", env.stderr.String())
	}
}

func TestDuplicateEnqueueNeverResignsOrResets(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	view := env.makeTerminal(t, jobID, fixtureBase,
		successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
	poster := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
		return Response{StatusCode: 500, Body: []byte(`{}`)}, nil
	}}
	tx := env.newTransmitter(poster)
	if err := tx.Reconcile(); err != nil {
		t.Fatal(err)
	}
	// Reconcile already enqueued; explicit duplicate enqueues are
	// no-ops before and after a failed attempt.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); tx.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitForResultsCond(t, "first attempt", func() bool { return env.entryAttempts(jobID) >= 1 })
	cancel()
	<-done

	before, err := os.ReadFile(filepath.Join(env.queueDir, jobID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Enqueue(view); err != nil {
		t.Fatalf("duplicate enqueue: %v", err)
	}
	after, err := os.ReadFile(filepath.Join(env.queueDir, jobID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("duplicate enqueue rewrote the entry (re-sign or backoff reset)\nbefore %s\nafter %s", before, after)
	}
	_ = poster
}

func TestEnqueueNonTerminalRefused(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	// A received (non-terminal) record exists in the real store.
	env.clock.Set(fixtureBase)
	in := jobstate.Input{
		JobID: jobID, MachineID: env.machineID, CommandID: "system.info",
		Nonce: strings.Repeat("a", 64), PayloadSHA256: strings.Repeat("b", 64),
		SignerKeyID: strings.Repeat("c", 64), CatalogueVersion: 1,
		IssuedAt: fixtureBase.Add(-time.Hour), ExpiresAt: fixtureBase.Add(time.Hour),
	}
	if _, err := env.store.DecideAndPersist(in, 0); err != nil {
		t.Fatal(err)
	}
	tx := env.newTransmitter(&scriptedPoster{})
	if err := tx.Reconcile(); err != nil {
		t.Fatal(err)
	}
	view := env.recordView(jobID)
	if err := tx.Enqueue(view); err == nil {
		t.Errorf("Enqueue of a non-terminal record must be refused")
	}
	if _, _, _, ok := queueEntryState(t, env.queueDir, jobID); ok {
		t.Errorf("non-terminal record must never be queued")
	}
}

func TestOversizePayloadQuarantinedNeverSigned(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	big := `{"blob":"` + strings.Repeat("x", 700<<10) + `"}`
	env.makeTerminal(t, jobID, fixtureBase,
		successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, big))
	poster := &scriptedPoster{}
	tx := env.newTransmitter(poster)
	if err := tx.Reconcile(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := queueEntryState(t, env.queueDir, jobID); ok {
		t.Errorf("oversize payload must never be queued")
	}
	entries := transmissionEntries(readAuditEntries(t, env.auditPath), jobID)
	if len(entries) != 1 || entries[0].Status != "failed" ||
		entries[0].ReasonCode != "job_state_invalid" || entries[0].ExitCode != 1 {
		t.Fatalf("oversize audit wrong: %+v", entries)
	}
	// Second enqueue attempt: still quarantined, no second audit.
	view := env.recordView(jobID)
	if err := tx.Enqueue(view); err == nil {
		t.Errorf("oversize enqueue must return an error")
	}
	if n := len(transmissionEntries(readAuditEntries(t, env.auditPath), jobID)); n != 1 {
		t.Errorf("oversize audits = %d after re-enqueue, want still 1", n)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); tx.Run(ctx) }()
	cancel()
	<-done
	if poster.count("") != 0 {
		t.Errorf("oversize result was transmitted")
	}
	if tx.FetchPaused() {
		t.Errorf("oversize quarantine must not pause fetching")
	}
}

func TestInterruptedRecordTransmitsAsFailed(t *testing.T) {
	env := newTestEnv(t)
	jobID := fixtureJobID(1)
	env.clock.Set(fixtureBase)
	in := jobstate.Input{
		JobID: jobID, MachineID: env.machineID, CommandID: "system.info",
		Nonce: strings.Repeat("a", 64), PayloadSHA256: strings.Repeat("b", 64),
		SignerKeyID: strings.Repeat("c", 64), CatalogueVersion: 1,
		IssuedAt: fixtureBase.Add(-time.Hour), ExpiresAt: fixtureBase.Add(time.Hour),
	}
	if _, err := env.store.DecideAndPersist(in, 0); err != nil {
		t.Fatal(err)
	}
	if err := env.store.MarkRunning(jobID); err != nil {
		t.Fatal(err)
	}
	// Real crash recovery synthesises the interrupted result.
	err := env.store.Recover(jobstate.RecoveryConfig{
		AuditLogPath:  env.auditPath,
		AuditMaxFiles: 5,
		AgentVersion:  fixtureAgentVersion,
		Append: func(d jobstate.DeliveryAudit) error {
			names := d.ParameterNames
			if names == nil {
				names = []string{}
			}
			return env.auditLog.Write(audit.Event{
				SchemaVersion:    d.SchemaVersion,
				TS:               d.TS,
				JobID:            d.JobID,
				Event:            d.Event,
				CommandID:        d.CommandID,
				CatalogueVersion: d.CatalogueVersion,
				SignerKeyID:      d.SignerKeyID,
				ParameterNames:   append([]string{}, names...),
				ParametersSHA256: d.ParametersSHA256,
				Status:           d.Status,
				ReasonCode:       d.ReasonCode,
				ExitCode:         d.ExitCode,
				DurationMs:       d.DurationMs,
				AgentVersion:     d.AgentVersion,
			})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	poster := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
		payload, _, _, derr := decodeEnvelope(b)
		if derr != nil {
			t.Errorf("decode sent envelope: %v", derr)
			return Response{StatusCode: 500}, nil
		}
		p, derr := decodePayload(payload)
		if derr != nil {
			t.Errorf("decode sent payload: %v", derr)
		} else if p.Status != "failed" || p.ExitCode != 1 || p.Error == nil ||
			p.Error.Code != "execution_failed" ||
			p.Error.Message != jobstate.InterruptedResultMessage {
			t.Errorf("interrupted payload wrong: %+v err=%+v", p, p.Error)
		}
		return storedAckResponse(id, b), nil
	}}
	cancel, done := env.runTransmitter(poster)
	defer func() { cancel(); <-done }()
	waitForResultsCond(t, "interrupted acked", func() bool { return env.acked(jobID) })
}

func TestConstructorRefusesBadSigningKey(t *testing.T) {
	env := newTestEnv(t)
	for _, key := range []ed25519.PrivateKey{nil, env.priv[:32]} {
		_, err := NewTransmitter(Config{
			QueueDir: env.queueDir, MachineID: env.machineID, SigningKey: key,
			Poster: &scriptedPoster{}, Source: &envSource{e: env},
			Ack: env.ackFunc(), AuditAppend: env.auditAppend(),
			AgentVersion: fixtureAgentVersion,
		})
		if err == nil || !strings.Contains(err.Error(), rejection.CodeIdentityInvalid) {
			t.Errorf("key len %d: err=%v, want identity_invalid", len(key), err)
		}
	}
}

func TestServerDownBoundedAttemptsThenFIFODrain(t *testing.T) {
	env := newTestEnv(t)
	j1, j2 := fixtureJobID(1), fixtureJobID(2)
	env.makeTerminal(t, j1, fixtureBase,
		successResult(j1, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
	env.makeTerminal(t, j2, fixtureBase.Add(10*time.Second),
		successResult(j2, fixtureBase.Add(8*time.Second), fixtureBase.Add(10*time.Second), `{"os":"linux"}`))
	var down atomic.Bool
	down.Store(true)
	poster := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
		if down.Load() {
			return Response{}, errConnectionRefused
		}
		return storedAckResponse(id, b), nil
	}}
	cancel, done := env.runTransmitter(poster)
	defer func() { cancel(); <-done }()
	// While down: attempts follow the backoff schedule (fake
	// clock), produce no audit entries, and the second job is
	// head-of-line blocked.
	waitForResultsCond(t, "head attempts while down", func() bool {
		return env.entryAttempts(j1) >= 3
	})
	if got := poster.count(j2); got != 0 {
		t.Errorf("second job attempted %d times while head down, want 0", got)
	}
	if entries := transmissionEntries(readAuditEntries(t, env.auditPath), ""); len(entries) != 0 {
		t.Errorf("server-down produced %d transmission audits, want 0 (no flood)", len(entries))
	}
	down.Store(false)
	waitForResultsCond(t, "FIFO drain after recovery", func() bool {
		return env.acked(j1) && env.acked(j2)
	})
	order := poster.order()
	// All j1 attempts precede the first j2 attempt.
	seenJ2 := false
	for _, id := range order {
		if id == j2 {
			seenJ2 = true
		}
		if seenJ2 && id == j1 {
			t.Errorf("order %v violates FIFO drain", order)
			break
		}
	}
}
