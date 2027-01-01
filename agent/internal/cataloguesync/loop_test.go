package cataloguesync

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// zeroReader always yields zero bytes: transport jitter draws are
// deterministic (offset 0).
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

// TestBackoffDelayTableDeterministic pins the shared backoff
// through the sync loop's delay computation with injected
// randomness: nominal min(300s, 5s×2^(n−1)), full jitter lower
// bound at zero randomness, reset on success, clamped Retry-After.
func TestBackoffDelayTableDeterministic(t *testing.T) {
	e := newEnv(t)
	backoff, err := transport.NewBackoff(5*time.Second, 300*time.Second, zeroReader{})
	if err != nil {
		t.Fatal(err)
	}
	e.syncer.backoff = backoff
	e.syncer.jitterRand = zeroReader{}
	now := e.syncer.nowFn()

	wantNominals := []time.Duration{
		2500 * time.Millisecond, // n=1: nominal 5s, jitter low = 2.5s
		5 * time.Second,         // n=2: 10s -> 5s
		10 * time.Second,        // n=3: 20s -> 10s
		20 * time.Second,        // n=4: 40s -> 20s
		40 * time.Second,        // n=5: 80s -> 40s
		80 * time.Second,        // n=6: 160s -> 80s
		150 * time.Second,       // n=7: 300s cap -> 150s
		150 * time.Second,       // n=8: still capped
	}
	for n, want := range wantNominals {
		e.syncer.statusMu.Lock()
		e.syncer.status.ConsecutiveSyncFailures = n + 1
		e.syncer.statusMu.Unlock()
		got := e.syncer.postAttemptDelay(attemptOutcome{kind: kindTransport, startedAt: now})
		if got != want {
			t.Errorf("failures %d delay = %v, want %v (nominal/2 at zero randomness)", n+1, got, want)
		}
	}
	// Rejection failures back off on the same schedule.
	e.syncer.statusMu.Lock()
	e.syncer.status.ConsecutiveSyncFailures = 1
	e.syncer.statusMu.Unlock()
	if got := e.syncer.postAttemptDelay(attemptOutcome{kind: kindRejected, reasonCode: "catalogue_rollback", startedAt: now}); got != 2500*time.Millisecond {
		t.Errorf("rejection delay = %v, want 2.5s at failures=1", got)
	}
	// Clamped Retry-After replaces one computed delay.
	e.syncer.statusMu.Lock()
	e.syncer.status.ConsecutiveSyncFailures = 3
	e.syncer.statusMu.Unlock()
	if got := e.syncer.postAttemptDelay(attemptOutcome{kind: kindTransport, retryAfter: 30 * time.Second, startedAt: now}); got != 30*time.Second {
		t.Errorf("Retry-After delay = %v, want 30s", got)
	}
	if got := e.syncer.postAttemptDelay(attemptOutcome{kind: kindTransport, retryAfter: 999 * time.Second, startedAt: now}); got != 300*time.Second {
		t.Errorf("oversized Retry-After delay = %v, want clamped 300s", got)
	}
	// Success: configured interval (300s default) with -10% at zero
	// randomness, and reset semantics (failures cleared by the
	// outcome recording path are the caller's; the delay itself is
	// the jittered interval).
	got := e.syncer.postAttemptDelay(attemptOutcome{kind: kindAccepted, startedAt: now})
	if got != 270*time.Second {
		t.Errorf("success delay = %v, want 270s (300s -10%% at zero randomness)", got)
	}
	// Randomness failure on the success path returns the interval
	// unchanged.
	e.syncer.jitterRand = failReader{}
	if got := e.syncer.postAttemptDelay(attemptOutcome{kind: kindNotModified, startedAt: now}); got != 300*time.Second {
		t.Errorf("success delay with failing randomness = %v, want 300s unchanged", got)
	}
}

// TestSuccessDelayJitterBounds: with real randomness the success
// delay stays within ±10% of the configured interval (and never
// below the 60s floor spacing when the interval is at its bound).
func TestSuccessDelayJitterBounds(t *testing.T) {
	e := newEnv(t)
	e.syncer.interval = 300 * time.Second
	e.syncer.jitterRand = nil // crypto/rand inside transport
	now := e.syncer.nowFn()
	for i := 0; i < 50; i++ {
		got := e.syncer.postAttemptDelay(attemptOutcome{kind: kindAccepted, startedAt: now})
		if got < 270*time.Second || got > 330*time.Second {
			t.Fatalf("jittered delay = %v, want within [270s, 330s]", got)
		}
	}
}

// TestHintAtOrBelowLocalTriggersNothing and the storm bound use
// the running loop with a shortened (test-only) minimum trigger
// interval; the production default remains 60s (asserted in
// TestProductionDefaultsPinned).
func TestHintAtOrBelowLocalTriggersNothing(t *testing.T) {
	e := newEnv(t)
	e.acceptV2(t)
	e.syncer.interval = time.Hour
	e.syncer.minTrigger = 50 * time.Millisecond
	e.fx.serveStatus(http.StatusNotModified, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.syncer.Run(ctx)
		close(done)
	}()
	defer func() { cancel(); <-done }()

	waitFor(t, "initial loop attempt", func() bool {
		_, c := e.fx.counts()
		return c >= 2 // setup accept + initial loop attempt
	})
	_, before := e.fx.counts()
	e.syncer.TriggerHint(2) // equal: nothing
	e.syncer.TriggerHint(1) // below: nothing, never a downgrade
	e.syncer.TriggerHint(0)
	time.Sleep(200 * time.Millisecond)
	if _, after := e.fx.counts(); after != before {
		t.Errorf("hint <= local triggered %d extra attempts, want 0", after-before)
	}
	// A hint above local triggers promptly (floor already passed).
	e.syncer.TriggerHint(3)
	waitFor(t, "hint-triggered attempt", func() bool {
		_, c := e.fx.counts()
		return c > before
	})
}

// TestHintStormBoundedByMinimumInterval proves the pinned
// property — attempts never start more often than once per
// minimum interval — under a hint storm. The floor is measured
// between attempt STARTS (the loop's trigger floor is
// lastAttemptStartedAt + minTrigger), observed through the status
// timestamp recordAttempt stamps at each attempt entry. Server
// RECEIPT times must not be used for the spacing assertion: the
// first attempt pays a cold dial+TLS handshake after its start
// while follow-ups reuse the warm connection, so under -race the
// first receipt-to-receipt gap shrinks by the handshake latency
// (measured 46–55ms against an 80ms floor, always at index 1)
// even though attempt starts honour the floor exactly.
func TestHintStormBoundedByMinimumInterval(t *testing.T) {
	e := newEnv(t)
	e.syncer.interval = time.Hour
	const floor = 80 * time.Millisecond
	e.syncer.minTrigger = floor
	e.fx.serveStatus(http.StatusNotModified, nil)

	// Record attempt starts by sampling the status timestamp the
	// production code already stamps. Sampling can only miss an
	// intermediate start (merging two gaps into a larger one),
	// never invent a smaller gap, so the assertion stays sound
	// under race-detector scheduling delays. No production hook.
	var startsMu sync.Mutex
	var starts []time.Time
	recordStart := func() {
		at := e.syncer.Status().LastSyncAttemptAt
		if at.IsZero() {
			return
		}
		startsMu.Lock()
		defer startsMu.Unlock()
		if len(starts) == 0 || !starts[len(starts)-1].Equal(at) {
			starts = append(starts, at)
		}
	}
	stopPoll := make(chan struct{})
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopPoll:
				return
			case <-ticker.C:
				recordStart()
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.syncer.Run(ctx)
		close(done)
	}()

	waitFor(t, "initial attempt", func() bool {
		_, c := e.fx.counts()
		return c >= 1
	})
	// Storm: hints far above local version, every 5ms.
	stop := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(stop) {
		e.syncer.TriggerHint(999)
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	close(stopPoll)
	<-pollDone
	recordStart()

	startsMu.Lock()
	recorded := append([]time.Time(nil), starts...)
	startsMu.Unlock()
	if len(recorded) < 2 {
		t.Fatalf("storm produced only %d attempt starts, want initial + bounded follow-ups", len(recorded))
	}
	for i := 1; i < len(recorded); i++ {
		gap := recorded[i].Sub(recorded[i-1])
		// Timer/clock granularity epsilon only (10ms against an
		// 80ms floor); the mechanism itself guarantees
		// start-to-start spacing >= floor.
		if gap < floor-10*time.Millisecond {
			t.Fatalf("attempt-start gap %v at %d below the %v floor (hint storm not bounded)", gap, i, floor)
		}
	}
	// Server-observed receipts stay bounded in count: in 600ms at
	// an 80ms floor there can be at most ~9 fetches.
	times := e.fx.catalogueTimes()
	if len(times) < 2 {
		t.Fatalf("storm produced only %d server receipts, want initial + bounded follow-ups", len(times))
	}
	if len(times) > 12 {
		t.Errorf("storm receipts = %d in 600ms, want bounded by the floor", len(times))
	}
	t.Logf("attempt starts: %d recorded, first start gap %v; server receipts: %d",
		len(recorded), recorded[1].Sub(recorded[0]), len(times))
}

func TestConcurrentTriggersSingleFlightCoalesced(t *testing.T) {
	e := newEnv(t)
	e.syncer.interval = time.Hour
	e.syncer.minTrigger = 30 * time.Millisecond
	e.fx.serveEnvelope(e.envelopeV(t, 2))
	block := make(chan struct{})
	e.fx.setBlock(block)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.syncer.Run(ctx)
		close(done)
	}()
	defer func() { cancel(); <-done }()

	// First attempt is in flight (blocked at the server).
	select {
	case <-e.fx.requestedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("initial attempt never reached the server")
	}
	// Many concurrent triggers during the slow fetch.
	for i := 0; i < 10; i++ {
		e.syncer.RequestSync()
		e.syncer.TriggerHint(99)
	}
	if got := e.fx.maxConcurrentSeen(); got != 1 {
		t.Fatalf("max concurrent fetches = %d, want 1 (single-flight)", got)
	}
	close(block)
	e.fx.setBlock(nil)

	// Exactly one coalesced follow-up attempt.
	waitFor(t, "coalesced follow-up attempt", func() bool {
		_, c := e.fx.counts()
		return c >= 2
	})
	time.Sleep(200 * time.Millisecond)
	if _, c := e.fx.counts(); c != 2 {
		t.Errorf("catalogue attempts = %d, want exactly 2 (initial + one coalesced follow-up)", c)
	}
	if got := e.fx.maxConcurrentSeen(); got != 1 {
		t.Errorf("max concurrent fetches = %d, want 1 throughout", got)
	}
}

// TestLoopFirstAttemptImmediateAndShutdown: Run attempts
// immediately without waiting an interval, and returns promptly
// on cancellation.
func TestLoopFirstAttemptImmediateAndShutdown(t *testing.T) {
	e := newEnv(t)
	e.syncer.interval = time.Hour
	e.fx.serveEnvelope(e.envelopeV(t, 2))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.syncer.Run(ctx)
		close(done)
	}()
	waitFor(t, "immediate first attempt", func() bool {
		return e.syncer.CatalogueVersion() == 2
	})
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancellation")
	}
}

// TestProductionDefaultsPinned guards the pinned defaults/bounds
// against accidental retuning inside the package.
func TestProductionDefaultsPinned(t *testing.T) {
	e := newEnv(t)
	if e.syncer.interval != 300*time.Second {
		t.Errorf("default interval = %v, want 300s", e.syncer.interval)
	}
	if e.syncer.minTrigger != 60*time.Second {
		t.Errorf("min trigger interval = %v, want 60s", e.syncer.minTrigger)
	}
	if e.syncer.grace != 5*time.Second {
		t.Errorf("grace = %v, want 5s", e.syncer.grace)
	}
	// Interval bounds from config: clamped into 60..86400 by New.
	for _, tc := range []struct {
		cfgSeconds int
		want       time.Duration
	}{
		{0, 300 * time.Second},
		{59, 60 * time.Second},
		{60, 60 * time.Second},
		{86400, 86400 * time.Second},
		{100000, 86400 * time.Second},
	} {
		cfg := e.cfg
		cfg.Polling.CatalogueSyncIntervalSeconds = tc.cfgSeconds
		s, err := New(transport.ServeDeps{
			Client: e.client, Audit: e.auditSwitch, Config: cfg,
			StateDir: e.stateDir, ConfigDir: e.configDir, Stderr: e.stderr,
		})
		if err != nil {
			t.Fatal(err)
		}
		if s.interval != tc.want {
			t.Errorf("cfg %ds -> interval %v, want %v", tc.cfgSeconds, s.interval, tc.want)
		}
	}
}

// TestFailureCounterResetsOn304: transport failure increments,
// 304 resets (status-visible), no audit for either.
func TestFailureCounterResetsOn304(t *testing.T) {
	e := newEnv(t)
	e.acceptV2(t)
	e.fx.serveStatus(http.StatusInternalServerError, nil)
	out := e.syncer.attempt(context.Background())
	if out.kind != kindTransport {
		t.Fatalf("500 kind = %v, want transport", out.kind)
	}
	if got := e.syncer.Status().ConsecutiveSyncFailures; got != 1 {
		t.Fatalf("failures = %d, want 1", got)
	}
	e.fx.serveStatus(http.StatusNotModified, nil)
	out = e.syncer.attempt(context.Background())
	if out.kind != kindNotModified {
		t.Fatalf("304 kind = %v, want not_modified", out.kind)
	}
	st := e.syncer.Status()
	if st.ConsecutiveSyncFailures != 0 || st.LastSyncResult != "not_modified" {
		t.Errorf("status after 304 = %+v, want failures reset + not_modified", st)
	}
	if !bytes.Contains([]byte(e.stderr.String()), []byte("recovered")) {
		t.Errorf("stderr lacks recovery transition: %q", e.stderr.String())
	}
}
