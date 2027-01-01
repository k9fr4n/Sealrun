package transport

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// runLoopOnce runs one loop over client until its first audited
// refusal lands in <auditDir>/audit.log, then cancels and returns
// the audit events and the loop exit code. The backoff is long
// (30s) so exactly one attempt happens before cancellation.
func runLoopOnce(t *testing.T, client *Client, auditDir string) ([]audit.Event, int) {
	t.Helper()
	log, err := audit.Open(filepath.Join(auditDir, "audit.log"), audit.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	loop, err := NewLoop(client, fakeProvider{}, log, &bytes.Buffer{}, LoopOptions{
		HeartbeatInterval: time.Hour,
		BackoffInitial:    30 * time.Second,
		BackoffMax:        30 * time.Second,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- loop.Run(ctx) }()
	auditPath := filepath.Join(auditDir, "audit.log")
	waitFor(t, "first audited refusal", func() bool {
		return len(readAuditEvents(t, auditPath)) >= 1
	})
	cancel()
	select {
	case code := <-done:
		return readAuditEvents(t, auditPath), code
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not stop after cancellation")
		return nil, -1
	}
}

func startLoop(t *testing.T, loop *Loop) (context.CancelFunc, chan int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- loop.Run(ctx) }()
	return cancel, done
}

func finishLoop(t *testing.T, done chan int) int {
	t.Helper()
	select {
	case code := <-done:
		return code
	case <-time.After(10 * time.Second):
		t.Fatal("loop did not finish")
		return -1
	}
}

func openTestAudit(t *testing.T, stateDir string) *audit.Log {
	t.Helper()
	log, err := audit.Open(filepath.Join(stateDir, "audit.log"), audit.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

func TestLoopHappyPathShutdownAndStatus(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	client, _ := heartbeatClient(t, fx, ca)
	defer client.CloseIdleConnections()
	stateDir := t.TempDir()
	log := openTestAudit(t, stateDir)
	var stderr bytes.Buffer
	loop, err := NewLoop(client, fakeProvider{catalogue: 3}, log, &stderr, LoopOptions{
		HeartbeatInterval: 50 * time.Millisecond,
		BackoffInitial:    20 * time.Millisecond,
		BackoffMax:        50 * time.Millisecond,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	// Wait on the published status itself, not the server's
	// request count: the handler counts a request before the
	// client has received (or the loop recorded) the success.
	waitFor(t, "first recorded heartbeat success", func() bool {
		return !loop.Status().LastHeartbeatAt.IsZero()
	})
	cancel()
	if code := finishLoop(t, done); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if events := readAuditEvents(t, filepath.Join(stateDir, "audit.log")); len(events) != 0 {
		t.Fatalf("audit events = %d (%+v), want 0 for successful heartbeats", len(events), events)
	}
	snap := loop.Status()
	if snap.LastHeartbeatAt.IsZero() {
		t.Error("LastHeartbeatAt is zero after success")
	}
	if snap.ConsecutiveFailures != 0 {
		t.Errorf("ConsecutiveFailures = %d, want 0", snap.ConsecutiveFailures)
	}
	if snap.Degraded {
		t.Error("Degraded = true after success")
	}
	out := stderr.String()
	if !strings.Contains(out, "shutting down") {
		t.Errorf("stderr %q lacks shutdown line", out)
	}
	if strings.Contains(out, "recovered") {
		t.Errorf("stderr %q unexpectedly claims recovery", out)
	}
}

// TestLoopSuccessWithinGraceRecordedOnShutdown is the regression
// test for the flaky status publication found by an external
// -race run: when cancellation arrives while a heartbeat is in
// flight and the heartbeat then completes successfully within the
// grace period, the loop must still publish the success (status
// recorded, counter reset) before shutting down. Publication must
// not depend on goroutine scheduling between the attempt's
// completion and the context cancellation.
func TestLoopSuccessWithinGraceRecordedOnShutdown(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	fx.setRawHandler(func(w http.ResponseWriter, r *http.Request) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(validHeartbeatResponse(time.Now()))
	})
	client, _ := heartbeatClient(t, fx, ca)
	defer client.CloseIdleConnections()
	stateDir := t.TempDir()
	log := openTestAudit(t, stateDir)
	loop, err := NewLoop(client, fakeProvider{}, log, &bytes.Buffer{}, LoopOptions{
		HeartbeatInterval: time.Hour,
		BackoffInitial:    time.Second,
		BackoffMax:        time.Second,
		GracePeriod:       5 * time.Second,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("heartbeat never reached the server")
	}
	// Cancel first, then let the in-flight attempt complete
	// successfully well within the grace period (deterministic
	// ordering, no timing race).
	cancel()
	close(release)
	if code := finishLoop(t, done); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	snap := loop.Status()
	if snap.LastHeartbeatAt.IsZero() {
		t.Error("LastHeartbeatAt is zero: completed success within grace was not recorded before shutdown")
	}
	if snap.ConsecutiveFailures != 0 {
		t.Errorf("ConsecutiveFailures = %d, want 0 after recorded success", snap.ConsecutiveFailures)
	}
	if events := readAuditEvents(t, filepath.Join(stateDir, "audit.log")); len(events) != 0 {
		t.Fatalf("audit events = %d, want 0", len(events))
	}
}

func TestLoopTransportFailureNoAudit(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig("https://127.0.0.1:"+portOf(deadPort(t)), ca, stateDir)
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	log := openTestAudit(t, stateDir)
	loop, err := NewLoop(client, fakeProvider{}, log, &bytes.Buffer{}, LoopOptions{
		HeartbeatInterval: time.Hour,
		BackoffInitial:    20 * time.Millisecond,
		BackoffMax:        50 * time.Millisecond,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	waitFor(t, "two consecutive failures", func() bool {
		return loop.Status().ConsecutiveFailures >= 2
	})
	cancel()
	if code := finishLoop(t, done); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if snap := loop.Status(); !snap.Degraded || snap.ConsecutiveFailures < 2 {
		t.Errorf("status = %+v, want degraded with failures >= 2", snap)
	}
	if events := readAuditEvents(t, filepath.Join(stateDir, "audit.log")); len(events) != 0 {
		t.Fatalf("audit events = %d (%+v), want 0 for transport failures", len(events), events)
	}
}

func TestLoopProtocolViolationNoAuditNoStateChange(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	fx.setBody([]byte(`{"protocol_version":"2","server_time":"2026-12-29T10:00:00Z","catalogue_version":99}`))
	client, _ := heartbeatClient(t, fx, ca)
	defer client.CloseIdleConnections()
	stateDir := t.TempDir()
	log := openTestAudit(t, stateDir)
	loop, err := NewLoop(client, fakeProvider{}, log, &bytes.Buffer{}, LoopOptions{
		HeartbeatInterval: time.Hour,
		BackoffInitial:    20 * time.Millisecond,
		BackoffMax:        50 * time.Millisecond,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	waitFor(t, "protocol failure recorded", func() bool {
		return loop.Status().ConsecutiveFailures >= 1
	})
	cancel()
	if code := finishLoop(t, done); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	snap := loop.Status()
	if snap.CatalogueVersion != nil {
		t.Errorf("CatalogueVersion = %v, want nil (rejected response records nothing)", *snap.CatalogueVersion)
	}
	if !snap.LastHeartbeatAt.IsZero() {
		t.Errorf("LastHeartbeatAt = %v, want zero (no state change on violation)", snap.LastHeartbeatAt)
	}
	if events := readAuditEvents(t, filepath.Join(stateDir, "audit.log")); len(events) != 0 {
		t.Fatalf("audit events = %d, want 0 for protocol violations", len(events))
	}
}

func TestLoopRecoveryAndDegradedTransitions(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	var calls int
	var callsMu sync.Mutex
	fx.setRawHandler(func(w http.ResponseWriter, r *http.Request) {
		callsMu.Lock()
		calls++
		n := calls
		callsMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(validHeartbeatResponse(time.Now()))
	})
	client, _ := heartbeatClient(t, fx, ca)
	defer client.CloseIdleConnections()
	stateDir := t.TempDir()
	log := openTestAudit(t, stateDir)
	var stderr bytes.Buffer
	loop, err := NewLoop(client, fakeProvider{}, log, &stderr, LoopOptions{
		HeartbeatInterval: 30 * time.Millisecond,
		BackoffInitial:    20 * time.Millisecond,
		BackoffMax:        50 * time.Millisecond,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	waitFor(t, "recovery after failure", func() bool {
		callsMu.Lock()
		defer callsMu.Unlock()
		return calls >= 2 && loop.Status().ConsecutiveFailures == 0 && !loop.Status().LastHeartbeatAt.IsZero()
	})
	cancel()
	if code := finishLoop(t, done); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	out := stderr.String()
	if !strings.Contains(out, "heartbeat degraded (transport failure)") {
		t.Errorf("stderr %q lacks degraded transition line", out)
	}
	if !strings.Contains(out, "heartbeat recovered") {
		t.Errorf("stderr %q lacks recovery line", out)
	}
	if events := readAuditEvents(t, filepath.Join(stateDir, "audit.log")); len(events) != 0 {
		t.Fatalf("audit events = %d, want 0", len(events))
	}
}

func TestLoopSkewWarningLoggedOnceOnTransition(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	fx.setResponseTimeFn(func() time.Time { return time.Now().Add(time.Hour) })
	client, _ := heartbeatClient(t, fx, ca)
	defer client.CloseIdleConnections()
	stateDir := t.TempDir()
	log := openTestAudit(t, stateDir)
	var stderr bytes.Buffer
	loop, err := NewLoop(client, fakeProvider{}, log, &stderr, LoopOptions{
		HeartbeatInterval: 30 * time.Millisecond,
		BackoffInitial:    20 * time.Millisecond,
		BackoffMax:        50 * time.Millisecond,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	waitFor(t, "three skewed heartbeats with recorded skew status", func() bool {
		return fx.requestCount() >= 3 && loop.Status().SkewDegraded
	})
	cancel()
	if code := finishLoop(t, done); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if snap := loop.Status(); !snap.SkewDegraded {
		t.Errorf("SkewDegraded = false, want true (status %+v)", snap)
	}
	if n := strings.Count(stderr.String(), "clock skew"); n != 1 {
		t.Errorf("skew warning lines = %d, want exactly 1 transition line (stderr %q)", n, stderr.String())
	}
}

// fakeClock is a manually advanced clock for expiry tests.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func TestLoopClientCertExpiryMidRun(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	base := time.Now().Truncate(time.Second)
	clock := &fakeClock{t: base}
	stateDir := t.TempDir()
	id, mat := directMaterial(t, stateDir, ca, base.Add(-time.Hour), base.Add(60*time.Second))
	_ = id
	cfg := testConfig(fx.url(), ca, stateDir)
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	client.nowFn = clock.Now
	client.verifier.nowFn = clock.Now

	log := openTestAudit(t, stateDir)
	var stderr bytes.Buffer
	loop, err := NewLoop(client, fakeProvider{}, log, &stderr, LoopOptions{
		HeartbeatInterval: 200 * time.Millisecond,
		BackoffInitial:    20 * time.Millisecond,
		BackoffMax:        50 * time.Millisecond,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
		nowFn:             clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	defer cancel()
	waitFor(t, "first heartbeat before expiry", func() bool { return fx.requestCount() >= 1 })
	clock.Advance(120 * time.Second)
	if code := finishLoop(t, done); code != ExitRefused {
		t.Fatalf("exit = %d, want 3 (client certificate expired mid-run)", code)
	}
	events := readAuditEvents(t, filepath.Join(stateDir, "audit.log"))
	if len(events) != 1 {
		t.Fatalf("audit events = %d (%+v), want exactly 1 identity_invalid", len(events), events)
	}
	assertTransportAuditShape(t, events[0], rejection.CodeIdentityInvalid)
	if got := fx.requestCount(); got != 1 {
		t.Errorf("server requests = %d, want 1 (loop stopped before the next attempt)", got)
	}
	if !strings.Contains(stderr.String(), "identity_invalid") {
		t.Errorf("stderr %q lacks identity_invalid line", stderr.String())
	}
}

func TestLoopUntrustedOncePerAttemptRepeated(t *testing.T) {
	pinned := makeTestCA(t, "pinned CA")
	other := makeTestCA(t, "wrong CA")
	fx := newHBFixture(t, pinned, goodServerCert(t, other))
	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, pinned, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig(fx.url(), pinned, stateDir)
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	log := openTestAudit(t, stateDir)
	loop, err := NewLoop(client, fakeProvider{}, log, &bytes.Buffer{}, LoopOptions{
		HeartbeatInterval: time.Hour,
		BackoffInitial:    30 * time.Millisecond,
		BackoffMax:        60 * time.Millisecond,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	auditPath := filepath.Join(stateDir, "audit.log")
	waitFor(t, "three refused attempts audited", func() bool {
		return len(readAuditEvents(t, auditPath)) >= 3
	})
	cancel()
	if code := finishLoop(t, done); code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	events := readAuditEvents(t, auditPath)
	if len(events) < 3 {
		t.Fatalf("audit events = %d, want at least 3 (one per attempt)", len(events))
	}
	for _, ev := range events {
		assertTransportAuditShape(t, ev, rejection.CodeServerUntrusted)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("server HTTP requests = %d, want 0", got)
	}
}

func TestLoopShutdownGraceBoundsStalledAttempt(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	fx.setRawHandler(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	})
	client, _ := heartbeatClient(t, fx, ca)
	defer client.CloseIdleConnections()
	stateDir := t.TempDir()
	log := openTestAudit(t, stateDir)
	loop, err := NewLoop(client, fakeProvider{}, log, &bytes.Buffer{}, LoopOptions{
		HeartbeatInterval: time.Hour,
		BackoffInitial:    time.Second,
		BackoffMax:        time.Second,
		GracePeriod:       300 * time.Millisecond,
		BackoffRand:       zeroReader{},
		JitterRand:        zeroReader{},
	})
	if err != nil {
		t.Fatal(err)
	}
	cancel, done := startLoop(t, loop)
	waitFor(t, "stalled attempt in flight", func() bool { return fx.requestCount() >= 1 })
	start := time.Now()
	cancel()
	code := finishLoop(t, done)
	elapsed := time.Since(start)
	if code != ExitOK {
		t.Fatalf("exit = %d, want 0", code)
	}
	if elapsed < 200*time.Millisecond {
		t.Errorf("shutdown took %v, want the in-flight attempt to get its grace period first", elapsed)
	}
	if elapsed > 3*time.Second {
		t.Errorf("shutdown took %v, want bounded by the 300ms grace (plus teardown)", elapsed)
	}
}

func TestNewLoopRefusals(t *testing.T) {
	ca := makeTestCA(t, "pinned CA")
	stateDir := t.TempDir()
	_, mat := directMaterial(t, stateDir, ca, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig("https://127.0.0.1:8443", ca, stateDir)
	client, err := NewClient(cfg, mat)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	log := openTestAudit(t, stateDir)
	if _, err := NewLoop(client, nil, log, &bytes.Buffer{}, LoopOptions{}); err == nil {
		t.Error("NewLoop with nil provider succeeded, want refusal")
	}
	if _, err := NewLoop(nil, fakeProvider{}, log, &bytes.Buffer{}, LoopOptions{}); err == nil {
		t.Error("NewLoop with nil client succeeded, want refusal")
	}
	if _, err := NewLoop(client, fakeProvider{}, nil, &bytes.Buffer{}, LoopOptions{}); err == nil {
		t.Error("NewLoop with nil audit writer succeeded, want refusal")
	}
}

// serveSetup builds a counting fixture + enrolled state for Serve
// (orchestrator) tests.
func serveSetup(t *testing.T, certNotBefore, certNotAfter time.Time) (*hbFixture, testCA, string, string) {
	t.Helper()
	ca := makeTestCA(t, "pinned CA")
	fx := newHBFixture(t, ca, goodServerCert(t, ca))
	stateDir := t.TempDir()
	enrolledState(t, stateDir, ca, fx.url(), certNotBefore, certNotAfter)
	return fx, ca, stateDir, fx.url()
}

func TestServeHappyPathImmediateHeartbeatCleanShutdown(t *testing.T) {
	fx, ca, stateDir, _ := serveSetup(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	cfg := testConfig(fx.url(), ca, stateDir)
	var stderr bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{Config: cfg, Provider: fakeProvider{}, Stderr: &stderr})
	}()
	waitFor(t, "immediate first heartbeat", func() bool { return fx.requestCount() >= 1 })
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("exit = %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
	if events := readAuditEvents(t, filepath.Join(stateDir, "audit.log")); len(events) != 0 {
		t.Fatalf("audit events = %d, want 0", len(events))
	}
	out := stderr.String()
	if !strings.Contains(out, "started") || !strings.Contains(out, "shutting down") {
		t.Errorf("stderr %q lacks started/shutdown lines", out)
	}
	assertAuditFieldCount(t, filepath.Join(stateDir, "audit.log"))
}

func TestServeStartupRefusalsMakeNoConnection(t *testing.T) {
	t.Run("missing identity", func(t *testing.T) {
		ca := makeTestCA(t, "pinned CA")
		fx := newHBFixture(t, ca, goodServerCert(t, ca))
		stateDir := t.TempDir() // no identity, no enrolment
		cfg := testConfig(fx.url(), ca, stateDir)
		var stderr bytes.Buffer
		code := Serve(context.Background(), ServeOptions{Config: cfg, Provider: fakeProvider{}, Stderr: &stderr})
		if code != ExitRefused {
			t.Fatalf("exit = %d, want 3", code)
		}
		if !strings.Contains(stderr.String(), "identity_missing") {
			t.Errorf("stderr %q lacks identity_missing", stderr.String())
		}
		if got := fx.requestCount(); got != 0 {
			t.Errorf("server requests = %d, want 0 (no network on refusal)", got)
		}
	})

	t.Run("expired client certificate at startup", func(t *testing.T) {
		fx, ca, stateDir, _ := serveSetup(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
		cfg := testConfig(fx.url(), ca, stateDir)
		var stderr bytes.Buffer
		code := Serve(context.Background(), ServeOptions{Config: cfg, Provider: fakeProvider{}, Stderr: &stderr})
		if code != ExitRefused {
			t.Fatalf("exit = %d, want 3", code)
		}
		if !strings.Contains(stderr.String(), "identity_invalid") {
			t.Errorf("stderr %q lacks identity_invalid", stderr.String())
		}
		if got := fx.requestCount(); got != 0 {
			t.Errorf("server requests = %d, want 0", got)
		}
	})

	t.Run("malformed enrolment", func(t *testing.T) {
		fx, ca, stateDir, _ := serveSetup(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		path := filepath.Join(stateDir, "enrolment", "enrolment.json")
		if err := os.WriteFile(path, []byte("[1,2"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := testConfig(fx.url(), ca, stateDir)
		var stderr bytes.Buffer
		code := Serve(context.Background(), ServeOptions{Config: cfg, Provider: fakeProvider{}, Stderr: &stderr})
		if code != ExitRefused {
			t.Fatalf("exit = %d, want 3", code)
		}
		if !strings.Contains(stderr.String(), "identity_invalid") {
			t.Errorf("stderr %q lacks identity_invalid", stderr.String())
		}
		if got := fx.requestCount(); got != 0 {
			t.Errorf("server requests = %d, want 0", got)
		}
	})

	t.Run("unwritable audit log", func(t *testing.T) {
		fx, ca, stateDir, _ := serveSetup(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
		// audit.log as a directory: audit.Open must fail.
		if err := os.Mkdir(filepath.Join(stateDir, "audit.log"), 0o700); err != nil {
			t.Fatal(err)
		}
		cfg := testConfig(fx.url(), ca, stateDir)
		var stderr bytes.Buffer
		code := Serve(context.Background(), ServeOptions{Config: cfg, Provider: fakeProvider{}, Stderr: &stderr})
		if code != ExitRefused {
			t.Fatalf("exit = %d, want 3", code)
		}
		if !strings.Contains(stderr.String(), "audit_unavailable") {
			t.Errorf("stderr %q lacks audit_unavailable", stderr.String())
		}
		if got := fx.requestCount(); got != 0 {
			t.Errorf("server requests = %d, want 0 (no network before audit open)", got)
		}
	})
}

func TestServeNilProviderRefused(t *testing.T) {
	fx, ca, stateDir, _ := serveSetup(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	cfg := testConfig(fx.url(), ca, stateDir)
	var stderr bytes.Buffer
	code := Serve(context.Background(), ServeOptions{Config: cfg, Stderr: &stderr})
	if code != ExitInternal {
		t.Fatalf("exit = %d, want 1 (internal refusal)", code)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("server requests = %d, want 0", got)
	}
}

// fakeCatalogueLoop is the test stand-in for the catalogue sync
// loop: it records the startup-load/hint/run wiring Serve performs
// and supplies a fixed provider version.
type fakeCatalogueLoop struct {
	mu        sync.Mutex
	startedAt bool
	hints     []uint64
	ran       bool
	version   uint64
}

func (f *fakeCatalogueLoop) CatalogueVersion() uint64 { return f.version }
func (f *fakeCatalogueLoop) JobCounters() (uint64, uint64, uint64) {
	return 0, 0, 0
}
func (f *fakeCatalogueLoop) StartupLoad() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startedAt = true
}
func (f *fakeCatalogueLoop) Run(ctx context.Context) {
	f.mu.Lock()
	f.ran = true
	f.mu.Unlock()
	<-ctx.Done()
}
func (f *fakeCatalogueLoop) OnCatalogueHint(hint uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hints = append(f.hints, hint)
}
func (f *fakeCatalogueLoop) snapshot() (started bool, hints []uint64, ran bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.startedAt, append([]uint64(nil), f.hints...), f.ran
}

// TestServeWithCatalogueFactoryRunsSyncLoopAndHints proves the
// additive wiring: StartupLoad runs before the loops, the factory
// loop supplies the heartbeat catalogue version, heartbeat hints
// reach OnCatalogueHint, and clean shutdown waits for both loops.
func TestServeWithCatalogueFactoryRunsSyncLoopAndHints(t *testing.T) {
	fx, ca, stateDir, _ := serveSetup(t, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	fx.setBody(validHeartbeatResponseWithHint(time.Now(), 7))
	cfg := testConfig(fx.url(), ca, stateDir)
	cfg.Polling.HeartbeatIntervalSeconds = 1
	var stderr bytes.Buffer
	fake := &fakeCatalogueLoop{version: 9}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() {
		done <- Serve(ctx, ServeOptions{
			Config:    cfg,
			ConfigDir: t.TempDir(),
			CatalogueFactory: func(deps ServeDeps) (CatalogueLoop, error) {
				if deps.Client == nil || deps.Audit == nil || deps.ConfigDir == "" || deps.StateDir != stateDir {
					t.Errorf("factory deps = %+v, want assembled client/audit/dirs", deps)
				}
				return fake, nil
			},
			Stderr: &stderr,
		})
	}()
	waitFor(t, "startup load and first heartbeat", func() bool {
		started, hints, _ := fake.snapshot()
		return started && len(hints) >= 1 && fx.requestCount() >= 1
	})
	_, hints, _ := fake.snapshot()
	if hints[0] != 7 {
		t.Errorf("first hint = %d, want 7 from the heartbeat response", hints[0])
	}
	firstBody, _, _ := fx.snapshot()
	if !strings.Contains(string(firstBody), `"catalogue_version":9`) {
		t.Errorf("heartbeat body = %s, want provider version 9 from the factory loop", firstBody)
	}
	if !strings.Contains(stderr.String(), "heartbeat and catalogue sync") {
		t.Errorf("stderr = %q, want catalogue sync startup line", stderr.String())
	}
	cancel()
	select {
	case code := <-done:
		if code != ExitOK {
			t.Fatalf("exit = %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not stop after cancellation")
	}
	if _, _, ran := fake.snapshot(); !ran {
		t.Error("catalogue loop Run never ran beside the heartbeat loop")
	}
}

func validHeartbeatResponseWithHint(serverTime time.Time, hint uint64) []byte {
	return []byte(fmt.Sprintf(`{"protocol_version":"1","server_time":%q,"catalogue_version":%d}`,
		serverTime.UTC().Truncate(time.Second).Format(time.RFC3339), hint))
}
