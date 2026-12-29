// The serve daemon loop and its fail-closed startup sequence.
//
// sealrun serve is a foreground process: it heartbeats over mTLS
// and nothing else in this issue. Startup order is pinned and
// fail-closed at each step — configuration (loaded by the CLI),
// then identity/enrolment material, then the audit log (opened and
// verified before any network activity), then the transport
// client, then the loop with an immediate first heartbeat. There
// is no anonymous mode, no plaintext fallback and never implicit
// enrolment: an unenrolled agent refuses to start.
//
// The loop is single-goroutine for scheduling. Each attempt runs
// with the configured request deadline; on shutdown an in-flight
// attempt may finish or hit the 5-second grace deadline, whichever
// is first. Audit entries: exactly one server_untrusted rejection
// per untrusted attempt, one identity_invalid rejection when the
// client certificate expires mid-run, and none for transport
// failures, protocol violations or successes (asserted by counting
// audit lines in tests). Stderr carries one line per lifecycle
// event or transition only; steady-state successes are not logged.
package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/audit"
	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/config"
	"github.com/k9fr4n/sealrun/agent/internal/identity"
	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

// Exit codes of the serve command, pinned: 0 clean shutdown, 1
// internal error (including forced second-signal shutdown, decided
// by the CLI signal wiring), 2 usage error (CLI), 3 refusal.
const (
	ExitOK                   = 0
	ExitInternal             = 1
	ExitUsage                = 2
	ExitRefused              = 3
	defaultShutdownGrace     = 5 * time.Second
	defaultHeartbeatInterval = 60 * time.Second
	defaultBackoffInitial    = 5 * time.Second
	defaultBackoffMax        = 300 * time.Second
)

// StatusProvider supplies the heartbeat's catalogue version and
// job counters. The exact interface is pinned; later loops read
// their state through the same shape. A nil provider is refused at
// loop construction, never a panic and never silent zeroes in
// production wiring.
type StatusProvider interface {
	CatalogueVersion() uint64
	JobCounters() (completed, rejected, failed uint64)
}

// AuditWriter is the subset of the audit log the loop needs.
type AuditWriter interface {
	Write(ev audit.Event) error
}

// StatusSnapshot is the in-memory heartbeat status: memory-only,
// no status file, no inbound endpoint. It is updated by the loop
// and readable concurrently (tests, later loops).
type StatusSnapshot struct {
	LastHeartbeatAt     time.Time
	LastServerTime      time.Time
	ClockSkewSeconds    int64
	SkewDegraded        bool
	Degraded            bool
	ConsecutiveFailures int
	NextDelay           time.Duration
	CatalogueVersion    *uint64 // server hint from the last valid response
	JobsAvailable       bool
}

// Status is the mutex-guarded in-memory status.
type Status struct {
	mu   sync.RWMutex
	snap StatusSnapshot
}

// Snapshot returns a copy of the current status.
func (s *Status) Snapshot() StatusSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.snap
	if s.snap.CatalogueVersion != nil {
		v := *s.snap.CatalogueVersion
		out.CatalogueVersion = &v
	}
	return out
}

func (s *Status) recordSuccess(at time.Time, result HeartbeatResult, nextDelay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap.LastHeartbeatAt = at
	s.snap.LastServerTime = result.Response.ServerTime
	s.snap.ClockSkewSeconds = result.ClockSkewSeconds
	s.snap.SkewDegraded = result.SkewDegraded
	s.snap.ConsecutiveFailures = 0
	s.snap.Degraded = result.SkewDegraded
	s.snap.NextDelay = nextDelay
	if result.Response.CatalogueVersion != nil {
		v := *result.Response.CatalogueVersion
		s.snap.CatalogueVersion = &v
	}
	s.snap.JobsAvailable = result.Response.JobsAvailable
}

func (s *Status) recordFailure(failures int, nextDelay time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.snap.ConsecutiveFailures = failures
	s.snap.Degraded = true
	s.snap.NextDelay = nextDelay
}

// LoopOptions configures one heartbeat loop. Zero durations take
// the pinned defaults; production wiring passes the configured
// polling values. Rand readers default to crypto/rand.
type LoopOptions struct {
	HeartbeatInterval time.Duration
	BackoffInitial    time.Duration
	BackoffMax        time.Duration
	BackoffRand       io.Reader
	JitterRand        io.Reader
	GracePeriod       time.Duration

	nowFn func() time.Time
}

func (o LoopOptions) withDefaults() LoopOptions {
	if o.HeartbeatInterval <= 0 {
		o.HeartbeatInterval = defaultHeartbeatInterval
	}
	if o.BackoffInitial <= 0 {
		o.BackoffInitial = defaultBackoffInitial
	}
	if o.BackoffMax <= 0 {
		o.BackoffMax = defaultBackoffMax
	}
	if o.GracePeriod <= 0 {
		o.GracePeriod = defaultShutdownGrace
	}
	if o.nowFn == nil {
		o.nowFn = time.Now
	}
	return o
}

// Loop is the heartbeat scheduling loop. Construct with NewLoop;
// Run it under a shutdown context (the CLI wires signals).
type Loop struct {
	client   *Client
	provider StatusProvider
	audit    AuditWriter
	stderr   io.Writer
	opts     LoopOptions
	backoff  Backoff

	startedAt time.Time
	status    *Status
}

// NewLoop builds a loop. A nil client, provider or audit writer is
// refused with an error — never a panic. A nil stderr discards
// lifecycle lines (production wiring passes the process stderr).
func NewLoop(client *Client, provider StatusProvider, auditWriter AuditWriter, stderr io.Writer, opts LoopOptions) (*Loop, error) {
	if client == nil {
		return nil, errors.New("transport: heartbeat client is nil")
	}
	if provider == nil {
		return nil, errors.New("transport: status provider is nil")
	}
	if auditWriter == nil {
		return nil, errors.New("transport: audit writer is nil")
	}
	opts = opts.withDefaults()
	backoff, err := NewBackoff(opts.BackoffInitial, opts.BackoffMax, opts.BackoffRand)
	if err != nil {
		return nil, err
	}
	if stderr == nil {
		stderr = io.Discard
	}
	return &Loop{
		client:    client,
		provider:  provider,
		audit:     auditWriter,
		stderr:    stderr,
		opts:      opts,
		backoff:   backoff,
		startedAt: opts.nowFn(),
		status:    &Status{},
	}, nil
}

// Status returns the current in-memory status snapshot.
func (l *Loop) Status() StatusSnapshot {
	return l.status.Snapshot()
}

// Run executes the loop until ctx is cancelled (exit 0), the
// client certificate expires mid-run (exit 3, one audit entry), or
// an audit write required by a refusal fails (exit 3). The first
// heartbeat runs immediately. Later loops (catalogue sync, job
// polling) join under the same shutdown context in their issues.
func (l *Loop) Run(ctx context.Context) int {
	if ctx == nil {
		ctx = context.Background()
	}
	failures := 0
	skewDegraded := false
	for {
		select {
		case <-ctx.Done():
			l.logLine("shutting down")
			return ExitOK
		default:
		}

		attemptStart := time.Now()
		if !l.client.ClientCertificateValidAt(l.opts.nowFn()) {
			l.logLine("identity_invalid (client certificate expired or not yet valid)")
			if werr := l.writeRejectionDuration(rejection.CodeIdentityInvalid, time.Since(attemptStart).Milliseconds()); werr != nil {
				l.logLine("audit_unavailable (rejection could not be audited)")
			}
			return ExitRefused
		}

		result, err := l.attempt(ctx)
		durationMs := time.Since(attemptStart).Milliseconds()

		if err == nil {
			// A completed success is always published before the
			// shutdown check: the exchange happened, and the
			// recorded status must not depend on whether the
			// cancellation raced the attempt's completion.
			if failures > 0 {
				l.logLine("heartbeat recovered")
			}
			failures = 0
			delay := JitterTenPercent(result.EffectiveDelay, l.opts.JitterRand)
			l.status.recordSuccess(l.opts.nowFn(), result, delay)
			if result.SkewDegraded && !skewDegraded {
				l.logLine("clock skew beyond 300s (degraded)")
			}
			skewDegraded = result.SkewDegraded
			if ctx.Err() != nil {
				l.logLine("shutting down")
				return ExitOK
			}
			if l.sleep(ctx, delay) {
				l.logLine("shutting down")
				return ExitOK
			}
			continue
		}

		kind, _ := KindOf(err)
		if kind != KindUntrusted && ctx.Err() != nil {
			// Shutdown interrupted this attempt (the grace
			// deadline cancelled it): it neither succeeded nor
			// completed a refusal, so it is not counted as a
			// failure. A completed untrusted attempt, by
			// contrast, is still audited exactly once below.
			l.logLine("shutting down")
			return ExitOK
		}

		failures++
		typed, _ := AsError(err)
		retryAfter := time.Duration(0)
		detail := ""
		if typed != nil {
			retryAfter = typed.RetryAfter
			detail = typed.Detail
		}
		switch kind {
		case KindUntrusted:
			if werr := l.writeRejectionDuration(rejection.CodeServerUntrusted, durationMs); werr != nil {
				l.logLine("audit_unavailable (rejection could not be audited)")
				return ExitRefused
			}
			l.logLine(fmt.Sprintf("server_untrusted (server %s, %s)", l.client.ServerName(), detailOr(detail, "certificate-validation")))
		case KindProtocol:
			// No audit entry: the server is broken, not forged.
		default:
			// Transport failure: backoff only, no audit entry.
		}
		if failures == 1 {
			l.logLine(fmt.Sprintf("heartbeat degraded (%s)", kind))
		}
		delay := l.backoff.Delay(failures, retryAfter)
		l.status.recordFailure(failures, delay)
		if l.sleep(ctx, delay) {
			l.logLine("shutting down")
			return ExitOK
		}
	}
}

// attempt runs one heartbeat under a grace-aware context: when the
// shutdown context is cancelled, the attempt gets the grace period
// to finish before its context is cancelled (the client's own
// request timeout still bounds it). The result/error pair is the
// client's typed classification.
func (l *Loop) attempt(ctx context.Context) (HeartbeatResult, error) {
	attemptCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			timer := time.NewTimer(l.opts.GracePeriod)
			defer timer.Stop()
			select {
			case <-timer.C:
				cancel()
			case <-stop:
			}
		case <-stop:
		}
	}()
	return l.client.Heartbeat(attemptCtx, l.provider, l.startedAt, l.opts.HeartbeatInterval)
}

// sleep waits for delay on a monotonic timer or ctx cancellation.
// It reports true when shutdown interrupted the wait.
func (l *Loop) sleep(ctx context.Context, delay time.Duration) bool {
	if delay < 0 {
		delay = 0
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-timer.C:
		return false
	}
}

func (l *Loop) writeRejectionDuration(code string, durationMs int64) error {
	if durationMs < 0 {
		durationMs = 0
	}
	ev := rejectionEvent(code, durationMs)
	return l.audit.Write(ev)
}

func rejectionEvent(code string, durationMs int64) audit.Event {
	return audit.Event{
		SchemaVersion:    1,
		TS:               time.Now().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		Event:            audit.EventRejection,
		CommandID:        "",
		CatalogueVersion: 0,
		SignerKeyID:      "",
		ParameterNames:   []string{},
		ParametersSHA256: "",
		Status:           "rejected",
		ReasonCode:       code,
		ExitCode:         ExitRefused,
		DurationMs:       durationMs,
		AgentVersion:     buildinfo.Version,
	}
}

func (l *Loop) logLine(message string) {
	fmt.Fprintf(l.stderr, "sealrun serve: %s\n", message)
}

func detailOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// ServeOptions carries the already-loaded configuration into the
// fail-closed startup sequence: identity/enrolment load, audit
// open, client build, then the loop. StateDir empty resolves to
// Config.Paths.StateDir.
type ServeOptions struct {
	Config   config.Config
	StateDir string
	Identity *identity.Identity // nil loads under StateDir
	Provider StatusProvider
	Stderr   io.Writer

	nowFn       func() time.Time
	backoffRand io.Reader
	jitterRand  io.Reader
	gracePeriod time.Duration
}

func (o ServeOptions) stateDir() string {
	if o.StateDir != "" {
		return o.StateDir
	}
	return o.Config.Paths.StateDir
}

func (o ServeOptions) now() time.Time {
	if o.nowFn != nil {
		return o.nowFn()
	}
	return time.Now()
}

func serveRefusalLine(w io.Writer, code, message string) {
	fmt.Fprintf(w, "sealrun serve: %s: %s\n", code, message)
}

// Serve runs the pinned startup sequence and then the heartbeat
// loop, returning the process exit code. It writes nothing to
// stdout (it has no stdout parameter); lifecycle and refusal lines
// go to opts.Stderr. Refusals before the audit log is open are
// reported on stderr with their reason code and exit 3 — the sole
// exception to audit-once, exactly as pinned.
func Serve(ctx context.Context, opts ServeOptions) int {
	if ctx == nil {
		ctx = context.Background()
	}
	stderr := opts.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	now := opts.now()
	stateDir := opts.stateDir()
	if stateDir == "" {
		serveRefusalLine(stderr, rejection.CodeIdentityInvalid, "machine identity is invalid: state directory is empty")
		return ExitRefused
	}

	// Step 2: identity and enrolment material, before audit open.
	id := opts.Identity
	if id == nil {
		loaded, err := identity.Load(stateDir)
		if err != nil {
			code, message := refusalCodeMessage(err, rejection.CodeIdentityInvalid, "machine identity is invalid")
			serveRefusalLine(stderr, code, message)
			return ExitRefused
		}
		id = &loaded
	}
	material, err := LoadMaterial(stateDir, opts.Config, *id, now)
	if err != nil {
		code, message := refusalCodeMessage(err, rejection.CodeIdentityInvalid, "machine identity is invalid")
		serveRefusalLine(stderr, code, message)
		return ExitRefused
	}

	// Step 3: open and verify the audit log before any network
	// activity. An unaudited managed agent must not exist.
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		serveRefusalLine(stderr, rejection.CodeAuditUnavailable, "audit log is unavailable")
		return ExitRefused
	}
	auditPath := filepath.Join(stateDir, paths.AuditLogFileName)
	auditLog, err := audit.Open(auditPath, audit.DefaultConfig())
	if err != nil {
		serveRefusalLine(stderr, rejection.CodeAuditUnavailable, "audit log is unavailable")
		return ExitRefused
	}
	if err := auditLog.Check(); err != nil {
		_ = auditLog.Close()
		serveRefusalLine(stderr, rejection.CodeAuditUnavailable, "audit log is unavailable")
		return ExitRefused
	}
	defer func() { _ = auditLog.Close() }()

	// Step 4: build the transport client.
	client, err := NewClient(opts.Config, material)
	if err != nil {
		code, message := refusalCodeMessage(err, rejection.CodeConfigInvalid, "config is invalid")
		serveRefusalLine(stderr, code, message)
		return ExitRefused
	}
	client.nowFn = opts.now

	// A nil provider is a programming error refused here, after
	// the audit log is open: no network has happened yet.
	if opts.Provider == nil {
		serveRefusalLine(stderr, rejection.CodeIdentityInvalid, "internal error: status provider is nil")
		return ExitInternal
	}

	loopOpts := LoopOptions{
		HeartbeatInterval: secondsDuration(opts.Config.Polling.HeartbeatIntervalSeconds, defaultHeartbeatInterval),
		BackoffInitial:    secondsDuration(opts.Config.Polling.BackoffInitialSeconds, defaultBackoffInitial),
		BackoffMax:        secondsDuration(opts.Config.Polling.BackoffMaxSeconds, defaultBackoffMax),
		BackoffRand:       opts.backoffRand,
		JitterRand:        opts.jitterRand,
		GracePeriod:       opts.gracePeriod,
		nowFn:             opts.now,
	}
	loop, err := NewLoop(client, opts.Provider, auditLog, stderr, loopOpts)
	if err != nil {
		serveRefusalLine(stderr, rejection.CodeIdentityInvalid, "internal error: heartbeat loop cannot be built")
		return ExitInternal
	}

	// Step 5: enter the loop (first heartbeat immediately).
	fmt.Fprintf(stderr, "sealrun serve: started (server %s, heartbeat only)\n", client.ServerName())
	code := loop.Run(ctx)
	client.CloseIdleConnections()
	return code
}

func secondsDuration(seconds int, fallback time.Duration) time.Duration {
	if seconds <= 0 {
		return fallback
	}
	return time.Duration(seconds) * time.Second
}

// refusalCodeMessage extracts the stable code and secret-free
// message from a rejection error, collapsing anything else to the
// fallback so no path or value can leak to stderr.
func refusalCodeMessage(err error, fallbackCode, fallbackMessage string) (string, string) {
	code := fallbackCode
	message := fallbackMessage
	var rej *rejection.Error
	if errors.As(err, &rej) && rej != nil {
		if rej.Code != "" {
			code = rej.Code
		}
		if rej.Message != "" {
			message = rej.Message
		}
	}
	return code, message
}
