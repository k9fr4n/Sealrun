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
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/winservice"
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
	// TrustBundleVersions is the last valid response's
	// amendment H bundle-version hint (nil when absent).
	TrustBundleVersions *TrustBundleVersions
	// EventsV1 is the last valid response's issue #68 opt-in
	// (false when absent or false).
	EventsV1 bool
	// OperationsV1 is the last valid response's phase-4B
	// opt-in (false when absent or false).
	OperationsV1 bool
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
	s.snap.EventsV1 = result.Response.EventsV1
	s.snap.OperationsV1 = result.Response.OperationsV1
	if result.Response.TrustBundleVersions != nil {
		v := *result.Response.TrustBundleVersions
		s.snap.TrustBundleVersions = &v
	}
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
	// OnCatalogueHint, when set, is called with each successful
	// heartbeat response's catalogue_version hint (when present).
	// Serve wiring connects it to the catalogue sync loop, which
	// applies its own clamping; the heartbeat loop itself never
	// acts on the hint beyond reporting it.
	OnCatalogueHint func(hint uint64)
	// OnTrustBundleHints, when set, is called with each
	// successful heartbeat response's trust_bundle_versions
	// hint (when present, amendment H). Serve wiring connects
	// it to the trust-anchor fetch loop, which clamps and
	// never trusts the hint; the heartbeat loop itself never
	// acts on it beyond reporting.
	OnTrustBundleHints func(hints TrustBundleVersions)
	// OnRevocationHints, when set, is called with each
	// successful heartbeat response's revocation_versions
	// hint (when present, issue #45 amendment H). Serve
	// wiring connects it to the revocation fetch loop,
	// which clamps and never trusts the hint.
	OnRevocationHints func(hints RevocationVersions)
	// OnUpdateHint, when set, is called with each successful
	// heartbeat response's update_hint (when present, signed
	// update amendment F). The hint is advisory data only; the
	// update coordinator clamps fetch attempts internally.
	OnUpdateHint func(hint UpdateHint)
	// OnHeartbeatSuccess, when set, is called after every
	// successful heartbeat exchange is recorded. The update
	// coordinator uses it for the post-update health marker.
	OnHeartbeatSuccess func()
	// OnEventsV1, when set, is called after every successful
	// heartbeat exchange with the response's issue #68 opt-in
	// value (false when the field is absent). Serve wiring
	// connects it to the local checks engine: delivery and
	// capability announcement follow opt-in transitions only.
	OnEventsV1 func(optIn bool)
	// OnOperationsV1, when set, is called after every
	// successful heartbeat exchange with the response's
	// phase-4B opt-in value (false when absent). Serve
	// wiring connects it to the operations manager.
	OnOperationsV1 func(optIn bool)
	// BeforeHeartbeat, when set, runs before every heartbeat
	// attempt (including the first, at serve startup). Serve
	// wiring connects it to certificate renewal (issue #44:
	// renewal is checked before any heartbeat once due).
	BeforeHeartbeat func(ctx context.Context)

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
	client   ClientOps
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
func NewLoop(client ClientOps, provider StatusProvider, auditWriter AuditWriter, stderr io.Writer, opts LoopOptions) (*Loop, error) {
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
				l.logLine(auditFailureLine(werr))
			}
			return ExitRefused
		}
		// Amendment I/renewal: once renewal is due it is
		// checked before any heartbeat. The hook is
		// single-flight inside the renewal manager and a
		// no-op while not due; a holder swap it performs is
		// visible to the attempt below via the holder.
		if l.opts.BeforeHeartbeat != nil {
			l.opts.BeforeHeartbeat(ctx)
			if !l.client.ClientCertificateValidAt(l.opts.nowFn()) {
				l.logLine("identity_invalid (client certificate expired or not yet valid)")
				if werr := l.writeRejectionDuration(rejection.CodeIdentityInvalid, time.Since(attemptStart).Milliseconds()); werr != nil {
					l.logLine(auditFailureLine(werr))
				}
				return ExitRefused
			}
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
				winservice.LogEvent("Sealrun", 1004, winservice.EventInfo, "recovered")
			}
			failures = 0
			delay := JitterTenPercent(result.EffectiveDelay, l.opts.JitterRand)
			l.status.recordSuccess(l.opts.nowFn(), result, delay)
			if l.opts.OnHeartbeatSuccess != nil {
				l.opts.OnHeartbeatSuccess()
			}
			if l.opts.OnEventsV1 != nil {
				l.opts.OnEventsV1(result.Response.EventsV1)
			}
			if l.opts.OnOperationsV1 != nil {
				l.opts.OnOperationsV1(result.Response.OperationsV1)
			}
			if l.opts.OnCatalogueHint != nil && result.Response.CatalogueVersion != nil {
				l.opts.OnCatalogueHint(*result.Response.CatalogueVersion)
			}
			if l.opts.OnTrustBundleHints != nil && result.Response.TrustBundleVersions != nil {
				l.opts.OnTrustBundleHints(*result.Response.TrustBundleVersions)
			}
			if l.opts.OnRevocationHints != nil && result.Response.RevocationVersions != nil {
				l.opts.OnRevocationHints(*result.Response.RevocationVersions)
			}
			if l.opts.OnUpdateHint != nil && result.Response.UpdateHint != nil {
				l.opts.OnUpdateHint(*result.Response.UpdateHint)
			}
			if result.SkewDegraded && !skewDegraded {
				l.logLine("clock skew beyond 300s (degraded)")
				winservice.LogEvent("Sealrun", 1003, winservice.EventWarning, "degraded")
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
			if IsCertificateRevokedDetail(detail) {
				// Amendment E: the gate already audited the
				// transition once; no per-attempt entry here.
				l.logLine(fmt.Sprintf("certificate_revoked (server %s)", l.client.ServerName()))
				break
			}
			if werr := l.writeRejectionDuration(rejection.CodeServerUntrusted, durationMs); werr != nil {
				l.logLine(auditFailureLine(werr))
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
			winservice.LogEvent("Sealrun", 1003, winservice.EventWarning, "degraded")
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

// auditFailureLine renders a required-rejection audit
// failure line with the chain-aware code.
func auditFailureLine(err error) string {
	if audit.IsChainInvalid(err) {
		return "audit_chain_invalid (rejection could not be audited)"
	}
	return "audit_unavailable (rejection could not be audited)"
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
		SchemaVersion:    2,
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

// CatalogueLoop is the catalogue synchronisation loop Serve runs
// beside the heartbeat loop under the same shutdown context when a
// CatalogueFactory is supplied. It is defined here so the transport
// package never imports the catalogue sync package (import-cycle
// free): production wiring passes a factory that builds the real
// loop from ServeDeps. The loop also supplies the heartbeat
// catalogue version (StatusProvider) and receives heartbeat hints.
type CatalogueLoop interface {
	StatusProvider
	// StartupLoad publishes any usable local catalogue before the
	// first heartbeat can report a version.
	StartupLoad()
	// Run executes the sync loop until ctx is cancelled.
	Run(ctx context.Context)
	// OnCatalogueHint receives each heartbeat catalogue_version
	// hint; the loop applies its own trigger bounds.
	OnCatalogueHint(hint uint64)
}

// ServeDeps carries everything a catalogue sync loop needs, all of
// it assembled by Serve only after the audit log is open and the
// transport client is built. Now, BackoffRand, JitterRand and
// GracePeriod are nil/zero in production wiring (crypto/rand and
// the pinned 5-second grace apply); tests inject them.
type ServeDeps struct {
	// Client is the atomic holder (amendment I): loops take
	// the current snapshot per operation through it.
	Client      ClientOps
	Holder      *Holder
	Material    Material
	Audit       AuditWriter
	Config      config.Config
	StateDir    string
	ConfigDir   string
	Stderr      io.Writer
	Now         func() time.Time
	BackoffRand io.Reader
	JitterRand  io.Reader
	GracePeriod time.Duration
	// SerialGate is the shared serial-revocation gate
	// (issue #45 amendment E), threaded into client
	// rebuilds so its transition state survives swaps.
	SerialGate *SerialRevocationGate
	// RevocationRevoked, when set, reports whether a role
	// anchor key is revoked (catalogue sync wiring, issue
	// #45). Nil keeps the merged behaviour.
	RevocationRevoked func(role, keyID string) bool
}

// CatalogueLoopFactory builds the catalogue sync loop. A nil
// factory keeps the heartbeat-only behaviour (used by transport
// tests); production wiring always supplies one.
type CatalogueLoopFactory func(deps ServeDeps) (CatalogueLoop, error)

// ServeOptions carries the already-loaded configuration into the
// fail-closed startup sequence: identity/enrolment load, audit
// open, client build, then the loop. StateDir empty resolves to
// Config.Paths.StateDir. When CatalogueFactory is set, ConfigDir
// empty resolves to the OS default config directory and the
// factory's loop supplies the heartbeat StatusProvider (Provider
// may then be nil); otherwise Provider is required as before.
type ServeOptions struct {
	Config           config.Config
	StateDir         string
	ConfigDir        string
	Identity         *identity.Identity // nil loads under StateDir
	Provider         StatusProvider
	CatalogueFactory CatalogueLoopFactory
	Stderr           io.Writer
	// BeforeHeartbeat and OnTrustBundleHints wire the
	// certificate-renewal check and the trust-bundle hint
	// trigger (issue #44) into the heartbeat loop; nil keeps
	// the merged behaviour.
	BeforeHeartbeat    func(ctx context.Context)
	OnTrustBundleHints func(hints TrustBundleVersions)
	// OnRevocationHints routes heartbeat revocation-version
	// hints to the revocation fetch loop (issue #45).
	OnRevocationHints func(hints RevocationVersions)
	// OnUpdateHint routes heartbeat update hints to the
	// signed-update coordinator (amendment F), and
	// OnHeartbeatSuccess reports each successful exchange to
	// it for the post-update health marker.
	OnUpdateHint       func(hint UpdateHint)
	OnHeartbeatSuccess func()
	// OnEventsV1 routes the issue #68 server opt-in from each
	// successful heartbeat response to the checks engine.
	OnEventsV1 func(optIn bool)
	// OnOperationsV1 routes the phase-4B server opt-in from
	// each successful heartbeat response to the operations
	// manager.
	OnOperationsV1 func(optIn bool)
	// SerialRevoked, when set, is the shared server-certificate
	// serial-revocation checker installed in the peer
	// verifier gate (issue #45 amendment E), judging the
	// canonical serial after chain/SAN validation.
	SerialRevoked func(serialCanon string) bool
	// RevocationRevoked, when set, is threaded into
	// ServeDeps for catalogue-sync revocation checks
	// (issue #45 amendment J).
	RevocationRevoked func(role, keyID string) bool
	// OnReady, when non-nil, is called exactly once when the
	// startup sequence has succeeded and the loops are about
	// to start (never on a refusal path). The Windows
	// service host uses it to report SERVICE_RUNNING at the
	// honest moment; it is nil in foreground operation.
	OnReady func()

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

// auditOpenRefusal reports an audit open/check refusal: a
// broken chain as audit_chain_invalid with the verifier's
// file/line/seq/reason, anything else as the merged
// audit_unavailable. Nothing is appended either way.
func auditOpenRefusal(w io.Writer, err error) {
	if ce := audit.AsChainError(err); ce != nil {
		serveRefusalLine(w, rejection.CodeAuditChainInvalid,
			fmt.Sprintf("%s line %d seq %d: %s", ce.File, ce.Line, ce.Seq, ce.Reason))
		return
	}
	serveRefusalLine(w, rejection.CodeAuditUnavailable, "audit log is unavailable")
}

func serveRefusalLine(w io.Writer, code, message string) {
	fmt.Fprintf(w, "sealrun serve: %s: %s\n", code, message)
	// Event Log 1002 (fail-closed refusal) with the reason
	// code as the only insertion string — never file content.
	winservice.LogEvent("Sealrun", 1002, winservice.EventError, code)
}

// Serve runs the pinned startup sequence and then the heartbeat
// loop (with the catalogue sync loop beside it when a factory is
// wired), returning the process exit code. It writes nothing to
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
	// Amendment C: migrate the legacy identity layout to
	// generation 0 on first serve start after upgrade
	// (idempotent; Load surfaces any pinned refusal).
	_, _ = identity.MigrateLegacy(stateDir)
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
	// Phase-3 audit chain: open verifies the retained chain
	// and head anchor before any network activity; a broken
	// chain refuses audit_chain_invalid with the verifier
	// coordinates and nothing is appended. Checkpoints sign
	// with the identity reloaded per checkpoint, so a
	// mid-run renewal rotation signs with the new key.
	auditLog, err := audit.OpenWithOptions(auditPath, audit.DefaultConfig(), audit.OpenOptions{
		Keys: identity.PublicKeyHistory(stateDir),
		ReloadSigner: func() (ed25519.PrivateKey, string, bool) {
			loaded, lerr := identity.Load(stateDir)
			if lerr != nil {
				return nil, "", false
			}
			return loaded.PrivateKey, loaded.Fingerprint, true
		},
		RequireSigner: true,
		AgentVersion:  buildinfo.Version,
		Now:           func() time.Time { return opts.now() },
	})
	if err != nil {
		auditOpenRefusal(stderr, err)
		return ExitRefused
	}
	if err := auditLog.Check(); err != nil {
		_ = auditLog.Close()
		auditOpenRefusal(stderr, err)
		return ExitRefused
	}
	defer func() { _ = auditLog.Close() }()

	// Step 4: build the transport client.
	var serialGate *SerialRevocationGate
	if opts.SerialRevoked != nil {
		serialGate = NewSerialRevocationGate(opts.SerialRevoked, auditLog.Write)
	}
	client, err := NewClientWithGate(opts.Config, material, serialGate)
	if err != nil {
		code, message := refusalCodeMessage(err, rejection.CodeConfigInvalid, "config is invalid")
		serveRefusalLine(stderr, code, message)
		return ExitRefused
	}
	client.nowFn = opts.now
	// Amendment I: every loop consumes this holder, never
	// the startup client directly.
	holder := NewHolder(Snapshot{
		Client:      client,
		Material:    material,
		SigningKey:  material.Identity.PrivateKey,
		SignerKeyID: material.Identity.Fingerprint,
	})

	// Catalogue sync (when wired): build the loop now that the
	// audit log and client exist. Its holder supplies the
	// heartbeat catalogue version, so Provider may be nil only
	// when a factory is present. A nil provider with no factory is
	// a programming error refused here, after the audit log is
	// open: no network has happened yet.
	provider := opts.Provider
	var catalogueLoop CatalogueLoop
	if opts.CatalogueFactory != nil {
		configDir := opts.ConfigDir
		if configDir == "" {
			resolved, rerr := paths.DefaultConfigDir()
			if rerr != nil || resolved == "" {
				serveRefusalLine(stderr, rejection.CodeConfigInvalid, "config is invalid: default config directory cannot be determined")
				return ExitRefused
			}
			configDir = resolved
		}
		deps := ServeDeps{
			Client:            holder,
			Holder:            holder,
			Material:          material,
			Audit:             auditLog,
			Config:            opts.Config,
			StateDir:          stateDir,
			ConfigDir:         configDir,
			Stderr:            stderr,
			Now:               opts.now,
			BackoffRand:       opts.backoffRand,
			JitterRand:        opts.jitterRand,
			GracePeriod:       opts.gracePeriod,
			SerialGate:        serialGate,
			RevocationRevoked: opts.RevocationRevoked,
		}
		built, ferr := opts.CatalogueFactory(deps)
		if ferr != nil || built == nil {
			serveRefusalLine(stderr, rejection.CodeIdentityInvalid, "internal error: catalogue sync cannot be built")
			return ExitInternal
		}
		catalogueLoop = built
		provider = built
	} else if provider == nil {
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
	if catalogueLoop != nil {
		loopOpts.OnCatalogueHint = catalogueLoop.OnCatalogueHint
	}
	loopOpts.BeforeHeartbeat = opts.BeforeHeartbeat
	loopOpts.OnTrustBundleHints = opts.OnTrustBundleHints
	loopOpts.OnRevocationHints = opts.OnRevocationHints
	loopOpts.OnUpdateHint = opts.OnUpdateHint
	loopOpts.OnHeartbeatSuccess = opts.OnHeartbeatSuccess
	loopOpts.OnEventsV1 = opts.OnEventsV1
	loopOpts.OnOperationsV1 = opts.OnOperationsV1
	loop, err := NewLoop(holder, provider, auditLog, stderr, loopOpts)
	if err != nil {
		serveRefusalLine(stderr, rejection.CodeIdentityInvalid, "internal error: heartbeat loop cannot be built")
		return ExitInternal
	}

	// Step 5: the catalogue startup load (when wired) publishes
	// any usable local catalogue before the first heartbeat can
	// report a version and before the first sync attempt.
	if catalogueLoop != nil {
		catalogueLoop.StartupLoad()
	}

	// Step 6: enter the loops (first heartbeat and first catalogue
	// sync immediately). The heartbeat loop owns the exit code;
	// the sync loop runs beside it under the same shutdown
	// context and exits only on cancellation.
	if opts.OnReady != nil {
		opts.OnReady()
	}
	if catalogueLoop != nil {
		fmt.Fprintf(stderr, "sealrun serve: started (server %s, heartbeat and catalogue sync)\n", client.ServerName())
		runCtx, cancelRun := context.WithCancel(ctx)
		defer cancelRun()
		hbDone := make(chan int, 1)
		go func() { hbDone <- loop.Run(runCtx) }()
		syncDone := make(chan struct{})
		go func() {
			catalogueLoop.Run(runCtx)
			close(syncDone)
		}()
		var code int
		syncEnded := false
		select {
		case code = <-hbDone:
		case <-syncDone:
			syncEnded = true
		}
		cancelRun()
		if !syncEnded {
			<-syncDone
		} else {
			code = <-hbDone
		}
		client.CloseIdleConnections()
		return code
	}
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
