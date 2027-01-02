// Package helper implements the privileged helper binary's
// server: startup self-checks, the pinned local endpoint,
// peer authentication, typed-IPC request handling, independent
// operator-authorisation verification, the helper allowlist,
// the persistent replay/idempotency state, the helper audit
// log, and dispatch to the service-controller interface
// (issue #40, docs/privileged-helper.md).
//
// Trust rules: the helper re-verifies every authorisation from
// scratch against its own administrator-owned operator anchors
// (operatorauth.VerifyHelper); an agent verdict is never an
// input and no verified flag exists in the protocol. The
// helper has no network capability, no shell and no os/exec,
// exposes exactly one operation (restart_service), and imports
// no transport, jobs, catalogue or cli code — its import graph
// is proven by test. Production wiring installs the real
// platform controllers (issue #41: systemd D-Bus on Linux, SCM
// on Windows, stdlib only); with no installed polkit rule or
// SCM rights they fail closed through typed outcomes, and the
// fail-closed controller remains the default for tests and
// unsupported platforms.
package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
	"github.com/sealrun/sealrun-agent/agent/internal/winservice"
)

// Config carries every helper dependency. Production wiring
// (ProductionConfig) pins the platform paths and identities;
// tests inject temporary paths, identities, clock and
// controller through this struct only — never argv or
// environment.
type Config struct {
	// AnchorsPath is the helper's own administrator-owned
	// operator-anchor copy (same record format and role as
	// the agent trust store).
	AnchorsPath string
	// MirrorPath is the helper's mirrored operator
	// revocation state (issue #45 amendment D); absent means
	// no signed operator revocations are known yet.
	MirrorPath string
	// RevocationEmergencyPath is the helper's own emergency
	// revocation file, re-read at every invocation.
	RevocationEmergencyPath string
	// Signed-update material (amendment C). Empty disables
	// apply_update (refused) without affecting restart_service:
	// UpdateTrustPath is the helper's own administrator-
	// provisioned update-anchor copy, UpdateMirrorPath its
	// mirrored update revocation list, UpdateStatePath its
	// authoritative update state, UpdateStatusPath the
	// agent-readable status mirror it writes under the
	// helper-public directory.
	UpdateTrustPath  string
	UpdateMirrorPath string
	UpdateStatePath  string
	UpdateStatusPath string
	// HandoffDir is the shared agent→helper handoff directory
	// (production: paths.HandoffDir). InstallDir is the
	// helper-owned install tree root (production:
	// paths.InstallDir); the helper derives every install path
	// from it, never from the caller.
	HandoffDir string
	InstallDir string
	// ApprovalPath is the administrator-owned manual approval
	// file the helper verifies in manual mode (production:
	// paths.UpdateApprovalPath of the agent configuration
	// directory).
	ApprovalPath string
	// AllowlistPath is the helper allowlist file.
	AllowlistPath string
	// StatePath is the combined replay/idempotency state file.
	StatePath string
	// AuditPath is the append-only JSONL audit log.
	AuditPath string
	// AuditPublicKeyPath is where the helper publishes its
	// audit-signing public key for the agent to read
	// (production: paths.HelperPublicKeyPath). Empty derives
	// audit-public-key.pub beside the audit log's directory
	// (tests).
	AuditPublicKeyPath string
	// CreateStateMissing seeds an empty state file when
	// missing (internal constructors/tests only; production
	// passes false).
	CreateStateMissing bool

	// SocketPath is the Linux Unix socket path (production:
	// paths.HelperSocketPath). Unused on Windows.
	SocketPath string
	// PipeName is the Windows named pipe path (production:
	// helperipc.WindowsPipePath). Tests inject a unique name.
	PipeName string

	// Linux identity seam: AgentUID/AgentGID are the pinned
	// sealrun account identifiers resolved at startup by
	// production wiring; SelfUID is this process's uid
	// (production resolves os.Geteuid when SelfUIDKnown is
	// false).
	AgentUID     uint32
	AgentGID     uint32
	SelfUID      uint32
	SelfUIDKnown bool
	// SocketUID/SocketGID are the expected socket file
	// owner/group for the ownership pin; -1 disables that
	// half of the check (internal tests that cannot chown).
	// Production sets the group half always and the owner
	// half to root when running as root, else to its own uid.
	// At bind time the helper chowns to (euid, SocketGID):
	// root therefore still lands on root:sealrun, while the
	// unprivileged helper chgrps the socket to its
	// supplementary sealrun group (Linux packaging fix D).
	SocketUID int64
	SocketGID int64

	// Windows identity seam: AgentSID is the resolved agent
	// service SID (NT SERVICE\Sealrun); SelfSID is this
	// process's token SID (production resolves it when
	// empty); ExpectedImageName is the agent binary base name
	// the client PID image must match (production default
	// sealrun.exe).
	AgentSID          string
	SelfSID           string
	ExpectedImageName string

	// Controller is the dispatch seam; nil installs the
	// fail-closed controller (production Linux/Windows
	// wiring passes the real platform controller).
	Controller ServiceController
	// OperationBackend is the long-operation backend seam
	// (issue #70 production dispatcher); nil leaves every
	// first registration fail-closed with no record, exactly
	// as before. OperationBackendAvailable, when set,
	// additionally refuses operations it reports unavailable
	// with the same no-record semantics (used to keep
	// terminate_process/install_updates fail-closed until
	// their owning issues). Tests may instead set
	// Server.operationBackend directly.
	OperationBackend          operationBackendFunc
	OperationBackendAvailable func(operation string) bool
	// BindOperationBackend, when set, is invoked once in
	// NewServer after the operation store and allowlist
	// load (issue #72): production wiring uses it to bind
	// the dispatcher's updates backend to this server's
	// store without the backend holding a stale Server.
	BindOperationBackend func(*Server)
	// Now is the injected clock; nil means time.Now.
	Now func() time.Time
	// ReadTimeout bounds frame arrival after accept
	// (default 5s); ResponseTimeout bounds the response
	// write after completion (default 5s). Tests shrink them.
	ReadTimeout     time.Duration
	ResponseTimeout time.Duration
	// Backlog bounds pending connections while one operation
	// runs (default 4).
	Backlog int
	// Stderr receives startup/refusal diagnostics (never
	// parameter values).
	Stderr io.Writer
}

// Server is a started helper: configuration loaded, audit open,
// endpoint listening.
type Server struct {
	cfg        Config
	anchors    *operatorauth.AnchorStore
	allowlist  *Allowlist
	state      *stateStore
	audit      *auditLog
	listener   endpointListener
	controller ServiceController
	nowFn      func() time.Time
	stderr     io.Writer
	// mirrorSet is the verified mirrored operator revoked
	// set (issue #45 amendment D), loaded once at startup.
	mirrorSet verify.EntrySet

	// Signed-update state (amendment C): authoritative store,
	// the helper's own update anchors, and the install seam.
	// Nil store means apply_update is not provisioned.
	updateStore   *updateStateStore
	updateAnchors *operatorauth.AnchorStore
	install       installOps
	// updateOwnBuild is this helper binary's validated build
	// (0 when dev/invalid).
	updateOwnBuild uint64
	updateOwnValid bool

	// Long-operation store and framework (issue #69): the
	// dedicated operations-state.json beside state.json, the
	// test-only backend seam (nil in production), and the
	// in-memory schedule_reboot window confirmations.
	opsStore         *operationStore
	operationBackend operationBackendFunc
	// operationBackendAvailable is the optional availability
	// pre-check (issue #70): nil means every operation the
	// backend callable accepts is available (test fakes).
	operationBackendAvailable func(operation string) bool
	// updatesCanceller cancels a running install_updates
	// driver goroutine when a refresh failure terminalises
	// its record (issue #72 iteration 3); set by the
	// production dispatcher's bind hook.
	updatesCanceller    interface{ CancelOperation(operationID string) }
	windowMu            sync.Mutex
	windowConfirmations map[string]time.Time

	broken     bool // audit/state failure: stop accepting
	brokenErr  error
	auditKeyFP string
	done       chan struct{}

	closing atomic.Bool // Close requested: Accept errors are terminal
}

// ErrAuditBroken reports that the helper stopped accepting
// because its audit log (or state persistence) failed.
var ErrAuditBroken = fmt.Errorf("helper: audit or state failure; stopping")

// markBroken records the first audit/state failure and stops
// the server accepting new requests.
func (s *Server) markBroken(err error) {
	if !s.broken {
		s.broken = true
		s.brokenErr = err
	}
}

// AuditKeyFingerprint returns the helper audit-signing key
// fingerprint established at startup ("" before NewServer
// completes the audit step).
func (s *Server) AuditKeyFingerprint() string {
	return s.auditKeyFP
}

// brokenDetail renders the recorded failure for the exit-3
// path: a chain failure carries audit_chain_invalid with
// coordinates; anything else is the merged generic line.
func (s *Server) brokenDetail() string {
	if ce := auditchain.AsError(s.brokenErr); ce != nil {
		return fmt.Sprintf("audit_chain_invalid: %s line %d seq %d: %s", ce.File, ce.Line, ce.Seq, ce.Reason)
	}
	return "audit or state failure; stopping"
}

// helperExitCode maps a Serve error to the process exit
// code: an audit/state break exits 3 (phase 3: the agent
// observes helper_unavailable for dispatches attempted while
// the helper is down); other errors exit 1.
func helperExitCode(err error) int {
	if errors.Is(err, ErrAuditBroken) {
		return 3
	}
	return 1
}

// NewServer runs the pinned startup self-checks in order and,
// on success, creates the endpoint:
//
//  1. the process identity is not the agent identity;
//  2. operator anchors load from the administrator-owned copy
//     and at least one non-revoked operator anchor exists
//     (plus, on Linux, the copy is not writable by the agent
//     identity);
//  3. the helper allowlist loads and validates;
//  4. the replay/idempotency state loads and validates;
//  5. the audit log validates (existing lines) and opens for
//     append;
//  6. the endpoint can be created with the pinned ownership
//     and permissions and no other instance holds it.
//
// Any failure returns an error naming the failed check; the
// caller exits 3 with no endpoint left behind.
func NewServer(cfg Config) (*Server, error) {
	s := &Server{cfg: cfg, done: make(chan struct{})}
	s.nowFn = cfg.Now
	if s.nowFn == nil {
		s.nowFn = time.Now
	}
	s.stderr = cfg.Stderr
	if s.stderr == nil {
		s.stderr = io.Discard
	}
	if cfg.Controller != nil {
		s.controller = cfg.Controller
	} else {
		s.controller = &FailClosedController{Stderr: s.stderr}
	}
	s.operationBackend = cfg.OperationBackend
	s.operationBackendAvailable = cfg.OperationBackendAvailable
	if err := s.checkIdentity(); err != nil {
		return nil, err
	}
	anchors, err := operatorauth.LoadAnchors(cfg.AnchorsPath)
	if err != nil || anchors == nil || anchors.Invalid() {
		return nil, fmt.Errorf("startup check failed (anchors): %v", errOr(err, "anchors invalid"))
	}
	if anchors.NonRevokedCount() < 1 {
		return nil, fmt.Errorf("startup check failed (anchors): no non-revoked operator anchor provisioned")
	}
	if err := s.checkTrustNotAgentWritable(cfg.AnchorsPath, "anchors"); err != nil {
		return nil, err
	}
	s.anchors = anchors
	allowlist, err := LoadAllowlist(cfg.AllowlistPath)
	if err != nil {
		return nil, fmt.Errorf("startup check failed (allowlist): %v", err)
	}
	if err := s.checkTrustNotAgentWritable(cfg.AllowlistPath, "allowlist"); err != nil {
		return nil, err
	}
	s.allowlist = allowlist
	state, err := openState(cfg.StatePath, cfg.CreateStateMissing, s.nowFn)
	if err != nil {
		return nil, fmt.Errorf("startup check failed (state): %v", err)
	}
	s.state = state
	// Dedicated long-operation store (issue #69 amendment G):
	// absent file = empty store; corruption flags the store
	// (registrations refuse helper_rejected) without failing
	// startup and without touching the file.
	s.windowConfirmations = map[string]time.Time{}
	if cfg.StatePath != "" {
		s.opsStore = loadOperationStore(filepath.Join(filepath.Dir(cfg.StatePath), paths.HelperOperationsStateFileName), s.nowFn)
	}
	if cfg.BindOperationBackend != nil {
		cfg.BindOperationBackend(s)
	}
	// Mirrored operator revocation state (issue #45
	// amendment D): verified at startup against the
	// helper's own anchors; the mirror cannot be rolled
	// back below the high-water mark in helper state.
	if cfg.MirrorPath != "" {
		set, present, version, hash, merr := loadMirror(cfg.MirrorPath, anchors, s.nowFn())
		if merr != nil {
			return nil, fmt.Errorf("startup check failed (revocation mirror): %v", merr)
		}
		if present {
			if err := s.checkTrustNotAgentWritable(cfg.MirrorPath, "revocation mirror"); err != nil {
				return nil, err
			}
			hwVersion, hwHash := state.MirrorHighwater()
			if version < hwVersion || (version == hwVersion && hwVersion != 0 && hash != hwHash) {
				return nil, fmt.Errorf("startup check failed (revocation mirror): rollback below the recorded high-water mark")
			}
			if err := state.SetMirrorHighwater(version, hash); err != nil {
				return nil, fmt.Errorf("startup check failed (revocation mirror): %v", err)
			}
			s.mirrorSet = set
		}
	}
	// Signed-update material (amendment C): loaded without
	// failing startup when absent — apply_update refuses until
	// provisioned, restart_service is unaffected.
	s.updateOwnBuild, s.updateOwnValid = buildinfo.BuildNumberValue()
	if cfg.UpdateStatePath != "" {
		ustore, uerr := loadUpdateState(cfg.UpdateStatePath, s.updateOwnBuild, s.updateOwnValid, s.nowFn)
		if uerr == nil {
			s.updateStore = ustore
		}
	}
	if cfg.UpdateTrustPath != "" {
		if uanchors, uerr := operatorauth.LoadAnchorsForRole(cfg.UpdateTrustPath, operatorauth.RoleUpdate); uerr == nil && uanchors != nil && !uanchors.Invalid() {
			s.updateAnchors = uanchors
		}
	}
	if cfg.InstallDir != "" {
		s.install = newInstallOps(cfg)
	}
	// Phase-3 helper audit signing key: load or generate it
	// in helper state and publish the public key at the
	// agent-readable location (mismatch fails closed below).
	stateDir := filepath.Dir(cfg.StatePath)
	pubPath := cfg.AuditPublicKeyPath
	if pubPath == "" {
		pubPath = filepath.Join(stateDir, "audit-public-key.pub")
	}
	priv, pub, fp, kerr := loadOrCreateAuditSigningKey(stateDir, pubPath)
	if kerr != nil {
		return nil, fmt.Errorf("startup check failed (audit): %v", kerr)
	}
	audit, err := openAuditLog(cfg.AuditPath, priv, pub, s.nowFn)
	if err != nil {
		return nil, fmt.Errorf("startup check failed (audit): %v", err)
	}
	s.audit = audit
	s.auditKeyFP = fp
	// Signed-update startup reconciliation (amendments C/D/J):
	// commit a completed helper-health transition, enforce
	// the under-high-water refusal, and resume any health
	// watch. A refusal here exits 3 before the endpoint binds.
	if err := s.reconcileUpdateAtStartup(); err != nil {
		_ = audit.Close()
		return nil, err
	}
	listener, err := s.listenEndpoint()
	if err != nil {
		_ = audit.Close()
		return nil, fmt.Errorf("startup check failed (endpoint): %v", err)
	}
	s.listener = listener
	// One startup checkpoint per helper start, after chain
	// verification and before accepting requests (genesis
	// first on a fresh log). Written only after the endpoint
	// bound successfully: a second instance failing here has
	// written nothing to the shared log.
	if err := audit.WriteCheckpoint(auditchain.CheckpointStartup); err != nil {
		_ = listener.Close()
		_ = audit.Close()
		return nil, fmt.Errorf("startup check failed (audit): %v", err)
	}
	if s.stderr != nil {
		fmt.Fprintf(s.stderr, "sealrun-helper: audit signing key_id %s\n", fp)
	}
	return s, nil
}

func errOr(err error, fallback string) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("%s", fallback)
}

func (s *Server) readTimeout() time.Duration {
	if s.cfg.ReadTimeout > 0 {
		return s.cfg.ReadTimeout
	}
	return defaultReadTimeout
}

func (s *Server) responseTimeout() time.Duration {
	if s.cfg.ResponseTimeout > 0 {
		return s.cfg.ResponseTimeout
	}
	return defaultResponseTimeout
}

func (s *Server) backlog() int {
	if s.cfg.Backlog > 0 {
		return s.cfg.Backlog
	}
	return defaultBacklog
}

// Serve accepts connections sequentially until ctx is cancelled
// or the audit/state layer breaks. Graceful shutdown stops
// accepting, finishes the in-flight request, removes the
// endpoint file it created (Linux), and returns nil.
func (s *Server) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	// Signed-update health watchdog (amendment D): resumes
	// any in-flight health-phase watch left by a previous
	// process; installs accepted via apply_update drive their
	// own progress goroutine.
	if s.updateStore != nil {
		go s.updateWatchdog(ctx)
	}
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			s.closing.Store(true)
			_ = s.listener.Close()
		case <-stopWatch:
		}
	}()
	defer func() {
		close(s.done)
		_ = s.listener.Close()
		_ = s.audit.Close()
	}()
	for {
		acc, err := s.listener.Accept()
		if err != nil {
			if s.broken {
				return ErrAuditBroken
			}
			if s.closing.Load() || ctx.Err() != nil {
				return nil
			}
			// Transient accept errors (e.g. a connection
			// aborted before peer extraction) must not kill
			// the helper; the pinned endpoint errors are
			// surfaced by startup instead. Avoid a hot spin
			// on a persistently failing listener.
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		s.handle(acc)
		if s.broken {
			return ErrAuditBroken
		}
	}
}

// Close stops the listener (used by tests and shutdown paths
// that do not drive Serve's context).
func (s *Server) Close() {
	s.closing.Store(true)
	_ = s.listener.Close()
	_ = s.audit.Close()
}

// Run is the sealrun-helper command surface: no arguments runs
// the helper; "version"/"--version" reports the version; help
// prints usage. There are no configuration, endpoint, path or
// debug flags, and no environment variable is read for any
// security decision (the Windows ProgramData base directory is
// resolved inside paths, exactly as for the agent).
func Run(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version" || args[0] == "-version") {
		fmt.Fprintf(stdout, "sealrun-helper version %s (build %s, commit %s, %s/%s)\n",
			buildinfo.Version, buildinfo.BuildNumber, buildinfo.Commit, runtime.GOOS, runtime.GOARCH)
		return 0
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		fmt.Fprintf(stdout, "usage: sealrun-helper [version]\n\n"+
			"Run the privileged helper (default), or report the version.\n"+
			"There are no configuration flags: paths and identities are the\n"+
			"pinned platform locations. See docs/privileged-helper.md.\n")
		return 0
	}
	if len(args) == 1 && args[0] == "update-rollback" {
		return runUpdateRollbackMode(stdout, stderr)
	}
	if len(args) != 0 {
		fmt.Fprintf(stderr, "sealrun-helper: usage error: expected no arguments or \"version\" (see sealrun-helper --help)\n")
		return 2
	}
	// Amendment F': SCM service mode with foreground
	// fallback. When the service control manager launched
	// this bare binary, SCM stop/shutdown cancels the serve
	// context (draining the in-flight request); otherwise
	// the helper runs in the foreground exactly as before
	// (the documented debugging path — no refusal outside a
	// service context).
	handled, code := winservice.Main("SealrunHelper", func(ctx context.Context, markRunning func()) int {
		return runHelper(ctx, stdout, stderr, markRunning)
	})
	if handled {
		return code
	}
	return runHelper(context.Background(), stdout, stderr, func() {})
}

// runHelper is the production helper body: pinned startup
// self-checks (fail-closed exit 3, Event Log 2002, no pipe
// created), then the sequential serve loop until ctx is
// cancelled, with lifecycle events 2000/2001/2003.
func runHelper(parentCtx context.Context, stdout, stderr io.Writer, markRunning func()) int {
	cfg, err := ProductionConfig()
	if err != nil {
		winservice.LogEvent("SealrunHelper", 2002, winservice.EventError, "startup_refusal")
		fmt.Fprintf(stderr, "sealrun-helper: startup check failed (configuration): %v\n", err)
		return 3
	}
	cfg.Stderr = stderr
	server, err := NewServer(*cfg)
	if err != nil {
		winservice.LogEvent("SealrunHelper", 2002, winservice.EventError, "startup_refusal")
		fmt.Fprintf(stderr, "sealrun-helper: %v\n", err)
		return 3
	}
	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		<-sigCh
		cancel()
	}()
	// Startup self-checks passed and the endpoint exists:
	// report running at this honest point.
	markRunning()
	winservice.LogEvent("SealrunHelper", 2000, winservice.EventInfo, "started")
	if err := server.Serve(ctx); err != nil {
		winservice.LogEvent("SealrunHelper", 2003, winservice.EventWarning, "degraded")
		if errors.Is(err, ErrAuditBroken) {
			fmt.Fprintf(stderr, "sealrun-helper: %s\n", server.brokenDetail())
			return helperExitCode(err)
		}
		fmt.Fprintf(stderr, "sealrun-helper: %v\n", err)
		return helperExitCode(err)
	}
	winservice.LogEvent("SealrunHelper", 2001, winservice.EventInfo, "stopped")
	return 0
}

// ProductionEndpoint describes the pinned production endpoint
// for client wiring and diagnostics.
func ProductionEndpoint() string {
	if runtime.GOOS == "windows" {
		return helperipc.WindowsPipePath
	}
	return helperipc.LinuxSocketPath
}
