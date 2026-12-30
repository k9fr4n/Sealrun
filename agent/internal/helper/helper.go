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
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/helperipc"
	"github.com/k9fr4n/sealrun/agent/internal/operatorauth"
	"github.com/k9fr4n/sealrun/agent/internal/revocation/verify"
	"github.com/k9fr4n/sealrun/agent/internal/winservice"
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
	// AllowlistPath is the helper allowlist file.
	AllowlistPath string
	// StatePath is the combined replay/idempotency state file.
	StatePath string
	// AuditPath is the append-only JSONL audit log.
	AuditPath string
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

	broken bool // audit/state failure: stop accepting
	done   chan struct{}

	closing atomic.Bool // Close requested: Accept errors are terminal
}

// ErrAuditBroken reports that the helper stopped accepting
// because its audit log (or state persistence) failed.
var ErrAuditBroken = fmt.Errorf("helper: audit or state failure; stopping")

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
	audit, err := openAuditLog(cfg.AuditPath)
	if err != nil {
		return nil, fmt.Errorf("startup check failed (audit): %v", err)
	}
	s.audit = audit
	listener, err := s.listenEndpoint()
	if err != nil {
		_ = audit.Close()
		return nil, fmt.Errorf("startup check failed (endpoint): %v", err)
	}
	s.listener = listener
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
		fmt.Fprintf(stdout, "sealrun-helper version %s (commit %s, %s/%s)\n",
			buildinfo.Version, buildinfo.Commit, runtime.GOOS, runtime.GOARCH)
		return 0
	}
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		fmt.Fprintf(stdout, "usage: sealrun-helper [version]\n\n"+
			"Run the privileged helper (default), or report the version.\n"+
			"There are no configuration flags: paths and identities are the\n"+
			"pinned platform locations. See docs/privileged-helper.md.\n")
		return 0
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
		fmt.Fprintf(stderr, "sealrun-helper: %v\n", err)
		return 1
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
