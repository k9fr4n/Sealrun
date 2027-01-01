// Package enrol implements the phase-2 enrolment client: the
// one-shot state machine behind `sealrun enrol`.
//
// The flow is pinned by docs/enrolment.md (mirroring issue #23 and
// spec/protocol): load config, open the audit log before any
// network use, ensure the machine identity, validate the token
// shape locally, build the CSR, perform exactly one POST
// /v1/enrol over fingerprint-pinned TLS, validate the response
// exhaustively, persist the artefacts atomically, and audit
// exactly one outcome.
//
// Import direction: cli -> enrol -> {config, identity, paths,
// rejection, audit}. This package must not import catalogue,
// policy, runner or commands: enrolment authorises nothing and
// executes nothing. It never reads or writes policy, catalogue or
// trust material. There is no init() side effect, no global
// mutable state and no os/exec anywhere in this package.
package enrol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Failure messages are fixed strings: they never interpolate a
// token, a path, a header value or server-supplied text.
const (
	msgAlreadyEnrolled   = "machine is already enrolled; use --force-reenrol to re-enrol"
	msgCorruptEnrolment  = "enrolment artefacts are corrupt or partial"
	msgAuditUnavailable  = "audit log is unavailable; enrolment was not attempted"
	msgTokenInvalid      = "enrolment token is invalid"
	msgLocalPrepare      = "enrolment could not be prepared locally"
	msgServerUntrusted   = "server is untrusted: TLS verification failed against the configured CA fingerprint"
	msgBundleUntrusted   = "server is untrusted: CA bundle does not contain the configured CA"
	msgServerRejected    = "enrolment rejected by server; a fresh token may be required"
	msgTransport         = "enrolment transport failed; a fresh token may be required"
	msgLocalFailure      = "enrolment failed locally; a fresh token may be required"
	msgResponseInvalid   = "enrolment response is invalid"
	msgResponseMachine   = "enrolment response machine_id does not match this machine"
	msgResponseBundle    = "enrolment response CA bundle is invalid"
	msgResponseCert      = "enrolment response client certificate is invalid"
	msgResponseJobKey    = "enrolment response job-signing key is invalid"
	msgResponseTime      = "enrolment response server_time is outside the allowed clock skew; check the machine clock"
	msgPersistFailed     = "enrolment artefacts could not be persisted"
	msgPersistedNoAudit  = "enrolment artefacts were persisted but could not be audited"
	msgPersistedNoClean  = "enrolment artefacts were persisted but the previous enrolment could not be removed"
	msgAuditWriteFailed  = "enrolment attempt could not be audited"
	msgConfigInvalidFall = "config is invalid"
)

// Options carries everything one enrolment attempt needs. The CLI
// builds it from validated configuration and flags; tests build it
// directly against httptest fixtures. The unexported fields are
// test seams only: no CLI flag, config field or environment
// variable can reach them, and the production wiring (cli) never
// sets them.
type Options struct {
	// Config is the validated agent configuration (config.Load).
	// Ignored when ConfigError is set.
	Config config.Config
	// ConfigError, when non-nil, is the config load failure the
	// CLI already classified (config_missing/config_invalid).
	// Enrol then attempts an audit entry only when AuditStateDir
	// names a state directory known without the config (see
	// docs/enrolment.md), and returns the config failure. No
	// identity is created and no network happens.
	ConfigError error
	// AuditStateDir is the best-effort audit state directory for
	// the ConfigError path. Empty means no audit attempt.
	AuditStateDir string
	// StateDir is the resolved state directory for a successful
	// config load (flag > config paths.state_dir > OS default,
	// resolved by the CLI). Empty falls back to
	// Config.Paths.StateDir.
	StateDir string
	// TokenReader supplies the raw token bytes (stdin in
	// production). Exactly one of TokenFilePath/TokenReader must
	// be set.
	TokenReader io.Reader
	// TokenFilePath supplies the raw token bytes from a file.
	// Exactly one of TokenFilePath/TokenReader must be set.
	TokenFilePath string
	// ForceReenrol permits replacing an existing enrolment.
	ForceReenrol bool
	// FreshIdentityKey, with an existing enrolment, generates
	// a fresh identity key pair for the re-enrolment instead
	// of reusing the enrolled key (issue #45 amendment F
	// terminal-state recovery). Ignored with no existing
	// enrolment (Ensure already created a fresh identity).
	FreshIdentityKey bool
	// AgentVersion is the buildinfo version sent in the request
	// and the audit log, supplied by the CLI (the import
	// direction enrol -> buildinfo is deliberately not used).
	// Empty is a local preparation failure.
	AgentVersion string
	// Platform is "linux" or "windows". Empty defaults to the
	// running OS (a local failure on any other OS).
	Platform string
	// Arch is "amd64" or "arm64". Empty defaults to the running
	// architecture.
	Arch string

	nowFn     func() time.Time
	openAudit func(path string) (auditWriter, error)
	// persistHook, when non-nil, is called at named persistence
	// points and may fail the persist step (test seam).
	persistHook func(point string) error
}

// auditWriter is the seam between enrol and the audit log.
type auditWriter interface {
	Write(ev audit.Event) error
	Close() error
}

// Result is the outcome of one enrolment attempt. On success
// Status is "enrolled" and the artefact fields are set. On any
// failure Status is "rejected", Code/Message carry the pinned
// reason, and ExitCode is the CLI exit code (1 or 3).
type Result struct {
	Status              string
	MachineID           string
	Fingerprint         string
	JobSigningKeyID     string
	CertificateNotAfter string
	EnrolmentDir        string
	Code                string
	Message             string
	ExitCode            int
}

func (o Options) now() time.Time {
	if o.nowFn != nil {
		return o.nowFn()
	}
	return time.Now()
}

func (o Options) agentVersion() string {
	return o.AgentVersion
}

func (o Options) stateDir() string {
	if o.StateDir != "" {
		return o.StateDir
	}
	return o.Config.Paths.StateDir
}

// failure is the internal outcome classification: the pinned
// reason code, exit code, audit status and fixed message.
type failure struct {
	code        string
	message     string
	exit        int
	auditStatus string
}

func rejectedFailure(code, message string) failure {
	return failure{code: code, message: message, exit: 3, auditStatus: "rejected"}
}

func failedFailure(code, message string) failure {
	return failure{code: code, message: message, exit: 1, auditStatus: "failed"}
}

// auditSession writes exactly one enrolment entry per attempt
// that got past audit-open.
type auditSession struct {
	log   auditWriter
	start time.Time
	agent string
	nowFn func() time.Time
	done  bool
}

func (s *auditSession) write(outcome failure, success bool) error {
	if s.done {
		return nil
	}
	s.done = true
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               s.nowFn().UTC().Format(time.RFC3339Nano),
		JobID:            "",
		CommandID:        "",
		CatalogueVersion: 0,
		SignerKeyID:      "",
		ParameterNames:   []string{},
		ParametersSHA256: "",
		DurationMs:       time.Since(s.start).Milliseconds(),
		AgentVersion:     s.agent,
	}
	if success {
		ev.Event = audit.EventEnrolmentSuccess
		ev.Status = "success"
		ev.ReasonCode = ""
		ev.ExitCode = 0
	} else {
		ev.Event = audit.EventEnrolmentFailure
		ev.Status = outcome.auditStatus
		ev.ReasonCode = outcome.code
		ev.ExitCode = outcome.exit
	}
	if ev.DurationMs < 0 {
		ev.DurationMs = 0
	}
	return s.log.Write(ev)
}

func openAuditLog(opts Options, stateDir string) (auditWriter, error) {
	path := filepath.Join(stateDir, paths.AuditLogFileName)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	if opts.openAudit != nil {
		return opts.openAudit(path)
	}
	// Phase-3 audit chain: genesis is deferred to the first
	// write, by which time enrolment has ensured the identity
	// (success path) or found the pre-existing one, so the
	// signer reloads from the state directory at write time
	// and a fresh enrol-then-serve never bricks itself on an
	// unsigned genesis.
	return audit.OpenWithOptions(path, audit.DefaultConfig(), audit.OpenOptions{
		Keys: identity.PublicKeyHistory(stateDir),
		ReloadSigner: func() (ed25519.PrivateKey, string, bool) {
			id, err := identity.Load(stateDir)
			if err != nil {
				return nil, "", false
			}
			return id.PrivateKey, id.Fingerprint, true
		},
		AgentVersion: opts.agentVersion(),
	})
}

// auditWriteCode maps an audit open/write failure to its
// result code: a broken chain is audit_chain_invalid, every
// other failure keeps the merged audit_unavailable.
func auditWriteCode(err error) string {
	if audit.IsChainInvalid(err) {
		return rejection.CodeAuditChainInvalid
	}
	return rejection.CodeAuditUnavailable
}

// Run executes one enrolment attempt in the pinned order. It is a
// one-shot foreground operation: exactly one network attempt when
// it gets that far, manual re-run semantics, no retries.
func Run(ctx context.Context, opts Options) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	nowFn := opts.now

	// Config failure path: audit only when a state directory is
	// known without the config, then return the config failure.
	// No identity creation, no recovery, no network.
	if opts.ConfigError != nil {
		code := rejection.CodeOf(opts.ConfigError)
		message := ""
		if rej := rejectionMessage(opts.ConfigError); rej != "" {
			message = rej
		}
		if code != rejection.CodeConfigMissing && code != rejection.CodeConfigInvalid {
			code = rejection.CodeConfigInvalid
			message = msgConfigInvalidFall
		}
		if message == "" {
			message = msgConfigInvalidFall
		}
		fail := rejectedFailure(code, message)
		if opts.AuditStateDir != "" {
			if log, err := openAuditLog(opts, opts.AuditStateDir); err == nil {
				sess := &auditSession{log: log, start: start, agent: opts.agentVersion(), nowFn: nowFn}
				werr := sess.write(fail, false)
				_ = log.Close()
				if werr != nil {
					return Result{Status: "rejected", Code: auditWriteCode(werr), Message: msgAuditWriteFailed, ExitCode: 1}
				}
			}
		}
		return Result{Status: "rejected", Code: fail.code, Message: fail.message, ExitCode: fail.exit}
	}

	stateDir := opts.stateDir()
	if stateDir == "" {
		return Result{Status: "rejected", Code: rejection.CodeAuditUnavailable, Message: msgAuditUnavailable, ExitCode: 3}
	}

	// Audit open before anything else that matters: an enrolment
	// that cannot be audited must not happen, and the token has
	// not been read yet, so it is not consumed.
	auditLog, err := openAuditLog(opts, stateDir)
	if err != nil {
		return Result{Status: "rejected", Code: auditWriteCode(err), Message: msgAuditUnavailable, ExitCode: 3}
	}
	sess := &auditSession{log: auditLog, start: start, agent: opts.agentVersion(), nowFn: nowFn}
	defer func() { _ = auditLog.Close() }()

	finishFailure := func(fail failure) Result {
		if werr := sess.write(fail, false); werr != nil {
			return Result{Status: "rejected", Code: auditWriteCode(werr), Message: msgAuditWriteFailed, ExitCode: 1}
		}
		return Result{Status: "rejected", Code: fail.code, Message: fail.message, ExitCode: fail.exit}
	}

	// Recovery of staging/previous leftovers, then the existing
	// enrolment check (both pinned in docs/enrolment.md).
	if rerr := recoverState(stateDir); rerr != nil {
		return finishFailure(rejectedFailure(rejection.CodeIdentityInvalid, msgCorruptEnrolment))
	}
	existing, _, existingErr := checkExisting(stateDir)
	if existingErr != nil {
		return finishFailure(rejectedFailure(rejection.CodeIdentityInvalid, msgCorruptEnrolment))
	}
	existingExists := existing != enrolmentNone
	if existing == enrolmentValid && !opts.ForceReenrol {
		return finishFailure(rejectedFailure(rejection.CodeEnrolmentRejected, msgAlreadyEnrolled))
	}
	if existing == enrolmentCorrupt && !opts.ForceReenrol {
		return finishFailure(rejectedFailure(rejection.CodeIdentityInvalid, msgCorruptEnrolment))
	}
	if existing == enrolmentCorrupt && opts.ForceReenrol {
		// Administrator-authorised replacement of a corrupt
		// enrolment is allowed only with a valid identity: the
		// identity is reused, never regenerated (see
		// checkExisting; a missing/invalid identity there is
		// reported as corrupt and also blocks here via Ensure
		// below only when no enrolment exists — when one exists
		// and the identity cannot load, fail closed now).
		if _, lerr := identity.Load(stateDir); lerr != nil {
			return finishFailure(rejectedFailure(rejection.CodeIdentityInvalid, msgCorruptEnrolment))
		}
	}

	// Ensure identity: create on first install, reuse forever.
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		code := rejection.CodeOf(err)
		if code == "" {
			code = rejection.CodeIdentityInvalid
		}
		msg := rejectionMessage(err)
		if msg == "" {
			msg = "machine identity is invalid"
		}
		return finishFailure(rejectedFailure(code, msg))
	}

	// Token: read and shape-validate locally, before any network
	// and before the CSR. A malformed token must not burn a
	// server-side attempt.
	token, tokenRaw, ok := readToken(opts)
	if !ok {
		zeroBytes(tokenRaw)
		return finishFailure(rejectedFailure(rejection.CodeEnrolmentRejected, msgTokenInvalid))
	}
	defer zeroBytes(tokenRaw)
	defer zeroStringBytes(&token)

	platform, arch, platOK := requestPlatformArch(opts)
	if !platOK || !validAgentVersion(opts.agentVersion()) {
		return finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgLocalPrepare))
	}

	// Fresh identity key for terminal-state recovery
	// (amendment F): same machine_id, brand-new keypair; the
	// quarantined key is destroyed at commit (persist.go).
	inputID := id
	var freshPriv ed25519.PrivateKey
	if opts.FreshIdentityKey && existingExists {
		pub, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgLocalPrepare))
		}
		freshPriv = priv
		inputID = identity.Identity{
			MachineID:   id.MachineID,
			PrivateKey:  append(ed25519.PrivateKey(nil), priv...),
			PublicKey:   append(ed25519.PublicKey(nil), pub...),
			Fingerprint: sha256Hex(pub),
		}
	}
	csrPEM, err := buildCSR(inputID)
	if err != nil {
		return finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgLocalPrepare))
	}

	// The network exchange, exhaustive response validation and
	// atomic persistence follow in exchange.go / persist.go; this
	// function wires them in pinned order.
	return runExchangeAndPersist(ctx, opts, exchangeInput{
		stateDir:       stateDir,
		id:             inputID,
		freshPriv:      freshPriv,
		token:          token,
		csrPEM:         csrPEM,
		platform:       platform,
		arch:           arch,
		existingExists: existingExists,
		sess:           sess,
		finishFailure:  finishFailure,
	})
}

func rejectionMessage(err error) string {
	var rej *rejection.Error
	if errors.As(err, &rej) && rej != nil {
		return rej.Message
	}
	return ""
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func zeroStringBytes(s *string) {
	// Strings are immutable in Go; this documents the intent to
	// drop the reference. The byte slice behind the token is
	// zeroed by the caller.
	*s = ""
}

// buildCSR creates the PKCS#10 CSR over the machine Ed25519 key:
// CN exactly machine_id, single SAN URI
// urn:sealrun:machine:<machine_id>, no other SANs or extensions.
func buildCSR(id identity.Identity) ([]byte, error) {
	uriText := "urn:sealrun:machine:" + id.MachineID
	uri, err := url.Parse(uriText)
	if err != nil || uri.String() != uriText {
		return nil, fmt.Errorf("enrol: invalid SAN URI")
	}
	tmpl := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: id.MachineID},
		SignatureAlgorithm: x509.PureEd25519,
		URIs:               []*url.URL{uri},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, id.PrivateKey)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err := parsed.CheckSignature(); err != nil {
		return nil, err
	}
	if parsed.Subject.CommonName != id.MachineID {
		return nil, fmt.Errorf("enrol: CSR CN mismatch")
	}
	if len(parsed.URIs) != 1 || parsed.URIs[0].String() != uriText {
		return nil, fmt.Errorf("enrol: CSR SAN URI mismatch")
	}
	if len(parsed.DNSNames) != 0 || len(parsed.IPAddresses) != 0 || len(parsed.EmailAddresses) != 0 {
		return nil, fmt.Errorf("enrol: CSR has unexpected SANs")
	}
	pub, ok := parsed.PublicKey.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize || string(pub) != string(id.PublicKey) {
		return nil, fmt.Errorf("enrol: CSR public key mismatch")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
	if pemBytes == nil {
		return nil, fmt.Errorf("enrol: CSR PEM encoding failed")
	}
	return pemBytes, nil
}

func requestPlatformArch(opts Options) (string, string, bool) {
	platform := opts.Platform
	if platform == "" {
		platform = runtime.GOOS
	}
	arch := opts.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if platform != "linux" && platform != "windows" {
		return "", "", false
	}
	if arch != "amd64" && arch != "arm64" {
		return "", "", false
	}
	return platform, arch, true
}

func validAgentVersion(v string) bool {
	return len(v) >= 1 && len(v) <= 64
}
