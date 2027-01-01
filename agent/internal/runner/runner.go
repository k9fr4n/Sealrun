// Package runner implements the standalone run pipeline: catalogue
// verification and anti-rollback acceptance, catalogue/binary/platform
// checks, local policy authorisation, parameter validation, and native
// execution under an effective timeout, an output cap and a concurrency
// semaphore. Every rejection short-circuits before execution with a
// stable reason code in the result envelope.
//
// The pipeline writes the anti-rollback state file under the state
// directory (persisted by the catalogue accept step, plus creating
// the state directory itself if absent) and appends exactly one
// audit entry per outcome to the local audit log (opened first,
// fail-closed; see docs/audit-log.md). Commands themselves are
// read-only.
//
// Semaphore scope note: in standalone CLI use the semaphore never
// contends (one process, one run); it exists so the policy limit is
// enforced and unit-tested now, not retrofitted when server mode
// arrives. It does not bound parallelism across separate processes and
// inter-process locking is out of scope for v0.1. The semaphore is
// created lazily on the first authorised run, sized to that run's
// policy max_parallel_jobs; later runs on the same runner reuse it even
// if their policy file changed the limit (first limit wins for the
// process lifetime).
package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Config carries everything one runner needs. The GOOS, Now, NewJobID and
// AgentVersion fields are test seams; empty or nil values default to
// runtime.GOOS, time.Now, the crypto/rand UUIDv4 generator and
// buildinfo.Version respectively.
type Config struct {
	// CataloguePath is the signed catalogue envelope file.
	CataloguePath string
	// TrustDir is the directory of trusted catalogue public keys.
	TrustDir string
	// PolicyPath is the local policy YAML file.
	PolicyPath string
	// StateDir holds the anti-rollback state file.
	StateDir string
	// AuditLogPath is the resolved audit log file path. The CLI
	// resolves it (explicit --audit-log, or <state-dir>/audit.log
	// via paths.AuditLogFileName). When empty, the runner derives
	// <StateDir>/audit.log as a default-derived path.
	AuditLogPath string
	// AuditLogExplicit reports whether AuditLogPath was given
	// explicitly. Explicit paths never have their parent created;
	// default-derived paths create the state directory (0700)
	// before opening. Ignored when AuditLogPath is empty.
	AuditLogExplicit bool
	// Params is the raw parameter object JSON ({} when absent).
	Params json.RawMessage
	// Registry holds the command implementations wired into the binary.
	Registry *commands.Registry
	// GOOS overrides the platform for the platform check (test seam).
	GOOS string
	// Now supplies timestamps (test seam).
	Now func() time.Time
	// NewJobID supplies job identifiers (test seam).
	NewJobID func() (string, error)
	// AgentVersion is reported in the envelope (test seam).
	AgentVersion string
	// RevocationRevoked, when set, reports whether a role
	// anchor key is revoked (issue #45 amendment J). Nil
	// keeps the merged behaviour (standalone paths).
	RevocationRevoked func(role, keyID string) bool
	// ReadOnlyOK, when set, gates execution start inside
	// the revocation read-only grace bound (issue #45).
	ReadOnlyOK func() bool
	// TrustStoreFunc, when set, supplies the effective
	// catalogue trust store per execution (managed mode:
	// the rotation-wired effective anchor set, accepted
	// bundles included). Nil keeps the bootstrap-directory
	// loader exactly as merged (standalone mode).
	TrustStoreFunc func() (*catalogue.TrustStore, error)
	// Contracts overrides the compiled command contracts
	// (test seam); nil uses the production set. A contract
	// with an operation family is a long command: standalone
	// execution refuses it operation_channel_unavailable,
	// because admission requires the managed updates channel.
	Contracts *catalogue.Contracts
}

// ResultError is the envelope error object, present only when the status
// is not success.
type ResultError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Result is the single structured JSON envelope printed for every run
// outcome except usage errors. Field order is pinned; Data is the
// command's pre-marshalled JSON object on success and null otherwise.
type Result struct {
	JobID        string          `json:"job_id"`
	Status       string          `json:"status"`
	ExitCode     int             `json:"exit_code"`
	StartedAt    string          `json:"started_at"`
	FinishedAt   string          `json:"finished_at"`
	Stdout       string          `json:"stdout"`
	Stderr       string          `json:"stderr"`
	Data         json.RawMessage `json:"data"`
	AgentVersion string          `json:"agent_version"`
	Error        *ResultError    `json:"error,omitempty"`
}

const zeroUUID = "00000000-0000-0000-0000-000000000000"

// fixedMessages are the pinned envelope messages: exact, English, with no
// interpolation of user data (no paths, values or command IDs).
var fixedMessages = map[string]string{
	rejection.CodeCatalogueMissing:             "catalogue file is missing",
	rejection.CodeCatalogueInvalid:             "catalogue is invalid",
	rejection.CodeTrustStoreInvalid:            "trusted key store is invalid",
	rejection.CodeCatalogueStateInvalid:        "catalogue anti-rollback state is invalid",
	rejection.CodeCatalogueSignatureInvalid:    "catalogue signature is invalid",
	rejection.CodeCatalogueUnknownKey:          "catalogue signer is not trusted",
	rejection.CodeCatalogueRollback:            "catalogue version is a rollback",
	rejection.CodeCommandNotInCatalogue:        "command is not declared in the catalogue",
	rejection.CodeCommandNotImplemented:        "command is not implemented in this agent",
	rejection.CodePlatformNotSupported:         "command is not supported on this platform",
	rejection.CodePolicyMissing:                "local policy file is missing",
	rejection.CodePolicyInvalid:                "local policy is invalid",
	rejection.CodePolicyCommandNotAllowed:      "command is not allowed by local policy",
	rejection.CodePolicySensitiveNotAuthorised: "sensitive command refused by local policy",
	rejection.CodeParametersInvalid:            "parameters do not match the declared schema",
	rejection.CodeExecutionFailed:              "command execution failed",
	rejection.CodeExecutionTimeout:             "command execution timed out",
	rejection.CodeOutputTooLarge:               "command output exceeds the local policy limit",
	rejection.CodeAuditUnavailable:             "audit log is unavailable",
	rejection.CodeAuditChainInvalid:            "audit log chain is invalid",
	rejection.CodePolicyDataNotAllowed:         "command data is not allowed by local policy",
	rejection.CodePolicyOperateNotAuthorised:   "operate command is not authorised by local policy",
	rejection.CodeCommandRateLimited:           "command rate limit exceeded",
	rejection.CodeEventInvalid:                 "event is invalid",
	rejection.CodeEventQueueFull:               "event queue is full",
	rejection.CodeJobStateInvalid:              "job state is invalid",
	rejection.CodeTrustAnchorRevoked:           "signer key is revoked",
	rejection.CodeCertificateRevoked:           "certificate is revoked",
	rejection.CodeOperationConflict:            "operation conflicts with an active operation",
	rejection.CodeOperationChannelUnavailable:  "operation updates channel is unavailable",
	rejection.CodeMaintenanceWindowClosed:      "maintenance window is closed",
	rejection.CodeOperationNotFound:            "operation not found",
	rejection.CodeOperationNotCancellable:      "operation is not cancellable",
	rejection.CodeProcessIdentityMismatch:      "process identity does not match",
}

// auditWriter is the seam between the runner and the audit log.
// Production code only ever installs a real *audit.Log (lazily, in
// ensureAuditLog). Tests inside this package may install a failing
// implementation to exercise the completion-write-failure and
// pre-execution-check mappings deterministically on every OS; no
// configuration field exposes this seam.
type auditWriter interface {
	Check() error
	Write(ev audit.Event) error
	SetLimits(cfg audit.Config) error
	Close() error
}

// Runner executes the pipeline. Construct it once per CLI invocation (and
// reuse it across calls in tests) with New. A Runner is safe for
// concurrent Run calls. It owns one lazily opened audit Log shared
// across Run calls; Run never closes it (process exit does, and
// entries are fsynced per write). Close releases it explicitly for
// embedders and tests.
type Runner struct {
	cfg Config
	mu  sync.Mutex
	sem chan struct{}

	auditMu  sync.Mutex
	auditLog auditWriter
}

// New constructs a runner from cfg.
func New(cfg Config) *Runner {
	return &Runner{cfg: cfg}
}

// contracts returns the effective command contracts.
func (r *Runner) contracts() *catalogue.Contracts {
	if r.cfg.Contracts != nil {
		return r.cfg.Contracts
	}
	return catalogue.ProductionContracts()
}

// loadTrustStore resolves the catalogue trust store for one
// execution: the configured effective-store provider when
// set (managed mode, rotation bundles included), else the
// bootstrap trust directory loader (standalone semantics,
// unchanged).
func (r *Runner) loadTrustStore() (*catalogue.TrustStore, error) {
	if r.cfg.TrustStoreFunc != nil {
		return r.cfg.TrustStoreFunc()
	}
	return catalogue.LoadTrustStore(r.cfg.TrustDir)
}

func (r *Runner) goos() string {
	if r.cfg.GOOS != "" {
		return r.cfg.GOOS
	}
	return runtime.GOOS
}

func (r *Runner) agentVersion() string {
	if r.cfg.AgentVersion != "" {
		return r.cfg.AgentVersion
	}
	return buildinfo.Version
}

// rawNow returns the untruncated injected-clock instant. The
// envelope keeps second precision via normalizeTime; the audit
// event captures this raw instant for ts (RFC3339Nano) and for
// duration_ms so both keep sub-second precision.
func (r *Runner) rawNow() time.Time {
	nowFn := r.cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return nowFn()
}

func (r *Runner) genJobID() (string, error) {
	if r.cfg.NewJobID != nil {
		return r.cfg.NewJobID()
	}
	return newUUIDv4()
}

// newUUIDv4 generates a lowercase hyphenated UUIDv4 string from
// crypto/rand (16 bytes, version nibble 4, variant bits 10xx).
func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func normalizeTime(t time.Time) time.Time {
	u := t.UTC()
	return time.Date(u.Year(), u.Month(), u.Day(), u.Hour(), u.Minute(), u.Second(), 0, time.UTC)
}

func formatTime(t time.Time) string {
	return t.Format(time.RFC3339)
}

// baseResult builds the envelope skeleton at pipeline entry. It
// returns the second-precision started instant for the envelope
// and the raw started instant for the audit ts/duration.
// randFailed reports whether job ID generation failed (zero UUID,
// execute nothing).
func (r *Runner) baseResult() (Result, time.Time, time.Time, bool) {
	rawStarted := r.rawNow()
	started := normalizeTime(rawStarted)
	jobID, err := r.genJobID()
	randFailed := err != nil
	if randFailed {
		jobID = zeroUUID
	}
	res := Result{
		JobID:        jobID,
		StartedAt:    formatTime(started),
		Stdout:       "",
		Stderr:       "",
		Data:         nil,
		AgentVersion: r.agentVersion(),
	}
	return res, started, rawStarted, randFailed
}

// finishWithRaw stamps finished_at (clamped to started_at when the
// wall clock steps backwards mid-run) and the status/exit/error
// fields from the single raw finished instant, and returns that
// instant clamped to the raw started instant for audit use. An
// unknown code maps to execution_failed.
func (r *Runner) finishWithRaw(res Result, started, rawStarted, rawFinished time.Time, status string, exit int, code string) (Result, time.Time) {
	finished := normalizeTime(rawFinished)
	if finished.Before(started) {
		finished = started
	}
	clampedRaw := rawFinished
	if clampedRaw.Before(rawStarted) {
		clampedRaw = rawStarted
	}
	res.FinishedAt = formatTime(finished)
	res.Status = status
	res.ExitCode = exit
	res.Error = nil
	if status != "success" {
		message, known := fixedMessages[code]
		if !known {
			code = rejection.CodeExecutionFailed
			message = fixedMessages[code]
		}
		res.Error = &ResultError{Code: code, Message: message}
		res.Data = nil
	}
	return res, clampedRaw
}

// ImmediateFailure returns a failed/execution_failed envelope for a
// startup wiring failure that prevented the pipeline from running at all
// (for example a registry registration error in cli). It touches no files.
func (r *Runner) ImmediateFailure() Result {
	res, started, rawStarted, _ := r.baseResult()
	finished, _ := r.finishWithRaw(res, started, rawStarted, r.rawNow(), "failed", 1, rejection.CodeExecutionFailed)
	return finished
}

// Close closes the lazily opened audit log, if any. It is
// idempotent. Run itself never closes the log; the standalone CLI
// closes the runner at process end (entries are already fsynced).
func (r *Runner) Close() error {
	r.auditMu.Lock()
	defer r.auditMu.Unlock()
	if r.auditLog == nil {
		return nil
	}
	err := r.auditLog.Close()
	r.auditLog = nil
	return err
}

// effectiveAuditPath resolves the audit path and explicitness:
// an explicit configured path wins; otherwise the path is
// <StateDir>/audit.log (default-derived). An empty result means
// no usable path (open failure).
func (r *Runner) effectiveAuditPath() (string, bool) {
	if r.cfg.AuditLogPath != "" {
		return r.cfg.AuditLogPath, r.cfg.AuditLogExplicit
	}
	if r.cfg.StateDir == "" {
		return "", false
	}
	return filepath.Join(r.cfg.StateDir, paths.AuditLogFileName), false
}

// ensureAuditLog returns the runner's single shared audit log,
// opening it lazily on first use with DefaultConfig limits. A
// failed open is not cached: the next call retries. For a
// default-derived path it first creates the state directory
// (0700, MkdirAll; existing permissions unchanged); an explicit
// path's parent is never created.
func (r *Runner) ensureAuditLog() (auditWriter, error) {
	r.auditMu.Lock()
	defer r.auditMu.Unlock()
	if r.auditLog != nil {
		return r.auditLog, nil
	}
	path, explicit := r.effectiveAuditPath()
	if path == "" {
		return nil, errors.New("audit log path is empty")
	}
	if !explicit {
		stateDir := r.cfg.StateDir
		if stateDir == "" {
			stateDir = filepath.Dir(path)
		}
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return nil, err
		}
	}
	stateDirForIdentity := r.cfg.StateDir
	if stateDirForIdentity == "" {
		stateDirForIdentity = filepath.Dir(path)
	}
	// Phase-3 audit chain: open verifies the retained chain
	// (fail-closed before execution), genesis/checkpoints
	// sign with the identity loaded from the state directory
	// when one exists (unsigned before enrolment otherwise).
	log, err := audit.OpenWithOptions(path, audit.DefaultConfig(), audit.OpenOptions{
		Keys: identity.PublicKeyHistory(stateDirForIdentity),
		ReloadSigner: func() (ed25519.PrivateKey, string, bool) {
			id, lerr := identity.Load(stateDirForIdentity)
			if lerr != nil {
				return nil, "", false
			}
			return id.PrivateKey, id.Fingerprint, true
		},
		AgentVersion: r.agentVersion(),
		Now:          r.cfg.Now,
	})
	if err != nil {
		return nil, err
	}
	r.auditLog = log
	return r.auditLog, nil
}

// effectiveParams normalises empty/whitespace-only params to {}
// exactly as the pipeline does, and derives the audit parameter
// facts from those effective bytes: sorted object key names
// ([] when the bytes are not a JSON object) and the SHA-256 hex
// of the exact bytes. Parameter values never leave this function.
func effectiveParams(raw json.RawMessage) (json.RawMessage, []string, string) {
	params := raw
	if len(strings.TrimSpace(string(params))) == 0 {
		params = json.RawMessage(`{}`)
	}
	sum := sha256.Sum256(params)
	names := []string{}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(params, &obj); err == nil && obj != nil {
		for name := range obj {
			names = append(names, name)
		}
		sort.Strings(names)
	}
	return params, names, hex.EncodeToString(sum[:])
}

func (r *Runner) semaphore(limit int) chan struct{} {
	if limit < 1 {
		limit = 1
	}
	if limit > 16 {
		limit = 16
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sem == nil {
		r.sem = make(chan struct{}, limit)
	}
	return r.sem
}

type execResult struct {
	data any
	err  error
}

var errExecutionFailedInternal = errors.New("command execution failed")

// Run executes the pipeline for commandID in the pinned stage order; the
// first failing stage decides the outcome and no later stage runs.
func (r *Runner) Run(ctx context.Context, commandID string) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	res, started, rawStarted, randFailed := r.baseResult()
	params, paramNames, paramsHash := effectiveParams(r.contracts().WithDefaults(commandID, r.cfg.Params))

	// verified catalogue facts, logged only once cryptographically
	// verified (rollback exception handled at stage 2).
	var verifiedVersion uint64
	var verifiedSigner string

	// Audit step 1 (fail-closed, before the trust store loads):
	// open the shared log lazily with default limits. Failure
	// refuses everything with no entry and no execution, taking
	// precedence over every other rejection.
	auditLog, auditOpenErr := r.ensureAuditLog()
	if auditOpenErr != nil {
		// Broken chain at open is audit_chain_invalid (phase 3
		// fail-closed); every other open failure keeps the
		// merged audit_unavailable mapping. Either way:
		// rejected/exit 3, nothing executes, no entry.
		code := rejection.CodeAuditUnavailable
		if audit.IsChainInvalid(auditOpenErr) {
			code = rejection.CodeAuditChainInvalid
		}
		finished, _ := r.finishWithRaw(res, started, rawStarted, r.rawNow(), "rejected", 3, code)
		return finished
	}
	// finalize builds the envelope and the audit entry from the
	// same outcome values, writes the entry, and only then
	// returns. A write failure (including rotation/fsync)
	// transforms the outcome to failed/audit_unavailable/exit 1
	// with any produced data preserved explicitly (finishWithRaw
	// clears data on non-success).
	finalize := func(event, status string, exit int, code string, catVersion uint64, signer string, data json.RawMessage) Result {
		rawFinished := r.rawNow()
		resCopy := res
		if data != nil {
			resCopy.Data = data
		}
		finishedRes, clampedRaw := r.finishWithRaw(resCopy, started, rawStarted, rawFinished, status, exit, code)
		if finishedRes.Error != nil {
			code = finishedRes.Error.Code // entry mirrors the envelope exactly
		}
		durationMs := clampedRaw.Sub(rawStarted).Milliseconds()
		if durationMs < 0 {
			durationMs = 0
		}
		ev := audit.Event{
			SchemaVersion:    2,
			TS:               clampedRaw.UTC().Format(time.RFC3339Nano),
			JobID:            res.JobID,
			Event:            event,
			CommandID:        commandID,
			CatalogueVersion: catVersion,
			SignerKeyID:      signer,
			ParameterNames:   paramNames,
			ParametersSHA256: paramsHash,
			Status:           status,
			ReasonCode:       code,
			ExitCode:         exit,
			DurationMs:       durationMs,
			AgentVersion:     res.AgentVersion,
		}
		if err := auditLog.Write(ev); err != nil {
			// Chain-invalid at write time (external
			// modification detected by the tail check)
			// surfaces as its own code; other write
			// failures keep audit_unavailable.
			code := rejection.CodeAuditUnavailable
			if audit.IsChainInvalid(err) {
				code = rejection.CodeAuditChainInvalid
			}
			transformed, _ := r.finishWithRaw(resCopy, started, rawStarted, clampedRaw, "failed", 1, code)
			transformed.Data = data
			return transformed
		}
		return finishedRes
	}
	rejected := func(code string) Result {
		return finalize("rejection", "rejected", 3, code, verifiedVersion, verifiedSigner, nil)
	}
	rejectedUnverified := func(code string) Result {
		return finalize("rejection", "rejected", 3, code, 0, "", nil)
	}
	failed := func(code string) Result {
		return finalize("execution", "failed", 1, code, verifiedVersion, verifiedSigner, nil)
	}
	timedOut := func() Result {
		return finalize("execution", "timeout", 1, rejection.CodeExecutionTimeout, verifiedVersion, verifiedSigner, nil)
	}
	// auditUnavailablePreExecution is the open-failure envelope
	// for pre-execution audit failures (SetLimits/Check): no
	// entry is attempted, exactly like an open failure.
	auditUnavailablePreExecution := func() Result {
		finished, _ := r.finishWithRaw(res, started, rawStarted, r.rawNow(), "rejected", 3, rejection.CodeAuditUnavailable)
		return finished
	}
	// auditPreExecutionRefusal is the chain-aware variant for
	// the pre-execution Check: a broken chain refuses with
	// audit_chain_invalid, anything else audit_unavailable.
	auditPreExecutionRefusal := func(err error) Result {
		code := rejection.CodeAuditUnavailable
		if audit.IsChainInvalid(err) {
			code = rejection.CodeAuditChainInvalid
		}
		finished, _ := r.finishWithRaw(res, started, rawStarted, r.rawNow(), "rejected", 3, code)
		return finished
	}

	// Stage 0: job ID generated and started_at taken at pipeline entry,
	// before any catalogue or state mutation.
	if randFailed {
		return finalize("execution", "failed", 1, rejection.CodeExecutionFailed, 0, "", nil)
	}

	// Stage 1: ensure the state dir exists; load the trust store. Only a
	// malformed trust file rejects here; a missing or empty trust
	// directory is deferred so the catalogue is read first (catalogue
	// absent + trust absent => catalogue_missing; catalogue present +
	// trust absent => catalogue_unknown_key via a nil store).
	if err := os.MkdirAll(r.cfg.StateDir, 0o700); err != nil {
		return rejected(rejection.CodeCatalogueStateInvalid)
	}
	trustStore, trustErr := r.loadTrustStore()
	if trustErr != nil {
		switch rejection.CodeOf(trustErr) {
		case rejection.CodeTrustStoreInvalid:
			return rejected(rejection.CodeTrustStoreInvalid)
		case rejection.CodeCatalogueUnknownKey:
			trustStore = nil // deferred; see stage comment above
		default:
			return rejected(rejection.CodeTrustStoreInvalid)
		}
	}

	// Stage 2: verify + accept the catalogue; acceptance persists the
	// anti-rollback state even if a later stage refuses the command.
	envelopeBytes, readErr := catalogue.ReadEnvelopeFile(r.cfg.CataloguePath)
	if readErr != nil {
		switch rejection.CodeOf(readErr) {
		case rejection.CodeCatalogueMissing, rejection.CodeCatalogueInvalid:
			return rejected(rejection.CodeOf(readErr))
		default:
			return rejected(rejection.CodeCatalogueInvalid)
		}
	}
	var revokedFn func(keyID string) bool
	if r.cfg.RevocationRevoked != nil {
		revokedFn = func(keyID string) bool { return r.cfg.RevocationRevoked("catalogue", keyID) }
	}
	cat, verifyErr := catalogue.VerifyAndAcceptWithVerifiedRevoked(envelopeBytes, trustStore, r.cfg.StateDir, revokedFn)
	if verifyErr != nil {
		code := rejection.CodeOf(verifyErr)
		switch code {
		case rejection.CodeCatalogueMissing,
			rejection.CodeCatalogueInvalid,
			rejection.CodeTrustStoreInvalid,
			rejection.CodeCatalogueStateInvalid,
			rejection.CodeCatalogueSignatureInvalid,
			rejection.CodeCatalogueUnknownKey,
			rejection.CodeTrustAnchorRevoked:
			// Unverified claims never enter the log.
			return rejectedUnverified(code)
		case rejection.CodeCatalogueRollback:
			// Signature was verified; log the attempted
			// version and verified signer (additive
			// VerifyAndAcceptWithVerified exposure).
			if cat != nil {
				return finalize("rejection", "rejected", 3, code, cat.Version, cat.SignerKeyID, nil)
			}
			return rejectedUnverified(code)
		default:
			return rejectedUnverified(rejection.CodeCatalogueInvalid)
		}
	}
	verifiedVersion = cat.Version
	verifiedSigner = cat.SignerKeyID

	// Stage 3: declared in the verified catalogue?
	catCmd, ok := cat.Lookup(commandID)
	if !ok {
		return rejected(rejection.CodeCommandNotInCatalogue)
	}

	// Stage 4: implemented in the binary? (Precedes the platform check.)
	impl, ok := r.cfg.Registry.Lookup(commandID)
	if !ok {
		return rejected(rejection.CodeCommandNotImplemented)
	}

	// Stage 5: platform matches and is supported by this runner.
	goos := r.goos()
	platformOK := goos == "windows" || goos == "linux"
	if platformOK {
		platformOK = false
		for _, p := range catCmd.Platforms {
			if p == goos {
				platformOK = true
				break
			}
		}
	}
	if !platformOK {
		return rejected(rejection.CodePlatformNotSupported)
	}

	// Stage 6: local policy load + authorise.
	pol, polErr := policy.Load(r.cfg.PolicyPath)
	if polErr != nil {
		switch rejection.CodeOf(polErr) {
		case rejection.CodePolicyMissing, rejection.CodePolicyInvalid:
			return rejected(rejection.CodeOf(polErr))
		default:
			return rejected(rejection.CodePolicyInvalid)
		}
	}
	// Immediately after a successful policy load, apply its
	// audit limits so the completion entry (and any rotation it
	// triggers) uses the configured bounds. Pre-policy entries
	// above were written under the defaults.
	polAudit := pol.AuditLimits()
	if err := auditLog.SetLimits(audit.Config{MaxSizeBytes: polAudit.MaxSizeBytes, MaxFiles: polAudit.MaxFiles}); err != nil {
		return auditUnavailablePreExecution()
	}
	// Phase 4B: long-operation commands are managed-mode only
	// (admission requires the updates channel and server
	// opt-in). After the catalogue and policy-load gates, a
	// standalone invocation refuses operation_channel_unavailable
	// with no execution and no operation created.
	if contract, known := r.contracts().Lookup(commandID); known && (contract.OperationFamily != "" || commandID == catalogue.RebootCancelCommandID) {
		return rejected(rejection.CodeOperationChannelUnavailable)
	}
	decision, authErr := pol.Authorize(catCmd)
	if authErr != nil {
		code := rejection.CodeOf(authErr)
		if code == "" {
			code = decision.ReasonCode
		}
		if code == "" {
			code = rejection.CodePolicyInvalid
		}
		return rejected(code)
	}
	if !decision.Allowed {
		code := decision.ReasonCode
		if code == "" {
			code = rejection.CodePolicyInvalid
		}
		return rejected(code)
	}

	// Stage 7: validate parameters against the catalogue schema. Invalid
	// JSON, non-object JSON and schema mismatches are all the same
	// uniform parameters_invalid refusal; nothing executes. params
	// holds the effective bytes computed at pipeline entry.
	if err := catalogue.ValidateParameters(catCmd.Parameters, params); err != nil {
		return rejected(rejection.CodeParametersInvalid)
	}
	if contract, _ := r.contracts().Lookup(catCmd.ID); !pol.GatedFieldsAllowed(contract.GatedFields, params) {
		return rejected(rejection.CodePolicyDataNotAllowed)
	}
	// logs.query only: the effective source must be listed in
	// logs.allowed_sources before any log source is touched.
	if catCmd.ID == catalogue.LogsQueryCommandID && !logsSourceAllowed(pol, params) {
		return rejected(rejection.CodePolicyDataNotAllowed)
	}

	// Stage 8: effective timeout (min of catalogue and policy maxima,
	// from the policy package — never recomputed here). The context is
	// created now, after all trust checks, and covers semaphore wait +
	// execution together.
	effective := pol.EffectiveTimeout(catCmd)
	if effective <= 0 {
		return failed(rejection.CodeExecutionFailed)
	}
	limits := pol.Limits()
	sem := r.semaphore(limits.MaxParallelJobs)
	execCtx, cancel := context.WithTimeout(ctx, effective)
	defer cancel()
	// Carry the effective output ceiling (the same value
	// the Stage 10 check applies) so a command can budget
	// its result to a tighter catalogue/policy cap.
	execCtx = datacontract.WithOutputCap(execCtx, pol.EffectiveOutputCap(catCmd))
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-execCtx.Done():
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		return failed(rejection.CodeExecutionFailed)
	}

	// Pre-execution audit check: confirm the log is still open
	// and its tail is unmodified (tail check, no probe byte)
	// immediately before executing. Failure is exactly like
	// an open failure — rejected/exit 3, no execution, no
	// entry — with audit_chain_invalid for a broken chain.
	if err := auditLog.Check(); err != nil {
		return auditPreExecutionRefusal(err)
	}

	// Stage 9: execute. Execute runs in a goroutine with a buffered
	// (capacity 1) result channel so the runner can return on deadline
	// even if the command ignores ctx. Honest note: a command ignoring
	// cancellation leaks its goroutine for the life of the process
	// (acceptable in standalone, where the process exits); the semaphore
	// slot is released because the job is over from the caller's
	// perspective. Commands must still respect ctx; the goroutine is a
	// safety net, not a licence.
	resultCh := make(chan execResult, 1)
	go func() {
		defer func() {
			if recover() != nil {
				resultCh <- execResult{data: nil, err: errExecutionFailedInternal}
			}
		}()
		data, err := impl.Execute(execCtx, params)
		resultCh <- execResult{data: data, err: err}
	}()

	select {
	case <-execCtx.Done():
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		return failed(rejection.CodeExecutionFailed)
	case execRes := <-resultCh:
		// An expired deadline wins over any error (or result) the
		// command produced while unwinding.
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		if execRes.err != nil {
			if errors.Is(execRes.err, context.DeadlineExceeded) {
				return timedOut()
			}
			if code := rejection.CodeOf(execRes.err); code != "" {
				if code == rejection.CodeParametersInvalid {
					return rejected(code)
				}
				if _, known := fixedMessages[code]; known {
					return failed(code)
				}
				return failed(rejection.CodeExecutionFailed)
			}
			return failed(rejection.CodeExecutionFailed)
		}
		if execCtx.Err() != nil {
			return failed(rejection.CodeExecutionFailed)
		}

		// Stage 10: marshal data and enforce the output cap on the
		// serialised data object only. Exactly equal to the limit is
		// allowed; oversized data is discarded, never truncated.
		if execRes.data == nil {
			return failed(rejection.CodeExecutionFailed)
		}
		serialised, marshalErr := json.Marshal(execRes.data)
		if marshalErr != nil || len(serialised) == 0 || serialised[0] != '{' {
			return failed(rejection.CodeExecutionFailed)
		}
		if len(serialised) > pol.EffectiveOutputCap(catCmd) {
			return failed(rejection.CodeOutputTooLarge)
		}
		return finalize("execution", "success", 0, "", verifiedVersion, verifiedSigner, json.RawMessage(serialised))
	}
}
