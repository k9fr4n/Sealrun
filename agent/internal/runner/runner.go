// Package runner implements the standalone run pipeline: catalogue
// verification and anti-rollback acceptance, catalogue/binary/platform
// checks, local policy authorisation, parameter validation, and native
// execution under an effective timeout, an output cap and a concurrency
// semaphore. Every rejection short-circuits before execution with a
// stable reason code in the result envelope.
//
// The pipeline as a whole has exactly one write: the anti-rollback
// state file under the state directory, persisted by the catalogue
// accept step (plus creating the state directory itself if absent).
// Commands themselves are read-only.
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
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/catalogue"
	"github.com/k9fr4n/sealrun/agent/internal/commands"
	"github.com/k9fr4n/sealrun/agent/internal/policy"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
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
}

// Runner executes the pipeline. Construct it once per CLI invocation (and
// reuse it across calls in tests) with New. A Runner is safe for
// concurrent Run calls.
type Runner struct {
	cfg Config
	mu  sync.Mutex
	sem chan struct{}
}

// New constructs a runner from cfg.
func New(cfg Config) *Runner {
	return &Runner{cfg: cfg}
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

func (r *Runner) now() time.Time {
	nowFn := r.cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return normalizeTime(nowFn())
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

// baseResult builds the envelope skeleton at pipeline entry. randFailed
// reports whether job ID generation failed (zero UUID, execute nothing,
// touch no state).
func (r *Runner) baseResult() (Result, time.Time, bool) {
	started := r.now()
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
	return res, started, randFailed
}

// finish stamps finished_at (clamped to started_at when the wall clock
// steps backwards mid-run) and the status/exit/error fields. An unknown
// code maps to execution_failed; audit_unavailable is never emitted here.
func (r *Runner) finish(res Result, started time.Time, status string, exit int, code string) Result {
	finished := r.now()
	if finished.Before(started) {
		finished = started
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
	return res
}

// ImmediateFailure returns a failed/execution_failed envelope for a
// startup wiring failure that prevented the pipeline from running at all
// (for example a registry registration error in cli). It touches no files.
func (r *Runner) ImmediateFailure() Result {
	res, started, _ := r.baseResult()
	return r.finish(res, started, "failed", 1, rejection.CodeExecutionFailed)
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
	res, started, randFailed := r.baseResult()
	rejected := func(code string) Result {
		return r.finish(res, started, "rejected", 3, code)
	}
	failed := func(code string) Result {
		return r.finish(res, started, "failed", 1, code)
	}
	timedOut := func() Result {
		return r.finish(res, started, "timeout", 1, rejection.CodeExecutionTimeout)
	}

	// Stage 0: job ID generated and started_at taken at pipeline entry,
	// before any catalogue or state mutation.
	if randFailed {
		return failed(rejection.CodeExecutionFailed)
	}

	// Stage 1: ensure the state dir exists; load the trust store. Only a
	// malformed trust file rejects here; a missing or empty trust
	// directory is deferred so the catalogue is read first (catalogue
	// absent + trust absent => catalogue_missing; catalogue present +
	// trust absent => catalogue_unknown_key via a nil store).
	if err := os.MkdirAll(r.cfg.StateDir, 0o700); err != nil {
		return rejected(rejection.CodeCatalogueStateInvalid)
	}
	trustStore, trustErr := catalogue.LoadTrustStore(r.cfg.TrustDir)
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
	cat, verifyErr := catalogue.VerifyAndAccept(envelopeBytes, trustStore, r.cfg.StateDir)
	if verifyErr != nil {
		switch rejection.CodeOf(verifyErr) {
		case rejection.CodeCatalogueMissing,
			rejection.CodeCatalogueInvalid,
			rejection.CodeTrustStoreInvalid,
			rejection.CodeCatalogueStateInvalid,
			rejection.CodeCatalogueSignatureInvalid,
			rejection.CodeCatalogueUnknownKey,
			rejection.CodeCatalogueRollback:
			return rejected(rejection.CodeOf(verifyErr))
		default:
			return rejected(rejection.CodeCatalogueInvalid)
		}
	}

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
	// uniform parameters_invalid refusal; nothing executes.
	params := r.cfg.Params
	if len(strings.TrimSpace(string(params))) == 0 {
		params = json.RawMessage(`{}`)
	}
	if err := catalogue.ValidateParameters(catCmd.Parameters, params); err != nil {
		return rejected(rejection.CodeParametersInvalid)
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
	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-execCtx.Done():
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return timedOut()
		}
		return failed(rejection.CodeExecutionFailed)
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
		if len(serialised) > limits.MaxOutputBytes {
			return failed(rejection.CodeOutputTooLarge)
		}
		res.Data = json.RawMessage(serialised)
		return r.finish(res, started, "success", 0, "")
	}
}
