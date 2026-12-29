// Managed-mode job wiring: single-instance lock, durable job
// store opening and crash recovery (preflight, before any
// fetch), and the adapter that hands verified jobs from the
// jobs poller through jobstate + the runner job-mode pipeline
// to exactly-once execution with the pinned
// persist-terminal -> audit -> flag ordering.
//
// Import direction (pinned): cli -> {jobstate, runner, jobs};
// jobstate itself imports neither runner nor jobs. This file is
// the mediator.
package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/audit"
	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/cataloguesync"
	"github.com/k9fr4n/sealrun/agent/internal/commands"
	"github.com/k9fr4n/sealrun/agent/internal/config"
	"github.com/k9fr4n/sealrun/agent/internal/jobs"
	"github.com/k9fr4n/sealrun/agent/internal/jobstate"
	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/policy"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
	"github.com/k9fr4n/sealrun/agent/internal/runner"
	"github.com/k9fr4n/sealrun/agent/internal/transport"
)

// managedPreflight holds the lock and recovered store acquired
// before transport.Serve starts any loop.
type managedPreflight struct {
	lock      *jobstate.Lock
	store     *jobstate.Store
	machineID string
	jobPub    ed25519.PublicKey
	jobKeyID  string
}

// runManagedPreflight acquires the single-instance lock, opens
// and validates the job store, runs crash recovery against the
// audit log and prunes at startup. It returns refused=true with
// the process exit code when managed mode must not start:
//
//   - live lock owner: exit 1 naming the pid, nothing opened;
//   - ambiguous lock: exit 1 naming the lock path;
//   - corrupt job state: exit 3 job_state_invalid with the
//     offending path, store unmodified;
//   - audit unavailable (open/check/scan/append): exit 3
//     audit_unavailable, nothing fetched or executed;
//   - recovery cannot persist: exit 3 job_state_invalid.
//
// When the machine identity or enrolment material cannot be
// loaded, preflight is skipped (nil, 0, false) and transport.Serve
// produces its own pinned refusal before any factory call: the
// identity/material codes stay authoritative and no lock is taken
// for a process that will refuse anyway.
func runManagedPreflight(cfg config.Config, configDir string, seams phase2Seams, stderr io.Writer) (*managedPreflight, int, bool) {
	stateDir := cfg.Paths.StateDir
	if stateDir == "" {
		return nil, 0, false
	}
	id, err := seams.loadIdentity(stateDir)
	if err != nil {
		return nil, 0, false
	}
	material, err := transport.LoadMaterial(stateDir, cfg, id, time.Now())
	if err != nil {
		return nil, 0, false
	}
	lock, err := jobstate.AcquireLock(stateDir, jobstate.LockConfig{AgentVersion: buildinfo.Version})
	if err != nil {
		if pid, ok := jobstate.LockHeldPID(err); ok {
			fmt.Fprintf(stderr, "sealrun serve: another sealrun serve instance is already running (pid %d); refusing to start\n", pid)
			return nil, 1, true
		}
		if path, ok := jobstate.LockAmbiguousPath(err); ok {
			fmt.Fprintf(stderr, "sealrun serve: instance lock at %s is ambiguous; check that no instance is running, then remove it by hand\n", path)
			return nil, 1, true
		}
		fmt.Fprintf(stderr, "sealrun serve: %s: instance lock cannot be acquired\n", rejection.CodeJobStateInvalid)
		return nil, 1, true
	}
	releaseOnFailure := func(code int) (*managedPreflight, int, bool) {
		lock.Release()
		return nil, code, true
	}
	// Policy-derived caps (a policy that does not load leaves
	// the absolute cap and default audit bounds; per-job policy
	// refusals still happen in the runner pipeline).
	policyPath := filepath.Join(configDir, paths.PolicyFileName)
	maxRecordBytes := int64(jobstate.MaxRecordBytesAbs)
	auditMaxFiles := audit.DefaultConfig().MaxFiles
	if pol, perr := policy.Load(policyPath); perr == nil && pol != nil {
		if v := int64(pol.Limits().MaxOutputBytes) + 64<<10; v > 0 && v < maxRecordBytes {
			maxRecordBytes = v
		}
		auditMaxFiles = pol.AuditLimits().MaxFiles
	}
	store, err := jobstate.Open(jobstate.Config{
		StateDir:       stateDir,
		MachineID:      id.MachineID,
		MaxRecordBytes: maxRecordBytes,
		Stderr:         stderr,
	})
	if err != nil {
		serveRefusal(stderr, err, rejection.CodeJobStateInvalid, "job state is invalid")
		return releaseOnFailure(3)
	}
	auditPath := filepath.Join(stateDir, paths.AuditLogFileName)
	alog, err := audit.Open(auditPath, audit.DefaultConfig())
	if err != nil {
		fmt.Fprintf(stderr, "sealrun serve: %s: audit log is unavailable\n", rejection.CodeAuditUnavailable)
		return releaseOnFailure(3)
	}
	if err := alog.Check(); err != nil {
		_ = alog.Close()
		fmt.Fprintf(stderr, "sealrun serve: %s: audit log is unavailable\n", rejection.CodeAuditUnavailable)
		return releaseOnFailure(3)
	}
	rerr := store.Recover(jobstate.RecoveryConfig{
		AuditLogPath:  auditPath,
		AuditMaxFiles: auditMaxFiles,
		AgentVersion:  buildinfo.Version,
		Append: func(d jobstate.DeliveryAudit) error {
			return alog.Write(convertDeliveryAudit(d))
		},
	})
	_ = alog.Close()
	if rerr != nil {
		code := rejection.CodeOf(rerr)
		fallback := rejection.CodeJobStateInvalid
		if code == rejection.CodeAuditUnavailable {
			fallback = rejection.CodeAuditUnavailable
		}
		serveRefusal(stderr, rerr, fallback, "job state is invalid")
		return releaseOnFailure(3)
	}
	if _, perr := store.Prune(); perr != nil {
		serveRefusal(stderr, perr, rejection.CodeJobStateInvalid, "job state is invalid")
		return releaseOnFailure(3)
	}
	return &managedPreflight{
		lock:      lock,
		store:     store,
		machineID: id.MachineID,
		jobPub:    append(ed25519.PublicKey(nil), material.JobSigningPublicKey...),
		jobKeyID:  material.JobSigningKeyID,
	}, 0, false
}

func convertDeliveryAudit(d jobstate.DeliveryAudit) audit.Event {
	names := d.ParameterNames
	if names == nil {
		names = []string{}
	}
	return audit.Event{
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
	}
}

// managedStore adapts jobstate + runner to jobs.Store.
type managedStore struct {
	store        *jobstate.Store
	runner       *runner.Runner
	auditWrite   func(ev audit.Event) error
	auditCheck   func() error
	auditLimits  func(cfg audit.Config) error
	policyPath   string
	stderr       io.Writer
	agentVersion string
	retryEvery   time.Duration

	mu        sync.Mutex
	notify    chan struct{}
	ctx       context.Context
	started   bool
	closed    bool
	executing int
	wg        sync.WaitGroup
	refusals  atomic.Int64

	// Test-only hooks (same-package tests); nil in production.
	afterExecuteHook     func()
	afterTerminalHook    func()
	afterAuditAppendHook func()
}

func newManagedStore(store *jobstate.Store, run *runner.Runner, auditWriter jobs.AuditWriter, policyPath string, stderr io.Writer) *managedStore {
	m := &managedStore{
		store:        store,
		runner:       run,
		auditWrite:   auditWriter.Write,
		policyPath:   policyPath,
		stderr:       stderr,
		agentVersion: buildinfo.Version,
		retryEvery:   5 * time.Second,
		notify:       make(chan struct{}, 1),
	}
	if checker, ok := auditWriter.(interface{ Check() error }); ok {
		m.auditCheck = checker.Check
	}
	if setter, ok := auditWriter.(interface{ SetLimits(audit.Config) error }); ok {
		m.auditLimits = setter.SetLimits
	}
	return m
}

// Start binds the lifecycle context workers run under. Admit
// before Start (or after Close) is an error.
func (m *managedStore) Start(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started {
		return
	}
	m.started = true
	m.ctx = ctx
}

// Close waits for in-flight workers to finish their pinned
// completion sequence (or abandon it on context cancellation,
// leaving durable state recovery converges from).
func (m *managedStore) Close() {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.wg.Wait()
}

func (m *managedStore) workerCtx() (context.Context, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.started || m.ctx == nil {
		return nil, false
	}
	return m.ctx, true
}

func (m *managedStore) parallelLimit() int {
	pol, err := policy.Load(m.policyPath)
	if err != nil || pol == nil {
		return 1
	}
	limit := pol.Limits().MaxParallelJobs
	if limit < 1 {
		return 1
	}
	if limit > 16 {
		return 16
	}
	return limit
}

func (m *managedStore) acquireSlot(ctx context.Context) bool {
	for {
		m.mu.Lock()
		limit := m.parallelLimit()
		if m.executing < limit {
			m.executing++
			m.mu.Unlock()
			return true
		}
		m.mu.Unlock()
		timer := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false
		case <-m.notify:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (m *managedStore) releaseSlot() {
	m.mu.Lock()
	m.executing--
	m.mu.Unlock()
	select {
	case m.notify <- struct{}{}:
	default:
	}
}

// Admit implements jobs.Store.
func (m *managedStore) Admit(_ context.Context, job jobs.VerifiedJob) (jobs.Admission, error) {
	startReal := time.Now()
	if _, ok := m.workerCtx(); !ok {
		return 0, rejection.New(rejection.CodeJobStateInvalid, "job state is invalid: managed store is not running")
	}
	in := jobstate.Input{
		JobID:            job.JobID,
		MachineID:        job.MachineID,
		CommandID:        job.CommandID,
		Nonce:            job.Nonce,
		PayloadSHA256:    job.PayloadSHA256,
		SignerKeyID:      job.SignerKeyID,
		CatalogueVersion: job.CatalogueVersion,
		IssuedAt:         job.IssuedAt,
		ExpiresAt:        job.ExpiresAt,
	}
	decision, err := m.store.DecideAndPersist(in, m.parallelLimit())
	if err != nil {
		// Persistence failure of the received transition (or an
		// input the store refuses): no execution, one
		// job_state_invalid audit entry for this attempt, and
		// the batch stops (QueueFull deferral for the rest).
		if aerr := m.auditRefusal(job, rejection.CodeJobStateInvalid, startReal); aerr != nil {
			return 0, aerr
		}
		m.refusals.Add(1)
		return jobs.QueueFull, nil
	}
	switch decision.Kind {
	case jobstate.DecisionAccept:
		m.wg.Add(1)
		go m.worker(job)
		return jobs.Admitted, nil
	case jobstate.DecisionDuplicateTerminal, jobstate.DecisionDuplicateInFlight:
		// The poller audits exactly one job_replay entry for
		// this delivery attempt. The stored terminal result
		// (DecisionDuplicateTerminal) remains available via the
		// store record for duplicate return / result
		// transmission; no re-execution happens here.
		return jobs.DuplicateKnown, nil
	case jobstate.DecisionDuplicateConflict, jobstate.DecisionNonceReuse:
		// Nonce reuse under a different job_id has no distinct
		// f outcome; DuplicateConflict is its mapping (one
		// job_replay audit by the poller, no record created).
		return jobs.DuplicateConflict, nil
	case jobstate.DecisionAtCapacity, jobstate.DecisionDegraded:
		if aerr := m.auditRefusal(job, rejection.CodeJobStateInvalid, startReal); aerr != nil {
			return 0, aerr
		}
		m.refusals.Add(1)
		return jobs.QueueFull, nil
	case jobstate.DecisionPaused:
		// Acceptance pause: deferral, not rejection. No audit
		// entry; the server redelivers after in-flight drains.
		return jobs.QueueFull, nil
	default:
		return jobs.QueueFull, nil
	}
}

// auditRefusal appends the single store-side job_state_invalid
// entry for a refused acceptance (rows at capacity / degraded /
// persist failure): catalogue 0, signer "", parameter names and
// hash from the delivered parameters, values never.
func (m *managedStore) auditRefusal(job jobs.VerifiedJob, code string, startReal time.Time) error {
	names, hash := paramFacts(job.Parameters)
	ev := audit.Event{
		SchemaVersion:    1,
		TS:               time.Now().UTC().Format(time.RFC3339Nano),
		JobID:            job.JobID,
		Event:            audit.EventRejection,
		CommandID:        job.CommandID,
		CatalogueVersion: 0,
		SignerKeyID:      "",
		ParameterNames:   names,
		ParametersSHA256: hash,
		Status:           "rejected",
		ReasonCode:       code,
		ExitCode:         3,
		DurationMs:       max64(0, time.Since(startReal).Milliseconds()),
		AgentVersion:     m.agentVersion,
	}
	if err := m.auditWrite(ev); err != nil {
		fmt.Fprintf(m.stderr, "sealrun serve: audit_unavailable (job_state_invalid could not be recorded)\n")
		return rejection.New(rejection.CodeJobStateInvalid, "job state is invalid: capacity exhausted or state degraded")
	}
	return nil
}

func paramFacts(raw json.RawMessage) ([]string, string) {
	params := raw
	if len(params) == 0 {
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
	return names, hex.EncodeToString(sum[:])
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func (m *managedStore) worker(job jobs.VerifiedJob) {
	defer m.wg.Done()
	defer func() {
		if r := recover(); r != nil {
			// A panic here (test fault injection) abandons the
			// completion sequence at its durable state; the
			// next startup recovery converges from it. The
			// command's own panics are recovered by the runner.
			fmt.Fprintf(m.stderr, "sealrun serve: job %s worker aborted (internal error)\n", job.JobID)
			m.store.MarkDegraded()
		}
	}()
	ctx, ok := m.workerCtx()
	if !ok {
		return
	}
	if lost := m.acquireSlot(ctx); !lost {
		return
	}
	defer m.releaseSlot()

	outcome := m.runner.RunJob(ctx, runner.JobRequest{
		JobID:          job.JobID,
		CommandID:      job.CommandID,
		Parameters:     append(json.RawMessage(nil), job.Parameters...),
		TimeoutCap:     job.EffectiveTimeout,
		BeforeExecute:  func() error { return m.store.MarkRunning(job.JobID) },
		AuditCheck:     m.auditCheck,
		AuditSetLimits: m.auditLimits,
	})
	if m.afterExecuteHook != nil {
		m.afterExecuteHook()
	}
	m.complete(ctx, job, outcome)
}

// complete runs the pinned ordering: persist terminal, append
// audit, persist audit_recorded — only then is the result
// exposed. Persistence phases retry with backoff and never
// re-execute; context cancellation abandons the sequence at its
// durable state (startup recovery converges from it).
func (m *managedStore) complete(ctx context.Context, job jobs.VerifiedJob, outcome runner.JobOutcome) {
	persistFailed := false
	// Phase 1: terminal record.
	for {
		err := m.store.PersistTerminal(job.JobID, convertResult(outcome.Result), outcome.CatalogueVersion)
		if err == nil {
			break
		}
		persistFailed = true
		if ctx.Err() != nil {
			return
		}
		if !m.waitRetry(ctx) {
			return
		}
	}
	if persistFailed {
		m.store.ClearDegraded()
	}
	if m.afterTerminalHook != nil {
		m.afterTerminalHook()
	}
	// Phase 2: audit entry.
	for {
		ev := buildDeliveryEvent(job, outcome)
		if err := m.auditWrite(ev); err == nil {
			break
		}
		fmt.Fprintf(m.stderr, "sealrun serve: audit append failed for job %s; retrying\n", job.JobID)
		if !m.waitRetry(ctx) {
			return
		}
	}
	if m.afterAuditAppendHook != nil {
		m.afterAuditAppendHook()
	}
	// Phase 3: audit_recorded flag.
	for {
		if err := m.store.MarkAuditRecorded(job.JobID); err == nil {
			break
		}
		if ctx.Err() != nil {
			return
		}
		if !m.waitRetry(ctx) {
			return
		}
	}
}

func (m *managedStore) waitRetry(ctx context.Context) bool {
	timer := time.NewTimer(m.retryEvery)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func buildDeliveryEvent(job jobs.VerifiedJob, outcome runner.JobOutcome) audit.Event {
	names := outcome.ParameterNames
	if names == nil {
		names = []string{}
	}
	reason := ""
	if outcome.Result.Error != nil {
		reason = outcome.Result.Error.Code
	}
	return audit.Event{
		SchemaVersion:    1,
		TS:               outcome.FinishedRaw.UTC().Format(time.RFC3339Nano),
		JobID:            job.JobID,
		Event:            outcome.Event,
		CommandID:        job.CommandID,
		CatalogueVersion: outcome.CatalogueVersion,
		SignerKeyID:      outcome.SignerKeyID,
		ParameterNames:   append([]string{}, names...),
		ParametersSHA256: outcome.ParametersSHA256,
		Status:           outcome.Result.Status,
		ReasonCode:       reason,
		ExitCode:         outcome.Result.ExitCode,
		DurationMs:       outcome.DurationMs,
		AgentVersion:     outcome.Result.AgentVersion,
	}
}

func convertResult(res runner.Result) jobstate.Result {
	out := jobstate.Result{
		JobID:        res.JobID,
		Status:       res.Status,
		ExitCode:     res.ExitCode,
		StartedAt:    res.StartedAt,
		FinishedAt:   res.FinishedAt,
		Stdout:       res.Stdout,
		Stderr:       res.Stderr,
		Data:         append([]byte(nil), res.Data...),
		AgentVersion: res.AgentVersion,
	}
	if res.Error != nil {
		out.Error = &jobstate.ResultError{Code: res.Error.Code, Message: res.Error.Message}
	}
	return out
}

// managedLoop wraps the catalogue sync loop with the job poller
// beside it, satisfying transport.CatalogueLoop through the
// existing Serve factory seam (no transport change). The
// heartbeat jobs_available hint is not wired: transport.Serve
// has no jobs-hint callback (only the catalogue hint), and adding
// one is outside this issue's pinned file delta; the poller runs
// on its schedule (with its 5-second floor). Disclosed in
// docs/job-state.md.
type managedLoop struct {
	syncer     *cataloguesync.Syncer
	poller     *jobs.Poller
	adapter    *managedStore
	store      *jobstate.Store
	pruneEvery time.Duration
}

func (l *managedLoop) StartupLoad() { l.syncer.StartupLoad() }

func (l *managedLoop) CatalogueVersion() uint64 { return l.syncer.CatalogueVersion() }

func (l *managedLoop) JobCounters() (completed, rejected, failed uint64) {
	c, f, r := l.store.JobCounters()
	_, pollerRejected, _ := l.poller.JobCounters()
	return c, r + pollerRejected + uint64(l.adapter.refusals.Load()), f
}

func (l *managedLoop) OnCatalogueHint(hint uint64) { l.syncer.OnCatalogueHint(hint) }

func (l *managedLoop) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	l.adapter.Start(ctx)
	pruneEvery := l.pruneEvery
	if pruneEvery <= 0 {
		pruneEvery = time.Hour
	}
	pruneDone := make(chan struct{})
	go func() {
		defer close(pruneDone)
		ticker := time.NewTicker(pruneEvery)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = l.store.Prune()
			}
		}
	}()
	pollerDone := make(chan struct{})
	go func() {
		defer close(pollerDone)
		l.poller.Run(ctx)
	}()
	l.syncer.Run(ctx)
	<-pollerDone
	l.adapter.Close()
	<-pruneDone
}

// buildManagedLoop assembles syncer + poller + adapter from the
// Serve factory dependencies and the preflight state.
func buildManagedLoop(deps transport.ServeDeps, pre *managedPreflight, register func(*commands.Registry) error) (transport.CatalogueLoop, error) {
	syncer, err := cataloguesync.New(deps)
	if err != nil {
		return nil, err
	}
	if pre == nil {
		return syncer, nil
	}
	registry := commands.NewRegistry()
	if register != nil {
		if err := register(registry); err != nil {
			return nil, err
		}
	}
	policyPath := filepath.Join(deps.ConfigDir, paths.PolicyFileName)
	runnerInst := runner.New(runner.Config{
		CataloguePath: filepath.Join(deps.ConfigDir, paths.CatalogueFileName),
		TrustDir:      filepath.Join(deps.ConfigDir, paths.TrustDirName),
		PolicyPath:    policyPath,
		StateDir:      deps.StateDir,
		Registry:      registry,
		AgentVersion:  buildinfo.Version,
	})
	adapter := newManagedStore(pre.store, runnerInst, deps.Audit, policyPath, deps.Stderr)
	poller, err := jobs.NewPoller(jobs.Deps{
		Client:              deps.Client,
		Store:               adapter,
		Audit:               deps.Audit,
		MachineID:           pre.machineID,
		JobSigningPublicKey: pre.jobPub,
		JobSigningKeyID:     pre.jobKeyID,
		Holder:              syncer,
		SyncTrigger:         syncer,
		Registry:            registry,
		PolicyPath:          policyPath,
		Config:              deps.Config,
		Stderr:              deps.Stderr,
		Now:                 deps.Now,
		BackoffRand:         deps.BackoffRand,
		JitterRand:          deps.JitterRand,
		GracePeriod:         deps.GracePeriod,
	})
	if err != nil {
		return nil, err
	}
	return &managedLoop{syncer: syncer, poller: poller, adapter: adapter, store: pre.store}, nil
}
