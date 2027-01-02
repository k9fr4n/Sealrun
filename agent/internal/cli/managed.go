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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/checks"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/processterminate"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatesinstall"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/helperclient"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/jobs"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/renewal"
	"github.com/sealrun/sealrun-agent/agent/internal/results"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation"
	"github.com/sealrun/sealrun-agent/agent/internal/runner"
	"github.com/sealrun/sealrun-agent/agent/internal/servicerestart"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/trustsync"
	"github.com/sealrun/sealrun-agent/agent/internal/update"
	"github.com/sealrun/sealrun-agent/agent/internal/winservice"
)

// auditPreflightRefusal reports a preflight audit refusal:
// a broken chain as audit_chain_invalid with the verifier
// coordinates, anything else as audit_unavailable.
func auditPreflightRefusal(stderr io.Writer, err error) {
	if ce := audit.AsChainError(err); ce != nil {
		fmt.Fprintf(stderr, "sealrun serve: %s: %s line %d seq %d: %s\n",
			rejection.CodeAuditChainInvalid, ce.File, ce.Line, ce.Seq, ce.Reason)
		winservice.LogEvent("Sealrun", 1002, winservice.EventError, rejection.CodeAuditChainInvalid)
		return
	}
	fmt.Fprintf(stderr, "sealrun serve: %s: audit log is unavailable\n", rejection.CodeAuditUnavailable)
	winservice.LogEvent("Sealrun", 1002, winservice.EventError, rejection.CodeAuditUnavailable)
}

func nowOf(nowFn func() time.Time) time.Time {
	if nowFn != nil {
		return nowFn()
	}
	return time.Now()
}

// managedPreflight holds the lock and recovered store acquired
// before transport.Serve starts any loop.
type managedPreflight struct {
	lock      *jobstate.Lock
	store     *jobstate.Store
	machineID string
	jobPub    ed25519.PublicKey
	jobKeyID  string
	// identity is the validated machine identity whose private
	// key signs transmitted results. Validated here (before the
	// lock and before any polling) so a missing/invalid signing
	// key refuses managed mode with exit 3.
	identity identity.Identity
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
	// The machine identity key signs results: a key that cannot
	// sign (missing/invalid halves, fingerprint mismatch) refuses
	// managed mode exit 3 before any polling — the agent must not
	// execute jobs whose results it cannot sign. identity.Load
	// already enforces this shape; the re-validation here binds
	// the exact key the transmitter will hold.
	if _, fingerprint, kerr := results.ValidateSigningKey(id.PrivateKey); kerr != nil ||
		fingerprint != id.Fingerprint ||
		len(id.PublicKey) != ed25519.PublicKeySize {
		if kerr == nil {
			kerr = rejection.New(rejection.CodeIdentityInvalid, "machine identity is invalid: signing key does not match the machine identity")
		}
		serveRefusal(stderr, kerr, rejection.CodeIdentityInvalid, "machine identity is invalid")
		return nil, 3, true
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
	// Phase-3 audit chain: this open verifies the retained
	// chain and head anchor before anything is appended; a
	// broken chain refuses audit_chain_invalid here, before
	// the startup checkpoint, recovery appends, heartbeat or
	// polling, with nothing written to the log.
	alog, err := audit.OpenWithOptions(auditPath, audit.DefaultConfig(), audit.OpenOptions{
		Keys:              identity.PublicKeyHistory(stateDir),
		Signer:            id.PrivateKey,
		SignerFingerprint: id.Fingerprint,
		RequireSigner:     true,
		AgentVersion:      buildinfo.Version,
	})
	if err != nil {
		auditPreflightRefusal(stderr, err)
		return releaseOnFailure(3)
	}
	if err := alog.Check(); err != nil {
		_ = alog.Close()
		auditPreflightRefusal(stderr, err)
		return releaseOnFailure(3)
	}
	// Signed-update startup gates (amendments D/J), after the
	// audit chain verified and before the startup checkpoint:
	// a packaged build under the high-water mark refuses
	// fail-closed exit 3 audited once; a new agent whose build
	// is not the in-flight health-phase target exits 1 so the
	// supervisor failure hooks route to rollback.
	{
		handoffDir, _ := paths.HandoffDir()
		probe := update.NewCoordinator(update.Deps{
			Config: cfg, ConfigDir: configDir, StateDir: stateDir,
			HandoffDir: handoffDir, MirrorPath: updateMirrorPath(),
			Audit: alog, Now: time.Now, Stderr: stderr,
		})
		if probe.BelowHighWater() {
			probe.AuditBelowHighWater(probe.HighWater())
			_ = alog.Close()
			return releaseOnFailure(serveRefusal(stderr, rejection.New(rejection.CodeUpdateInvalid, "packaged build is below the update high-water mark"), rejection.CodeUpdateInvalid, "packaged build is below the update high-water mark"))
		}
		if phase, _, toBuild, _, mok := probe.MirrorInfo(); mok && phase == "agent_health" && probe.AgentBuildNumber() != toBuild {
			fmt.Fprintf(stderr, "sealrun serve: signed update health phase: binary build does not match the in-flight update\n")
			_ = alog.Close()
			return releaseOnFailure(1)
		}
	}
	// Exactly one startup checkpoint per managed serve start,
	// after verification and before recovery appends or any
	// job polling: it anchors the verified head under the
	// current identity (genesis first on a fresh log).
	if err := alog.WriteCheckpoint(auditchain.CheckpointStartup); err != nil {
		_ = alog.Close()
		auditPreflightRefusal(stderr, err)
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
		if audit.AsChainError(rerr) != nil {
			auditPreflightRefusal(stderr, rerr)
			return releaseOnFailure(3)
		}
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
		identity:  id,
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
	// transmitter, when set by buildManagedLoop, receives each
	// newly terminal record for signing/queueing right after its
	// delivery audit entry is appended (the pinned ordering).
	// Nil in tests that do not exercise transmission.
	transmitter *results.Transmitter
	// onChainBroken, when set by buildManagedLoop, stops
	// admission and cancels the managed loops on a mid-run
	// audit-chain break (phase 3); the CLI finish path maps
	// the terminal flag to exit 3.
	onChainBroken func()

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
		SchemaVersion:    2,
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
		SignerKeyID:    job.SignerKeyID,
		Parameters:     append(json.RawMessage(nil), job.Parameters...),
		TimeoutCap:     job.EffectiveTimeout,
		BeforeExecute:  func() error { return m.store.MarkRunning(job.JobID) },
		AuditCheck:     m.auditCheck,
		AuditSetLimits: m.auditLimits,
	})
	if m.afterExecuteHook != nil {
		m.afterExecuteHook()
	}
	// Managed-mode protocol cap: min(policy, 512 KiB). The runner
	// enforced the pure policy cap; this applies the protocol cap
	// to a success outcome before anything is persisted.
	applyManagedOutputCap(&outcome)
	m.complete(ctx, job, outcome)
}

// complete runs the pinned ordering: persist terminal, append
// audit, persist audit_recorded — only then is the result
// exposed. Persistence phases retry with backoff and never
// re-execute; context cancellation abandons the sequence at its
// durable state (startup recovery converges from it).
func (m *managedStore) complete(ctx context.Context, job jobs.VerifiedJob, outcome runner.JobOutcome) {
	// Phase 1: terminal record.
	for {
		err := m.store.PersistTerminal(job.JobID, convertResult(outcome.Result), outcome.CatalogueVersion)
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return
		}
		if !m.waitRetry(ctx) {
			return
		}
	}
	// A successful terminal persist proves the store writes
	// again: lift any degradation latched by an earlier
	// transient failure (e.g. MarkRunning), not only failures
	// seen by this loop (CI correction round 3).
	m.store.ClearDegraded()
	if m.afterTerminalHook != nil {
		m.afterTerminalHook()
	}
	// Phase 2: audit entry. A chain-invalid failure holds
	// the result in its terminal record (not transmitted,
	// not discarded, audit_recorded stays false), stops
	// admission and exits serve fail-closed; transient
	// failures keep the merged retry discipline.
	for {
		ev := buildDeliveryEvent(job, outcome)
		if err := m.auditWrite(ev); err == nil {
			break
		} else if audit.IsChainInvalid(err) {
			fmt.Fprintf(m.stderr, "sealrun serve: audit_chain_invalid (job %s result held)\n", job.JobID)
			if m.onChainBroken != nil {
				m.onChainBroken()
			}
			return
		}
		fmt.Fprintf(m.stderr, "sealrun serve: audit append failed for job %s; retrying\n", job.JobID)
		if !m.waitRetry(ctx) {
			return
		}
	}
	if m.afterAuditAppendHook != nil {
		m.afterAuditAppendHook()
	}
	// Pinned ordering continues: terminal record persisted ->
	// delivery audit appended -> result built, signed and queued
	// -> transmission attempts (the transmitter loop). A queue-
	// full, oversize or paused refusal leaves the result pending
	// in its record; reconciliation retries it when space frees.
	if m.transmitter != nil {
		if rec, ok := m.store.Get(job.JobID); ok {
			if err := m.transmitter.Enqueue(recordViewFromRecord(rec)); err != nil &&
				!errors.Is(err, results.ErrQueueFull) &&
				!errors.Is(err, results.ErrOversizePayload) &&
				!errors.Is(err, results.ErrPaused) {
				fmt.Fprintf(m.stderr, "sealrun serve: result for job %s could not be queued yet; it remains pending in its job record\n", job.JobID)
			}
		}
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
		SchemaVersion:    2,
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
	syncer      *cataloguesync.Syncer
	poller      *jobs.Poller
	adapter     *managedStore
	store       *jobstate.Store
	pruneEvery  time.Duration
	transmitter *results.Transmitter
	// Issue #44 rotation loops (nil when no holder could
	// be built, e.g. direct test construction).
	renewal *renewal.Manager
	trust   *trustsync.Loop
	wiring  *rotationWiring
	// Issue #45 revocation loop/store (nil likewise).
	revLoop  *revocation.Loop
	revStore *revocation.Store
	// Signed-update coordinator (amendment F/G), nil in test
	// constructions that predate it.
	updateCoord *update.Coordinator
	// Local checks/events engine (issue #68), nil likewise.
	checksEngine *checks.Engine
	// Long-operation manager and executor (issue #69), nil in
	// test constructions that predate them.
	opsManager  *operations.Manager
	opsExecutor *operations.Executor

	// fetchPaused is driven by the transmitter (queue full,
	// authentication pause, invalid queue state, audit-append
	// failure). The poller has no pause seam, so the supervisor
	// below runs it under a child context: cancelling pauses
	// fetching (an in-flight poll finishes under its grace), and
	// a fresh start resumes it (its first poll is immediate).
	// Heartbeat and catalogue sync are unaffected by queue-full;
	// the authentication pause additionally rests on their own
	// fail-closed behaviour.
	fetchPaused atomic.Bool
	fetchWake   chan struct{}
	// runCancel cancels every managed loop on a mid-run
	// audit-chain break; set at Run start.
	runCancel context.CancelFunc
}

// signalChainBroken is the phase-3 mid-run chain-break
// signal: stop admission (fetch pause), cancel every managed
// loop, and mark the CLI terminal flag so serve exits 3.
func (l *managedLoop) signalChainBroken() {
	auditChainTerminal.Store(true)
	l.setFetchPaused(true)
	if l.runCancel != nil {
		l.runCancel()
	}
}

// setFetchPaused is the transmitter's OnFetchPause callback: it
// never blocks and never calls back into the transmitter.
func (l *managedLoop) setFetchPaused(paused bool) {
	l.fetchPaused.Store(paused)
	if l.fetchWake != nil {
		select {
		case l.fetchWake <- struct{}{}:
		default:
		}
	}
}

func (l *managedLoop) StartupLoad() { l.syncer.StartupLoad() }

func (l *managedLoop) CatalogueVersion() uint64 { return l.syncer.CatalogueVersion() }

func (l *managedLoop) JobCounters() (completed, rejected, failed uint64) {
	c, f, r := l.store.JobCounters()
	_, pollerRejected, _ := l.poller.JobCounters()
	return c, r + pollerRejected + uint64(l.adapter.refusals.Load()), f
}

func (l *managedLoop) OnCatalogueHint(hint uint64) { l.syncer.OnCatalogueHint(hint) }

// RevocationVersions supplies accepted revocation list
// versions for the heartbeat request (issue #45 amendment H).
func (l *managedLoop) RevocationVersions() transport.RevocationVersions {
	if l.wiring == nil {
		return transport.RevocationVersions{}
	}
	return l.wiring.revocationVersions()
}

// TrustBundleVersions supplies accepted bundle versions
// for the heartbeat request (amendment H).
func (l *managedLoop) TrustBundleVersions() transport.TrustBundleVersions {
	if l.wiring == nil {
		return transport.TrustBundleVersions{}
	}
	return l.wiring.bundleVersions()
}

// OnTrustBundleHints forwards heartbeat bundle-version
// hints to the trust-anchor fetch loop (clamped there).
func (l *managedLoop) OnTrustBundleHints(hints transport.TrustBundleVersions) {
	if l.trust != nil {
		l.trust.OnTrustBundleHints(hints)
	}
}

// OperatorAuthorisationAdvertised reports the phase-3 heartbeat
// capability hint from the poller (non-revoked operator anchor
// provisioned and policy mode operate). Transport treats it as a
// hint only.
func (l *managedLoop) OperatorAuthorisationAdvertised() bool {
	return l.poller.OperatorAuthorisationAdvertised()
}

// ChecksEventsAdvertised reports the issue #68 server opt-in
// recorded from heartbeat responses (amended pin A): transport
// announces checks.v1/events.v1 exactly when this is true.
func (l *managedLoop) ChecksEventsAdvertised() bool {
	if l.checksEngine == nil {
		return false
	}
	return l.checksEngine.ChecksEventsAdvertised()
}

// OperationsAdvertised reports the phase-4B server opt-in
// recorded from heartbeat responses (amendment A): transport
// announces operations.v1 and carries the operations counters
// exactly when this is true.
func (l *managedLoop) OperationsAdvertised() bool {
	if l.opsManager == nil {
		return false
	}
	return l.opsManager.OptedIn()
}

// OperationsCounters supplies the bounded heartbeat counters.
func (l *managedLoop) OperationsCounters() (active, unacked int) {
	if l.opsManager == nil {
		return 0, 0
	}
	counters := l.opsManager.Counters()
	return counters.Active, counters.UnackedTerminal
}

// AgentBuildNumber supplies the signed-update build for the
// heartbeat request (amendment F).
func (l *managedLoop) AgentBuildNumber() uint64 {
	if l.updateCoord == nil {
		return 0
	}
	return l.updateCoord.AgentBuildNumber()
}

// UpdateOutcome supplies the last signed-update outcome for
// the heartbeat request (amendment F).
func (l *managedLoop) UpdateOutcome() string {
	if l.updateCoord == nil {
		return transport.UpdateOutcomeNone
	}
	return l.updateCoord.UpdateOutcome()
}

func (l *managedLoop) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Child context so the own-certificate terminal
	// transition (issue #45) can stop every managed loop
	// without reaching the transport heartbeat loop, whose
	// exit code the CLI then maps to 3.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	l.runCancel = cancel
	if l.wiring != nil {
		l.wiring.revCancel = cancel
	}
	if l.revStore != nil && l.revStore.OwnFlagged() {
		// Terminal state persisted from an earlier run:
		// re-enter with no network access (amendment C/F).
		revocationTerminal.Store(true)
		fmt.Fprintf(l.adapter.stderr, "sealrun serve: own machine certificate revoked (certificate_revoked); serve stopping\n")
		return
	}
	l.adapter.Start(ctx)
	// Startup reconciliation (after job-state recovery in
	// preflight, before any polling) makes records and the
	// result queue agree. A job_state_invalid queue leaves the
	// transmitter and fetching paused fail-closed; heartbeat and
	// catalogue sync continue.
	if l.transmitter != nil {
		if err := l.transmitter.Reconcile(); err != nil {
			fmt.Fprintf(l.adapter.stderr, "sealrun serve: %s: result queue reconciliation failed; transmission and job fetching paused\n", rejection.CodeOf(err))
		}
		if l.transmitter.FetchPaused() {
			l.fetchPaused.Store(true)
		}
	}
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
	var transmitterDone chan struct{}
	if l.transmitter != nil {
		transmitterDone = make(chan struct{})
		go func() {
			defer close(transmitterDone)
			l.transmitter.Run(ctx)
		}()
	}
	// Issue #44 rotation loops beside the others under the
	// same shutdown context.
	var renewalDone, trustDone chan struct{}
	if l.renewal != nil {
		renewalDone = make(chan struct{})
		go func() {
			defer close(renewalDone)
			l.renewal.Run(ctx)
		}()
	}
	if l.trust != nil {
		trustDone = make(chan struct{})
		go func() {
			defer close(trustDone)
			l.trust.Run(ctx)
		}()
	}
	// Issue #45: idle emergency observation (≤60s, amendment
	// K) bounds how fast an administrator edit — including
	// an own-certificate entry — takes effect on an idle
	// machine.
	var emergencyDone chan struct{}
	if l.revStore != nil {
		emergencyDone = make(chan struct{})
		go func() {
			defer close(emergencyDone)
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					l.revStore.ReloadEmergency()
				}
			}
		}()
	}

	// Issue #45: the revocation loop runs beside the
	// others; its first fetch is forced before the first
	// job poll below (pinned startup order).
	var revDone chan struct{}
	if l.revLoop != nil {
		l.revLoop.AttemptOnce(ctx)
		revDone = make(chan struct{})
		go func() {
			defer close(revDone)
			l.revLoop.Run(ctx)
		}()
	}
	// Signed-update coordinator (amendments F/G): periodic
	// base-URL checks and the status-mirror watchdog beside
	// the other loops under the same shutdown context.
	var updateDone chan struct{}
	if l.updateCoord != nil {
		updateDone = make(chan struct{})
		go func() {
			defer close(updateDone)
			l.updateCoord.Run(ctx)
		}()
	}
	// Issue #68: the local checks engine (evaluation plus
	// signed-event delivery) beside the other loops.
	var checksDone chan struct{}
	if l.checksEngine != nil {
		checksDone = make(chan struct{})
		go func() {
			defer close(checksDone)
			l.checksEngine.Run(ctx)
		}()
	}
	// Issue #69: the long-operation executor loop (polling
	// plus signed update delivery, opt-in gated in the
	// manager) beside the other loops.
	var opsDone chan struct{}
	if l.opsExecutor != nil {
		opsDone = make(chan struct{})
		go func() {
			defer close(opsDone)
			l.opsExecutor.Run(ctx)
		}()
	}
	supervisorDone := make(chan struct{})
	go func() {
		defer close(supervisorDone)
		l.runPollerSupervisor(ctx)
	}()
	l.syncer.Run(ctx)
	<-supervisorDone
	l.adapter.Close()
	if transmitterDone != nil {
		<-transmitterDone
	}
	if renewalDone != nil {
		<-renewalDone
	}
	if trustDone != nil {
		<-trustDone
	}
	if revDone != nil {
		<-revDone
	}
	if emergencyDone != nil {
		// ctx is already done here (syncer returned on
		// cancellation), so the watcher exits promptly.
		<-emergencyDone
	}
	if updateDone != nil {
		<-updateDone
	}
	if checksDone != nil {
		<-checksDone
	}
	if opsDone != nil {
		<-opsDone
	}
	<-pruneDone
}

// runPollerSupervisor owns the poller's lifecycle under a child
// context so fetching can pause (queue full / authentication /
// invalid state / audit failure) and resume without touching the
// jobs package. It returns when ctx is done, cancelling and
// waiting for any running poller first.
func (l *managedLoop) runPollerSupervisor(ctx context.Context) {
	var cancel context.CancelFunc
	var done chan struct{}
	running := false
	stop := func() {
		if !running {
			return
		}
		cancel()
		<-done
		running = false
		cancel = nil
		done = nil
	}
	defer stop()
	for {
		if ctx.Err() != nil {
			return
		}
		wantRun := !l.fetchPaused.Load()
		if wantRun && !running {
			pctx, pcancel := context.WithCancel(ctx)
			cancel = pcancel
			done = make(chan struct{})
			pollerDone := done
			go func() {
				defer close(pollerDone)
				l.poller.Run(pctx)
			}()
			running = true
			continue
		}
		if !wantRun && running {
			stop()
			continue
		}
		var doneCh chan struct{}
		if running {
			doneCh = done
		}
		select {
		case <-ctx.Done():
			return
		case <-l.fetchWake:
		case <-doneCh:
			// The poller returned on its own (only possible via
			// its context, i.e. shutdown); it restarts next
			// iteration only while ctx is alive and fetching is
			// not paused.
			running = false
			cancel = nil
			done = nil
		}
	}
}

// buildManagedLoop assembles syncer + poller + adapter from the
// Serve factory dependencies and the preflight state.
func buildManagedLoop(deps transport.ServeDeps, pre *managedPreflight, register registerFunc) (transport.CatalogueLoop, error) {
	syncer, err := cataloguesync.New(deps)
	if err != nil {
		return nil, err
	}
	if pre == nil {
		return syncer, nil
	}
	// Issue #44 rotation wiring: effective trust consulted
	// per attempt/batch, never captured at startup.
	wiring := newRotationWiring(deps, pre)
	syncer.SetTrustStoreFunc(wiring.effectiveCatalogueTrustStore)
	registry := commands.NewRegistry()
	if register != nil {
		if err := register(deps.StateDir, registry); err != nil {
			return nil, err
		}
	}
	policyPath := filepath.Join(deps.ConfigDir, paths.PolicyFileName)
	runnerInst := runner.New(runner.Config{
		// Amendment J': the catalogue lives in the state
		// directory (agent-writable); trust and policy stay
		// in the administrator-owned config directory.
		CataloguePath:     filepath.Join(deps.StateDir, paths.CatalogueFileName),
		TrustDir:          filepath.Join(deps.ConfigDir, paths.TrustDirName),
		PolicyPath:        policyPath,
		StateDir:          deps.StateDir,
		Registry:          registry,
		AgentVersion:      buildinfo.Version,
		RevocationRevoked: revocationRevokedFn,
		// Post-rotation catalogue verification must use the
		// same effective anchor set as catalogue sync, not
		// only the bootstrap trust directory.
		TrustStoreFunc: wiring.effectiveCatalogueTrustStore,
		ReadOnlyOK: func() bool {
			st := activeRevStore.Load()
			if st == nil {
				return true
			}
			(*st).MaybeReloadEmergency()
			return (*st).ReadOnlyAllowed([]string{"catalogue", "job-signing", "ca"}, nowOf(deps.Now))
		},
	})
	adapter := newManagedStore(pre.store, runnerInst, deps.Audit, policyPath, deps.Stderr)
	// Phase-3 operator authorisation (local files only): anchors
	// from <config>/operator-trust.json (absent = no anchor;
	// malformed = flagged invalid, read-only continues) and the
	// persistent replay store under the state directory
	// (corrupt = flagged, read-only continues). The sensitive
	// next stage (issue #41) is wired only through the typed
	// helper client to the pinned helper endpoint: the agent
	// never restarts a service itself.
	sensitiveExec, err := servicerestart.New(servicerestart.Config{
		Store:      pre.store,
		Client:     helperclient.NewClient(),
		AuditWrite: deps.Audit.Write,
		AuditCheck: adapter.auditCheck,
		OnChainInvalid: func() {
			if adapter.onChainBroken != nil {
				adapter.onChainBroken()
			}
		},
		Enqueue: func(rec *jobstate.Record) error {
			if adapter.transmitter == nil {
				return nil
			}
			return adapter.transmitter.Enqueue(recordViewFromRecord(rec))
		},
		Stderr: deps.Stderr,
	})
	if err != nil {
		return nil, err
	}
	// Issue #69: the long-operation manager and executor. The
	// manager loads operations-state.json and
	// operations-updates.json fail-closed (corruption flags,
	// admissions refuse, files untouched); the executor is
	// routed operation-family jobs by the dispatcher below.
	// Recovery reconciles non-terminal operations now, before
	// the poller goroutine starts.
	opsSigner := func() (ed25519.PrivateKey, ed25519.PublicKey, error) {
		priv, err := wiring.signerProvider()
		if err != nil {
			return nil, nil, err
		}
		pub, _, err := results.ValidateSigningKey(priv)
		return priv, pub, err
	}
	opsManager := operations.NewManager(operations.ManagerConfig{
		StateDir:  deps.StateDir,
		MachineID: pre.machineID,
		Now:       deps.Now,
		Client:    deps.Client,
		Signer:    opsSigner,
		OnRejectedBatch: func(accepted, duplicate, rejected int, reasons map[string]int) {
			fmt.Fprintf(deps.Stderr, "sealrun serve: operation updates rejected (accepted=%d duplicate=%d rejected=%d)\n", accepted, duplicate, rejected)
		},
		OnAckMalformed: func(sent int) {
			fmt.Fprintf(deps.Stderr, "sealrun serve: operation acknowledgement malformed (sent=%d); batch retained\n", sent)
		},
		// Counts-only audit aggregates (issue #69 iteration 2,
		// major 1): the jobless operation_terminal aggregate
		// form, throttled once per hour per kind inside the
		// Manager. Stderr lines above remain for operators; a
		// failed aggregate write is logged only and never
		// breaks delivery (admissions stay fail-closed on
		// audit as before).
		AuditAggregate: func(kind string, counts map[string]int) {
			names := []string{kind}
			for name, count := range counts {
				names = append(names, fmt.Sprintf("%s_%d", name, count))
			}
			sort.Strings(names)
			ev := audit.Event{
				SchemaVersion:    2,
				TS:               time.Now().UTC().Format(time.RFC3339Nano),
				JobID:            "",
				Event:            audit.EventOperationTerminal,
				CommandID:        "",
				CatalogueVersion: 0,
				SignerKeyID:      "",
				ParameterNames:   names,
				ParametersSHA256: "",
				Status:           "failed",
				ReasonCode:       rejection.CodeOperationChannelUnavailable,
				ExitCode:         0,
				DurationMs:       0,
				AgentVersion:     buildinfo.Version,
			}
			if err := deps.Audit.Write(ev); err != nil {
				fmt.Fprintf(deps.Stderr, "sealrun serve: audit_unavailable (operation aggregate %s could not be recorded)\n", kind)
			}
		},
	})
	opsExecutor, oerr := operations.NewExecutor(operations.Config{
		Manager:      opsManager,
		Store:        pre.store,
		HelperClient: helperclient.NewClient(),
		AuditWrite:   deps.Audit.Write,
		AuditCheck:   adapter.auditCheck,
		Enqueue: func(rec *jobstate.Record) error {
			if adapter.transmitter == nil {
				return nil
			}
			return adapter.transmitter.Enqueue(recordViewFromRecord(rec))
		},
		PolicyLoader: func() (*policy.Policy, error) { return policy.Load(policyPath) },
		BootIDHash:   currentBootIDHash,
		// Issue #72: agent-side verification re-collection
		// for updates_install terminal adoption.
		UpdatesVerify: updatesinstall.NewChecker().VerifyTerminal,
		Stderr:        deps.Stderr,
		Now:           deps.Now,
	})
	if oerr != nil {
		return nil, oerr
	}
	// Issue #70 iteration 2: the registry cancel entry stays
	// inert/fail-closed (step-9 implemented check only);
	// managed cancel execution goes through the poller-level
	// OperateNext hook wired below, never the registry Execute.
	opsExecutor.Recover()
	activeOperations.Store(opsManager)
	dispatcher := &operations.Dispatcher{
		Service:    sensitiveExec,
		Operations: opsExecutor,
		Contracts:  catalogue.ProductionContracts(),
	}
	// Reloaded fresh once per batch by the poller (like
	// policy), so local provisioning/revocation applies
	// without a restart; rotation wiring substitutes the
	// effective bundle set and the 30-day freshness bound
	// once an operator bundle has been accepted.
	anchorLoader := wiring.operatorAnchorLoader
	operatorReplay, replayErr := operatorauth.OpenReplayStore(deps.StateDir, deps.Now)
	if replayErr != nil {
		fmt.Fprintf(deps.Stderr, "sealrun serve: %s: operator authorisation replay store is invalid; sensitive work disabled\n", rejection.CodeOf(replayErr))
	}
	poller, err := jobs.NewPoller(jobs.Deps{
		Client:                deps.Client,
		Store:                 adapter,
		Audit:                 deps.Audit,
		MachineID:             pre.machineID,
		JobSigningPublicKey:   pre.jobPub,
		JobSigningKeyID:       pre.jobKeyID,
		JobSigningProvider:    wiring.jobSigningKeys,
		CatalogueAnchorWindow: wiring.catalogueAnchorWindow,
		Holder:                syncer,
		SyncTrigger:           syncer,
		Registry:              registry,
		PolicyPath:            policyPath,
		Config:                deps.Config,
		Stderr:                deps.Stderr,
		Now:                   deps.Now,
		BackoffRand:           deps.BackoffRand,
		JitterRand:            deps.JitterRand,
		GracePeriod:           deps.GracePeriod,
		OperatorAnchorLoader:  anchorLoader,
		OperatorReplay:        operatorReplay,
		SensitiveNext:         dispatcher,
		OperateNext:           opsExecutor,
		Operations:            opsManager,
		OperationRedelivered:  opsExecutor.EnsureAdmissionResultQueued,
		ProcessIdentityCheck:  processterminate.NewChecker().Check,
		UpdatesAdmissionCheck: updatesinstall.NewChecker().CheckAdmission,
		RevocationRevoked:     revocationRevokedFn,
		SensitiveFresh: func() bool {
			st := activeRevStore.Load()
			if st == nil {
				return true
			}
			(*st).MaybeReloadEmergency()
			return (*st).SensitiveAllowed([]string{"operator", "catalogue", "job-signing", "ca"}, nowOf(deps.Now))
		},
		ReadOnlyFresh: func() bool {
			st := activeRevStore.Load()
			if st == nil {
				return true
			}
			(*st).MaybeReloadEmergency()
			return (*st).ReadOnlyAllowed([]string{"catalogue", "job-signing", "ca"}, nowOf(deps.Now))
		},
	})
	if err != nil {
		return nil, err
	}
	loop := &managedLoop{
		syncer:    syncer,
		poller:    poller,
		adapter:   adapter,
		store:     pre.store,
		fetchWake: make(chan struct{}, 1),
		wiring:    wiring,
	}
	renewalMgr, trustLoop, revLoop, rerr := wiring.startLoops(loop)
	if rerr != nil {
		return nil, rerr
	}
	loop.renewal = renewalMgr
	loop.trust = trustLoop
	loop.revLoop = revLoop
	loop.revStore = wiring.revStore
	// Signed-update coordinator (amendments F/G).
	handoffDir, herr := paths.HandoffDir()
	if herr != nil {
		fmt.Fprintf(deps.Stderr, "sealrun serve: signed update handoff directory unavailable; updates disabled\n")
		handoffDir = ""
	}
	coord := update.NewCoordinator(update.Deps{
		Config: deps.Config, ConfigDir: deps.ConfigDir, StateDir: deps.StateDir,
		HandoffDir: handoffDir, MirrorPath: updateMirrorPath(),
		MachineID: pre.machineID,
		Audit:     deps.Audit,
		AuditCheck: func() error {
			if chk, ok := deps.Audit.(interface{ Check() error }); ok {
				return chk.Check()
			}
			return nil
		},
		Now: deps.Now, Stderr: deps.Stderr,
		Anchors:      update.FileAnchorLookup(deps.StateDir, deps.ConfigDir),
		Revocation:   wiring.revStore,
		CatalogueVer: syncer.CatalogueVersion,
		Helper:       helperclient.NewClient(),
		MTLSStream: func(ctx context.Context, path, accept string, maxBytes int64, timeout time.Duration, dest *os.File) (transport.StreamResult, error) {
			client := deps.Holder.Client()
			if client == nil {
				return transport.StreamResult{}, fmt.Errorf("transport client unavailable")
			}
			return client.StreamGet(ctx, path, accept, maxBytes, timeout, dest)
		},
		OnHelperHealthTimeout: func() {
			updateWatchdogTerminal.Store(true)
			if loop.runCancel != nil {
				loop.runCancel()
			}
		},
	})
	loop.updateCoord = coord
	activeUpdateCoord.Store(coord)
	coord.Startup()
	adapter.onChainBroken = loop.signalChainBroken
	transmitter, err := buildTransmitter(deps, pre, loop.setFetchPaused, loop.signalChainBroken)
	if err != nil {
		return nil, err
	}
	loop.transmitter = transmitter
	adapter.transmitter = transmitter
	// Issue #68: the local checks engine. It reads the accepted
	// catalogue snapshot and the policy file per change, calls
	// the merged collectors directly (no job pipeline), and
	// delivers signed event batches only after the server
	// opt-in. Collectors run unprivileged beside the jobs; the
	// engine never contacts the helper.
	checksSigner := func() (ed25519.PrivateKey, ed25519.PublicKey, error) {
		priv, err := wiring.signerProvider()
		if err != nil {
			return nil, nil, err
		}
		pub, _, err := results.ValidateSigningKey(priv)
		return priv, pub, err
	}
	engine := checks.NewEngine(checks.Config{
		StateDir:  deps.StateDir,
		MachineID: pre.machineID,
		Collector: checks.NewProductionCollector(identityFingerprintProvider(deps.StateDir)),
		Client:    deps.Client,
		Signer:    checksSigner,
		Catalogue: func() *catalogue.Catalogue {
			snap := syncer.Current()
			if snap == nil {
				return nil
			}
			return snap.Catalogue
		},
		PolicyPath:  policyPath,
		Audit:       deps.Audit,
		Stderr:      deps.Stderr,
		Now:         deps.Now,
		BackoffRand: deps.BackoffRand,
	})
	loop.checksEngine = engine
	loop.opsManager = opsManager
	loop.opsExecutor = opsExecutor
	activeChecksEngine.Store(engine)
	return loop, nil
}
