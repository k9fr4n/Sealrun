// Package jobs implements phase-2 job retrieval and signed job
// envelope verification: polling GET /v1/jobs over the merged mTLS
// transport, strict batch and DSSE envelope decoding, Ed25519
// verification against the job-signing key pinned at enrolment,
// the exact verification pipeline (target, expiry, in-batch
// replay, catalogue membership, implementation, platform, local
// policy with sensitive refusal, parameter schema), audit of
// rejections, and hand-over of verified jobs to a Store.
//
// This package executes nothing. A verified job is handed to the
// Store interface defined here; persistent state, anti-replay
// across polls and restarts, runner wiring and result
// transmission belong to later phase-2 siblings. Production
// wiring in this issue passes no Store, so the polling loop is
// not started by sealrun serve and production executes nothing
// from the network. There is no production store, no in-memory
// executor and no configuration flag to enable one.
//
// Trust rules: the job-signing public key and keyid come only
// from the enrolment pin (transport.Material, loaded from the
// local enrolment artefacts). No key material is ever accepted
// from the network, a job envelope, the catalogue or a
// heartbeat. The transport authenticates the channel and
// authorises nothing; catalogue membership is judged against a
// synchronised snapshot from the catalogue holder, never by
// re-reading catalogue.json here. There is no inbound listener,
// no os/exec, no signing or key generation (verification only),
// no acknowledgement endpoint call (none exists in phase 2) and
// no result transmission. Fetched, rejected or admitted jobs
// acknowledge nothing: the server redelivers until a result
// arrives (a later sibling) or the job expires server-side.
//
// Import direction: jobs -> transport, cataloguesync (snapshot
// type only), catalogue, commands, policy, audit, config,
// rejection, buildinfo plus the standard library.
package jobs

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/processterminate"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatesinstall"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operations"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/ratelimit"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// Pinned caps and bounds (protocol v1 §2, jobs §7; issue #26).
const (
	maxBatchJobs          = 10
	maxBatchBodyBytes     = 256 << 10 // 256 KiB poll response
	maxEnvelopeBytes      = 64 << 10  // 64 KiB serialised envelope
	maxPayloadBytes       = 32 << 10  // 32 KiB decoded payload
	maxJobLifetimeSeconds = 3600
	jobClockSkew          = 120 * time.Second

	defaultJobPollSeconds     = 30
	minJobPollSeconds         = 5
	maxJobPollSeconds         = 3600
	defaultRequestTimeoutSecs = 30
	defaultBackoffInitialSecs = 5
	defaultBackoffMaxSecs     = 300

	defaultPollFloor = 5 * time.Second
)

// VerifiedJob is one job that passed the complete verification
// pipeline, handed to the Store exactly once per admission. It
// carries everything the persistent-state and result siblings
// need and nothing they must re-verify: parameters as the exact
// raw object bytes (copied, never aliased to the batch buffer),
// the payload hash for duplicate detection, the catalogue
// version it was authorised against and the effective timeout.
// It carries no envelope and no signature.
type VerifiedJob struct {
	JobID               string
	MachineID           string
	CommandID           string
	Parameters          json.RawMessage // exact raw object bytes, copied
	IssuedAt            time.Time
	ExpiresAt           time.Time
	Nonce               string
	SignerKeyID         string // pinned job-signing keyid
	PayloadSHA256       string // hex SHA-256 of exact payload bytes
	CatalogueVersion    uint64 // snapshot version verified against
	CatalogueVersionMin uint64 // job's minimum catalogue version
	EffectiveTimeout    time.Duration
	ReceivedAt          time.Time
}

// Admission is the outcome of Store.Admit.
type Admission int

const (
	// Admitted: the store persisted the job; execution is the
	// store sibling's wiring.
	Admitted Admission = iota
	// DuplicateKnown: same job_id and same payload hash already
	// known; the job must not be re-executed. This issue audits
	// exactly one job_replay rejection per delivery attempt.
	DuplicateKnown
	// DuplicateConflict: same job_id, different payload hash; a
	// substitution attempt. Rejected job_replay, one audit
	// entry; the originally admitted job is unaffected.
	DuplicateConflict
	// QueueFull: the store is at capacity; the job is deferred,
	// not rejected (no audit entry), and the rest of the batch
	// stops in order.
	QueueFull
)

// Store is the admission boundary the persistent-state sibling
// implements. Admit must be safe for the poller's sequential
// (single-goroutine) calling pattern; it receives a VerifiedJob
// by value with Parameters copied.
type Store interface {
	Admit(ctx context.Context, job VerifiedJob) (Admission, error)
}

// AuditWriter is the subset of the audit log the poller needs.
type AuditWriter interface {
	Write(ev audit.Event) error
}

// SnapshotSource supplies the synchronised catalogue snapshot in
// force. *cataloguesync.Holder and *cataloguesync.Syncer both
// satisfy it. One snapshot is captured at the start of each
// batch; the pinned step-8 re-capture after a triggered sync is
// the only exception.
type SnapshotSource interface {
	Current() *cataloguesync.Snapshot
}

// SyncTrigger requests one catalogue sync attempt, subject to
// the sync loop's 60-second minimum trigger interval.
// *cataloguesync.Syncer satisfies it via RequestSync. It never
// blocks; the poller re-captures the holder once immediately
// after triggering, exactly as pinned.
type SyncTrigger interface {
	RequestSync()
}

// JobSigningKey is one effective job-signing key consulted
// per batch (issue #44 amendments F/I). HasWindow false
// means the merged enrolment pin semantics (no window).
type JobSigningKey struct {
	KeyID       string
	PublicKey   ed25519.PublicKey
	NotBefore   time.Time
	NotAfter    time.Time
	HasWindow   bool
	Retiring    bool
	RetireAfter *time.Time
}

// AnchorWindow is a catalogue signer validity window for
// grace evaluation (issue #44 amendment F).
type AnchorWindow struct {
	NotBefore time.Time
	NotAfter  time.Time
	HasWindow bool
}

// Deps carries everything a Poller needs. Production wiring
// (a later sibling, when a real Store exists) loads
// JobSigningPublicKey/JobSigningKeyID from the enrolment pin in
// transport.Material and passes the catalogue Syncer as both
// Holder and SyncTrigger. In this issue no production wiring
// constructs a Poller, because no Store exists yet.
type Deps struct {
	Client transport.ClientOps
	Store  Store
	Audit  AuditWriter
	// MachineID is this machine's enrolled identifier (UUIDv4).
	MachineID string
	// JobSigningPublicKey and JobSigningKeyID are the pinned
	// job-signing trust root from enrolment (32 raw bytes; keyid
	// is the lowercase hex SHA-256 of those bytes).
	JobSigningPublicKey ed25519.PublicKey
	JobSigningKeyID     string
	// JobSigningProvider, when set (issue #44 amendment I),
	// supplies the effective job-signing keys consulted per
	// batch (bootstrap pin or accepted bundle set with
	// windows). Nil uses the static pin exactly as merged.
	JobSigningProvider func() []JobSigningKey
	// CatalogueAnchorWindow, when set, reports the validity
	// window of a catalogue signer keyid from the rotation
	// store (issue #44 amendment F grace bounds). Nil means
	// catalogue anchors have no window (bootstrap .pub keys).
	CatalogueAnchorWindow func(keyID string) (AnchorWindow, bool)
	// Holder supplies catalogue snapshots (required).
	Holder SnapshotSource
	// SyncTrigger is optional; nil means a step-8 version
	// shortfall simply re-checks the captured snapshot.
	SyncTrigger SyncTrigger
	// Registry holds the compiled-in command implementations.
	Registry *commands.Registry
	// Contracts overrides the compiled command contracts (test
	// seam); nil uses the production set.
	Contracts *catalogue.Contracts
	// PolicyPath is the local policy file, loaded fresh for
	// each batch. When PolicyLoader is set it replaces the
	// file load (tests); PolicyPath may then be empty.
	PolicyPath   string
	PolicyLoader func() (*policy.Policy, error)
	// Config supplies polling intervals and the request
	// timeout. Zero fields take the pinned defaults (job poll
	// 30s bounded 5..3600, request timeout 30s, backoff
	// 5s/300s), defensively clamped because a Config can also
	// be constructed directly.
	Config      config.Config
	Stderr      io.Writer
	Now         func() time.Time
	BackoffRand io.Reader
	JitterRand  io.Reader
	GracePeriod time.Duration
	// GOOS overrides the platform check (test seam); empty uses
	// runtime.GOOS.
	GOOS string
	// OperatorAnchors is the locally provisioned operator trust
	// store (phase 3). Nil means no anchor is provisioned:
	// sensitive jobs then refuse operator_authorisation_missing
	// or operator_authorisation_unknown_key exactly as pinned,
	// and the heartbeat capability is omitted. Anchors are
	// never accepted from the network. When
	// OperatorAnchorLoader is set it replaces this static store:
	// anchors are then reloaded fresh once per batch (like
	// policy), so a locally provisioned anchor or revocation
	// takes effect on the next batch without a restart, and a
	// malformed reload fails closed for that batch.
	OperatorAnchors *operatorauth.AnchorStore
	// OperatorAnchorLoader, when set, supplies the current
	// operator anchor store. It must return a store (possibly
	// empty or flagged invalid), never nil-or-trust-on-error.
	OperatorAnchorLoader func() *operatorauth.AnchorStore
	// OperatorReplay is the persistent authorisation replay
	// store. Nil (or a corrupt store) fails sensitive work
	// closed with job_state_invalid at steps 20-21; read-only
	// work is unaffected.
	OperatorReplay *operatorauth.ReplayStore
	// SensitiveNext is the step-21 sink for verified, reserved
	// sensitive jobs. Nil is the production wiring in this
	// issue: no sensitive executor exists, so a verified
	// sensitive job in production cannot be dispatched (in
	// practice production registries implement no sensitive
	// command, so step 9 refuses first). Tests supply a fake.
	SensitiveNext operatorauth.NextStage
	// OperateNext is the poller-level operate stage for the
	// single operate-with-helper exception
	// (system.reboot_cancel, issue #70 iteration 2): verified
	// cancel jobs are handed to it instead of the Store/runner
	// path so lookup refusals persist as rejected results.
	// Nil means a verified cancel job defers, never executes.
	OperateNext operations.OperateNext
	// RevocationRevoked, when set, reports whether a role
	// anchor key is revoked by signed list or emergency file
	// (issue #45 amendment J). Nil keeps the merged
	// behaviour (no list checks).
	RevocationRevoked func(role, keyID string) bool
	// SensitiveFresh, when set, gates sensitive dispatch:
	// every depended-on role must be revocation-fresh. The
	// check runs after operator verification and before
	// reservation. Nil keeps the merged behaviour.
	SensitiveFresh func() bool
	// ReadOnlyFresh, when set, gates read-only admission
	// inside the 7-day grace bound. Nil keeps merged.
	ReadOnlyFresh func() bool
	// Operations is the long-operation manager (phase 4B):
	// nil means operation-family commands refuse
	// operation_channel_unavailable at step 20d.
	Operations *operations.Manager
	// OperationRedelivered, when set, is called at step 20c
	// for a proven-identical redelivery of an admitting job
	// (the executor re-enqueues the stored admission result
	// idempotently). Nil keeps the merged behaviour.
	OperationRedelivered func(ctx context.Context, jobID string) error
	// ProcessIdentityCheck, when set, is the agent identity
	// checker for process.terminate (issue #71): it runs
	// after the long-operation gate and before authorisation
	// reservation. Nil fails closed for process.terminate
	// with process_identity_mismatch (the standalone path
	// refuses operation_channel_unavailable at the gate
	// before this hook is reached).
	ProcessIdentityCheck func(params helperipc.TerminateParams) processterminate.Classification
	// UpdatesAdmissionCheck, when set, is the
	// updates.install admission checker (issue #72): it
	// runs after the long-operation gate and before
	// authorisation reservation, re-collecting and
	// classifying the exact list. Nil fails closed
	// execution_failed for updates.install.
	UpdatesAdmissionCheck func(ctx context.Context, in updatesinstall.AdmissionInput) updatesinstall.AdmissionResult
}

// Poller polls GET /v1/jobs, verifies each batch sequentially in
// received order on the calling goroutine, audits rejections and
// hands verified jobs to the Store. One poll runs at a time
// (single-flight). Construct with NewPoller; a nil Store (and
// any other missing required dependency) is refused with an
// error, never a panic.
type Poller struct {
	commandContracts *catalogue.Contracts
	limiter          *ratelimit.Limiter

	client                transport.ClientOps
	store                 Store
	audit                 AuditWriter
	machine               string
	jobPub                ed25519.PublicKey
	jobKeyID              string
	jobSigningProvider    func() []JobSigningKey
	catalogueAnchorWindow func(keyID string) (AnchorWindow, bool)
	holder                SnapshotSource
	trigger               SyncTrigger
	registry              *commands.Registry

	policyPath   string
	policyLoader func() (*policy.Policy, error)

	stderr   io.Writer
	nowFn    func() time.Time
	interval time.Duration
	timeout  time.Duration
	backoff  transport.Backoff

	operatorAnchors      *operatorauth.AnchorStore
	operatorAnchorLoader func() *operatorauth.AnchorStore
	operatorReplay       *operatorauth.ReplayStore
	sensitiveNext        operatorauth.NextStage
	operateNext          operations.OperateNext
	revocationRevoked    func(role, keyID string) bool
	sensitiveFresh       func() bool
	readOnlyFresh        func() bool
	operations           *operations.Manager
	operationRedelivered func(ctx context.Context, jobID string) error
	processIdentityCheck func(params helperipc.TerminateParams) processterminate.Classification
	// updatesAdmissionCheck is the updates.install
	// admission checker (issue #72): it runs after the
	// long-operation gate and before authorisation
	// reservation. Nil fails closed execution_failed.
	updatesAdmissionCheck func(ctx context.Context, in updatesinstall.AdmissionInput) updatesinstall.AdmissionResult

	jitterRand io.Reader
	// minInterval is the poll floor across all triggers
	// (schedule, hint, startup): no two poll starts are closer
	// than this after the first.
	minInterval time.Duration
	goos        string
	grace       time.Duration

	triggerCh chan struct{}
	pollMu    sync.Mutex // single-flight: one poll at a time

	statusMu sync.RWMutex
	status   StatusSnapshot
}

// currentJobKeys returns the effective job-signing keys
// for one batch: the provider's set when wired (invalid
// entries skipped defensively), else the static enrolment
// pin as a single windowless key exactly as merged.
func (p *Poller) currentJobKeys() []JobSigningKey {
	if p.jobSigningProvider == nil {
		return []JobSigningKey{{KeyID: p.jobKeyID, PublicKey: p.jobPub}}
	}
	var out []JobSigningKey
	for _, k := range p.jobSigningProvider() {
		if len(k.PublicKey) != ed25519.PublicKeySize || catalogue.KeyID(k.PublicKey) != k.KeyID {
			continue
		}
		k.PublicKey = append(ed25519.PublicKey(nil), k.PublicKey...)
		out = append(out, k)
	}
	return out
}

// jobKeyUsableAtStep2 reports whether a job-signing key may
// verify at step 2/3 at t (issue #44 amendment F): retiring
// keys end at retire_after; windowed keys are accepted
// through their 72-hour read-only grace (sensitive jobs
// are refused later, once the catalogue risk is known).
func jobKeyUsableAtStep2(k JobSigningKey, t time.Time) bool {
	if k.Retiring {
		if k.RetireAfter == nil || !t.Before(*k.RetireAfter) {
			return false
		}
	}
	if k.HasWindow {
		if t.Before(k.NotBefore) {
			return false
		}
		if t.After(k.NotAfter.Add(72 * time.Hour)) {
			return false
		}
	}
	return true
}

// StatusSnapshot is the in-memory, memory-only job poll status:
// no file, no inbound endpoint.
type StatusSnapshot struct {
	LastPollAt          time.Time
	LastOutcome         string // token of the last poll outcome, "" before the first
	BatchesProcessed    uint64
	JobsAccepted        uint64
	JobsRejected        map[string]uint64 // by reason code, includes whole-batch rejections
	JobsDuplicate       uint64
	JobsDeferred        uint64
	ConsecutiveFailures int
	NextDelay           time.Duration
	// Phase-3 operator-authorisation status (in-memory only):
	// provisioned/revoked anchor counts, whether the
	// operator-authorisation.v1 capability is currently
	// advertised, sensitive refusals by reason code, and
	// sensitive jobs handed to the next stage.
	OperatorAnchorsProvisioned   uint64
	OperatorAnchorsRevoked       uint64
	OperatorCapabilityAdvertised bool
	SensitiveRefusals            map[string]uint64
	SensitiveAccepted            uint64
}

// NewPoller builds a Poller from deps, refusing a nil Store and
// every other missing or inconsistent required dependency. The
// pinned job-signing keyid must be the SHA-256 fingerprint of
// the pinned public key; a mismatch is refused here rather than
// discovered per job.
func NewPoller(deps Deps) (*Poller, error) {
	if deps.Client == nil {
		return nil, errors.New("jobs: transport client is nil")
	}
	if deps.Store == nil {
		return nil, errors.New("jobs: store is nil")
	}
	if deps.Audit == nil {
		return nil, errors.New("jobs: audit writer is nil")
	}
	if !isUUIDv4(deps.MachineID) {
		return nil, errors.New("jobs: machine_id is not a canonical UUIDv4")
	}
	if len(deps.JobSigningPublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("jobs: pinned job-signing key is not a 32-byte Ed25519 public key")
	}
	if !isLowerHex64(deps.JobSigningKeyID) || catalogue.KeyID(deps.JobSigningPublicKey) != deps.JobSigningKeyID {
		return nil, errors.New("jobs: pinned job-signing keyid does not match the pinned public key")
	}
	if deps.Holder == nil {
		return nil, errors.New("jobs: catalogue snapshot holder is nil")
	}
	if deps.Registry == nil {
		return nil, errors.New("jobs: command registry is nil")
	}
	if deps.PolicyLoader == nil && deps.PolicyPath == "" {
		return nil, errors.New("jobs: policy path is empty")
	}
	stderr := deps.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	initial := secondsOr(deps.Config.Polling.BackoffInitialSeconds, defaultBackoffInitialSecs)
	maximum := secondsOr(deps.Config.Polling.BackoffMaxSeconds, defaultBackoffMaxSecs)
	if maximum < initial {
		maximum = initial
	}
	backoff, err := transport.NewBackoff(initial, maximum, deps.BackoffRand)
	if err != nil {
		return nil, err
	}
	goos := deps.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	grace := deps.GracePeriod
	if grace <= 0 {
		grace = 5 * time.Second
	}
	pub := append(ed25519.PublicKey(nil), deps.JobSigningPublicKey...)
	p := &Poller{
		client:                deps.Client,
		store:                 deps.Store,
		audit:                 deps.Audit,
		machine:               deps.MachineID,
		jobPub:                pub,
		jobKeyID:              deps.JobSigningKeyID,
		jobSigningProvider:    deps.JobSigningProvider,
		catalogueAnchorWindow: deps.CatalogueAnchorWindow,
		holder:                deps.Holder,
		trigger:               deps.SyncTrigger,
		registry:              deps.Registry,
		commandContracts:      deps.Contracts,
		limiter:               ratelimit.New(),
		policyPath:            deps.PolicyPath,
		policyLoader:          deps.PolicyLoader,
		stderr:                stderr,
		nowFn:                 nowFn,
		interval:              pollInterval(deps.Config),
		timeout:               requestTimeout(deps.Config),
		backoff:               backoff,
		jitterRand:            deps.JitterRand,
		minInterval:           defaultPollFloor,
		goos:                  goos,
		grace:                 grace,
		triggerCh:             make(chan struct{}, 1),

		operatorAnchors:       deps.OperatorAnchors,
		operatorAnchorLoader:  deps.OperatorAnchorLoader,
		operatorReplay:        deps.OperatorReplay,
		sensitiveNext:         deps.SensitiveNext,
		operateNext:           deps.OperateNext,
		revocationRevoked:     deps.RevocationRevoked,
		sensitiveFresh:        deps.SensitiveFresh,
		readOnlyFresh:         deps.ReadOnlyFresh,
		operations:            deps.Operations,
		operationRedelivered:  deps.OperationRedelivered,
		processIdentityCheck:  deps.ProcessIdentityCheck,
		updatesAdmissionCheck: deps.UpdatesAdmissionCheck,
	}
	p.status.JobsRejected = map[string]uint64{}
	p.status.SensitiveRefusals = map[string]uint64{}
	p.updateOperatorAnchorCounts(p.currentAnchors())
	p.refreshOperatorCapability()
	return p, nil
}

// Snapshot returns a copy of the current in-memory status.
func (p *Poller) Snapshot() StatusSnapshot {
	p.statusMu.RLock()
	defer p.statusMu.RUnlock()
	out := p.status
	out.JobsRejected = make(map[string]uint64, len(p.status.JobsRejected))
	for k, v := range p.status.JobsRejected {
		out.JobsRejected[k] = v
	}
	out.SensitiveRefusals = make(map[string]uint64, len(p.status.SensitiveRefusals))
	for k, v := range p.status.SensitiveRefusals {
		out.SensitiveRefusals[k] = v
	}
	return out
}

// OperatorAuthorisationAdvertised reports whether the heartbeat
// must advertise operator-authorisation.v1 right now: at least
// one non-revoked operator anchor is provisioned and local
// policy mode is operate (loaded fresh). It is a hint for the
// server only; verification behaviour is identical either way.
func (p *Poller) OperatorAuthorisationAdvertised() bool {
	if p.currentAnchors().NonRevokedCount() == 0 {
		return false
	}
	pol, err := p.loadPolicy()
	if err != nil || pol == nil {
		return false
	}
	return pol.Mode() == policy.ModeOperate
}

// refreshOperatorCapability updates the cached status value from
// a best-effort policy load; a load failure caches false (the
// capability is omitted whenever advertisement cannot be
// justified).
func (p *Poller) refreshOperatorCapability() {
	advertised := p.OperatorAuthorisationAdvertised()
	p.statusMu.Lock()
	p.status.OperatorCapabilityAdvertised = advertised
	p.statusMu.Unlock()
}

// currentAnchors returns the operator anchor store in force
// now: the loader's fresh load when wired, else the static
// store (possibly nil, which counts as no anchor provisioned).
func (p *Poller) currentAnchors() *operatorauth.AnchorStore {
	if p.operatorAnchorLoader != nil {
		if store := p.operatorAnchorLoader(); store != nil {
			return store
		}
	}
	return p.operatorAnchors
}

func (p *Poller) updateOperatorAnchorCounts(store *operatorauth.AnchorStore) {
	var provisioned, revoked int
	if store != nil {
		provisioned, revoked = store.Counts()
	}
	p.statusMu.Lock()
	p.status.OperatorAnchorsProvisioned = uint64(provisioned)
	p.status.OperatorAnchorsRevoked = uint64(revoked)
	p.statusMu.Unlock()
}

func (p *Poller) addSensitiveAccepted() {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.SensitiveAccepted++
}

// JobCounters implements the shape of transport.StatusProvider's
// counters half: completed is always 0 in this issue (nothing
// executes), rejected is the number of verification rejections
// audited by this poller, failed is 0 (deferral is not a job
// failure). Production heartbeats do not consume this until
// execution exists; the values are honest in tests.
func (p *Poller) JobCounters() (completed, rejected, failed uint64) {
	p.statusMu.RLock()
	defer p.statusMu.RUnlock()
	var total uint64
	for _, n := range p.status.JobsRejected {
		total += n
	}
	return 0, total, 0
}

// CatalogueVersion returns the snapshot version in force, or 0.
func (p *Poller) CatalogueVersion() uint64 {
	snap := p.holder.Current()
	if snap == nil {
		return 0
	}
	return snap.Version
}

// Trigger requests an early poll (for example from a
// jobs_available heartbeat hint). It never blocks and never
// spawns a goroutine: calls during a poll or a wait coalesce
// into at most one follow-up poll, subject to the 5-second
// poll floor across all triggers.
func (p *Poller) Trigger() {
	select {
	case p.triggerCh <- struct{}{}:
	default:
	}
}

// NotifyJobsAvailable is the heartbeat jobs_available hint entry
// point: identical to Trigger, named for the wiring site.
func (p *Poller) NotifyJobsAvailable() { p.Trigger() }

func pollInterval(cfg config.Config) time.Duration {
	seconds := cfg.Polling.JobPollIntervalSeconds
	if seconds <= 0 {
		seconds = defaultJobPollSeconds
	}
	if seconds < minJobPollSeconds {
		seconds = minJobPollSeconds
	}
	if seconds > maxJobPollSeconds {
		seconds = maxJobPollSeconds
	}
	return time.Duration(seconds) * time.Second
}

func requestTimeout(cfg config.Config) time.Duration {
	seconds := cfg.Polling.RequestTimeoutSeconds
	if seconds <= 0 {
		seconds = defaultRequestTimeoutSecs
	}
	return time.Duration(seconds) * time.Second
}

func secondsOr(seconds, fallback int) time.Duration {
	if seconds <= 0 {
		seconds = fallback
	}
	return time.Duration(seconds) * time.Second
}

// loadPolicy loads the local policy fresh (once per batch, on
// first use within the batch; see batchPolicyState).
func (p *Poller) loadPolicy() (*policy.Policy, error) {
	if p.policyLoader != nil {
		return p.policyLoader()
	}
	return policy.Load(p.policyPath)
}

func (p *Poller) contracts() *catalogue.Contracts {
	if p.commandContracts != nil {
		return p.commandContracts
	}
	return catalogue.ProductionContracts()
}

// admitRate applies the pipeline rate limit step to a job that passed
// every earlier check. The bucket capacity is the contract
// rate_burst (phase 4B: 1 for sensitive commands, 5 otherwise;
// a missing contract keeps the default burst 5).
func (p *Poller) admitRate(cmd catalogue.Command, pol *policy.Policy) bool {
	contract, _ := p.contracts().Lookup(cmd.ID)
	return p.limiter.AllowBurst(p.nowFn(), cmd.ID, time.Duration(contract.RateIntervalSeconds)*time.Second,
		cmd.Risk == catalogue.RiskReadOnly, pol.MaxReadOnlyJobsPerHour(), contract.RateBurst)
}
