// Package cataloguesync implements signed catalogue synchronisation:
// conditional fetch of GET /v1/catalogue over the merged mTLS
// transport, verification exclusively through the v0.1
// catalogue.VerifyAndAccept path against the local trust directory,
// atomic installation as the local catalogue.json, last-good
// retention on every failure, and an in-memory snapshot holder that
// job verification will consume in a later issue.
//
// The server is a courier, not an authority: the transport client
// authenticates the channel and authorises nothing. Trust anchors
// are the local trust directory reload on every attempt; no server
// response can supply, replace or extend trust material. There is
// no signing or key generation here (the agent verifies only), no
// inbound listener, no execution of anything the network delivers,
// and no jobs/results/state code: sealrun serve heartbeats and
// keeps its catalogue current, and still executes nothing from the
// network.
//
// Import direction: cataloguesync -> transport, catalogue, audit,
// config, paths, rejection, buildinfo plus the standard library.
// The transport package never imports this package; serve wiring
// passes a factory across the boundary (see transport.ServeDeps).
package cataloguesync

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// Pinned bounds and defaults (issue #25; the catalogue sync interval
// default and bounds come from the configuration sibling).
const (
	maxCatalogueResponseBytes = 1 << 20 // 1 MiB, the v0.1 envelope cap

	defaultSyncIntervalSeconds = 300
	minSyncIntervalSeconds     = 60
	maxSyncIntervalSeconds     = 86400

	defaultBackoffInitialSeconds = 5
	defaultBackoffMaxSeconds     = 300

	defaultMinTriggerInterval = 60 * time.Second
	defaultGracePeriod        = 5 * time.Second
)

// Snapshot is one verified, immutable catalogue in force. A Snapshot
// and the catalogue.Catalogue inside it are immutable after
// publication: synchronisation never mutates a published snapshot
// and consumers must not mutate one either. A consumer that captured
// a Snapshot keeps seeing that exact version even if a newer
// catalogue lands mid-use; the next capture sees the new one.
type Snapshot struct {
	Catalogue     *catalogue.Catalogue // verified, immutable after publication
	Version       uint64
	PayloadSHA256 string
	SignerKeyID   string
	AcceptedAt    time.Time
}

// Holder is the in-memory catalogue snapshot holder: a single atomic
// pointer swap publishes each new snapshot. The zero value is ready
// to use, but holders must always be used through a pointer (the
// atomic pointer inside must never be copied after first use).
type Holder struct {
	ptr atomic.Pointer[Snapshot]
}

// NewHolder returns an empty holder (no catalogue accepted yet).
func NewHolder() *Holder {
	return &Holder{}
}

// Current returns the snapshot in force, or nil when none has been
// accepted or loaded yet.
func (h *Holder) Current() *Snapshot {
	if h == nil {
		return nil
	}
	return h.ptr.Load()
}

// CatalogueVersion returns the version of the snapshot in force, or
// 0 when there is none. It is the heartbeat StatusProvider
// catalogue-version half: the heartbeat always reports the snapshot
// version actually in force (or 0).
func (h *Holder) CatalogueVersion() uint64 {
	snap := h.Current()
	if snap == nil {
		return 0
	}
	return snap.Version
}

// JobCounters implements the rest of transport.StatusProvider with
// honest zeroes: this issue runs no jobs, so it reports no job
// completions, rejections or failures. Later issues feed real
// counters from their own state through the same provider shape.
func (h *Holder) JobCounters() (completed, rejected, failed uint64) {
	return 0, 0, 0
}

// publish swaps a freshly built snapshot into force. The snapshot
// must be fully constructed before the call and never mutated after.
func (h *Holder) publish(snap *Snapshot) {
	h.ptr.Store(snap)
}

// AuditWriter is the subset of the audit log the synchroniser needs.
type AuditWriter interface {
	Write(ev audit.Event) error
}

// SyncStatus is the in-memory catalogue sync status: memory only, no
// file, no inbound endpoint. LastSyncResult is one of "accepted",
// "not_modified", "rejected" (with LastSyncReasonCode set),
// "transport_failure" or "protocol_violation", and "" before the
// first attempt.
type SyncStatus struct {
	CatalogueVersion        uint64
	CatalogueSHA256         string
	SignerKeyID             string
	LastSyncAttemptAt       time.Time
	LastSyncSuccessAt       time.Time
	LastSyncResult          string
	LastSyncReasonCode      string
	ConsecutiveSyncFailures int
	NextDelay               time.Duration
}

// Syncer is the catalogue synchronisation loop: single-flight
// fetch-verify-install attempts on a schedule, with heartbeat-hint
// and explicit triggers coalesced subject to the minimum trigger
// interval. Construct with New; run with Run under the serve
// shutdown context after StartupLoad.
type Syncer struct {
	client transport.ClientOps
	audit  AuditWriter
	stderr io.Writer
	config config.Config
	nowFn  func() time.Time
	grace  time.Duration
	holder *Holder

	configDir string
	stateDir  string
	// cataloguePath is the state-directory catalogue location
	// (amendment J'); legacyCataloguePath is the pre-move
	// config-directory location, read only by the one-time
	// startup migration. Trust anchors stay in configDir.
	cataloguePath       string
	legacyCataloguePath string
	trustDir            string

	interval   time.Duration
	minTrigger time.Duration
	backoff    transport.Backoff
	jitterRand io.Reader
	triggerCh  chan struct{}
	fetchMu    sync.Mutex // single-flight: one attempt at a time

	statusMu sync.RWMutex
	status   SyncStatus

	envelopeMu   sync.RWMutex
	lastEnvelope []byte // exact bytes of the last installed envelope

	// trustStoreFunc, when set (issue #44 amendment I),
	// supplies the effective catalogue trust store per
	// attempt (bootstrap .pub set or accepted bundle set).
	// Nil loads the bootstrap trust directory exactly as
	// merged.
	trustStoreFunc func() (*catalogue.TrustStore, error)

	// revocationRevoked, when set, reports whether a role
	// anchor key is revoked (issue #45 amendment J); the
	// catalogue role check rides the acceptance pipeline.
	revocationRevoked func(role, keyID string) bool
}

// SetTrustStoreFunc installs the effective trust-store
// consulted on every sync attempt. It must return a store
// or the pinned load error (catalogue_unknown_key /
// trust_store_invalid mapping is unchanged).
func (s *Syncer) SetTrustStoreFunc(fn func() (*catalogue.TrustStore, error)) {
	s.trustStoreFunc = fn
}

// New builds a Syncer from the serve dependencies assembled by
// transport.Serve after the audit log is open and the client is
// built. A nil client or audit writer, or an empty config/state
// directory, is refused with an error — never a panic. Intervals
// come from the validated configuration (catalogue sync interval
// default 300s, bounds 60..86400s, clamped defensively here because
// a Config can also be constructed directly in tests).
func New(deps transport.ServeDeps) (*Syncer, error) {
	if deps.Client == nil {
		return nil, errors.New("cataloguesync: transport client is nil")
	}
	if deps.Audit == nil {
		return nil, errors.New("cataloguesync: audit writer is nil")
	}
	stateDir := deps.StateDir
	if stateDir == "" {
		stateDir = deps.Config.Paths.StateDir
	}
	if deps.ConfigDir == "" {
		return nil, errors.New("cataloguesync: config directory is empty")
	}
	if stateDir == "" {
		return nil, errors.New("cataloguesync: state directory is empty")
	}
	stderr := deps.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	grace := deps.GracePeriod
	if grace <= 0 {
		grace = defaultGracePeriod
	}
	initial := secondsOr(deps.Config.Polling.BackoffInitialSeconds, defaultBackoffInitialSeconds)
	maximum := secondsOr(deps.Config.Polling.BackoffMaxSeconds, defaultBackoffMaxSeconds)
	if maximum < initial {
		maximum = initial
	}
	backoff, err := transport.NewBackoff(initial, maximum, deps.BackoffRand)
	if err != nil {
		return nil, err
	}
	s := &Syncer{
		client:              deps.Client,
		audit:               deps.Audit,
		stderr:              stderr,
		config:              deps.Config,
		nowFn:               nowFn,
		grace:               grace,
		holder:              NewHolder(),
		configDir:           deps.ConfigDir,
		stateDir:            stateDir,
		cataloguePath:       configPath(stateDir, paths.CatalogueFileName),
		legacyCataloguePath: configPath(deps.ConfigDir, paths.CatalogueFileName),
		trustDir:            configPath(deps.ConfigDir, paths.TrustDirName),
		interval:            syncInterval(deps.Config),
		minTrigger:          defaultMinTriggerInterval,
		backoff:             backoff,
		jitterRand:          deps.JitterRand,
		revocationRevoked:   deps.RevocationRevoked,
		triggerCh:           make(chan struct{}, 1),
	}
	return s, nil
}

func configPath(dir, name string) string {
	return filepath.Join(dir, name)
}

func secondsOr(seconds, fallback int) time.Duration {
	if seconds <= 0 {
		seconds = fallback
	}
	return time.Duration(seconds) * time.Second
}

func syncInterval(cfg config.Config) time.Duration {
	seconds := cfg.Polling.CatalogueSyncIntervalSeconds
	if seconds <= 0 {
		seconds = defaultSyncIntervalSeconds
	}
	if seconds < minSyncIntervalSeconds {
		seconds = minSyncIntervalSeconds
	}
	if seconds > maxSyncIntervalSeconds {
		seconds = maxSyncIntervalSeconds
	}
	return time.Duration(seconds) * time.Second
}

// Holder returns the snapshot holder this synchroniser publishes to.
func (s *Syncer) Holder() *Holder {
	return s.holder
}

// Current returns the snapshot in force, or nil when none.
func (s *Syncer) Current() *Snapshot {
	return s.holder.Current()
}

// CatalogueVersion returns the snapshot version in force, or 0.
func (s *Syncer) CatalogueVersion() uint64 {
	return s.holder.CatalogueVersion()
}

// JobCounters implements transport.StatusProvider with honest
// zeroes (no jobs run in this issue).
func (s *Syncer) JobCounters() (completed, rejected, failed uint64) {
	return 0, 0, 0
}

// Status returns a copy of the current in-memory sync status.
func (s *Syncer) Status() SyncStatus {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return s.status
}

func (s *Syncer) recordAttempt(at time.Time) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.status.LastSyncAttemptAt = at
	s.status.LastSyncReasonCode = ""
}

// recordOutcome folds one attempt outcome into the status and
// returns the consecutive-failure count from before the attempt.
func (s *Syncer) recordOutcome(out attemptOutcome, at time.Time) (prevFailures int) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	prevFailures = s.status.ConsecutiveSyncFailures
	switch out.kind {
	case kindAccepted:
		s.status.LastSyncResult = "accepted"
		s.status.LastSyncSuccessAt = at
		s.status.ConsecutiveSyncFailures = 0
	case kindNotModified:
		s.status.LastSyncResult = "not_modified"
		s.status.LastSyncSuccessAt = at
		s.status.ConsecutiveSyncFailures = 0
	case kindRejected:
		s.status.LastSyncResult = "rejected"
		s.status.LastSyncReasonCode = out.reasonCode
		s.status.ConsecutiveSyncFailures++
	case kindProtocol:
		s.status.LastSyncResult = "protocol_violation"
		s.status.ConsecutiveSyncFailures++
	default:
		s.status.LastSyncResult = "transport_failure"
		s.status.ConsecutiveSyncFailures++
	}
	return prevFailures
}

func (s *Syncer) recordPublished(snap *Snapshot) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.status.CatalogueVersion = snap.Version
	s.status.CatalogueSHA256 = snap.PayloadSHA256
	s.status.SignerKeyID = snap.SignerKeyID
}

func (s *Syncer) setNextDelay(d time.Duration) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.status.NextDelay = d
}

func (s *Syncer) failures() int {
	return s.Status().ConsecutiveSyncFailures
}

func (s *Syncer) setLastEnvelope(b []byte) {
	s.envelopeMu.Lock()
	defer s.envelopeMu.Unlock()
	s.lastEnvelope = append([]byte(nil), b...)
}

func (s *Syncer) logLine(message string) {
	fmt.Fprintf(s.stderr, "sealrun serve: %s\n", message)
}
