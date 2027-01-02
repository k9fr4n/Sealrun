// The operations Manager: one mutex owns the operation state
// and the outbound update queue. Every mutation is persisted
// (atomic temp-file + fsync + rename + directory fsync)
// before the action it guards: the dispatch intention is
// fsynced before any helper contact, a terminal transition
// before its terminal update is queued, and a batch assignment
// before the batch is transmitted. Corrupt files are never
// rewritten; admissions refuse fail-closed while delivery of a
// corrupt queue stops with operations continuing locally.
package operations

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// Sentinel failures for admission gating.
var (
	// ErrStateCorrupt: operation state is corrupt; admissions
	// refuse job_state_invalid.
	ErrStateCorrupt = errors.New("operations: state corrupt")
	// ErrChannelUnavailable: the update queue/state cannot
	// accept the admission and its terminal update under the
	// reserve rule; admissions refuse
	// operation_channel_unavailable.
	ErrChannelUnavailable = errors.New("operations: channel unavailable")
	// ErrConflict: a concurrency slot or family lock is held.
	ErrConflict = errors.New("operations: conflict")
)

// ManagerConfig carries the Manager dependencies. Client and Signer
// are required only for delivery; tests inject a stub client.
type ManagerConfig struct {
	StateDir  string
	MachineID string
	Now       func() time.Time
	Client    transport.ClientOps
	Signer    func() (ed25519.PrivateKey, ed25519.PublicKey, error)
	// OnRejectedBatch, when set, reports one acknowledgement
	// batch carrying rejected updates (counts and reason
	// enumerations only, never identifiers or values).
	OnRejectedBatch func(accepted, duplicate, rejected int, reasons map[string]int)
	// OnAckMalformed, when set, reports one malformed
	// acknowledgement (sent count only).
	OnAckMalformed func(sent int)
	// AuditAggregate, when set, receives counts-only audit
	// aggregates (issue #69 iteration 2, major 1): kind is one
	// of rejected_updates / undelivered_terminals /
	// update_dropped and counts carries count + per-reason
	// enumeration counts only. The Manager throttles each kind
	// to at most once per hour; production wiring writes the
	// jobless operation_terminal aggregate audit entry from
	// it. A callback failure never breaks delivery.
	AuditAggregate func(kind string, counts map[string]int)
}

// Counters is the Manager status snapshot (bounded integers
// only; no per-target detail).
type Counters struct {
	Active          int
	UnackedTerminal int
	Queued          int
	Delivered       int64
	Rejected        int64
	Coalesced       int64
	Pending         int
	Dropped         int64
	StateCorrupt    bool
	QueueCorrupt    bool
}

// Manager owns operations-state.json and
// operations-updates.json under one mutex.
type Manager struct {
	mu        sync.Mutex
	dir       string
	machineID string
	nowFn     func() time.Time

	records   []*Record
	byID      map[string]*Record
	byJob     map[string]*Record
	entries   []QueueEntry
	stCorrupt bool
	qCorrupt  bool

	optedIn   bool
	paused404 bool

	delivering       bool
	deliveryFailures int
	nextAttemptAt    time.Time
	backoff          transport.Backoff

	lastPurge time.Time

	client          transport.ClientOps
	signer          func() (ed25519.PrivateKey, ed25519.PublicKey, error)
	onRejectedBatch func(accepted, duplicate, rejected int, reasons map[string]int)
	onAckMalformed  func(sent int)
	auditAggregate  func(kind string, counts map[string]int)
	lastAggregate   map[string]time.Time
	droppedPending  int64

	deliveredCount int64
	rejectedCount  int64
	coalescedCount int64
	droppedCount   int64

	// In-memory pending transition updates that could not
	// enqueue while the queue was full (iteration 2, minor 7).
	// Keyed by operation_id|seq. Never persisted: the derived
	// latest-state reconstruction at load (NewManager) covers
	// the restart case for a single gap snapshot.
	pending map[string]QueueEntry

	// In-memory progress-emission tracking (not persisted:
	// restarting the counters only delays the next progress
	// emission, never loses a transition).
	lastEmitAt      map[string]time.Time
	lastEmitPercent map[string]*int
	lastEmitPhase   map[string]string

	// terminalResults carries the raw family-shaped
	// terminal result for updates_install operations
	// (issue #72), consulted by buildUpdate. In memory
	// only: after a restart the executor rebuilds it from
	// the retained admitting job record plus a helper
	// re-presentation (see Executor.recoverUpdatesFamily)
	// and sets it via SetTerminalResult before retrying
	// undelivered terminals.
	terminalResults map[string]json.RawMessage
}

// NewManager loads both files fail-closed. An absent file is
// an empty store; a corrupt file sets its flag and is left
// untouched. Acknowledged terminals past the 30-day retention
// are purged at load.
func NewManager(cfg ManagerConfig) *Manager {
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	backoff, err := transport.NewBackoff(5*time.Second, 300*time.Second, nil)
	if err != nil {
		backoff, _ = transport.NewBackoff(5*time.Second, 300*time.Second, nil)
	}
	m := &Manager{
		dir:             cfg.StateDir,
		machineID:       cfg.MachineID,
		nowFn:           nowFn,
		backoff:         backoff,
		client:          cfg.Client,
		signer:          cfg.Signer,
		onRejectedBatch: cfg.OnRejectedBatch,
		onAckMalformed:  cfg.OnAckMalformed,
		auditAggregate:  cfg.AuditAggregate,
		lastAggregate:   map[string]time.Time{},
		lastEmitAt:      map[string]time.Time{},
		lastEmitPercent: map[string]*int{},
		lastEmitPhase:   map[string]string{},
		pending:         map[string]QueueEntry{},
		terminalResults: map[string]json.RawMessage{},
	}
	m.records, m.stCorrupt = loadStateFile(cfg.StateDir, cfg.MachineID)
	m.entries, m.qCorrupt = loadQueueFile(cfg.StateDir, cfg.MachineID)
	m.rebuildIndexesLocked()
	m.mu.Lock()
	m.purgeLocked(nowFn(), true)
	m.deriveMissingSnapshotsLocked(nowFn())
	m.mu.Unlock()
	return m
}

func (m *Manager) now() time.Time {
	if m.nowFn != nil {
		return m.nowFn()
	}
	return time.Now()
}

func (m *Manager) rebuildIndexesLocked() {
	m.byID = make(map[string]*Record, len(m.records))
	m.byJob = make(map[string]*Record, len(m.records))
	for _, rec := range m.records {
		m.byID[rec.OperationID] = rec
		m.byJob[rec.JobID] = rec
	}
}

// --- status and admission gates ---

// StateCorrupt reports corrupt operation state.
func (m *Manager) StateCorrupt() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stCorrupt
}

// QueueCorrupt reports a corrupt update queue.
func (m *Manager) QueueCorrupt() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.qCorrupt
}

// OptedIn reports the current server opt-in (operations_v1).
func (m *Manager) OptedIn() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.optedIn
}

// SetOptedIn records one heartbeat opt-in value. A
// false->true transition clears the 404 delivery pause.
func (m *Manager) SetOptedIn(optIn bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if optIn && !m.optedIn {
		m.paused404 = false
		m.nextAttemptAt = time.Time{}
		m.deliveryFailures = 0
	}
	m.optedIn = optIn
}

// ActiveCount counts admitted/scheduled/running/cancelling.
func (m *Manager) ActiveCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.activeCountLocked()
}

func (m *Manager) activeCountLocked() int {
	n := 0
	for _, rec := range m.records {
		switch rec.State {
		case StateAdmitted, StateScheduled, StateRunning, StateCancelling:
			n++
		}
	}
	return n
}

// UnackedTerminalCount counts terminal operations whose
// terminal update is queued, in flight, or held as an
// undelivered-terminal marker.
func (m *Manager) UnackedTerminalCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unackedTerminalLocked()
}

func (m *Manager) unackedTerminalLocked() int {
	n := 0
	for _, rec := range m.records {
		if rec.IsTerminal() && rec.LastAckedSeq < rec.TerminalSeq() {
			n++
		}
	}
	return n
}

// Counters returns the status snapshot.
func (m *Manager) Counters() Counters {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Counters{
		Active:          m.activeCountLocked(),
		UnackedTerminal: m.unackedTerminalLocked(),
		Queued:          len(m.entries),
		Delivered:       m.deliveredCount,
		Rejected:        m.rejectedCount,
		Coalesced:       m.coalescedCount,
		Pending:         len(m.pending),
		Dropped:         m.droppedCount,
		StateCorrupt:    m.stCorrupt,
		QueueCorrupt:    m.qCorrupt,
	}
}

// LockHeld reports whether a non-terminal operation holds the
// given raw lock key.
func (m *Manager) LockHeld(lockKey string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	sum := LockKeySHA256(lockKey)
	for _, rec := range m.records {
		if !rec.IsTerminal() && rec.LockKeySHA256 == sum {
			return true
		}
	}
	return false
}

// CanAdmit applies the reserve rule prospectively: the state
// must accept one more retained operation, and the queue must
// still accept one admission update plus one terminal update
// for the new operation (counting coalesceable progress as
// reclaimable) inside both caps. Corruption reports
// ErrStateCorrupt separately from capacity.
func (m *Manager) CanAdmit() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return ErrStateCorrupt
	}
	if m.qCorrupt {
		return ErrChannelUnavailable
	}
	// Purge everything purgeable before refusing: refusing new
	// work is preferred to dropping recorded work, but purged
	// proof is already acknowledged and retained past term.
	m.purgeLocked(m.now(), true)
	if len(m.records) >= MaxOperations {
		return ErrChannelUnavailable
	}
	data, err := encodeState(m.machineID, m.records)
	if err != nil {
		return ErrChannelUnavailable
	}
	// One more record of typical size must fit the 4 MiB cap.
	if len(data)+1024 > MaxStateBytes {
		return ErrChannelUnavailable
	}
	if !m.queueReserveLocked() {
		return ErrChannelUnavailable
	}
	return nil
}

func (m *Manager) queueReserveLocked() bool {
	reclaimable := 0
	for i := range m.entries {
		if isProgressEntry(m.entries, i) && m.entries[i].BatchID == nil {
			reclaimable++
		}
	}
	effective := len(m.entries) - reclaimable
	if effective+2 > MaxQueueUpdates {
		return false
	}
	data, err := encodeQueue(m.machineID, m.entries)
	if err != nil {
		return false
	}
	estimate := int64(512)
	if len(m.entries) > 0 {
		estimate = int64(len(data)) / int64(len(m.entries))
		if estimate < 256 {
			estimate = 256
		}
	}
	return int64(len(data))+2*estimate <= MaxQueueBytes
}

// --- lookups ---

// Lookup returns a clone of one operation, if known.
func (m *Manager) Lookup(operationID string) (Record, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byID[operationID]
	if !ok {
		return Record{}, false
	}
	return *rec.Clone(), true
}

// LookupByJob returns the operation admitted by a job, if any.
func (m *Manager) LookupByJob(jobID string) (Record, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byJob[jobID]
	if !ok {
		return Record{}, false
	}
	return *rec.Clone(), true
}

// List returns clones of all records in file order.
func (m *Manager) List() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Record, 0, len(m.records))
	for _, rec := range m.records {
		out = append(out, *rec.Clone())
	}
	return out
}

// --- persistence primitives ---

func (m *Manager) persistStateLocked(records []*Record) error {
	if m.stCorrupt {
		return ErrStateCorrupt
	}
	data, err := encodeState(m.machineID, records)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(m.dir, OperationsStateFileName), data); err != nil {
		return err
	}
	sorted := append([]*Record(nil), records...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].AdmittedAt != sorted[j].AdmittedAt {
			return sorted[i].AdmittedAt < sorted[j].AdmittedAt
		}
		return sorted[i].OperationID < sorted[j].OperationID
	})
	m.records = sorted
	m.rebuildIndexesLocked()
	return nil
}

func (m *Manager) persistQueueLocked(entries []QueueEntry) error {
	if m.qCorrupt {
		return ErrChannelUnavailable
	}
	data, err := encodeQueue(m.machineID, entries)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(m.dir, OperationsUpdatesFileName), data); err != nil {
		return err
	}
	m.entries = entries
	return nil
}

func (m *Manager) withRecordLocked(operationID string, mutate func(*Record)) ([]*Record, *Record, bool) {
	if _, ok := m.byID[operationID]; !ok {
		return nil, nil, false
	}
	candidate := make([]*Record, len(m.records))
	for i, rec := range m.records {
		if rec.OperationID == operationID {
			candidate[i] = rec.Clone()
			mutate(candidate[i])
		} else {
			candidate[i] = rec
		}
	}
	return candidate, m.byID[operationID], true
}

// --- creation ---

// CreateInput carries the admission facts of one operation.
type CreateInput struct {
	OperationID      string
	Family           string
	CommandID        string
	JobID            string
	CatalogueVersion uint64
	ParametersSHA256 string
	AuthorisationID  string
	// State is admitted (immediate) or scheduled (deferred
	// reboot); Phase is the matching initial phase.
	State         string
	Phase         string
	ExecuteAt     time.Time
	AdmittedAt    time.Time
	LockKeySHA256 string
	BootIDSHA256  *string
}

// CreateRecord persists a new admitted/scheduled record. It
// emits no update: the caller emits the admission transition
// after helper registration (executor step 23).
func (m *Manager) CreateRecord(in CreateInput) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return Record{}, ErrStateCorrupt
	}
	if m.qCorrupt {
		return Record{}, ErrChannelUnavailable
	}
	if !validFamily(in.Family) || !isCommandID(in.CommandID) ||
		!isUUIDv4(in.OperationID) || !isUUIDv4(in.JobID) || !isUUIDv4(in.AuthorisationID) ||
		in.CatalogueVersion < 1 || !isLowerHex64(in.ParametersSHA256) || !isLowerHex64(in.LockKeySHA256) {
		return Record{}, fmt.Errorf("operations: create input is invalid")
	}
	if in.State != StateAdmitted && in.State != StateScheduled {
		return Record{}, fmt.Errorf("operations: create state must be admitted or scheduled")
	}
	if !validPhaseFor(in.Family, in.Phase) || in.Phase == "terminal" {
		return Record{}, fmt.Errorf("operations: create phase is invalid for the family")
	}
	if in.BootIDSHA256 != nil && !isLowerHex64(*in.BootIDSHA256) {
		return Record{}, fmt.Errorf("operations: boot_id_sha256 is invalid")
	}
	if _, dup := m.byID[in.OperationID]; dup {
		return Record{}, fmt.Errorf("operations: operation_id already exists")
	}
	if _, dup := m.byJob[in.JobID]; dup {
		return Record{}, fmt.Errorf("operations: job_id already admitted")
	}
	if err := m.CanAdmitLocked(); err != nil {
		return Record{}, err
	}
	admitted := formatTime(in.AdmittedAt)
	rec := &Record{
		OperationID:      in.OperationID,
		Family:           in.Family,
		CommandID:        in.CommandID,
		JobID:            in.JobID,
		CatalogueVersion: in.CatalogueVersion,
		ParametersSHA256: in.ParametersSHA256,
		AuthorisationID:  in.AuthorisationID,
		State:            in.State,
		Phase:            in.Phase,
		Percent:          nil,
		ExecuteAt:        formatTime(in.ExecuteAt),
		AdmittedAt:       admitted,
		UpdatedAt:        admitted,
		LockKeySHA256:    in.LockKeySHA256,
		BootIDSHA256:     cloneStrPtr(in.BootIDSHA256),
		NextUpdateSeq:    1,
		LastAckedSeq:     0,
	}
	if err := validateRecordSemantics(rec); err != nil {
		return Record{}, fmt.Errorf("operations: create record invalid: %v", err)
	}
	candidate := append(append([]*Record(nil), m.records...), rec)
	if err := m.persistStateLocked(candidate); err != nil {
		return Record{}, err
	}
	return *rec.Clone(), nil
}

// CanAdmitLocked is CanAdmit for callers already holding mu.
func (m *Manager) CanAdmitLocked() error {
	if m.stCorrupt {
		return ErrStateCorrupt
	}
	if m.qCorrupt {
		return ErrChannelUnavailable
	}
	m.purgeLocked(m.now(), true)
	if len(m.records) >= MaxOperations {
		return ErrChannelUnavailable
	}
	data, err := encodeState(m.machineID, m.records)
	if err != nil {
		return ErrChannelUnavailable
	}
	if len(data)+1024 > MaxStateBytes {
		return ErrChannelUnavailable
	}
	if !m.queueReserveLocked() {
		return ErrChannelUnavailable
	}
	return nil
}

// --- intention and registration marks ---

func (m *Manager) markTimestamp(operationID string, at time.Time, apply func(*Record, string)) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return Record{}, ErrStateCorrupt
	}
	candidate, current, ok := m.withRecordLocked(operationID, func(rec *Record) {})
	if !ok {
		return Record{}, fmt.Errorf("operations: unknown operation")
	}
	_ = current
	target := candidateIndex(candidate, operationID)
	rec := candidate[target]
	if rec.IsTerminal() {
		return Record{}, fmt.Errorf("operations: operation is terminal")
	}
	atStr := formatTime(at)
	if atStr < rec.UpdatedAt {
		atStr = rec.UpdatedAt
	}
	apply(rec, atStr)
	rec.UpdatedAt = atStr
	if err := validateRecordSemantics(rec); err != nil {
		return Record{}, err
	}
	if err := m.persistStateLocked(candidate); err != nil {
		return Record{}, err
	}
	return *rec.Clone(), nil
}

func candidateIndex(records []*Record, operationID string) int {
	for i, rec := range records {
		if rec.OperationID == operationID {
			return i
		}
	}
	return -1
}

// MarkDispatchIntent persists dispatch_intent_at (fsynced
// before any helper contact) and returns the record.
func (m *Manager) MarkDispatchIntent(operationID string, at time.Time) (Record, error) {
	return m.markTimestamp(operationID, at, func(rec *Record, atStr string) {
		if rec.DispatchIntentAt == nil {
			rec.DispatchIntentAt = strPtr(atStr)
		}
	})
}

// MarkHelperRegistered persists helper_registered_at.
func (m *Manager) MarkHelperRegistered(operationID string, at time.Time) (Record, error) {
	return m.markTimestamp(operationID, at, func(rec *Record, atStr string) {
		if rec.HelperRegisteredAt == nil {
			rec.HelperRegisteredAt = strPtr(atStr)
		}
	})
}

// --- transitions and emission ---

func (m *Manager) buildUpdate(rec *Record, seq int64) Update {
	result := json.RawMessage("null")
	if rec.Family == FamilyUpdatesInstall && rec.IsTerminal() {
		// Family-shaped terminal result (issue #72): the
		// raw five-field object carried in memory (or
		// rebuilt after a restart and set via
		// SetTerminalResult) replaces the outcome object
		// in the emitted update. The stored record keeps
		// the {result, reason_code, detail} triple.
		if raw, ok := m.terminalResults[rec.OperationID]; ok && len(raw) > 0 {
			result = append(json.RawMessage(nil), raw...)
		} else if rec.Outcome != nil {
			if raw, err := json.Marshal(rec.Outcome); err == nil {
				result = raw
			}
		}
	} else if rec.Outcome != nil {
		if raw, err := json.Marshal(rec.Outcome); err == nil {
			result = raw
		}
	}
	return Update{
		OperationID: rec.OperationID,
		JobID:       rec.JobID,
		CommandID:   rec.CommandID,
		Family:      rec.Family,
		Seq:         seq,
		State:       rec.State,
		Phase:       rec.Phase,
		Percent:     cloneIntPtr(rec.Percent),
		ExecuteAt:   rec.ExecuteAt,
		UpdatedAt:   rec.UpdatedAt,
		Cancellable: rec.Family == FamilySystemReboot && rec.State == StateScheduled,
		Result:      result,
	}
}

// enqueueLocked appends (or coalesces) one update and persists
// the queue. kind is "transition" or "progress". It returns
// true when the update entered the queue. A terminal update
// that cannot fit is not enqueued: the derived
// undelivered-terminal marker on the record carries it (its
// sequence is next_update_seq-1) until space frees. A
// non-terminal transition that cannot fit is held in the
// in-memory pending map and retried whenever space frees
// (before any newer update for the same operation, preserving
// order); a progress update that cannot fit (or sits behind a
// pending transition for its operation) is dropped and counted
// — progress is supersedeable by definition. Transition
// updates are never coalesced.
func (m *Manager) enqueueLocked(update Update, kind string, at time.Time) (bool, error) {
	if m.qCorrupt {
		return false, ErrChannelUnavailable
	}
	// Flush this operation's pending backlog first so queue
	// order stays sequence order per operation.
	m.flushPendingForOpLocked(update.OperationID, at)
	if m.hasPendingForOpLocked(update.OperationID) {
		if kind == "progress" {
			m.droppedCount++
			m.droppedPending++
			return false, nil
		}
		m.pending[pendingKey(update)] = QueueEntry{
			OperationID: update.OperationID, Seq: update.Seq,
			EnqueuedAt: formatTime(at), Update: update,
		}
		return false, nil
	}
	candidate := cloneEntries(m.entries)
	coalesced := 0
	if kind == "progress" {
		// Classify against the pre-coalescence queue, then
		// rebuild without the superseded entries.
		filtered := make([]QueueEntry, 0, len(candidate))
		for i, entry := range candidate {
			if entry.OperationID == update.OperationID && entry.BatchID == nil && isProgressEntry(m.entries, i) {
				coalesced++
				continue
			}
			filtered = append(filtered, entry)
		}
		candidate = filtered
	}
	entry := QueueEntry{
		OperationID: update.OperationID,
		Seq:         update.Seq,
		EnqueuedAt:  formatTime(at),
		Attempts:    0,
		Update:      update,
	}
	// Defence in depth (issue #72 iteration 3): never
	// persist an entry the strict queue decoder would
	// reject on reload — a single poisoned entry would
	// corrupt the whole queue file.
	if err := validateUpdate(entry.Update); err != nil {
		return false, err
	}
	withNew := append(cloneEntries(candidate), entry)
	fits := len(withNew) <= MaxQueueUpdates
	if fits {
		if _, err := encodeQueue(m.machineID, withNew); err != nil {
			fits = false
		}
	}
	if !fits {
		if coalesced > 0 {
			if err := m.persistQueueLocked(candidate); err == nil {
				m.coalescedCount += int64(coalesced)
			}
		}
		if kind == "progress" {
			m.droppedCount++
			m.droppedPending++
			return false, nil
		}
		if IsTerminalState(update.State) {
			// Derived marker carries it; never pended twice.
			return false, nil
		}
		m.pending[pendingKey(update)] = entry
		return false, nil
	}
	if err := m.persistQueueLocked(withNew); err != nil {
		return false, err
	}
	m.coalescedCount += int64(coalesced)
	return true, nil
}

func pendingKey(u Update) string {
	return fmt.Sprintf("%s|%d", u.OperationID, u.Seq)
}

func (m *Manager) hasPendingForOpLocked(operationID string) bool {
	for _, entry := range m.pending {
		if entry.OperationID == operationID {
			return true
		}
	}
	return false
}

// flushPendingForOpLocked enqueues pending transitions for one
// operation in sequence order while space allows. Caller holds
// mu.
func (m *Manager) flushPendingForOpLocked(operationID string, at time.Time) {
	var mine []QueueEntry
	for _, entry := range m.pending {
		if entry.OperationID == operationID {
			mine = append(mine, entry)
		}
	}
	sort.Slice(mine, func(i, j int) bool { return mine[i].Seq < mine[j].Seq })
	for _, entry := range mine {
		candidate := append(cloneEntries(m.entries), entry)
		if len(candidate) > MaxQueueUpdates {
			return
		}
		if _, err := encodeQueue(m.machineID, candidate); err != nil {
			return
		}
		if err := m.persistQueueLocked(candidate); err != nil {
			return
		}
		delete(m.pending, pendingKey(entry.Update))
	}
}

// retryPendingLocked flushes every pending transition (used by
// DeliverOnce and the terminal-retry path).
func (m *Manager) retryPendingLocked(at time.Time) int {
	if m.qCorrupt || len(m.pending) == 0 {
		return 0
	}
	before := len(m.pending)
	ops := map[string]struct{}{}
	for _, entry := range m.pending {
		ops[entry.OperationID] = struct{}{}
	}
	for opID := range ops {
		m.flushPendingForOpLocked(opID, at)
	}
	return before - len(m.pending)
}

// aggregateDecisionLocked applies the once-per-hour-per-kind
// throttle for audit aggregates. Caller holds mu. The returned
// fire flag says the caller should invoke AuditAggregate after
// unlocking.
func (m *Manager) aggregateDecisionLocked(kind string, at time.Time) bool {
	if m.auditAggregate == nil {
		return false
	}
	if last, ok := m.lastAggregate[kind]; ok && at.Sub(last) < time.Hour {
		return false
	}
	// The throttle slot is consumed at stamp time, before the callback fires.
	m.lastAggregate[kind] = at
	return true
}

// fireAggregate invokes the aggregate callback outside the
// manager lock (audit writes must never stall admissions).
func (m *Manager) fireAggregate(kind string, counts map[string]int) {
	if m.auditAggregate != nil {
		m.auditAggregate(kind, counts)
	}
}

// transitionLockedLocked performs a validated transition on
// the stored record clone, persists state, then enqueues the
// transition update. Caller holds mu.
func (m *Manager) transitionLocked(operationID, toState, toPhase string, percent *int, outcome *Outcome, resultRaw json.RawMessage, at time.Time) (Record, error) {
	current, ok := m.byID[operationID]
	if !ok {
		return Record{}, fmt.Errorf("operations: unknown operation")
	}
	if current.IsTerminal() {
		return Record{}, fmt.Errorf("operations: terminal operation cannot transition")
	}
	if !legalTransition(current.State, toState) {
		return Record{}, fmt.Errorf("operations: illegal transition %s -> %s", current.State, toState)
	}
	if err := validateOutcomeForTransition(outcome, toState); err != nil {
		return Record{}, err
	}
	if len(resultRaw) > 0 {
		if current.Family != FamilyUpdatesInstall || !IsTerminalState(toState) ||
			!helperipc.ValidateUpdatesTerminalResult(resultRaw) {
			return Record{}, fmt.Errorf("operations: terminal result is invalid for the family")
		}
	}
	terminalTarget := IsTerminalState(toState)
	// Issue #72 iteration 3: a terminal updates_install
	// transition without its raw five-field result would
	// poison the outbound queue with an outcome-shaped
	// update the per-family decoder rejects. Refuse it
	// here so every caller goes through
	// TransitionWithResult (or the executor's fallback
	// builder).
	if current.Family == FamilyUpdatesInstall && terminalTarget && len(resultRaw) == 0 {
		return Record{}, fmt.Errorf("operations: terminal updates_install transition requires a result")
	}
	if terminalTarget {
		if toPhase != "terminal" {
			return Record{}, fmt.Errorf("operations: terminal phase must be terminal")
		}
	} else if !validPhaseFor(current.Family, toPhase) || toPhase == "terminal" {
		return Record{}, fmt.Errorf("operations: phase is invalid for the family")
	}
	if err := validatePercentStep(current.Percent, percent); err != nil {
		return Record{}, err
	}
	candidate, _, _ := m.withRecordLocked(operationID, func(rec *Record) {})
	rec := candidate[candidateIndex(candidate, operationID)]
	atStr := formatTime(at)
	if atStr < rec.UpdatedAt {
		atStr = rec.UpdatedAt
	}
	rec.State = toState
	rec.Phase = toPhase
	rec.Percent = cloneIntPtr(percent)
	rec.UpdatedAt = atStr
	seq := rec.NextUpdateSeq
	rec.NextUpdateSeq++
	if terminalTarget {
		rec.TerminalAt = strPtr(atStr)
		cloned := *outcome
		cloned.ReasonCode = cloneStrPtr(outcome.ReasonCode)
		cloned.Detail = cloneStrPtr(outcome.Detail)
		rec.Outcome = &cloned
	}
	if err := validateRecordSemantics(rec); err != nil {
		return Record{}, err
	}
	if err := m.persistStateLocked(candidate); err != nil {
		return Record{}, err
	}
	if len(resultRaw) > 0 {
		m.terminalResults[operationID] = append(json.RawMessage(nil), resultRaw...)
	}
	update := m.buildUpdate(rec, seq)
	if _, err := m.enqueueLocked(update, "transition", at); err != nil {
		// The transition is durable; a queue failure (full or
		// corrupt) leaves the update to its derived marker /
		// drop rule. Surface the record either way.
		_ = err
	}
	m.noteEmitLocked(rec, update)
	return *rec.Clone(), nil
}

func validatePercentStep(current, next *int) error {
	if current != nil && next == nil {
		return fmt.Errorf("operations: percent must not return to null after a value")
	}
	if current != nil && next != nil && *next < *current {
		return fmt.Errorf("operations: percent must not decrease")
	}
	if next != nil && (*next < 0 || *next > 100) {
		return fmt.Errorf("operations: percent is outside 0..100")
	}
	return nil
}

func (m *Manager) noteEmitLocked(rec *Record, update Update) {
	m.lastEmitAt[rec.OperationID] = timeFromSeconds(rec.UpdatedAt)
	m.lastEmitPhase[rec.OperationID] = update.Phase
	m.lastEmitPercent[rec.OperationID] = cloneIntPtr(update.Percent)
}

func timeFromSeconds(s string) time.Time {
	t, _ := parseStrictSeconds(s)
	return t
}

// Transition performs a validated state transition, persists
// it, and enqueues the transition update (never coalesced).
func (m *Manager) Transition(operationID, toState, toPhase string, percent *int, outcome *Outcome, at time.Time) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return Record{}, ErrStateCorrupt
	}
	return m.transitionLocked(operationID, toState, toPhase, percent, outcome, nil, at)
}

// TransitionWithResult is Transition for updates_install
// terminal transitions (issue #72): resultRaw is the
// strict five-field terminal result object carried into
// the emitted terminal update (the stored record keeps
// the outcome triple). An invalid result refuses the
// transition.
func (m *Manager) TransitionWithResult(operationID, toState, toPhase string, percent *int, outcome *Outcome, resultRaw json.RawMessage, at time.Time) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return Record{}, ErrStateCorrupt
	}
	return m.transitionLocked(operationID, toState, toPhase, percent, outcome, resultRaw, at)
}

// SetTerminalResult installs the raw terminal result for
// an already-terminal updates_install record (derived
// rebuild after a restart, before undelivered terminals
// are retried). The result is strictly validated.
func (m *Manager) SetTerminalResult(operationID string, raw json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byID[operationID]
	if !ok {
		return fmt.Errorf("operations: unknown operation")
	}
	if rec.Family != FamilyUpdatesInstall || !rec.IsTerminal() {
		return fmt.Errorf("operations: terminal result only for terminal updates_install records")
	}
	if !helperipc.ValidateUpdatesTerminalResult(raw) {
		return fmt.Errorf("operations: terminal result is invalid")
	}
	if m.terminalResults == nil {
		m.terminalResults = map[string]json.RawMessage{}
	}
	m.terminalResults[operationID] = append(json.RawMessage(nil), raw...)
	return nil
}

// TerminalUpdateQueued reports whether the record's
// terminal update is already in the outbound queue.
func (m *Manager) TerminalUpdateQueued(operationID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.byID[operationID]
	if !ok || !rec.IsTerminal() {
		return false
	}
	seq := rec.TerminalSeq()
	for _, entry := range m.entries {
		if entry.OperationID == operationID && entry.Seq == seq {
			return true
		}
	}
	return false
}

// EmitTransition allocates the next sequence for the record's
// current state and enqueues it as a transition update. Used
// for the scheduled-admission update (seq 1) where creation
// itself is the transition.
func (m *Manager) EmitTransition(operationID string, at time.Time) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return Record{}, ErrStateCorrupt
	}
	current, ok := m.byID[operationID]
	if !ok {
		return Record{}, fmt.Errorf("operations: unknown operation")
	}
	candidate, _, _ := m.withRecordLocked(operationID, func(rec *Record) {})
	rec := candidate[candidateIndex(candidate, operationID)]
	seq := rec.NextUpdateSeq
	rec.NextUpdateSeq++
	if err := validateRecordSemantics(rec); err != nil {
		return Record{}, err
	}
	if err := m.persistStateLocked(candidate); err != nil {
		return Record{}, err
	}
	_ = current
	update := m.buildUpdate(rec, seq)
	if _, err := m.enqueueLocked(update, "transition", at); err != nil {
		_ = err
	}
	m.noteEmitLocked(rec, update)
	return *rec.Clone(), nil
}

// Progress records backend progress for a future family
// backend: phase changes emit (any family), percent changes
// of at least 5 points or 60s elapsed emit for
// updates_install, and emission is rate-limited to one per
// operation per 5 seconds. The record's phase/percent always
// advance (persisted); an unemitted progress call is simply
// coalesced by the queue rules. Percent regression and
// null-after-value are refused.
func (m *Manager) Progress(operationID, phase string, percent *int, at time.Time) (emitted bool, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return false, ErrStateCorrupt
	}
	current, ok := m.byID[operationID]
	if !ok {
		return false, fmt.Errorf("operations: unknown operation")
	}
	if current.IsTerminal() {
		return false, fmt.Errorf("operations: operation is terminal")
	}
	if !validPhaseFor(current.Family, phase) || phase == "terminal" {
		return false, fmt.Errorf("operations: phase is invalid for the family")
	}
	if err := validatePercentStep(current.Percent, percent); err != nil {
		return false, err
	}
	phaseChanged := phase != current.Phase
	percentChanged := !intPtrEqual(current.Percent, percent)
	if !phaseChanged && !percentChanged {
		return false, nil
	}
	// Emission decision against the last emitted update.
	emit := false
	lastAt, haveLast := m.lastEmitAt[operationID]
	if !haveLast {
		emit = true
	} else if phaseChanged {
		emit = true
	} else if current.Family == FamilyUpdatesInstall {
		lastPct := m.lastEmitPercent[operationID]
		if percent != nil && lastPct != nil {
			delta := *percent - *lastPct
			if delta < 0 {
				delta = -delta
			}
			if delta >= 5 {
				emit = true
			}
		}
		if at.Sub(lastAt) >= 60*time.Second {
			emit = true
		}
	}
	if emit && haveLast && at.Sub(lastAt) < 5*time.Second {
		emit = false
	}
	candidate, _, _ := m.withRecordLocked(operationID, func(rec *Record) {})
	rec := candidate[candidateIndex(candidate, operationID)]
	atStr := formatTime(at)
	if atStr < rec.UpdatedAt {
		atStr = rec.UpdatedAt
	}
	rec.Phase = phase
	rec.Percent = cloneIntPtr(percent)
	rec.UpdatedAt = atStr
	if err := validateRecordSemantics(rec); err != nil {
		return false, err
	}
	if err := m.persistStateLocked(candidate); err != nil {
		return false, err
	}
	if !emit {
		return false, nil
	}
	// Allocate a sequence for the emitted progress update.
	candidate2, _, _ := m.withRecordLocked(operationID, func(r *Record) {})
	rec2 := candidate2[candidateIndex(candidate2, operationID)]
	seq := rec2.NextUpdateSeq
	rec2.NextUpdateSeq++
	if err := m.persistStateLocked(candidate2); err != nil {
		return false, err
	}
	update := m.buildUpdate(rec2, seq)
	queued, err := m.enqueueLocked(update, "progress", at)
	if err != nil {
		return false, err
	}
	if queued {
		m.noteEmitLocked(rec2, update)
	}
	return queued, nil
}

func intPtrEqual(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// ApplyHelperState adopts one helper presentation (state,
// phase, percent, terminal reason). A state change goes
// through the validated transition table; a same-state phase
// or percent change persists and emits progress. Percent
// regression is refused (the caller keeps the prior values).
func (m *Manager) ApplyHelperState(operationID, state, phase string, percent *int, reasonCode string, detail string, at time.Time) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return Record{}, ErrStateCorrupt
	}
	current, ok := m.byID[operationID]
	if !ok {
		return Record{}, fmt.Errorf("operations: unknown operation")
	}
	if current.IsTerminal() {
		return *current.Clone(), nil
	}
	if state == "" {
		state = current.State
	}
	if phase == "" {
		phase = current.Phase
	}
	if state == current.State {
		// Same-state adoption: phase/percent only.
		if !validPhaseFor(current.Family, phase) || phase == "terminal" {
			return Record{}, fmt.Errorf("operations: phase is invalid for the family")
		}
		if err := validatePercentStep(current.Percent, percent); err != nil {
			return Record{}, err
		}
		if phase == current.Phase && intPtrEqual(current.Percent, percent) {
			return *current.Clone(), nil
		}
		candidate, _, _ := m.withRecordLocked(operationID, func(rec *Record) {})
		rec := candidate[candidateIndex(candidate, operationID)]
		atStr := formatTime(at)
		if atStr < rec.UpdatedAt {
			atStr = rec.UpdatedAt
		}
		rec.Phase = phase
		rec.Percent = cloneIntPtr(percent)
		rec.UpdatedAt = atStr
		if err := validateRecordSemantics(rec); err != nil {
			return Record{}, err
		}
		if err := m.persistStateLocked(candidate); err != nil {
			return Record{}, err
		}
		// Emit as progress (phase change within a state).
		candidate2, _, _ := m.withRecordLocked(operationID, func(r *Record) {})
		rec2 := candidate2[candidateIndex(candidate2, operationID)]
		seq := rec2.NextUpdateSeq
		rec2.NextUpdateSeq++
		if err := m.persistStateLocked(candidate2); err != nil {
			return *rec2.Clone(), nil
		}
		update := m.buildUpdate(rec2, seq)
		if queued, err := m.enqueueLocked(update, "progress", at); err == nil && queued {
			m.noteEmitLocked(rec2, update)
		}
		if out, ok := m.byID[operationID]; ok {
			return *out.Clone(), nil
		}
		return *rec2.Clone(), nil
	}
	// State change.
	var outcome *Outcome
	if IsTerminalState(state) {
		outcome = &Outcome{Result: outcomeResultForState(state)}
		if state == StateFailed || state == StateOutcomeUnknown {
			code := reasonCode
			if !IsReasonCode(code) {
				code = "execution_failed"
			}
			outcome.ReasonCode = &code
		}
		// Detail token: a valid presented token is adopted,
		// an invalid one is dropped (null), never stored.
		// A cancelled system_reboot adoption with no token
		// carries the pinned "cancelled" detail.
		d := detail
		if !isDetailToken(d) {
			d = ""
		}
		if d == "" && state == StateCancelled && current.Family == FamilySystemReboot {
			d = "cancelled"
		}
		if isDetailToken(d) {
			outcome.Detail = &d
		}
	}
	return m.transitionLocked(operationID, state, phase, percent, outcome, nil, at)
}

// RetryUndeliveredTerminals enqueues held terminal updates
// (derived markers) whenever queue space has freed. It
// returns how many were enqueued.
func (m *Manager) RetryUndeliveredTerminals(at time.Time) int {
	m.mu.Lock()
	n := m.retryTerminalsLocked(at)
	// Counts-only audit aggregates (major 1), each kind
	// throttled to once per hour; fired after unlocking.
	queued := map[[2]any]bool{}
	for _, e := range m.entries {
		queued[[2]any{e.OperationID, e.Seq}] = true
	}
	markers := 0
	for _, rec := range m.records {
		if rec.IsTerminal() && rec.LastAckedSeq < rec.TerminalSeq() &&
			!queued[[2]any{rec.OperationID, rec.TerminalSeq()}] {
			markers++
		}
	}
	fireUndelivered := markers > 0 && m.aggregateDecisionLocked("undelivered_terminals", at)
	fireDropped := m.droppedPending > 0 && m.aggregateDecisionLocked("update_dropped", at)
	droppedCount := int(m.droppedPending)
	if fireDropped {
		m.droppedPending = 0
	}
	m.mu.Unlock()
	if fireUndelivered {
		m.fireAggregate("undelivered_terminals", map[string]int{"count": markers})
	}
	if fireDropped {
		m.fireAggregate("update_dropped", map[string]int{"count": droppedCount})
	}
	return n
}

func (m *Manager) retryTerminalsLocked(at time.Time) int {
	if m.qCorrupt {
		return 0
	}
	m.retryPendingLocked(at)
	queued := map[[2]any]bool{}
	for _, e := range m.entries {
		queued[[2]any{e.OperationID, e.Seq}] = true
	}
	n := 0
	for _, rec := range m.records {
		if !rec.IsTerminal() {
			continue
		}
		seq := rec.TerminalSeq()
		if rec.LastAckedSeq >= seq {
			continue
		}
		if queued[[2]any{rec.OperationID, seq}] {
			continue
		}
		update := m.buildUpdate(rec, seq)
		if ok, err := m.enqueueLocked(update, "transition", at); err == nil && ok {
			n++
			m.noteEmitLocked(rec, update)
		}
	}
	return n
}

// --- purge ---

// Purge removes terminal operations retained more than 30
// days whose terminal update has been acknowledged. It runs
// at most once per hour (the load-time purge is forced).
func (m *Manager) Purge(at time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.lastPurge.IsZero() && at.Sub(m.lastPurge) < time.Hour {
		return 0
	}
	return m.purgeLocked(at, false)
}

func (m *Manager) purgeLocked(at time.Time, force bool) int {
	if m.stCorrupt {
		return 0
	}
	if !force && !m.lastPurge.IsZero() && at.Sub(m.lastPurge) < time.Hour {
		return 0
	}
	kept := make([]*Record, 0, len(m.records))
	removed := 0
	for _, rec := range m.records {
		if rec.IsTerminal() && rec.TerminalAt != nil && rec.LastAckedSeq >= rec.TerminalSeq() {
			if termAt, ok := parseStrictSeconds(*rec.TerminalAt); ok && at.After(termAt.Add(30*24*time.Hour)) {
				removed++
				continue
			}
		}
		kept = append(kept, rec)
	}
	if removed == 0 {
		if force {
			m.lastPurge = at
		}
		return 0
	}
	if err := m.persistStateLocked(kept); err != nil {
		return 0
	}
	m.lastPurge = at
	return removed
}

// deriveMissingSnapshotsLocked reconstructs one latest-state
// snapshot update for each non-terminal operation whose latest
// allocated sequence is neither acknowledged nor queued
// (iteration 2, minor 7): a transition that could not enqueue
// while the queue was full leaves exactly this gap when the
// pending map is lost at restart. Intermediate transitions in
// a longer full-queue gap remain lost (counted as dropped
// progress-class loss at runtime); the snapshot carries the
// record's current state at the latest sequence. Caller holds
// mu.
func (m *Manager) deriveMissingSnapshotsLocked(at time.Time) {
	if m.stCorrupt || m.qCorrupt {
		return
	}
	queued := map[[2]any]bool{}
	for _, e := range m.entries {
		queued[[2]any{e.OperationID, e.Seq}] = true
	}
	for _, rec := range m.records {
		if rec.IsTerminal() {
			continue
		}
		latest := rec.TerminalSeq()
		if latest < 1 || latest <= rec.LastAckedSeq {
			continue
		}
		if queued[[2]any{rec.OperationID, latest}] {
			continue
		}
		if _, err := m.enqueueLocked(m.buildUpdate(rec, latest), "transition", at); err != nil {
			continue
		}
	}
}

// HelperPresentation is one helper-state adoption used by
// recovery reconciliation.
type HelperPresentation struct {
	State      string
	Phase      string
	Percent    *int
	ReasonCode string
	Detail     string
}

// ReconcileDeps carries the injected recovery seams:
// presentation query (only where an in-memory presentation
// exists) and the boot-identity hash, plus the audit callback
// fired once per terminal transition recovery makes.
type ReconcileDeps struct {
	BootIDHash func() (string, error)
	Query      func(rec Record) (*HelperPresentation, bool)
	Audit      func(rec Record)
}

// Reconcile applies the per-family crash/restart recovery
// table (issue #69) to every non-terminal operation. It never
// re-emits an action: the only helper contact is an idempotent
// status query where a presentation exists. Raw parameters
// are deliberately not stored agent-side, so an operation
// without a dispatch intention cannot be re-registered after a
// restart and ends failed/operator_authorisation_expired --
// an honest limitation, never a silent re-emission.
//
// Locking (iteration 2, minor 8): Reconcile never holds the
// manager mutex across helper queries or audit callbacks. It
// snapshots records, queries unlocked, and applies each
// transition through the public locking Manager methods.
func (m *Manager) Reconcile(at time.Time, deps ReconcileDeps) {
	if m.StateCorrupt() {
		return
	}
	var bootHash string
	if deps.BootIDHash != nil {
		if h, err := deps.BootIDHash(); err == nil {
			bootHash = h
		}
	}
	for _, snap := range m.List() {
		if !snap.IsTerminal() {
			m.reconcileOne(snap.OperationID, at, deps, bootHash)
		}
	}
}

func (m *Manager) reconcileOne(operationID string, at time.Time, deps ReconcileDeps, bootHash string) {
	auditOut := func(out Record) {
		if deps.Audit != nil && out.IsTerminal() {
			deps.Audit(out)
		}
	}
	rec, ok := m.Lookup(operationID)
	if !ok || rec.IsTerminal() {
		return
	}
	// updates_install recovery is executor-owned (issue
	// #72): it reconstructs the presentation from the
	// retained admitting job record and reconciles
	// per-item, before this generic pass runs.
	if rec.Family == FamilyUpdatesInstall {
		return
	}
	// No dispatch intention: registration cannot be resumed
	// after a restart without the parameters/envelope (never
	// stored agent-side). No effect has occurred: failed.
	if rec.DispatchIntentAt == nil {
		if out, err := m.Transition(operationID, StateFailed, "terminal", rec.Percent,
			&Outcome{Result: "failed", ReasonCode: strPtr("operator_authorisation_expired")}, at); err == nil {
			auditOut(out)
		}
		return
	}
	// Scheduled reboot at/past execute_at: helper proof where a
	// presentation exists, else the boot-identity proof (shared
	// with PollAll via BootProof).
	if rec.Family == FamilySystemReboot && rec.State == StateScheduled {
		executeAt, ok := parseStrictSeconds(rec.ExecuteAt)
		if !ok || at.Before(executeAt) {
			return // future: remains scheduled; polling resumes
		}
		if deps.Query != nil {
			if pres, found := deps.Query(rec); found && pres != nil && pres.State != "" {
				if out, err := m.applyPresentation(operationID, pres, at); err == nil {
					auditOut(out)
					return
				}
			}
		}
		if out, handled, err := m.BootProof(operationID, at, bootHash); handled {
			if err == nil {
				auditOut(out)
			}
			return
		}
		return
	}
	if rec.Family == FamilySystemReboot && rec.State == StateRunning && rec.Phase == "awaiting_return" {
		if out, handled, err := m.BootProof(operationID, at, bootHash); handled && err == nil {
			auditOut(out)
			return
		}
	}
	// Running/cancelling (and admitted with intention): query
	// the helper where a presentation exists; proof is adopted,
	// anything else is outcome_unknown. In this process a
	// presentation exists only for operations admitted by this
	// process; after a restart it does not, and the intention
	// without proof is honestly outcome_unknown.
	if deps.Query != nil {
		if pres, found := deps.Query(rec); found && pres != nil && pres.State != "" {
			if out, err := m.applyPresentation(operationID, pres, at); err == nil {
				auditOut(out)
				return
			}
			if rec.State == StateRunning {
				return
			}
		}
	}
	if out, err := m.Transition(operationID, StateOutcomeUnknown, "terminal", rec.Percent,
		&Outcome{Result: "outcome_unknown", ReasonCode: strPtr("execution_failed")}, at); err == nil {
		auditOut(out)
	}
}

// applyPresentation adopts one helper presentation through the
// public locking ApplyHelperState, substituting the record's
// percent when the presentation carries none.
func (m *Manager) applyPresentation(operationID string, pres *HelperPresentation, at time.Time) (Record, error) {
	percent := pres.Percent
	if percent == nil {
		if rec, ok := m.Lookup(operationID); ok {
			percent = rec.Percent
		}
	}
	return m.ApplyHelperState(operationID, pres.State, pres.Phase, percent, pres.ReasonCode, pres.Detail, at)
}

// BootProof applies the system_reboot boot-identity proof for
// one operation (shared by Reconcile and PollAll so the two
// paths cannot diverge): scheduled at/past execute_at, or
// running in awaiting_return. Changed hash proves the reboot
// (scheduled passes through running/verifying_boot, since the
// transition table has no direct scheduled->succeeded edge);
// unchanged inside the proof window stays awaiting_return;
// unchanged past execute_at+1800s is outcome_unknown. handled
// reports applicability; an empty currentHash never proves a
// change.
func (m *Manager) BootProof(operationID string, at time.Time, currentHash string) (Record, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stCorrupt {
		return Record{}, false, ErrStateCorrupt
	}
	rec, ok := m.byID[operationID]
	if !ok {
		return Record{}, false, fmt.Errorf("operations: unknown operation")
	}
	return m.bootProofLocked(rec, at, currentHash)
}

func (m *Manager) bootProofLocked(rec *Record, at time.Time, currentHash string) (Record, bool, error) {
	if rec.Family != FamilySystemReboot || rec.IsTerminal() {
		return Record{}, false, nil
	}
	executeAt, ok := parseStrictSeconds(rec.ExecuteAt)
	if !ok {
		return Record{}, false, nil
	}
	applicable := (rec.State == StateScheduled && !at.Before(executeAt)) ||
		(rec.State == StateRunning && rec.Phase == "awaiting_return")
	if !applicable {
		return Record{}, false, nil
	}
	changed := currentHash != "" && rec.BootIDSHA256 != nil && currentHash != *rec.BootIDSHA256
	if changed {
		if rec.State == StateScheduled {
			if _, err := m.transitionLocked(rec.OperationID, StateRunning, "verifying_boot", rec.Percent, nil, nil, at); err != nil {
				return Record{}, true, err
			}
		}
		out, err := m.transitionLocked(rec.OperationID, StateSucceeded, "terminal", rec.Percent,
			&Outcome{Result: "succeeded", Detail: strPtr("rebooted")}, nil, at)
		return out, true, err
	}
	if at.After(executeAt.Add(RebootProofWindow)) {
		out, err := m.transitionLocked(rec.OperationID, StateOutcomeUnknown, "terminal", rec.Percent,
			&Outcome{Result: "outcome_unknown", ReasonCode: strPtr("execution_timeout"), Detail: strPtr("reboot_not_proven")}, nil, at)
		return out, true, err
	}
	if rec.State == StateScheduled {
		out, err := m.transitionLocked(rec.OperationID, StateRunning, "awaiting_return", rec.Percent, nil, nil, at)
		return out, true, err
	}
	// Already awaiting_return inside the window: stays.
	return *rec.Clone(), true, nil
}
