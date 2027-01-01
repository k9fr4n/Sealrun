// The transmission loop: one goroutine, one POST in flight, FIFO
// by (finished_at, job_id), byte-identical retries from the stored
// envelope, the exact pinned server-response table, persisted
// exponential-backoff attempts with full jitter and Retry-After,
// queue-full pausing of job fetching with hysteresis, and the
// audit-correlation rules (which outcomes are audited, and which
// are deliberately not). All transport, signing-key, record,
// acknowledgement and audit inputs arrive through caller-side
// interfaces; this package imports rejection only.
package results

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Pinned attempt parameters.
const (
	attemptTimeout = 30 * time.Second
	backoffInitial = 5 * time.Second
	backoffMax     = 300 * time.Second
	retryAfterMin  = 30 * time.Second
)

// ErrUntrusted marks a transport failure caused by server
// certificate validation (the caller-side poster maps its mTLS
// client's untrusted classification onto this sentinel). It is the
// authentication-failure row of the response table, together with
// HTTP 401/403.
var ErrUntrusted = errors.New("results: server is untrusted")

// Response is one HTTP response as the poster saw it. A non-nil
// error from PostResult means no HTTP response was received
// (transport failure); the body of a received response is returned
// bounded by the poster's own cap, and results enforces the 4 KiB
// acknowledgement cap itself before parsing.
type Response struct {
	StatusCode int
	Body       []byte
	RetryAfter string
}

// Poster is the caller-side HTTP transport boundary: one POST of
// the stored envelope bytes to /v1/jobs/{job_id}/result on the
// pinned mTLS client. Tests fake only this boundary (and use real
// loopback HTTP servers where feasible).
type Poster interface {
	PostResult(ctx context.Context, jobID string, envelope []byte) (Response, error)
}

// RecordSource is the caller-side view of the job store used for
// startup reconciliation and pending-in-record retries. The cli
// adapter implements it over the real jobstate store.
type RecordSource interface {
	// GetRecord returns one record view by job_id.
	GetRecord(jobID string) (RecordView, bool, error)
	// ListUnacknowledged returns terminal records whose
	// result_acked_at is not set.
	ListUnacknowledged() ([]RecordView, error)
}

// AckFunc persists result_acked_at for one job (the only writer
// is this package's acknowledgement path, mediated by the caller).
type AckFunc func(jobID string, at time.Time) error

// AuditEvent mirrors the 14-field audit schema. The caller appends
// it to the real audit log through AuditAppend.
type AuditEvent struct {
	SchemaVersion    int
	TS               string
	JobID            string
	Event            string
	CommandID        string
	CatalogueVersion uint64
	SignerKeyID      string
	ParameterNames   []string
	ParametersSHA256 string
	Status           string
	ReasonCode       string
	ExitCode         int
	DurationMs       int64
	AgentVersion     string
}

// AuditAppend appends one result_transmission entry. A failure
// pauses transmission and job fetching; an acknowledgement already
// persisted stands (documented honesty limit).
type AuditAppend func(ev AuditEvent) error

// Config carries the Transmitter's caller-supplied dependencies.
// Zero Now/Sleep/BackoffRand take production defaults (system
// clock, a real ctx/notify-aware timer, crypto/rand). OnFetchPause,
// when set, is called synchronously on every fetching-pause
// transition; it must not block and must not call back into the
// Transmitter.
type Config struct {
	QueueDir   string
	MachineID  string
	SigningKey ed25519.PrivateKey
	// SignerProvider, when set (issue #44 amendment I),
	// supplies the current signing key per Enqueue from
	// the atomic holder, so signing switches at the
	// identity commit instant. Nil uses SigningKey exactly
	// as merged. QueuePubProvider likewise supplies every
	// acceptable signer pubkey for queue validation
	// (active plus retiring generation).
	SignerProvider   func() (ed25519.PrivateKey, error)
	QueuePubProvider func() []ed25519.PublicKey
	Poster           Poster
	Source           RecordSource
	Ack              AckFunc
	AuditAppend      AuditAppend
	AgentVersion     string
	Stderr           io.Writer
	Now              func() time.Time
	Sleep            func(ctx context.Context, d time.Duration) bool
	BackoffRand      io.Reader
	OnFetchPause     func(paused bool)
}

// Transmitter owns the queue, the single in-flight POST loop and
// the fetching-pause state. Construct with NewTransmitter, call
// Reconcile before polling starts, then Run under the serve
// context. Enqueue is safe for concurrent use by job workers.
type Transmitter struct {
	queue          *Queue
	machineID      string
	priv           ed25519.PrivateKey
	pub            ed25519.PublicKey
	keyID          string
	signerProvider func() (ed25519.PrivateKey, error)
	poster         Poster
	source         RecordSource
	ack            AckFunc
	auditAppend    AuditAppend
	agentVer       string
	stderr         io.Writer
	nowFn          func() time.Time
	sleepFn        func(ctx context.Context, d time.Duration) bool
	backoffRand    io.Reader
	onFetch        func(paused bool)

	notify chan struct{}

	mu                  sync.Mutex
	reconciled          bool
	invalidPaused       bool
	auditPaused         bool
	authPaused          bool
	queueFull           bool
	fetchPaused         bool
	oversizeQuarantined map[string]bool
	ackedPendingDelete  map[string]bool
}

// NewTransmitter validates dependencies and the signing key. A
// missing or invalid identity key is identity_invalid here; the
// managed-mode startup path additionally refuses exit 3 before
// any polling (see the cli preflight), because the agent must not
// execute jobs whose results it cannot sign.
func NewTransmitter(cfg Config) (*Transmitter, error) {
	if cfg.QueueDir == "" {
		return nil, errors.New("results: queue directory is empty")
	}
	if !isUUIDv4(cfg.MachineID) {
		return nil, identityInvalid("machine_id is not a canonical UUIDv4")
	}
	pub, keyID, err := ValidateSigningKey(cfg.SigningKey)
	if err != nil {
		return nil, err
	}
	if cfg.Poster == nil {
		return nil, errors.New("results: poster is nil")
	}
	if cfg.Source == nil {
		return nil, errors.New("results: record source is nil")
	}
	if cfg.Ack == nil {
		return nil, errors.New("results: ack persister is nil")
	}
	if cfg.AuditAppend == nil {
		return nil, errors.New("results: audit append is nil")
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = io.Discard
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	queue := NewQueue(cfg.QueueDir, cfg.MachineID, pub)
	if cfg.QueuePubProvider != nil {
		queue.SetPubProvider(cfg.QueuePubProvider)
	}
	t := &Transmitter{
		queue:               queue,
		machineID:           cfg.MachineID,
		priv:                append(ed25519.PrivateKey(nil), cfg.SigningKey...),
		pub:                 pub,
		keyID:               keyID,
		signerProvider:      cfg.SignerProvider,
		poster:              cfg.Poster,
		source:              cfg.Source,
		ack:                 cfg.Ack,
		auditAppend:         cfg.AuditAppend,
		agentVer:            cfg.AgentVersion,
		stderr:              stderr,
		nowFn:               nowFn,
		sleepFn:             cfg.Sleep,
		backoffRand:         cfg.BackoffRand,
		onFetch:             cfg.OnFetchPause,
		notify:              make(chan struct{}, 1),
		oversizeQuarantined: map[string]bool{},
		ackedPendingDelete:  map[string]bool{},
	}
	return t, nil
}

func (t *Transmitter) now() time.Time { return t.nowFn() }

func (t *Transmitter) nowTrunc() time.Time {
	return t.now().UTC().Truncate(time.Second)
}

// MachineKeyID returns the machine fingerprint used as keyid and
// as signer_key_id on result_transmission audit entries.
func (t *Transmitter) MachineKeyID() string { return t.keyID }

// FetchPaused reports whether job fetching is currently paused
// (invalid queue state, audit-append failure, authentication
// pause, or queue full).
func (t *Transmitter) FetchPaused() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.fetchPaused
}

func (t *Transmitter) signal() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// sleep waits via the injected sleeper or a real timer that also
// wakes on notify (enqueue/ack signals). It returns false when ctx
// is done.
func (t *Transmitter) sleep(ctx context.Context, d time.Duration) bool {
	if t.sleepFn != nil {
		return t.sleepFn(ctx, d)
	}
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.notify:
		return true
	case <-timer.C:
		return true
	}
}

// updateFetchLocked recomputes the fetching-pause state and fires
// the callback on a transition. Caller holds mu.
func (t *Transmitter) updateFetchLocked() {
	paused := t.invalidPaused || t.auditPaused || t.authPaused || t.queueFull
	if paused == t.fetchPaused {
		return
	}
	t.fetchPaused = paused
	if t.onFetch != nil {
		t.onFetch(paused)
	}
}

// maybeResumeQueueFullLocked lifts the queue-full fetching pause
// at the pinned hysteresis (at most 96 entries and 48 MiB). The
// transition back is a stderr diagnostic, not an audit entry.
func (t *Transmitter) maybeResumeQueueFullLocked() {
	if !t.queueFull {
		return
	}
	if t.queue.Count() <= ResumeEntries && t.queue.Total() <= ResumeBytes {
		t.queueFull = false
		fmt.Fprintf(t.stderr, "sealrun serve: result queue space available; job fetching resumed\n")
		t.updateFetchLocked()
	}
}

// invalidPauseLocked enters the fail-closed invalid state once.
func (t *Transmitter) invalidPauseLocked(reason string) {
	if !t.invalidPaused {
		t.invalidPaused = true
		fmt.Fprintf(t.stderr, "sealrun serve: %s: %s; result transmission and job fetching paused\n", rejection.CodeJobStateInvalid, reason)
	}
	t.updateFetchLocked()
}

// auditLocked appends one result_transmission entry with the
// pinned field mapping. Caller holds mu. An append failure pauses
// transmission and fetching (the acknowledgement it belonged to,
// if any, already stands).
func (t *Transmitter) auditLocked(ev AuditEvent) error {
	ev.SchemaVersion = 2
	ev.Event = "result_transmission"
	ev.TS = t.now().UTC().Format(time.RFC3339Nano)
	ev.SignerKeyID = t.keyID
	if t.signerProvider != nil {
		// Amendment I: after a key swap the audit signer is
		// the key that actually signed this result (the
		// queued envelope's keyid), never a mixed pair.
		if e := t.queue.entries[ev.JobID]; e != nil {
			if _, kid, _, derr := decodeEnvelope(e.Envelope); derr == nil {
				ev.SignerKeyID = kid
			}
		}
	}
	ev.ParameterNames = []string{}
	ev.ParametersSHA256 = ""
	ev.AgentVersion = t.agentVer
	if ev.DurationMs < 0 {
		ev.DurationMs = 0
	}
	if err := t.auditAppend(ev); err != nil {
		if !t.auditPaused {
			t.auditPaused = true
			fmt.Fprintf(t.stderr, "sealrun serve: %s: result transmission audit entry could not be appended; transmission and job fetching paused\n", rejection.CodeAuditUnavailable)
		}
		t.updateFetchLocked()
		return err
	}
	return nil
}

// Reconcile makes the job records and the queue agree, applying
// the pinned seven-row table. It must run after job-state crash
// recovery and before any polling. A job_state_invalid result
// leaves the transmitter (and fetching) paused fail-closed with
// nothing deleted beyond stale .tmp-* write leftovers; the error
// is returned for diagnostics.
func (t *Transmitter) Reconcile() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.reconciled {
		return nil
	}
	t.reconciled = true
	if err := t.queue.Load(t.stderr); err != nil {
		t.invalidPauseLocked("result queue is invalid")
		return err
	}
	// Rows keyed by queue entry: orphan, non-terminal-present,
	// acked-present (delete, transmit nothing), unacked-present
	// (keep; cross-check against the record).
	for _, entry := range t.queue.Entries() {
		view, ok, err := t.source.GetRecord(entry.JobID)
		if err != nil {
			t.invalidPauseLocked("job record for a queued result cannot be read")
			return invalidState("record source failed during reconciliation")
		}
		if !ok {
			t.invalidPauseLocked(fmt.Sprintf("orphan result queue entry %s has no job record", entry.JobID))
			return invalidState("orphan result queue entry %s", entry.JobID)
		}
		if !IsTerminal(view.State) {
			t.invalidPauseLocked(fmt.Sprintf("result queue entry %s belongs to a non-terminal record", entry.JobID))
			return invalidState("result queue entry %s belongs to a non-terminal record", entry.JobID)
		}
		if view.ResultAcked {
			if err := t.queue.removeEntry(entry.JobID); err != nil {
				t.invalidPauseLocked("acknowledged queue entry cannot be deleted")
				return err
			}
			continue
		}
		if err := t.crossCheckLocked(entry, view); err != nil {
			t.invalidPauseLocked(err.Error())
			return err
		}
	}
	// Terminal unacknowledged without an entry: enqueue, subject
	// to bounds (a full queue leaves the result pending in its
	// record).
	pending, err := t.source.ListUnacknowledged()
	if err != nil {
		t.invalidPauseLocked("unacknowledged records cannot be listed")
		return invalidState("record source failed during reconciliation")
	}
	sortRecordViews(pending)
	for _, view := range pending {
		if t.queue.has(view.JobID) {
			continue
		}
		if _, err := t.enqueueRecordLocked(view); err != nil {
			t.pendingEnqueueErrLocked(view.JobID, err)
		}
	}
	if t.queue.Count() >= MaxQueueEntries || t.queue.Total() >= MaxQueueBytes {
		t.queueFull = true
	}
	t.updateFetchLocked()
	return nil
}

// crossCheckLocked verifies a queued entry still matches its
// terminal record exactly (rebuilt payload hash included).
func (t *Transmitter) crossCheckLocked(entry *Entry, view RecordView) error {
	if view.MachineID != entry.MachineID || view.CommandID != entry.CommandID ||
		view.CatalogueVersion != entry.CatalogueVersion || view.Result.FinishedAt != entry.FinishedAt {
		return invalidState("queue entry %s does not match its job record", entry.JobID)
	}
	_, raw, err := buildPayload(view, t.machineID)
	if err != nil {
		return invalidState("queue entry %s record cannot rebuild its payload", entry.JobID)
	}
	if payloadSHA256(raw) != entry.ResultSHA256 {
		return invalidState("queue entry %s payload hash does not match its job record", entry.JobID)
	}
	return nil
}

func sortRecordViews(views []RecordView) {
	sort.Slice(views, func(i, j int) bool {
		fi, fj := views[i].Result.FinishedAt, views[j].Result.FinishedAt
		if fi != fj {
			return fi < fj
		}
		return views[i].JobID < views[j].JobID
	})
}

// pendingEnqueueErrLocked records a non-fatal pending-enqueue
// failure on stderr. Queue-full and oversize refusals are already
// audited inside enqueueRecordLocked and pend silently.
func (t *Transmitter) pendingEnqueueErrLocked(jobID string, err error) {
	if errors.Is(err, ErrQueueFull) || errors.Is(err, ErrOversizePayload) || errors.Is(err, ErrPaused) {
		return
	}
	fmt.Fprintf(t.stderr, "sealrun serve: result for job %s could not be queued yet; it remains pending in its job record\n", jobID)
}

// Enqueue builds, signs and durably queues exactly one result for
// a newly terminal record. It is a no-op (nil) when an entry
// already exists — duplicates never re-sign, never create a
// second entry and never reset backoff — and when none exists for
// an already-acknowledged record. Queue-full and oversize results
// pend in their record; the returned error wraps ErrQueueFull /
// ErrOversizePayload respectively.
func (t *Transmitter) Enqueue(rec RecordView) error {
	t.mu.Lock()
	if !t.reconciled {
		t.mu.Unlock()
		return invalidState("transmitter is not reconciled")
	}
	if t.invalidPaused || t.auditPaused {
		t.mu.Unlock()
		return ErrPaused
	}
	enqueued, err := t.enqueueRecordLocked(rec)
	t.mu.Unlock()
	if enqueued {
		t.signal()
	}
	return err
}

// enqueueRecordLocked is Enqueue under mu. It returns whether an
// entry was newly persisted.
func (t *Transmitter) enqueueRecordLocked(rec RecordView) (bool, error) {
	if rec.ResultAcked {
		if t.queue.has(rec.JobID) {
			if err := t.queue.removeEntry(rec.JobID); err != nil {
				return false, err
			}
			t.maybeResumeQueueFullLocked()
		}
		return false, nil
	}
	if t.queue.has(rec.JobID) {
		return false, nil
	}
	if t.oversizeQuarantined[rec.JobID] {
		return false, ErrOversizePayload
	}
	if t.queue.Count() >= MaxQueueEntries {
		t.queueFullTransitionLocked(rec)
		return false, ErrQueueFull
	}
	_, raw, err := buildPayload(rec, t.machineID)
	if err != nil {
		t.quarantineInternalLocked(rec)
		if errors.Is(err, ErrOversizePayload) {
			return false, err
		}
		return false, err
	}
	// Amendment I: the signing key is taken from the
	// atomic holder per Enqueue when a provider is wired,
	// so signing switches exactly at the identity commit.
	signPriv, signPub := t.priv, t.pub
	if t.signerProvider != nil {
		provided, perr := t.signerProvider()
		if perr != nil {
			t.quarantineInternalLocked(rec)
			return false, perr
		}
		vpub, _, verr := ValidateSigningKey(provided)
		if verr != nil {
			t.quarantineInternalLocked(rec)
			return false, verr
		}
		signPriv, signPub = provided, vpub
	}
	envelope, err := signEnvelope(signPriv, signPub, raw)
	if err != nil {
		t.quarantineInternalLocked(rec)
		return false, err
	}
	nowStr := formatUTC(t.nowTrunc())
	entry := &Entry{
		SchemaVersion:    QueueSchemaVersion,
		JobID:            rec.JobID,
		MachineID:        rec.MachineID,
		CommandID:        rec.CommandID,
		CatalogueVersion: rec.CatalogueVersion,
		ResultSHA256:     payloadSHA256(raw),
		Envelope:         append(json.RawMessage(nil), envelope...),
		State:            QueueQueued,
		QueuedAt:         nowStr,
		FinishedAt:       rec.Result.FinishedAt,
		Attempts:         0,
		LastAttemptAt:    nil,
		NextAttemptAt:    nowStr,
		LastOutcome:      OutcomeNone,
	}
	size := int64(len(MarshalEntry(entry)))
	if size > MaxEntryBytes {
		t.quarantineInternalLocked(rec)
		return false, fmt.Errorf("%w: queue entry exceeds its cap", ErrOversizePayload)
	}
	if t.queue.Count()+1 > MaxQueueEntries || t.queue.Total()+size > MaxQueueBytes {
		t.queueFullTransitionLocked(rec)
		return false, ErrQueueFull
	}
	if _, err := t.queue.put(entry); err != nil {
		return false, err
	}
	t.maybeResumeQueueFullLocked()
	return true, nil
}

// queueFullTransitionLocked enters (or stays in) the queue-full
// state, auditing exactly one transition entry naming the refused
// job. Caller holds mu.
func (t *Transmitter) queueFullTransitionLocked(rec RecordView) {
	if t.queueFull {
		t.updateFetchLocked()
		return
	}
	t.queueFull = true
	_ = t.auditLocked(AuditEvent{
		JobID:            rec.JobID,
		CommandID:        rec.CommandID,
		CatalogueVersion: rec.CatalogueVersion,
		Status:           "rejected",
		ReasonCode:       rejection.CodeResultQueueFull,
		ExitCode:         3,
		DurationMs:       0,
	})
	t.updateFetchLocked()
}

// quarantineInternalLocked handles the payload-cap / build-failure
// internal error: audit once per job per process, never sign or
// queue, keep the record pending for the operator. By
// construction this cannot occur when the managed data cap is
// enforced; encountering it means corrupt or synthetic state.
func (t *Transmitter) quarantineInternalLocked(rec RecordView) {
	if t.oversizeQuarantined[rec.JobID] {
		return
	}
	t.oversizeQuarantined[rec.JobID] = true
	_ = t.auditLocked(AuditEvent{
		JobID:            rec.JobID,
		CommandID:        rec.CommandID,
		CatalogueVersion: rec.CatalogueVersion,
		Status:           "failed",
		ReasonCode:       rejection.CodeJobStateInvalid,
		ExitCode:         1,
		DurationMs:       0,
	})
}

// tryPendingEnqueuesLocked retries records that pend without an
// entry (queue-full relief, startup leftovers). Caller holds mu.
func (t *Transmitter) tryPendingEnqueuesLocked() {
	if t.invalidPaused || t.auditPaused {
		return
	}
	pending, err := t.source.ListUnacknowledged()
	if err != nil {
		fmt.Fprintf(t.stderr, "sealrun serve: unacknowledged job records cannot be listed; result enqueue retried later\n")
		return
	}
	sortRecordViews(pending)
	for _, view := range pending {
		if t.queue.has(view.JobID) || t.oversizeQuarantined[view.JobID] {
			continue
		}
		if _, err := t.enqueueRecordLocked(view); err != nil {
			t.pendingEnqueueErrLocked(view.JobID, err)
		}
	}
}

// headLocked returns the FIFO head queued entry (the mutex-held
// index pointer; clone before releasing mu for a POST).
func (t *Transmitter) headLocked() *Entry {
	var head *Entry
	for _, e := range t.queue.entries {
		if e.State != QueueQueued {
			continue
		}
		if head == nil || e.FinishedAt < head.FinishedAt ||
			(e.FinishedAt == head.FinishedAt && e.JobID < head.JobID) {
			head = e
		}
	}
	return head
}

// Run is the transmission loop. It reconciles lazily if Reconcile
// was not called (the managed wiring calls it explicitly before
// polling starts).
func (t *Transmitter) Run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	_ = t.Reconcile()
	for {
		if ctx.Err() != nil {
			return
		}
		t.mu.Lock()
		if t.invalidPaused || t.auditPaused {
			t.mu.Unlock()
			<-ctx.Done()
			return
		}
		t.tryPendingEnqueuesLocked()
		head := t.headLocked()
		if head == nil {
			t.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-t.notify:
			}
			continue
		}
		if t.ackedPendingDelete[head.JobID] {
			jobID := head.JobID
			delay := t.backoffDelayLocked(head.Attempts, 0)
			t.mu.Unlock()
			if !t.sleep(ctx, delay) {
				return
			}
			t.mu.Lock()
			if t.ackedPendingDelete[jobID] {
				if err := t.queue.removeEntry(jobID); err == nil {
					delete(t.ackedPendingDelete, jobID)
					t.maybeResumeQueueFullLocked()
				} else {
					fmt.Fprintf(t.stderr, "sealrun serve: acknowledged queue entry %s cannot be deleted yet\n", jobID)
				}
			}
			t.mu.Unlock()
			continue
		}
		next, _ := parseStrictUTC(head.NextAttemptAt)
		wait := next.Sub(t.now())
		snapshot := head.clone()
		t.mu.Unlock()
		if wait > 0 {
			if !t.sleep(ctx, wait) {
				return
			}
			continue
		}
		t.attempt(ctx, snapshot)
	}
}

// attemptOutcome is the internal classification of one POST.
type attemptOutcome int

const (
	outcomeAck attemptOutcome = iota
	outcomeConflict
	outcomePermanent
	outcomeAuth
	outcomeRetryable
)

// attempt performs one POST of the stored envelope bytes and
// processes its outcome under the pinned ordering rules.
func (t *Transmitter) attempt(ctx context.Context, snapshot *Entry) {
	startReal := time.Now()
	postCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
	resp, perr := t.poster.PostResult(postCtx, snapshot.JobID, append([]byte(nil), snapshot.Envelope...))
	cancel()
	durationMs := time.Since(startReal).Milliseconds()

	outcome, retryAfter, sawResponse := classifyResponse(snapshot, resp, perr)

	t.mu.Lock()
	defer t.mu.Unlock()
	current, ok := t.queue.entries[snapshot.JobID]
	if !ok || current.State != QueueQueued {
		return
	}
	now := t.nowTrunc()
	nowStr := formatUTC(now)

	// A received non-auth HTTP response proves the channel is
	// trusted again: the auth pause lifts (probing succeeded).
	if sawResponse && outcome != outcomeAuth && t.authPaused {
		t.authPaused = false
	}

	switch outcome {
	case outcomeAck:
		if err := t.ack(snapshot.JobID, now); err != nil {
			// Persisting result_acked_at failed: keep the
			// entry, retry the bookkeeping with backoff,
			// treat the result as unacknowledged until it
			// persists. A later attempt re-POSTs the same
			// bytes and the server answers duplicate-same-hash.
			t.persistAttemptLocked(current, OutcomeRetryableFailure, t.backoffDelayLocked(current.Attempts+1, 0), now)
			t.updateFetchLocked()
			return
		}
		// Acknowledgement persisted first; audit next; queue
		// entry deletion last. A crash before deletion is
		// reconciled without retransmission. An audit failure
		// pauses transmission but the ack stands.
		_ = t.auditLocked(AuditEvent{
			JobID:            snapshot.JobID,
			CommandID:        snapshot.CommandID,
			CatalogueVersion: snapshot.CatalogueVersion,
			Status:           "success",
			ReasonCode:       "",
			ExitCode:         0,
			DurationMs:       durationMs,
		})
		if err := t.queue.removeEntry(snapshot.JobID); err != nil {
			t.ackedPendingDelete[snapshot.JobID] = true
			fmt.Fprintf(t.stderr, "sealrun serve: acknowledged queue entry %s cannot be deleted yet\n", snapshot.JobID)
		}
		t.maybeResumeQueueFullLocked()
	case outcomeConflict:
		current.State = QueueConflict
		t.persistAttemptLocked(current, OutcomeConflict, 0, now)
		_ = t.auditLocked(AuditEvent{
			JobID:            snapshot.JobID,
			CommandID:        snapshot.CommandID,
			CatalogueVersion: snapshot.CatalogueVersion,
			Status:           "failed",
			ReasonCode:       rejection.CodeJobStateInvalid,
			ExitCode:         1,
			DurationMs:       durationMs,
		})
	case outcomePermanent:
		current.State = QueueQuarantined
		t.persistAttemptLocked(current, OutcomePermanentRefusal, 0, now)
		_ = t.auditLocked(AuditEvent{
			JobID:            snapshot.JobID,
			CommandID:        snapshot.CommandID,
			CatalogueVersion: snapshot.CatalogueVersion,
			Status:           "failed",
			ReasonCode:       rejection.CodeJobInvalid,
			ExitCode:         1,
			DurationMs:       durationMs,
		})
	case outcomeAuth:
		t.persistAttemptLocked(current, OutcomeAuthFailure, t.backoffDelayLocked(current.Attempts+1, 0), now)
		if !t.authPaused {
			t.authPaused = true
			_ = t.auditLocked(AuditEvent{
				JobID:            snapshot.JobID,
				CommandID:        snapshot.CommandID,
				CatalogueVersion: snapshot.CatalogueVersion,
				Status:           "failed",
				ReasonCode:       rejection.CodeServerUntrusted,
				ExitCode:         3,
				DurationMs:       0,
			})
		}
	case outcomeRetryable:
		t.persistAttemptLocked(current, OutcomeRetryableFailure, t.backoffDelayLocked(current.Attempts+1, retryAfter), now)
	}
	_ = nowStr
	t.updateFetchLocked()
}

// persistAttemptLocked records one completed POST attempt on the
// index entry (attempts, last, next, outcome) and persists it
// atomically. A persistence failure keeps the in-memory schedule
// (a restart resumes the last durable one) and is reported on
// stderr. Caller holds mu; e must be the index pointer.
func (t *Transmitter) persistAttemptLocked(e *Entry, outcome string, delay time.Duration, now time.Time) {
	e.Attempts++
	last := formatUTC(now)
	e.LastAttemptAt = &last
	e.LastOutcome = outcome
	e.NextAttemptAt = formatUTC(now.Add(delay))
	if _, err := t.queue.put(e); err != nil {
		fmt.Fprintf(t.stderr, "sealrun serve: queue entry %s attempt state cannot be persisted; schedule kept in memory\n", e.JobID)
	} else {
		t.signal()
	}
}

// classifyResponse applies the pinned server-response table.
// sawResponse reports whether an HTTP response was received (the
// channel proved trusted), as opposed to a transport failure.
func classifyResponse(entry *Entry, resp Response, perr error) (attemptOutcome, time.Duration, bool) {
	if perr != nil {
		if errors.Is(perr, ErrUntrusted) {
			return outcomeAuth, 0, false
		}
		return outcomeRetryable, 0, false
	}
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return outcomeAuth, 0, true
	case resp.StatusCode == 400 || resp.StatusCode == 404 || resp.StatusCode == 422:
		return outcomePermanent, 0, true
	case resp.StatusCode == 200:
		ack, valid := parseAck(resp.Body)
		if valid && ack.Status == "stored" && ack.JobID == entry.JobID && ack.ResultSHA256 == entry.ResultSHA256 {
			return outcomeAck, 0, true
		}
		return outcomeRetryable, 0, true
	case resp.StatusCode == 409:
		ack, valid := parseAck(resp.Body)
		if valid && ack.Status == "duplicate" && ack.JobID == entry.JobID {
			if ack.ResultSHA256 == entry.ResultSHA256 {
				return outcomeAck, 0, true
			}
			return outcomeConflict, 0, true
		}
		return outcomeRetryable, 0, true
	case resp.StatusCode == 429:
		return outcomeRetryable, parseRetryAfter(resp.RetryAfter), true
	default:
		return outcomeRetryable, 0, true
	}
}

// ackBody is the validated acknowledgement shape.
type ackBody struct {
	ProtocolVersion string
	JobID           string
	ResultSHA256    string
	Status          string
	ServerTime      string
}

var ackFieldSet = map[string]bool{
	"protocol_version": true, "job_id": true, "result_sha256": true,
	"status": true, "server_time": true,
}

// parseAck strictly validates the exact 5-field acknowledgement:
// protocol_version "1", UUID job_id, 64-char lowercase hex
// result_sha256, status stored|duplicate, and a valid RFC 3339
// UTC server_time. Any deviation (missing/extra field, wrong
// version, invalid time) acknowledges nothing: the caller treats
// it as the retryable protocol-failure class.
func parseAck(body []byte) (ackBody, bool) {
	var ack ackBody
	if len(body) == 0 || len(body) > MaxResponseBytes {
		return ack, false
	}
	if err := scanJSONStrict(body); err != nil {
		return ack, false
	}
	fields, ok := objectFields(body, ackFieldSet)
	if !ok || len(fields) != len(ackFieldSet) {
		return ack, false
	}
	get := func(name string) (string, bool) { return strictString(fields[name]) }
	var ok1 bool
	if ack.ProtocolVersion, ok1 = get("protocol_version"); !ok1 || ack.ProtocolVersion != ProtocolVersion {
		return ackBody{}, false
	}
	if ack.JobID, ok1 = get("job_id"); !ok1 || !isUUIDv4(ack.JobID) {
		return ackBody{}, false
	}
	if ack.ResultSHA256, ok1 = get("result_sha256"); !ok1 || !isLowerHex64(ack.ResultSHA256) {
		return ackBody{}, false
	}
	if ack.Status, ok1 = get("status"); !ok1 || (ack.Status != "stored" && ack.Status != "duplicate") {
		return ackBody{}, false
	}
	if ack.ServerTime, ok1 = get("server_time"); !ok1 || !isValidServerTime(ack.ServerTime) {
		return ackBody{}, false
	}
	return ack, true
}

func isValidServerTime(s string) bool {
	if !strings.HasSuffix(s, "Z") {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, s)
	return err == nil
}

// parseRetryAfter parses a plain-integer-seconds Retry-After
// value. Absent or malformed values yield 0 (normal backoff). The
// caller clamps a positive value to the pinned 30..300s window —
// the shared phase-2 rule, capped at 300s.
func parseRetryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var n int64
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < '0' || c > '9' {
			return 0
		}
		if n <= 300 {
			n = n*10 + int64(c-'0')
		}
	}
	if n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// backoffDelayLocked computes the persisted wait after the given
// consecutive-failure count: nominal min(300s, 5s·2^(n−1)) with
// full jitter in [nominal/2, nominal]; a positive Retry-After
// (already parsed) replaces it, clamped to 30..300s. Scheduling
// is per queue entry (attempts is its consecutive count while it
// stays queued), so duplicates, heartbeats and enqueues never
// reset or expedite it. Caller holds mu (rand draws are serialised
// by it; Run is the only caller).
func (t *Transmitter) backoffDelayLocked(failures int, retryAfter time.Duration) time.Duration {
	return t.backoffDelay(failures, retryAfter)
}

func (t *Transmitter) backoffDelay(failures int, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		if retryAfter < retryAfterMin {
			return retryAfterMin
		}
		if retryAfter > backoffMax {
			return backoffMax
		}
		return retryAfter
	}
	if failures < 1 {
		failures = 1
	}
	nominal := backoffInitial
	for i := 1; i < failures; i++ {
		if nominal >= backoffMax || nominal > backoffMax/2 {
			nominal = backoffMax
			break
		}
		nominal *= 2
	}
	if nominal > backoffMax {
		nominal = backoffMax
	}
	half := nominal / 2
	span := nominal - half
	offset, ok := drawFractionLocked(t.backoffRand, span)
	if !ok {
		return half
	}
	return half + offset
}

func drawFractionLocked(randSrc io.Reader, span time.Duration) (time.Duration, bool) {
	if span <= 0 {
		return 0, true
	}
	if randSrc == nil {
		randSrc = rand.Reader
	}
	var buf [8]byte
	if _, err := io.ReadFull(randSrc, buf[:]); err != nil {
		return 0, false
	}
	u := binary.LittleEndian.Uint64(buf[:])
	_, hi := bits.Mul64(u, uint64(span))
	if hi >= uint64(span) {
		return span - 1, true
	}
	return time.Duration(hi), true
}
