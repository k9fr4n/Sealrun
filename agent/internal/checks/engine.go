package checks

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// AuditWriter is the subset of the audit log the engine needs.
type AuditWriter interface {
	Write(ev audit.Event) error
}

// Config wires one engine. Client and Signer are required only
// for delivery; a nil Client disables delivery attempts while
// evaluation and queueing continue under the opt-in rules.
type Config struct {
	StateDir    string
	MachineID   string
	Collector   Collector
	Client      transport.ClientOps
	Signer      func() (ed25519.PrivateKey, ed25519.PublicKey, error)
	Catalogue   func() *catalogue.Catalogue
	PolicyPath  string
	Audit       AuditWriter
	Stderr      io.Writer
	Now         func() time.Time
	BackoffRand io.Reader
	// EvalTimeoutCap overrides the pinned per-evaluation timeout
	// ceiling (10s); tests use it to keep timeout cases fast.
	EvalTimeoutCap time.Duration
}

// Status is the in-memory checks status snapshot (amended pin I):
// counters only, never per-target values.
type Status struct {
	ActiveChecks           int
	OpenChecks             int
	ChecksDisabled         bool
	QueueCorrupt           bool
	OptedIn                bool
	EvaluationsFailing     int64
	EvaluationsPassing     int64
	EvaluationsInBand      int64
	EvaluationsUnavailable int64
	EventsQueued           int64
	EventsDelivered        int64
	EventsCoalesced        int64
	EventsDropped          int64
	EventsRejected         int64
	QueueFullTransitions   int64
	QueueEvents            int
	QueueBytes             int
}

type counters struct {
	failing, passing, inBand, unavailable int64
	queued, delivered, coalesced          int64
	dropped, rejected, queueFull          int64
}

// Engine is the local checks evaluator and event deliverer. One
// goroutine runs the scheduler; evaluation workers (at most two
// concurrent, never two of the same check) apply outcomes under
// the engine mutex; delivery runs one batch at a time off the
// scheduler goroutine.
type Engine struct {
	cfg     Config
	now     func() time.Time
	stderr  io.Writer
	state   *engineState
	queue   *Queue
	backoff transport.Backoff

	mu                   sync.Mutex
	active               map[string]catalogue.Check
	activeSignature      string
	catalogueVersion     uint64
	nextRun              map[string]time.Time
	inFlight             map[string]bool
	slots                chan struct{}
	wg                   sync.WaitGroup
	counts               counters
	optIn                atomic.Bool
	delivering           bool
	deliveryFailures     int
	nextDeliveryAt       time.Time
	lastQueueFullAudit   time.Time
	lastPanicAudit       map[string]time.Time
	lastContactPersisted time.Time
	lastCatalogueKey     string
	lastPolicyHash       string
	lastPolicy           *policy.Policy
	catalogueSeen        bool
}

const (
	maxConcurrentEvals   = 2
	defaultEvalTimeout   = 10 * time.Second
	contactPersistAge    = time.Minute
	queueFullAuditPeriod = time.Hour
	panicAuditPeriod     = time.Hour
)

// NewEngine loads persisted state and queue fail-closed: corrupt
// state disables every check (audited once, never rewritten);
// corrupt queue stops delivery while evaluation continues onto
// markers. Healthy pending markers re-enqueue first.
func NewEngine(cfg Config) *Engine {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	backoff, err := transport.NewBackoff(5*time.Second, 300*time.Second, cfg.BackoffRand)
	if err != nil {
		backoff, _ = transport.NewBackoff(5*time.Second, 300*time.Second, nil)
	}
	e := &Engine{
		cfg:              cfg,
		now:              cfg.Now,
		stderr:           cfg.Stderr,
		backoff:          backoff,
		active:           map[string]catalogue.Check{},
		nextRun:          map[string]time.Time{},
		inFlight:         map[string]bool{},
		slots:            make(chan struct{}, maxConcurrentEvals),
		lastPanicAudit:   map[string]time.Time{},
		lastCatalogueKey: "\x00init",
	}
	e.state = loadState(cfg.StateDir)
	e.queue = newQueue(cfg.StateDir, cfg.MachineID, e.now)
	if e.state.lastContact != nil {
		e.lastContactPersisted = *e.state.lastContact
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.state.corrupt {
		e.auditLocked("state_corrupt", "", nil, "rejected", rejection.CodeCatalogueStateInvalid, 0)
	}
	if e.queue.corrupt {
		e.auditLocked("queue_corrupt", "", []string{"reason=" + rejection.CodeEventQueueFull},
			"rejected", rejection.CodeEventQueueFull, 0)
	}
	if !e.queue.corrupt && !e.state.corrupt {
		e.drainPendingLocked()
	}
	return e
}

// ChecksEventsAdvertised implements the transport provider
// extension: true exactly while the server has opted in.
func (e *Engine) ChecksEventsAdvertised() bool { return e.optIn.Load() }

// RecordOptIn applies one heartbeat response's opt-in value.
// Transitions are audited once; delivery resumes on opt-in and
// pauses (queueing continues) on withdrawal.
func (e *Engine) RecordOptIn(optIn bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.optIn.Load() == optIn {
		return
	}
	e.optIn.Store(optIn)
	if optIn {
		e.nextDeliveryAt = e.now()
		e.auditLocked("opt_in", "", nil, "success", "", e.catalogueVersion)
	} else {
		e.auditLocked("opt_out", "", nil, "failed", "", e.catalogueVersion)
	}
}

// RecordContactSuccess records one successful authenticated
// exchange (amended pin J: the heartbeat success hook). The
// persisted value is written at most once per minute.
func (e *Engine) RecordContactSuccess() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now().UTC()
	e.state.lastContact = &now
	if e.state.corrupt {
		return
	}
	if e.lastContactPersisted.IsZero() || now.Sub(e.lastContactPersisted) >= contactPersistAge {
		if err := e.state.save(e.cfg.StateDir); err == nil {
			e.lastContactPersisted = now
		}
	}
}

// Status returns the counters snapshot.
func (e *Engine) Status() Status {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := Status{
		ActiveChecks:           len(e.active),
		ChecksDisabled:         e.state.corrupt,
		QueueCorrupt:           e.queue.corrupt,
		OptedIn:                e.optIn.Load(),
		EvaluationsFailing:     e.counts.failing,
		EvaluationsPassing:     e.counts.passing,
		EvaluationsInBand:      e.counts.inBand,
		EvaluationsUnavailable: e.counts.unavailable,
		EventsQueued:           e.counts.queued,
		EventsDelivered:        e.counts.delivered,
		EventsCoalesced:        e.counts.coalesced,
		EventsDropped:          e.counts.dropped,
		EventsRejected:         e.counts.rejected,
		QueueFullTransitions:   e.counts.queueFull,
		QueueEvents:            e.queue.Len(),
	}
	if !e.queue.corrupt {
		st.QueueBytes = e.queue.size()
	}
	for _, cs := range e.state.checks {
		if cs.openLike() {
			st.OpenChecks++
		}
	}
	return st
}

func (e *Engine) auditLocked(kind, checkID string, extra []string, status, reason string, catVersion uint64) {
	if e.cfg.Audit == nil {
		return
	}
	names := append([]string{kind}, extra...)
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               e.now().UTC().Format(time.RFC3339Nano),
		Event:            audit.EventCheckLifecycle,
		CommandID:        checkID,
		CatalogueVersion: catVersion,
		ParameterNames:   names,
		Status:           status,
		ReasonCode:       reason,
		AgentVersion:     buildinfo.Version,
	}
	if err := e.cfg.Audit.Write(ev); err != nil {
		fmt.Fprintf(e.stderr, "sealrun serve: audit_unavailable (%s could not be recorded)\n", kind)
	}
}

func hashWithoutSeverity(def catalogue.Check) string {
	return def.DefinitionHashWithoutSeverity()
}

func (e *Engine) targetRawForDef(def catalogue.Check) (string, bool) {
	var params map[string]json.RawMessage
	if err := json.Unmarshal(def.Params, &params); err != nil {
		return "", false
	}
	get := func(name string) (string, bool) {
		raw, ok := params[name]
		if !ok {
			return "", false
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return "", false
		}
		return s, true
	}
	switch def.Type {
	case "disk_free_percent":
		return get("volume_id")
	case "service_state":
		return get("service_name")
	case "certificate_expiry":
		if fp, ok := get("fingerprint_sha256"); ok {
			return fp, true
		}
		return get("store")
	}
	return "", false
}

func (e *Engine) freshStateLocked(def catalogue.Check) *checkState {
	st := &checkState{
		CheckID:                  def.ID,
		CheckType:                def.Type,
		Severity:                 def.Severity,
		LastSeverity:             def.Severity,
		DefinitionHash:           def.DefinitionHash(),
		DefinitionHashNoSeverity: hashWithoutSeverity(def),
		Phase:                    PhaseOK,
		LastMetrics:              map[string]int64{},
	}
	if raw, ok := e.targetRawForDef(def); ok {
		id := TargetIDFor(e.state.salt, def.Type, raw)
		st.TargetID = &id
	}
	return st
}

func policyPermits(def catalogue.Check, pol *policy.Policy) bool {
	if pol == nil {
		return false
	}
	sens, ok := catalogue.CheckSensitivity(def.Type)
	if !ok || !pol.DataAllowed(sens) {
		return false
	}
	for _, t := range pol.CheckTypes() {
		if t == def.Type {
			return true
		}
	}
	return false
}

func permissionsForType(checkType string, pol *policy.Policy) bool {
	if pol == nil {
		return false
	}
	sens, ok := catalogue.CheckSensitivity(checkType)
	if !ok || !pol.DataAllowed(sens) {
		return false
	}
	for _, t := range pol.CheckTypes() {
		if t == checkType {
			return true
		}
	}
	return false
}

// Reconcile applies one accepted catalogue + local policy pair to
// persisted state (issue #68 catalogue/policy changes). It is
// called by the scheduler on catalogue or policy change and
// directly by tests.
func (e *Engine) Reconcile(cat *catalogue.Catalogue, pol *policy.Policy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reconcileLocked(cat, pol)
}

func (e *Engine) reconcileLocked(cat *catalogue.Catalogue, pol *policy.Policy) {
	if e.state.corrupt {
		e.active = map[string]catalogue.Check{}
		return
	}
	var version uint64
	declared := map[string]catalogue.Check{}
	if cat != nil {
		version = cat.Version
		for _, def := range cat.Checks {
			declared[def.ID] = def
		}
	}
	e.catalogueVersion = version
	now := e.now()
	newActive := map[string]catalogue.Check{}

	// Existing states first: removals, disables, redefinitions.
	for id, st := range e.state.checks {
		def, isDeclared := declared[id]
		if st.Removed {
			continue
		}
		if !isDeclared {
			if st.openLike() {
				if permissionsForType(st.CheckType, pol) {
					e.emitResolvedLocked(st, st.Severity, SummaryCheckRemoved, version, now)
				} else {
					e.auditLocked("resolved", id, []string{SummaryCheckRemoved, "suppressed"},
						"success", "", version)
				}
			}
			e.retireStateLocked(id, st)
			continue
		}
		permitted := policyPermits(def, pol)
		if !def.Enabled {
			if st.openLike() {
				if permitted {
					e.emitResolvedLocked(st, def.Severity, SummaryCheckDisabled, version, now)
				} else {
					e.auditLocked("resolved", id, []string{SummaryCheckDisabled, "suppressed"},
						"success", "", version)
				}
			}
			e.retireStateLocked(id, st)
			continue
		}
		if !permitted {
			// Policy veto wins over telling the server.
			if st.openLike() {
				e.auditLocked("resolved", id, []string{SummaryCheckDisabled, "suppressed"},
					"success", "", version)
			}
			e.retireStateLocked(id, st)
			continue
		}
		newActive[id] = def
		hash := def.DefinitionHash()
		if hash == st.DefinitionHash {
			continue
		}
		if hashWithoutSeverity(def) == st.DefinitionHashNoSeverity {
			// Severity-only change.
			wasOpen := st.openLike()
			st.DefinitionHash = hash
			st.Severity = def.Severity
			if wasOpen {
				summary := st.LastEmittedSummary
				if summary == "" {
					summary = SummaryStillFailing
				}
				ev := e.buildEventLocked(st, def.Severity, StateUpdated, summary,
					st.LastMetrics, now, version)
				e.emitLocked(st, ev)
				st.LastSeverity = def.Severity
				st.LastEmittedSummary = summary
				at := now
				st.LastEventAt = &at
			}
			continue
		}
		// Definition changed.
		pending := st.PendingEvents
		if st.openLike() {
			e.emitResolvedLocked(st, st.Severity, SummaryCheckRedefined, version, now)
			pending = st.PendingEvents
		}
		fresh := e.freshStateLocked(def)
		fresh.PendingEvents = pending
		e.state.checks[id] = fresh
		e.nextRun[id] = now.Add(jitterDelay(e.cfg.MachineID, id, def.IntervalSeconds))
	}

	// New checks start fresh in ok.
	for id, def := range declared {
		if _, exists := e.state.checks[id]; exists {
			continue
		}
		if !def.Enabled || !policyPermits(def, pol) {
			continue
		}
		e.state.checks[id] = e.freshStateLocked(def)
		newActive[id] = def
		e.nextRun[id] = now.Add(jitterDelay(e.cfg.MachineID, id, def.IntervalSeconds))
	}

	e.active = newActive
	// Any active check without a schedule (startup from loaded
	// state, or a state that predates scheduling) gets its first
	// jittered run within one interval: no startup burst.
	for id, def := range newActive {
		if _, ok := e.nextRun[id]; !ok {
			e.nextRun[id] = now.Add(jitterDelay(e.cfg.MachineID, id, def.IntervalSeconds))
		}
	}
	ids := make([]string, 0, len(newActive))
	for id := range newActive {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	sig := strings.Join(ids, ",")
	if sig != e.activeSignature {
		open := 0
		for _, st := range e.state.checks {
			if st.openLike() && !st.Removed {
				open++
			}
		}
		e.auditLocked("active_set_changed", "", []string{
			fmt.Sprintf("active=%d", len(newActive)),
			fmt.Sprintf("open=%d", open),
		}, "success", "", version)
		e.activeSignature = sig
	}
	e.saveStateLocked()
}

// retireStateLocked deletes a state unless undelivered markers
// remain, in which case it tombstones until they drain.
func (e *Engine) retireStateLocked(id string, st *checkState) {
	delete(e.nextRun, id)
	if len(st.PendingEvents) > 0 {
		st.Removed = true
		return
	}
	delete(e.state.checks, id)
}

func (e *Engine) saveStateLocked() {
	if e.state.corrupt {
		return
	}
	if err := e.state.save(e.cfg.StateDir); err != nil {
		fmt.Fprintf(e.stderr, "sealrun serve: checks state could not be persisted (%v)\n", err)
	}
}

func (e *Engine) buildEventLocked(st *checkState, severity, state, summary string, metrics map[string]int64, observed time.Time, catVersion uint64) Event {
	if metrics == nil {
		metrics = map[string]int64{}
	}
	copied := make(map[string]int64, len(metrics))
	for k, v := range metrics {
		copied[k] = v
	}
	first := observed
	if st.FirstSeenAt != nil {
		first = *st.FirstSeenAt
	}
	last := first
	if st.LastSeenAt != nil {
		last = *st.LastSeenAt
	}
	occ := st.OccurrenceCount
	if occ < 1 {
		occ = 1
	}
	if occ > MaxOccurrenceWire {
		occ = MaxOccurrenceWire
	}
	return Event{
		ProtocolVersion:  ProtocolVersion,
		MachineID:        e.cfg.MachineID,
		EventID:          newUUIDv4(),
		CheckID:          st.CheckID,
		CheckType:        st.CheckType,
		State:            state,
		Severity:         severity,
		ObservedAt:       observed.UTC().Truncate(time.Second).Format(time.RFC3339),
		FirstSeenAt:      first.UTC().Truncate(time.Second).Format(time.RFC3339),
		LastSeenAt:       last.UTC().Truncate(time.Second).Format(time.RFC3339),
		OccurrenceCount:  occ,
		CatalogueVersion: catVersion,
		SummaryCode:      summary,
		Metrics:          copied,
		TargetID:         st.TargetID,
	}
}

// emitLocked persists one event to the queue, converting to a
// pending marker when the queue is full or corrupt. It reports
// whether the event entered the queue.
func (e *Engine) emitLocked(st *checkState, ev Event) bool {
	if e.queue.corrupt {
		e.appendPendingLocked(st, ev)
		return false
	}
	res := e.queue.Enqueue(ev)
	e.counts.coalesced += int64(res.Coalesced)
	e.counts.dropped += int64(res.DroppedUpdated)
	if res.Full {
		e.appendPendingLocked(st, ev)
		e.counts.queueFull++
		now := e.now()
		if e.lastQueueFullAudit.IsZero() || now.Sub(e.lastQueueFullAudit) >= queueFullAuditPeriod {
			e.lastQueueFullAudit = now
			e.auditLocked("queue_full", st.CheckID, []string{"reason=" + rejection.CodeEventQueueFull},
				"rejected", rejection.CodeEventQueueFull, e.catalogueVersion)
		}
		_ = e.queue.save()
		return false
	}
	if res.Enqueued {
		e.counts.queued++
	}
	_ = e.queue.save()
	return res.Enqueued
}

func (e *Engine) appendPendingLocked(st *checkState, ev Event) {
	if len(st.PendingEvents) < maxPendingPerCheck {
		st.PendingEvents = append(st.PendingEvents, ev)
		return
	}
	for i, p := range st.PendingEvents {
		if p.State == StateUpdated {
			st.PendingEvents = append(st.PendingEvents[:i], st.PendingEvents[i+1:]...)
			e.counts.dropped++
			st.PendingEvents = append(st.PendingEvents, ev)
			return
		}
	}
	st.PendingEvents = append(st.PendingEvents[1:], ev)
	e.counts.dropped++
}

// drainPendingLocked enqueues held markers in transition order
// while queue space allows, deleting tombstoned states whose
// markers have drained.
func (e *Engine) drainPendingLocked() {
	if e.queue.corrupt || e.state.corrupt {
		return
	}
	type pendingRef struct {
		ev Event
		id string
	}
	var refs []pendingRef
	for id, st := range e.state.checks {
		for _, ev := range st.PendingEvents {
			refs = append(refs, pendingRef{ev: ev, id: id})
		}
	}
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].ev.ObservedAt != refs[j].ev.ObservedAt {
			return refs[i].ev.ObservedAt < refs[j].ev.ObservedAt
		}
		return refs[i].ev.EventID < refs[j].ev.EventID
	})
	changed := false
	for _, ref := range refs {
		st := e.state.checks[ref.id]
		if st == nil {
			continue
		}
		res := e.queue.Enqueue(ref.ev)
		e.counts.coalesced += int64(res.Coalesced)
		e.counts.dropped += int64(res.DroppedUpdated)
		if res.Full || !res.Enqueued {
			break
		}
		e.counts.queued++
		changed = true
		for i, p := range st.PendingEvents {
			if p.EventID == ref.ev.EventID {
				st.PendingEvents = append(st.PendingEvents[:i], st.PendingEvents[i+1:]...)
				break
			}
		}
		if st.Removed && len(st.PendingEvents) == 0 {
			delete(e.state.checks, ref.id)
		}
	}
	if changed {
		_ = e.queue.save()
		e.saveStateLocked()
	}
}

// emitResolvedLocked emits the resolved transition for an open
// check (recovery or catalogue-driven closure) and audits it.
// The caller resets or retires the state afterwards.
func (e *Engine) emitResolvedLocked(st *checkState, severity, summary string, catVersion uint64, now time.Time) {
	ev := e.buildEventLocked(st, severity, StateResolved, summary, st.LastMetrics, now, catVersion)
	// Resolved last_seen_at is the last failing evaluation: the
	// builder already binds it from state (passing evaluations
	// never move LastSeenAt).
	e.emitLocked(st, ev)
	st.LastEmittedSummary = summary
	at := now
	st.LastEventAt = &at
	e.auditLocked("resolved", st.CheckID, []string{"summary=" + summary}, "success", "", catVersion)
}

func bucketFor(checkType string, metrics map[string]int64) (int64, bool) {
	switch checkType {
	case "disk_free_percent":
		free, ok := metrics["free_basis_points"]
		if !ok {
			return 0, false
		}
		bands := []int64{5000, 2500, 1250, 625, 313, 157, 79, 40}
		var b int64
		for _, threshold := range bands {
			if free < threshold {
				b++
			}
		}
		return b, true
	case "memory_used_percent", "cpu_used_percent":
		used, ok := metrics["used_basis_points"]
		if !ok {
			return 0, false
		}
		return used / 1000, true
	case "certificate_expiry":
		days, ok := metrics["days_remaining"]
		if !ok {
			return 0, false
		}
		return floorDiv(days, 30), true
	case "security_updates_pending_age":
		age, ok := metrics["oldest_pending_age_days"]
		if !ok {
			return 0, false
		}
		return age / 30, true
	case "reboot_pending_age":
		hours, ok := metrics["reboot_pending_age_hours"]
		if !ok {
			return 0, false
		}
		return hours / 720, true
	case "server_contact_age":
		mins, ok := metrics["contact_age_minutes"]
		if !ok {
			return 0, false
		}
		return mins / 1440, true
	case "service_state":
		code, ok := metrics["state_code"]
		return code, ok
	case "antivirus_state":
		p, ok1 := metrics["protection_state_code"]
		r, ok2 := metrics["realtime_state_code"]
		if !ok1 && !ok2 {
			return 0, false
		}
		return p*10 + r, true
	}
	return 0, false
}

// applyOutcome folds one evaluation into the state machine. It
// runs under the engine lock from the evaluation worker.
func (e *Engine) applyOutcome(def catalogue.Check, out EvalOutput, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st := e.state.checks[def.ID]
	if st == nil || st.Removed {
		return
	}
	// Stateful observations are authoritative replacements.
	if out.CPUSample != nil {
		st.CPUBaseline = out.CPUSample
	}
	if def.Type == "reboot_pending_age" {
		if out.RebootFirstObserved != nil {
			st.RebootFirstObserved = out.RebootFirstObserved
		} else if out.Outcome == OutcomePassing {
			st.RebootFirstObserved = nil
		}
	}
	if out.HasTarget {
		id := TargetIDFor(e.state.salt, def.Type, out.TargetRaw)
		st.TargetID = &id
	}
	switch out.Outcome {
	case OutcomeUnavailable:
		e.counts.unavailable++
		st.UnavailableStreak++
		if st.openLike() && st.UnavailableStreak == UnavailableStreak && !st.UnavailableNotified {
			ev := e.buildEventLocked(st, def.Severity, StateUpdated, SummaryCheckUnavailable, st.LastMetrics, now, e.catalogueVersion)
			e.emitLocked(st, ev)
			st.UnavailableNotified = true
			st.LastEmittedSummary = SummaryCheckUnavailable
			at := now
			st.LastEventAt = &at
		}
		e.saveStateLocked()
		return
	case OutcomeInBand:
		e.counts.inBand++
		st.UnavailableStreak = 0
		st.UnavailableNotified = false
		e.saveStateLocked()
		return
	case OutcomeFailing:
		e.counts.failing++
	case OutcomePassing:
		e.counts.passing++
	}
	st.UnavailableStreak = 0
	st.UnavailableNotified = false

	if out.Outcome == OutcomeFailing {
		st.LastMetrics = copyMetrics(out.Metrics)
		st.LastSummaryCode = out.SummaryCode
		switch st.Phase {
		case PhaseOK:
			first := now
			if out.FirstSeenOverride != nil {
				first = *out.FirstSeenOverride
			}
			st.FirstSeenAt = &first
			st.LastSeenAt = timePtr(now)
			st.OccurrenceCount = 1
			st.FailCount = 1
			st.PassCount = 0
			if def.FailureThreshold <= 1 {
				e.openLocked(st, def, out, now)
			} else {
				st.Phase = PhasePendingFailure
			}
		case PhasePendingFailure:
			st.FailCount++
			st.OccurrenceCount++
			st.LastSeenAt = timePtr(now)
			if st.FailCount >= def.FailureThreshold {
				e.openLocked(st, def, out, now)
			}
		case PhaseOpen:
			st.OccurrenceCount++
			st.LastSeenAt = timePtr(now)
			e.maybeUpdatedLocked(st, def, out, now)
		case PhasePendingRecovery:
			st.Phase = PhaseOpen
			st.PassCount = 0
			st.OccurrenceCount++
			st.LastSeenAt = timePtr(now)
		}
		e.saveStateLocked()
		return
	}

	// Passing.
	switch st.Phase {
	case PhaseOK:
		st.FailCount = 0
		st.PassCount = 0
	case PhasePendingFailure:
		st.Phase = PhaseOK
		st.FailCount = 0
		st.PassCount = 0
		st.FirstSeenAt = nil
		st.LastSeenAt = nil
		st.OccurrenceCount = 0
	case PhaseOpen:
		st.PassCount = 1
		if def.RecoveryThreshold <= 1 {
			e.resolvePassingLocked(st, def, now)
		} else {
			st.Phase = PhasePendingRecovery
		}
	case PhasePendingRecovery:
		st.PassCount++
		if st.PassCount >= def.RecoveryThreshold {
			e.resolvePassingLocked(st, def, now)
		}
	}
	e.saveStateLocked()
}

func copyMetrics(in map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func timePtr(t time.Time) *time.Time {
	v := t.UTC()
	return &v
}

func (e *Engine) openLocked(st *checkState, def catalogue.Check, out EvalOutput, now time.Time) {
	st.Phase = PhaseOpen
	st.PassCount = 0
	ev := e.buildEventLocked(st, def.Severity, StateOpened, out.SummaryCode, out.Metrics, now, e.catalogueVersion)
	e.emitLocked(st, ev)
	st.LastSeverity = def.Severity
	st.LastEmittedSummary = out.SummaryCode
	st.LastEventAt = timePtr(now)
	if b, ok := bucketFor(def.Type, out.Metrics); ok {
		st.LastBucket = b
		st.LastBucketValid = true
	}
	e.auditLocked("opened", st.CheckID, []string{"summary=" + out.SummaryCode}, "success", "", e.catalogueVersion)
}

func (e *Engine) resolvePassingLocked(st *checkState, def catalogue.Check, now time.Time) {
	e.emitResolvedLocked(st, def.Severity, SummaryRecovered, e.catalogueVersion, now)
	st.Phase = PhaseOK
	st.FailCount = 0
	st.PassCount = 0
	st.FirstSeenAt = nil
	st.LastSeenAt = nil
	st.OccurrenceCount = 0
	st.LastBucketValid = false
	st.LastEmittedSummary = ""
}

func (e *Engine) maybeUpdatedLocked(st *checkState, def catalogue.Check, out EvalOutput, now time.Time) {
	emit := false
	summary := SummaryStillFailing
	if def.Severity != st.LastSeverity {
		emit = true
		summary = out.SummaryCode
	}
	if out.SummaryCode != st.LastEmittedSummary {
		emit = true
		summary = out.SummaryCode
	}
	bucket, bucketOK := bucketFor(def.Type, out.Metrics)
	if bucketOK && (!st.LastBucketValid || bucket != st.LastBucket) {
		emit = true
		summary = out.SummaryCode
	}
	if st.LastEventAt == nil || now.Sub(*st.LastEventAt) >= time.Duration(UpdatedCooldown)*time.Second {
		emit = true
	}
	if !emit {
		return
	}
	ev := e.buildEventLocked(st, def.Severity, StateUpdated, summary, out.Metrics, now, e.catalogueVersion)
	e.emitLocked(st, ev)
	st.LastSeverity = def.Severity
	st.LastEmittedSummary = summary
	st.LastEventAt = timePtr(now)
	if bucketOK {
		st.LastBucket = bucket
		st.LastBucketValid = true
	}
}

// jitterDelay is the deterministic per-check schedule offset:
// interval scaled by a hash-derived factor in [0.9, 1.1].
func jitterDelay(machineID, checkID string, intervalSeconds int) time.Duration {
	sum := sha256.Sum256([]byte(machineID + "|" + checkID))
	v := binary.BigEndian.Uint64(sum[:8])
	offset := int64(v%201) - 100
	base := time.Duration(intervalSeconds) * time.Second
	return base * time.Duration(1000+offset) / 1000
}

func (e *Engine) evalTimeout(def catalogue.Check) time.Duration {
	timeout := defaultEvalTimeout
	if e.cfg.EvalTimeoutCap > 0 {
		timeout = e.cfg.EvalTimeoutCap
	}
	half := time.Duration(def.IntervalSeconds) * time.Second / 2
	if half < timeout {
		timeout = half
	}
	return timeout
}

func (e *Engine) runEvaluation(ctx context.Context, def catalogue.Check) {
	defer func() {
		<-e.slots
		e.mu.Lock()
		delete(e.inFlight, def.ID)
		e.mu.Unlock()
		e.wg.Done()
	}()
	e.mu.Lock()
	var baseline *CPUSampleState
	if st := e.state.checks[def.ID]; st != nil {
		baseline = st.CPUBaseline
	}
	var rebootFirst *time.Time
	if st := e.state.checks[def.ID]; st != nil {
		rebootFirst = st.RebootFirstObserved
	}
	var lastContact *time.Time
	if e.state.lastContact != nil {
		v := *e.state.lastContact
		lastContact = &v
	}
	e.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, e.evalTimeout(def))
	defer cancel()
	in := EvalInput{Now: e.now(), CPUBaseline: baseline, RebootFirstObserved: rebootFirst, LastContact: lastContact}
	out := Evaluate(ctx, e.cfg.Collector, def, in)
	at := e.now()
	if out.Panicked {
		e.mu.Lock()
		if last, ok := e.lastPanicAudit[def.ID]; !ok || at.Sub(last) >= panicAuditPeriod {
			e.lastPanicAudit[def.ID] = at
			e.auditLocked("collector_panic", def.ID, nil,
				"failed", "", e.catalogueVersion)
		}
		e.mu.Unlock()
	}
	e.applyOutcome(def, out, at)
	e.mu.Lock()
	if st := e.state.checks[def.ID]; st != nil && !st.Removed {
		e.nextRun[def.ID] = at.Add(jitterDelay(e.cfg.MachineID, def.ID, def.IntervalSeconds))
	}
	e.mu.Unlock()
}

// maybeReconcile reloads catalogue/policy when either changed.
// An engine without a catalogue source never auto-reconciles
// (direct Reconcile calls still apply); a nil catalogue snapshot
// from a configured source means no catalogue is in force yet.
func (e *Engine) maybeReconcile() {
	if e.cfg.Catalogue == nil {
		return
	}
	changed := false
	var cat *catalogue.Catalogue
	if e.cfg.Catalogue != nil {
		cat = e.cfg.Catalogue()
	}
	key := "\x00none"
	if cat != nil {
		key = fmt.Sprintf("%d:%s", cat.Version, cat.PayloadSHA256)
	}
	if !e.catalogueSeen || key != e.lastCatalogueKey {
		changed = true
		e.lastCatalogueKey = key
		e.catalogueSeen = true
	}
	if e.cfg.PolicyPath != "" {
		data, err := os.ReadFile(e.cfg.PolicyPath)
		if err == nil {
			sum := sha256.Sum256(data)
			hash := hex.EncodeToString(sum[:])
			if hash != e.lastPolicyHash {
				e.lastPolicyHash = hash
				changed = true
				if pol, perr := policy.Load(e.cfg.PolicyPath); perr == nil {
					e.lastPolicy = pol
				} else {
					e.lastPolicy = nil
				}
			}
		} else if e.lastPolicyHash != "" {
			e.lastPolicyHash = ""
			e.lastPolicy = nil
			changed = true
		}
	}
	if changed {
		e.Reconcile(cat, e.lastPolicy)
	}
}

func (e *Engine) tick(ctx context.Context) {
	e.maybeReconcile()
	now := e.now()
	e.mu.Lock()
	var due []catalogue.Check
	for id, def := range e.active {
		if e.inFlight[id] {
			continue
		}
		next, ok := e.nextRun[id]
		if ok && next.After(now) {
			continue
		}
		due = append(due, def)
	}
	sort.Slice(due, func(i, j int) bool { return due[i].ID < due[j].ID })
	e.mu.Unlock()
	for _, def := range due {
		select {
		case e.slots <- struct{}{}:
			e.mu.Lock()
			if e.inFlight[def.ID] {
				e.mu.Unlock()
				<-e.slots
				continue
			}
			e.inFlight[def.ID] = true
			e.mu.Unlock()
			e.wg.Add(1)
			go e.runEvaluation(ctx, def)
		default:
			// Both evaluation slots busy: retry next tick.
		}
	}
}

// Run drives scheduling and delivery attempts until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	defer e.wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.tick(ctx)
			e.maybeDeliver(ctx)
		}
	}
}

func (e *Engine) maybeDeliver(ctx context.Context) {
	if e.cfg.Client == nil || e.cfg.Signer == nil {
		return
	}
	e.mu.Lock()
	if !e.optIn.Load() || e.delivering || e.queue.corrupt || e.queue.Len() == 0 {
		e.mu.Unlock()
		return
	}
	if !e.nextDeliveryAt.IsZero() && e.now().Before(e.nextDeliveryAt) {
		e.mu.Unlock()
		return
	}
	e.delivering = true
	e.mu.Unlock()
	go e.deliver(ctx)
}

func (e *Engine) deliveryFailed(retryAfter time.Duration, malformed bool, sent int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.delivering = false
	e.deliveryFailures++
	delay := e.backoff.Delay(e.deliveryFailures, retryAfter)
	e.nextDeliveryAt = e.now().Add(delay)
	if malformed {
		e.auditLocked("ack_malformed", "", []string{fmt.Sprintf("events=%d", sent)},
			"failed", "", e.catalogueVersion)
	}
}

func (e *Engine) deliver(ctx context.Context) {
	e.mu.Lock()
	peeked := e.queue.Peek(MaxBatchEvents)
	e.mu.Unlock()
	events := make([]Event, len(peeked))
	for i, entry := range peeked {
		events[i] = entry.Event
	}
	priv, pub, err := e.cfg.Signer()
	var envelope []byte
	batchID := newUUIDv4()
	if err == nil {
		for len(events) > 0 {
			envelope, err = signBatch(priv, pub, e.cfg.MachineID, batchID, e.now(), events)
			if err == nil && len(envelope) <= MaxBatchBytes {
				break
			}
			if len(events) == 1 {
				err = fmt.Errorf("checks: single event exceeds batch cap")
				break
			}
			events = events[:len(events)-1]
			err = nil
			envelope = nil
		}
	}
	if err != nil || len(events) == 0 {
		e.deliveryFailed(0, false, 0)
		return
	}
	ids := make([]string, len(events))
	idSet := make(map[string]bool, len(events))
	for i, ev := range events {
		ids[i] = ev.EventID
		idSet[ev.EventID] = true
	}
	e.mu.Lock()
	e.queue.MarkAttempts(idSet)
	_ = e.queue.save()
	e.mu.Unlock()

	res, derr := e.cfg.Client.Do(ctx, transport.Call{
		Method:      http.MethodPost,
		Path:        EventsPath,
		Body:        envelope,
		RequestCap:  MaxBatchBytes,
		ResponseCap: MaxAckBytes,
	})
	if derr != nil {
		var retryAfter time.Duration
		if typed, ok := transport.AsError(derr); ok {
			retryAfter = typed.RetryAfter
		}
		e.deliveryFailed(retryAfter, false, len(events))
		return
	}
	if res.StatusCode != http.StatusOK {
		var retryAfter time.Duration
		if typed := transport.ClassifyStatus(res.StatusCode, res.Header.Get("Retry-After")); typed != nil {
			if te, ok := transport.AsError(typed); ok {
				retryAfter = te.RetryAfter
			}
		}
		// A 404 (or any non-200) is never delivery: retain all.
		e.deliveryFailed(retryAfter, false, len(events))
		return
	}
	if !transport.ValidResponseContentType(res.Header.Get("Content-Type")) {
		e.deliveryFailed(0, true, len(events))
		return
	}
	ack, aerr := DecodeAck(res.Body, e.cfg.MachineID, batchID, ids)
	if aerr != nil {
		e.deliveryFailed(0, true, len(events))
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.delivering = false
	remove := make(map[string]bool, len(ack.RemovableIDs)+len(ack.RejectedIDs))
	for id := range ack.RemovableIDs {
		remove[id] = true
	}
	for id := range ack.RejectedIDs {
		remove[id] = true
	}
	e.queue.Remove(remove)
	e.counts.delivered += int64(len(ack.RemovableIDs))
	e.counts.rejected += int64(len(ack.RejectedIDs))
	_ = e.queue.save()
	e.deliveryFailures = 0
	e.nextDeliveryAt = e.now()
	if len(ack.RemovableIDs) > 0 {
		e.auditLocked("batch_delivered", "", []string{
			fmt.Sprintf("accepted=%d", len(ack.Accepted)),
			fmt.Sprintf("duplicate=%d", len(ack.Duplicate)),
			fmt.Sprintf("rejected=%d", len(ack.Rejected)),
		}, "success", "", e.catalogueVersion)
	}
	if len(ack.Rejected) > 0 {
		e.auditLocked("batch_rejected", "", []string{
			fmt.Sprintf("accepted=%d", len(ack.Accepted)),
			fmt.Sprintf("duplicate=%d", len(ack.Duplicate)),
			fmt.Sprintf("rejected=%d", len(ack.Rejected)),
		}, "rejected", rejection.CodeEventInvalid, e.catalogueVersion)
	}
	e.drainPendingLocked()
}
