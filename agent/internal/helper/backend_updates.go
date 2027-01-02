// The install_updates backend orchestration (issue
// #72): an asynchronous per-operation driver goroutine
// that re-collects through the native mechanism,
// reconciles categories against the helper allowlist,
// installs only confirmed items inside the registered
// window/deadline bounds, verifies by re-collection, and
// performs the in-window reboot only under the pinned
// policy. The goroutine persists progress (items, phase,
// reboot flags) into the operation store but never
// terminalises the record itself: the terminal
// transition happens only through the Invoke return path
// (persistBackendTransition), so the outcome is audited
// exactly once even across helper restarts. After map
// loss a fresh goroutine resumes from the persisted
// record without reinstalling items already resolved.
package helper

import (
	"context"
	"sync"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// updatesNativeItem is one native pending item as stated
// by the platform mechanism.
type updatesNativeItem struct {
	ID               string
	Category         string
	CandidateVersion string
	EulaAccepted     bool
}

// updatesInstalledEvidence is the native installed-state
// proof for one identifier. Present is the driver's
// judgement (Windows: identity in the installed history;
// Linux: installed version at or beyond the candidate
// when a candidate is known).
type updatesInstalledEvidence struct {
	Present bool
	Version string
}

// updatesDriver is the platform seam. CollectPending
// returns ok=false when the source is unreadable or
// absent. InstallBatch returns per-identifier native
// outcomes among installed, reboot_required, failed,
// interaction_required and eula_required; ok=false means
// the batch itself could not be driven.
type updatesDriver interface {
	Source() string
	CollectPending(ctx context.Context) ([]updatesNativeItem, bool)
	InstalledEvidence(ctx context.Context, items []updatesNativeItem) (map[string]updatesInstalledEvidence, bool)
	InstallBatch(ctx context.Context, items []updatesNativeItem, progress func(phase string)) (map[string]string, bool, bool)
}

// updatesBackend is the stateful install_updates backend.
type updatesBackend struct {
	driver      updatesDriver
	reboot      rebootInitiator
	bootID      func() (string, error)
	nowFn       func() time.Time
	store       *operationStore
	allowlist   *Allowlist
	allowlistFn func() *Allowlist

	mu       sync.Mutex
	running  map[string]bool
	finished map[string]operationBackendResult
	// contexts holds the per-operation driver context
	// cancel funcs (issue #72 iteration 3): a terminal
	// transition authored elsewhere (refresh allowlist
	// failure) cancels the goroutine so it cannot
	// resurrect the record with further native calls.
	contexts map[string]context.CancelFunc
}

func newUpdatesBackend(driver updatesDriver) *updatesBackend {
	return &updatesBackend{
		driver:   driver,
		bootID:   helperBootIDHash,
		nowFn:    time.Now,
		running:  map[string]bool{},
		finished: map[string]operationBackendResult{},
		contexts: map[string]context.CancelFunc{},
	}
}

// CancelOperation cancels the driver goroutine for one
// operation, when running (issue #72 iteration 3).
func (b *updatesBackend) CancelOperation(operationID string) {
	if cancel := b.cancelFor(operationID); cancel != nil {
		cancel()
	}
}

func (b *updatesBackend) cancelFor(operationID string) context.CancelFunc {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.contexts[operationID]
}

func (b *updatesBackend) bind(store *operationStore, allowlist *Allowlist, nowFn func() time.Time) {
	b.store = store
	b.allowlist = allowlist
	if nowFn != nil {
		b.nowFn = nowFn
	}
}

func (b *updatesBackend) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

// allowlistForRecheck is the pre-installation re-check
// provider (issue #72 iteration 3): checked=false only
// when no provider is bound at all (direct-construction
// tests), in which case the re-check is skipped.
func (b *updatesBackend) allowlistForRecheck() (*Allowlist, bool) {
	if b.allowlistFn != nil {
		return b.allowlistFn(), true
	}
	if b.allowlist != nil {
		return b.allowlist, true
	}
	return nil, false
}

var errUpdatesRecordTerminal = errString("updates record is terminal")

func (b *updatesBackend) allowlistNow() *Allowlist {
	if b.allowlistFn != nil {
		if allow := b.allowlistFn(); allow != nil {
			return allow
		}
	}
	return b.allowlist
}

// Invoke implements the backend seam for install_updates
// records, once per presentation. The first call starts
// the asynchronous driver; later calls report its
// persisted progress or its finished terminal result.
func (b *updatesBackend) Invoke(ctx context.Context, rec operationRecord) (operationBackendResult, error) {
	if rec.Operation != helperipc.OperationInstallUpdates {
		return operationBackendResult{}, errUpdatesUnavailable
	}
	if rec.terminal() {
		b.mu.Lock()
		delete(b.finished, rec.OperationID)
		b.mu.Unlock()
		b.CancelOperation(rec.OperationID)
		return operationBackendResult{State: rec.State, Phase: rec.Phase}, nil
	}
	if b.driver == nil {
		return operationBackendResult{}, errUpdatesUnavailable
	}
	b.mu.Lock()
	if result, done := b.finished[rec.OperationID]; done {
		b.mu.Unlock()
		return result, nil
	}
	if !b.running[rec.OperationID] {
		b.running[rec.OperationID] = true
		go b.run(rec)
	}
	b.mu.Unlock()
	// A driver that finished synchronously (fakes, fast
	// refusals) is adopted on this very presentation.
	b.mu.Lock()
	result, done := b.finished[rec.OperationID]
	b.mu.Unlock()
	if done {
		return result, nil
	}
	// Report the freshest persisted progress when bound.
	current := rec
	if b.store != nil {
		if loaded, found := b.store.lookup(rec.OperationID); found {
			current = *loaded
		}
	}
	phase := current.Phase
	if phase == "" || phase == "terminal" {
		phase = "preparing"
	}
	return operationBackendResult{
		State: "running", Phase: phase, Percent: cloneHelperInt(current.Percent),
		UpdatesSource:          stringValue(current.Source),
		UpdatesWindowEndsAt:    stringValue(current.WindowEndsAt),
		UpdatesBootID:          stringValue(current.BootIDSHA256),
		UpdatesRebootPending:   cloneHelperBool(current.RebootPending),
		UpdatesRebootPerformed: cloneHelperBool(current.RebootPerformed),
		UpdatesItems:           cloneUpdateItems(current.Items),
	}, nil
}

var errUpdatesUnavailable = errString("updates backend unavailable")

type errString string

func (e errString) Error() string { return string(e) }

func stringValue(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func boolValue(b *bool) bool { return b != nil && *b }

func (b *updatesBackend) run(snapshot operationRecord) {
	ctx, cancel := context.WithCancel(context.Background())
	b.mu.Lock()
	if b.contexts == nil {
		b.contexts = map[string]context.CancelFunc{}
	}
	b.contexts[snapshot.OperationID] = cancel
	b.mu.Unlock()
	result, terminal := b.drive(ctx, snapshot)
	cancel()
	b.mu.Lock()
	if terminal {
		b.finished[snapshot.OperationID] = result
	}
	delete(b.running, snapshot.OperationID)
	delete(b.contexts, snapshot.OperationID)
	b.mu.Unlock()
}

// drive executes one operation to a terminal result, or
// to the reboot-intention point (terminal=false: the
// machine is expected to go down and a later Invoke
// resumes verification).
func (b *updatesBackend) drive(ctx context.Context, snapshot operationRecord) (operationBackendResult, bool) {
	work := snapshot.clone()
	if b.store != nil {
		if loaded, found := b.store.lookup(snapshot.OperationID); found {
			work = loaded
		}
	}
	if work.terminal() {
		return operationBackendResult{State: work.State, Phase: work.Phase}, true
	}
	params, ok := helperipc.OperationUpdatesParams(work.Parameters)
	if !ok {
		return b.terminalize(work, "failed", rejection.CodeExecutionFailed, "outcome_unknown"), true
	}
	allow := b.allowlistNow()
	if allow == nil || !allow.AllowsUpdates(nil, params.RebootPolicy, work.MachineID, work.CatalogueVersion) {
		b.markUnresolved(work, "failed")
		return b.terminalize(work, "failed", rejection.CodeHelperRejected, "partial_failure"), true
	}

	// Bounds: window end + 120m grace, dispatch +
	// max_duration, dispatch + 12h ceiling, whichever
	// bites first. Dispatch is the helper registration.
	windowEnd, windowOK := parseStrictSecondsHelper(stringValue(work.WindowEndsAt))
	dispatchAt, dispatchOK := parseStrictSecondsHelper(work.RegisteredAt)
	if !windowOK || !dispatchOK {
		b.markUnresolved(work, "outcome_unknown")
		return b.terminalize(work, "failed", rejection.CodeExecutionFailed, "outcome_unknown"), true
	}
	bound := windowEnd.Add(120 * time.Minute)
	boundKind := "window"
	if d := dispatchAt.Add(time.Duration(params.MaxDurationMinutes) * time.Minute); d.Before(bound) {
		bound, boundKind = d, "duration"
	}
	if c := dispatchAt.Add(12 * time.Hour); c.Before(bound) {
		bound, boundKind = c, "duration"
	}
	opCtx, cancel := context.WithDeadline(ctx, bound)
	defer cancel()

	// Post-reboot resume: a recorded reboot intention
	// plus a changed boot identity reconciles under the
	// reboot rules.
	if boolValue(work.RebootPending) && !boolValue(work.RebootPerformed) && work.BootIDSHA256 != nil {
		if currentHash, herr := b.bootID(); herr == nil && currentHash != "" && currentHash != *work.BootIDSHA256 {
			return b.finishAfterReboot(opCtx, work, params), true
		}
	}

	b.persistProgress(work, "preparing")

	pending, collectOK := b.driver.CollectPending(opCtx)
	if !collectOK {
		b.markUnresolved(work, "outcome_unknown")
		return b.terminalize(work, "failed", rejection.CodeHelperUnavailable, "source_unavailable"), true
	}
	pendingByID := map[string]updatesNativeItem{}
	for _, item := range pending {
		if _, exists := pendingByID[item.ID]; !exists {
			pendingByID[item.ID] = item
		}
	}
	// Category reconcile and EULA marking. A category
	// that changed outside the allowlist ends the record
	// before anything is installed.
	for i := range work.Items {
		if work.Items[i].Outcome != nil {
			continue
		}
		id := work.Items[i].UpdateID
		if item, found := pendingByID[id]; found {
			if !allow.CategoryAllowed(item.Category) {
				work.Items[i].Category = item.Category
				work.Items[i].Outcome = strPtrUpd("failed")
				b.persistProgress(work, "preparing")
				return b.terminalize(work, "failed", rejection.CodeHelperRejected, "partial_failure"), true
			}
			work.Items[i].Category = item.Category
			if item.CandidateVersion != "" {
				work.Items[i].CandidateVersion = item.CandidateVersion
			}
			if !item.EulaAccepted {
				work.Items[i].Outcome = strPtrUpd("eula_required")
			}
		}
	}
	// Absent items: proven already present, else not
	// applicable. Never installed on the agent's claim.
	evidence, evidenceOK := b.driver.InstalledEvidence(opCtx, nativeItemsOf(work.Items))
	for i := range work.Items {
		if work.Items[i].Outcome != nil {
			continue
		}
		id := work.Items[i].UpdateID
		if _, found := pendingByID[id]; found {
			continue
		}
		if evidenceOK && evidence[id].Present {
			work.Items[i].Outcome = strPtrUpd("already_present")
		} else {
			work.Items[i].Outcome = strPtrUpd("not_applicable")
		}
	}
	b.persistProgress(work, "preparing")
	if ctx.Err() != nil {
		return operationBackendResult{}, false
	}

	// Installation starts only inside the window.
	now := b.now()
	if !now.Before(windowEnd) {
		b.markUnresolved(work, "outcome_unknown")
		return b.terminalize(work, "failed", rejection.CodeMaintenanceWindowClosed, "deadline_exceeded"), true
	}
	installable := unresolvedItems(work.Items)
	// batchRebootRequired is the driver-reported batch
	// aggregate, hoisted so the reboot decision below can
	// fold it in. It is driver-uniform: the Windows driver
	// returns global||any-per-item, while the Linux driver
	// returns a flag mirroring its per-item SYSTEM-restart
	// set, so folding is idempotent there.
	batchRebootRequired := false
	if len(installable) > 0 {
		if !now.Before(bound) {
			b.markUnresolved(work, "failed")
			reason := rejection.CodeExecutionTimeout
			if boundKind == "window" {
				reason = rejection.CodeMaintenanceWindowClosed
			}
			return b.terminalize(work, "failed", reason, "deadline_exceeded"), true
		}
		if ctx.Err() != nil {
			return operationBackendResult{}, false
		}
		// Pre-installation allowlist re-check against the
		// categories derived above (iteration 3): a
		// tightened allowlist fails the record before any
		// native install call.
		if allowNow, checked := b.allowlistForRecheck(); checked {
			cats := []string{}
			for i := range work.Items {
				if work.Items[i].Outcome == nil {
					cats = append(cats, work.Items[i].Category)
				}
			}
			if allowNow == nil || !allowNow.AllowsUpdates(cats, params.RebootPolicy, work.MachineID, work.CatalogueVersion) {
				b.markUnresolved(work, "outcome_unknown")
				return b.terminalize(work, "failed", rejection.CodeHelperRejected, "partial_failure"), true
			}
		}
		b.persistProgress(work, "downloading")
		outcomes, batchReboot, batchOK := b.driver.InstallBatch(opCtx, installable, func(phase string) {
			if phase == "downloading" || phase == "installing" {
				b.persistProgress(work, phase)
			}
		})
		if !batchOK {
			b.markUnresolved(work, "outcome_unknown")
			return b.terminalize(work, "outcome_unknown", rejection.CodeExecutionFailed, "outcome_unknown"), true
		}
		batchRebootRequired = batchReboot
		for i := range work.Items {
			if work.Items[i].Outcome != nil {
				continue
			}
			oc, reported := outcomes[work.Items[i].UpdateID]
			if !reported {
				continue
			}
			switch oc {
			case "installed":
				// Pending verification below.
			case "reboot_required", "failed", "interaction_required", "eula_required":
				work.Items[i].Outcome = strPtrUpd(oc)
			}
		}
		b.persistProgress(work, "verifying")
		if ctx.Err() != nil {
			// Terminalised elsewhere (refresh allowlist
			// failure): stop without further native
			// calls and without a finished result.
			return operationBackendResult{}, false
		}
		if verified, final := b.verifyItems(opCtx, work, true); final {
			return verified, true
		}
	} else {
		b.persistProgress(work, "verifying")
	}

	// Reboot decision. The batch aggregate folds into
	// the operation-level decision without rewriting
	// per-item outcome labels (which stay honest to each
	// item's own flag).
	anyRebootRequired := batchRebootRequired
	for _, item := range work.Items {
		if item.Outcome != nil && *item.Outcome == "reboot_required" {
			anyRebootRequired = true
		}
	}
	if anyRebootRequired {
		work.RebootPending = boolPtrUpd(true)
	}
	if params.RebootPolicy == helperipc.RebootPolicyInWindow && anyRebootRequired &&
		allGoodItems(work.Items) && b.now().Before(windowEnd) &&
		allow.AllowsUpdates(nil, params.RebootPolicy, work.MachineID, work.CatalogueVersion) {
		work.RebootPerformed = boolPtrUpd(false)
		// Persist the intention before initiating: a
		// persist failure means no reboot.
		if b.persistProgressErr(work, "verifying") == nil && b.reboot != nil {
			if b.reboot.Initiate(ctx, "updates") == rebootOK {
				return operationBackendResult{
					State: "running", Phase: "verifying", Percent: cloneHelperInt(work.Percent),
					UpdatesSource: stringValue(work.Source), UpdatesWindowEndsAt: stringValue(work.WindowEndsAt),
					UpdatesBootID:          stringValue(work.BootIDSHA256),
					UpdatesRebootPending:   cloneHelperBool(work.RebootPending),
					UpdatesRebootPerformed: cloneHelperBool(work.RebootPerformed),
					UpdatesItems:           cloneUpdateItems(work.Items),
				}, false
			}
		}
	}
	return b.terminalize(work, mapDriverState(work.Items), driverReason(work.Items), driverDetail(work.Items, boolValue(work.RebootPending), boolValue(work.RebootPerformed))), true
}

// verifyItems re-collects after the native batch. When
// terminalOnUnreadable is set, an unreadable source
// terminalises here (outcome_unknown unless failure is
// already proven) and the returned result is final.
func (b *updatesBackend) verifyItems(ctx context.Context, work *operationRecord, _ bool) (operationBackendResult, bool) {
	w := work
	pending, collectOK := b.driver.CollectPending(ctx)
	evidence, evidenceOK := b.driver.InstalledEvidence(ctx, nativeItemsOf(w.Items))
	if !collectOK {
		for i := range w.Items {
			if w.Items[i].Outcome == nil {
				w.Items[i].Outcome = strPtrUpd("outcome_unknown")
			}
		}
		return b.terminalize(w, mapDriverState(w.Items), driverReason(w.Items), driverDetail(w.Items, boolValue(w.RebootPending), boolValue(w.RebootPerformed))), true
	}
	pendingIDs := map[string]struct{}{}
	for _, item := range pending {
		pendingIDs[item.ID] = struct{}{}
	}
	for i := range w.Items {
		if w.Items[i].Outcome != nil && *w.Items[i].Outcome != "reboot_required" {
			continue
		}
		id := w.Items[i].UpdateID
		if _, isPending := pendingIDs[id]; isPending {
			w.Items[i].Outcome = strPtrUpd("failed")
			continue
		}
		if evidenceOK && evidence[id].Present {
			if w.Items[i].Outcome != nil && *w.Items[i].Outcome == "reboot_required" {
				continue // stays reboot_required
			}
			w.Items[i].Outcome = strPtrUpd("installed")
		} else if w.Items[i].Outcome == nil {
			w.Items[i].Outcome = strPtrUpd("outcome_unknown")
		} else {
			// reboot_required without installed proof
			// after the batch and without a reboot:
			// unprovable.
			w.Items[i].Outcome = strPtrUpd("outcome_unknown")
		}
	}
	return operationBackendResult{}, false
}

// finishAfterReboot reconciles a recognised in-operation
// reboot: items proven installed at or beyond their
// candidate become installed; the operation terminates.
func (b *updatesBackend) finishAfterReboot(ctx context.Context, work *operationRecord, params helperipc.UpdatesParams) operationBackendResult {
	pending, collectOK := b.driver.CollectPending(ctx)
	evidence, evidenceOK := b.driver.InstalledEvidence(ctx, nativeItemsOf(work.Items))
	pendingIDs := map[string]struct{}{}
	for _, item := range pending {
		pendingIDs[item.ID] = struct{}{}
	}
	for i := range work.Items {
		id := work.Items[i].UpdateID
		if work.Items[i].Outcome != nil && *work.Items[i].Outcome != "reboot_required" {
			continue
		}
		_, isPending := pendingIDs[id]
		switch {
		case !collectOK:
			work.Items[i].Outcome = strPtrUpd("outcome_unknown")
		case isPending:
			if work.Items[i].Outcome != nil && *work.Items[i].Outcome == "reboot_required" {
				work.Items[i].Outcome = strPtrUpd("failed")
			} else {
				work.Items[i].Outcome = strPtrUpd("outcome_unknown")
			}
		case evidenceOK && evidence[id].Present:
			work.Items[i].Outcome = strPtrUpd("installed")
		default:
			work.Items[i].Outcome = strPtrUpd("outcome_unknown")
		}
	}
	work.RebootPending = boolPtrUpd(false)
	work.RebootPerformed = boolPtrUpd(true)
	return b.terminalize(work, mapDriverState(work.Items), driverReason(work.Items), driverDetail(work.Items, false, true))
}

// terminalize folds the working record into the terminal
// backend result (consumed by Invoke/persistBackendTransition).
func (b *updatesBackend) terminalize(work *operationRecord, state, reason, detail string) operationBackendResult {
	percent := updatesPercent(work.Items, state == "succeeded")
	return operationBackendResult{
		State: state, Phase: "terminal", Percent: percent,
		ReasonCode: reason, Detail: detail,
		UpdatesSource:          stringValue(work.Source),
		UpdatesWindowEndsAt:    stringValue(work.WindowEndsAt),
		UpdatesBootID:          stringValue(work.BootIDSHA256),
		UpdatesRebootPending:   cloneHelperBool(work.RebootPending),
		UpdatesRebootPerformed: cloneHelperBool(work.RebootPerformed),
		UpdatesItems:           cloneUpdateItems(work.Items),
	}
}

func (b *updatesBackend) persistProgress(work *operationRecord, phase string) {
	_ = b.persistProgressErr(work, phase)
}

// persistProgressErr persists the running progress into
// the store (when bound) and returns any store error.
// Before writing it re-reads the stored record: a
// terminal record (authored elsewhere, e.g. a refresh
// allowlist failure) cancels the driver context and
// refuses the write, so the goroutine stops instead of
// resurrecting the record (issue #72 iteration 3).
func (b *updatesBackend) persistProgressErr(work *operationRecord, phase string) error {
	w := work
	if b.store != nil {
		if loaded, found := b.store.lookup(w.OperationID); found && loaded.terminal() {
			if cancel := b.cancelFor(w.OperationID); cancel != nil {
				cancel()
			}
			return errUpdatesRecordTerminal
		}
	}
	w.State = "running"
	w.Phase = phase
	w.Percent = updatesPercent(w.Items, false)
	w.UpdatedAt = formatHelperSeconds(b.now())
	if b.store != nil {
		return b.store.update(w.clone())
	}
	return nil
}

func updatesPercent(items []updateItemState, succeeded bool) *int {
	if succeeded {
		v := 100
		return &v
	}
	if len(items) == 0 {
		return nil
	}
	resolved := 0
	for _, item := range items {
		if item.Outcome != nil {
			resolved++
		}
	}
	if resolved == 0 {
		return nil
	}
	v := resolved * 100 / len(items)
	if v > 99 {
		v = 99
	}
	return &v
}

func (b *updatesBackend) markUnresolved(work *operationRecord, outcome string) {
	for i := range work.Items {
		if work.Items[i].Outcome == nil {
			work.Items[i].Outcome = strPtrUpd(outcome)
		}
	}
}

func unresolvedItems(items []updateItemState) []updatesNativeItem {
	var out []updatesNativeItem
	for _, item := range items {
		if item.Outcome == nil {
			out = append(out, updatesNativeItem{
				ID: item.UpdateID, Category: item.Category,
				CandidateVersion: item.CandidateVersion, EulaAccepted: true,
			})
		}
	}
	return out
}

func nativeItemsOf(items []updateItemState) []updatesNativeItem {
	out := make([]updatesNativeItem, 0, len(items))
	for _, item := range items {
		out = append(out, updatesNativeItem{
			ID: item.UpdateID, Category: item.Category,
			CandidateVersion: item.CandidateVersion, EulaAccepted: true,
		})
	}
	return out
}

func allGoodItems(items []updateItemState) bool {
	for _, item := range items {
		if item.Outcome == nil {
			return false
		}
		switch *item.Outcome {
		case "installed", "already_present", "reboot_required":
		default:
			return false
		}
	}
	return len(items) > 0
}

// mapDriverState is the helper-side terminal mapping over
// per-item outcomes (the agent re-derives it after its
// own verification).
func mapDriverState(items []updateItemState) string {
	failure := false
	unknown := false
	for _, item := range items {
		if item.Outcome == nil {
			unknown = true
			continue
		}
		switch *item.Outcome {
		case "not_applicable", "failed", "eula_required", "interaction_required":
			failure = true
		case "outcome_unknown":
			unknown = true
		}
	}
	switch {
	case failure:
		return "failed"
	case unknown:
		return "outcome_unknown"
	default:
		return "succeeded"
	}
}

func driverReason(items []updateItemState) string {
	if mapDriverState(items) == "succeeded" {
		return ""
	}
	return rejection.CodeExecutionFailed
}

func driverDetail(items []updateItemState, rebootPending, rebootPerformed bool) string {
	switch mapDriverState(items) {
	case "failed":
		return "partial_failure"
	case "outcome_unknown":
		return "outcome_unknown"
	default:
		if rebootPerformed {
			return "reboot_performed"
		}
		if rebootPending {
			return "reboot_pending"
		}
		return "all_installed"
	}
}

// updatesSucceededItemOutcome maps one succeeded native
// item to its per-item outcome from that item's own reboot
// flag only: a global reboot requirement never rewrites an
// item whose own flag is false.
func updatesSucceededItemOutcome(itemReboot bool) string {
	if itemReboot {
		return "reboot_required"
	}
	return "installed"
}

// updatesAggregateReboot folds the batch-global reboot
// flag and the per-item flags into the aggregate: true
// when either the global flag or any item flag is set.
func updatesAggregateReboot(global bool, itemFlags []bool) bool {
	if global {
		return true
	}
	for _, flag := range itemFlags {
		if flag {
			return true
		}
	}
	return false
}

func strPtrUpd(s string) *string { return &s }
func boolPtrUpd(v bool) *bool    { return &v }
