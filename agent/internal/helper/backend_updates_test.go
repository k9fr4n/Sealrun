package helper

// Issue #72 helper orchestration tests against a fake
// native driver: category reconcile, EULA exclusion,
// vanished items, window-at-start, reboot policies, and
// source unavailability. The asynchronous goroutine is
// driven through Invoke until its finished result lands.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// fakeUpdatesDriver is accessed concurrently by the
// asynchronous driver goroutine and the test goroutine:
// every field a driver method reads or writes is guarded
// by mu, and tests read counters/slices only through the
// locked accessors (issue #72 CI correction, race fix).
type fakeUpdatesDriver struct {
	mu            sync.Mutex
	pendingBefore []updatesNativeItem
	pendingAfter  []updatesNativeItem
	collectOK     bool
	evidence      map[string]updatesInstalledEvidence
	batchOutcomes map[string]string
	batchReboot   bool
	batchOK       bool
	// onCollect, when set, runs inside CollectPending
	// (revocation-mid-flight test hooks).
	onCollect func()
	// batchGate, when set, blocks InstallBatch until
	// closed.
	batchGate chan struct{}

	installCalls int
	batchItems   []updatesNativeItem
}

// installCount returns the number of InstallBatch calls.
func (d *fakeUpdatesDriver) installCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.installCalls
}

// batchItemsSnapshot returns a copy of the last batch's items.
func (d *fakeUpdatesDriver) batchItemsSnapshot() []updatesNativeItem {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]updatesNativeItem(nil), d.batchItems...)
}

func (d *fakeUpdatesDriver) Source() string { return "packagekit" }

func (d *fakeUpdatesDriver) CollectPending(context.Context) ([]updatesNativeItem, bool) {
	d.mu.Lock()
	onCollect := d.onCollect
	collectOK := d.collectOK
	installed := d.installCalls > 0
	pendingBefore := d.pendingBefore
	pendingAfter := d.pendingAfter
	d.mu.Unlock()
	if onCollect != nil {
		onCollect()
	}
	if !collectOK {
		return nil, false
	}
	if installed {
		return pendingAfter, true
	}
	return pendingBefore, true
}

func (d *fakeUpdatesDriver) InstalledEvidence(context.Context, []updatesNativeItem) (map[string]updatesInstalledEvidence, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.evidence, true
}

func (d *fakeUpdatesDriver) InstallBatch(_ context.Context, items []updatesNativeItem, _ func(string)) (map[string]string, bool, bool) {
	d.mu.Lock()
	d.installCalls++
	d.batchItems = append([]updatesNativeItem(nil), items...)
	gate := d.batchGate
	outcomes := d.batchOutcomes
	reboot := d.batchReboot
	ok := d.batchOK
	d.mu.Unlock()
	if gate != nil {
		<-gate
	}
	return outcomes, reboot, ok
}

type updatesTestRig struct {
	backend *updatesBackend
	store   *operationStore
	now     time.Time
}

func newUpdatesRig(t *testing.T, driver updatesDriver, allow *Allowlist) *updatesTestRig {
	t.Helper()
	now := time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC)
	store := loadOperationStore(filepath.Join(t.TempDir(), "operations-state.json"), func() time.Time { return now })
	backend := newUpdatesBackend(driver)
	backend.bootID = func() (string, error) { return strings.Repeat("a", 64), nil }
	backend.bind(store, allow, func() time.Time { return now })
	return &updatesTestRig{backend: backend, store: store, now: now}
}

func (r *updatesTestRig) draft(t *testing.T, ids []string, policy string, windowEnd time.Time) operationRecord {
	t.Helper()
	typed := struct {
		UpdateIDs          []string `json:"update_ids"`
		RebootPolicy       string   `json:"reboot_policy"`
		MaxDurationMinutes int      `json:"max_duration_minutes"`
	}{ids, policy, 240}
	paramsRaw, _ := json.Marshal(typed)
	source := "packagekit"
	windowText := windowEnd.Format(time.RFC3339)
	boot := strings.Repeat("a", 64)
	f := false
	rec := operationRecord{
		OperationID: "c0000000-0000-4000-8000-0000000000a1", Operation: helperipc.OperationInstallUpdates,
		CommandID: "updates.install", JobID: "c0000000-0000-4000-8000-0000000000a2",
		MachineID: testMachineIDForUpdates(), CatalogueVersion: 1,
		ParametersSHA256: strings.Repeat("b", 64), Parameters: paramsRaw,
		AuthorisationID: strPtrHelper("c0000000-0000-4000-8000-0000000000a3"),
		ExecuteAt:       formatHelperSeconds(r.now), State: "admitted", Phase: "queued",
		RegisteredAt: formatHelperSeconds(r.now), UpdatedAt: formatHelperSeconds(r.now),
		Source: &source, WindowEndsAt: &windowText, BootIDSHA256: &boot,
		RebootPending: &f, RebootPerformed: &f,
	}
	for _, id := range ids {
		rec.Items = append(rec.Items, updateItemState{UpdateID: id})
	}
	if err := r.store.create(&rec); err != nil {
		t.Fatal(err)
	}
	return rec
}

func testMachineIDForUpdates() string {
	// Matches the allowlist machine in these tests.
	return "11111111-1111-4111-8111-111111111111"
}

func updatesAllowlist(categories []string, allowReboot bool) *Allowlist {
	cats := map[string]bool{}
	for _, c := range categories {
		cats[c] = true
	}
	return &Allowlist{
		MachineID:         testMachineIDForUpdates(),
		Operations:        map[string]bool{helperipc.OperationInstallUpdates: true},
		Services:          map[string]bool{},
		Processes:         map[string]bool{},
		UpdateCategories:  cats,
		AllowUpdateReboot: allowReboot,
		UpdateMode:        "manual", UpdateHealthWindowSeconds: 600,
	}
}

func (r *updatesTestRig) driveToEnd(t *testing.T, rec operationRecord) operationBackendResult {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		result, err := r.backend.Invoke(context.Background(), rec)
		if err != nil {
			t.Fatal(err)
		}
		switch result.State {
		case "succeeded", "failed", "outcome_unknown", "cancelled":
			return result
		}
		if time.Now().After(deadline) {
			t.Fatalf("driver never finished: last %+v", result)
		}
		time.Sleep(5 * time.Millisecond)
		// Refresh the snapshot from the store like a
		// re-presentation does.
		if loaded, found := r.store.lookup(rec.OperationID); found {
			rec = *loaded
		}
	}
}

func outcomeOf(t *testing.T, result operationBackendResult, id string) string {
	t.Helper()
	for _, item := range result.UpdatesItems {
		if item.UpdateID == id {
			if item.Outcome == nil {
				return ""
			}
			return *item.Outcome
		}
	}
	t.Fatalf("no item %s in %+v", id, result.UpdatesItems)
	return ""
}

func TestUpdatesBackendHappyPath(t *testing.T) {
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true}},
		pendingAfter:  []updatesNativeItem{},
		evidence:      map[string]updatesInstalledEvidence{"openssl": {Present: true, Version: "3.0.0"}},
		batchOutcomes: map[string]string{"openssl": "installed"},
		batchOK:       true,
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if result.State != "succeeded" {
		t.Fatalf("state = %s reason=%s detail=%s items=%+v", result.State, result.ReasonCode, result.Detail, result.UpdatesItems)
	}
	if got := outcomeOf(t, result, "openssl"); got != "installed" {
		t.Fatalf("outcome = %s", got)
	}
	if driver.installCount() != 1 || len(driver.batchItemsSnapshot()) != 1 {
		t.Fatalf("install calls = %d items=%v", driver.installCount(), driver.batchItemsSnapshot())
	}
}

func TestUpdatesBackendCategoryForbiddenAtCollect(t *testing.T) {
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "other", CandidateVersion: "3.0.0", EulaAccepted: true}},
		batchOK:       true,
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if result.State != "failed" || result.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("result = %+v, want failed/helper_rejected", result)
	}
	if driver.installCount() != 0 {
		t.Fatal("nothing may be installed on a forbidden category")
	}
}

func TestUpdatesBackendCategoryChangedButAllowed(t *testing.T) {
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "other", CandidateVersion: "3.0.0", EulaAccepted: true}},
		evidence:      map[string]updatesInstalledEvidence{"openssl": {Present: true}},
		batchOutcomes: map[string]string{"openssl": "installed"},
		batchOK:       true,
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security", "other"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if result.State != "succeeded" {
		t.Fatalf("state = %s items=%+v", result.State, result.UpdatesItems)
	}
	if result.UpdatesItems[0].Category != "other" {
		t.Fatalf("effective category = %q, want derived other", result.UpdatesItems[0].Category)
	}
}

func TestUpdatesBackendVanishedItemNotApplicable(t *testing.T) {
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true}},
		evidence:      map[string]updatesInstalledEvidence{"openssl": {Present: true}},
		batchOutcomes: map[string]string{"openssl": "installed"},
		batchOK:       true,
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl", "curl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if result.State != "failed" {
		t.Fatalf("state = %s, want failed (partial)", result.State)
	}
	if got := outcomeOf(t, result, "curl"); got != "not_applicable" {
		t.Fatalf("curl outcome = %s", got)
	}
	if batched := driver.batchItemsSnapshot(); len(batched) != 1 || batched[0].ID != "openssl" {
		t.Fatalf("batch items = %+v, want openssl only", batched)
	}
}

func TestUpdatesBackendEulaExcluded(t *testing.T) {
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: false}},
		batchOK:       true,
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if got := outcomeOf(t, result, "openssl"); got != "eula_required" {
		t.Fatalf("outcome = %s, want eula_required", got)
	}
	if driver.installCount() != 0 {
		t.Fatal("EULA item must never reach the batch")
	}
}

func TestUpdatesBackendWindowClosedAtStart(t *testing.T) {
	driver := &fakeUpdatesDriver{collectOK: true, batchOK: true}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(-time.Minute))
	result := rig.driveToEnd(t, rec)
	if result.State != "failed" || result.ReasonCode != rejection.CodeMaintenanceWindowClosed {
		t.Fatalf("result = %+v, want failed/maintenance_window_closed", result)
	}
	if driver.installCount() != 0 {
		t.Fatal("nothing may start outside the window")
	}
}

func TestUpdatesBackendSourceUnavailable(t *testing.T) {
	driver := &fakeUpdatesDriver{collectOK: false}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if result.State != "failed" || result.ReasonCode != rejection.CodeHelperUnavailable {
		t.Fatalf("result = %+v, want failed/helper_unavailable", result)
	}
}

func TestUpdatesBackendRebootNeverPolicy(t *testing.T) {
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true}},
		evidence:      map[string]updatesInstalledEvidence{"openssl": {Present: true}},
		batchOutcomes: map[string]string{"openssl": "reboot_required"},
		batchReboot:   true,
		batchOK:       true,
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, true))
	initiator := &fakeRebootInitiator{kind: rebootOK}
	rig.backend.reboot = initiator
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if result.State != "succeeded" {
		t.Fatalf("state = %s items=%+v", result.State, result.UpdatesItems)
	}
	if result.UpdatesRebootPending == nil || !*result.UpdatesRebootPending {
		t.Fatalf("reboot_pending = %v, want true", result.UpdatesRebootPending)
	}
	if initiator.count() != 0 {
		t.Fatal("never policy must not reboot")
	}
	if got := outcomeOf(t, result, "openssl"); got != "reboot_required" {
		t.Fatalf("outcome = %s", got)
	}
}

func TestUpdatesBackendRebootInWindowThenResume(t *testing.T) {
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true}},
		evidence:      map[string]updatesInstalledEvidence{"openssl": {Present: true}},
		batchOutcomes: map[string]string{"openssl": "reboot_required"},
		batchReboot:   true,
		batchOK:       true,
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, true))
	initiator := &fakeRebootInitiator{kind: rebootOK}
	rig.backend.reboot = initiator
	rec := rig.draft(t, []string{"openssl"}, "if_required_in_window", rig.now.Add(2*time.Hour))
	// First drive: installs, verifies, records intention,
	// initiates — then the goroutine ends non-terminal.
	deadline := time.Now().Add(5 * time.Second)
	for initiator.count() == 0 {
		if _, err := rig.backend.Invoke(context.Background(), rec); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatal("reboot never initiated")
		}
		time.Sleep(5 * time.Millisecond)
		if loaded, found := rig.store.lookup(rec.OperationID); found {
			rec = *loaded
		}
	}
	if rec.RebootPending == nil || !*rec.RebootPending {
		t.Fatalf("persisted reboot intention missing: %+v", rec.RebootPending)
	}
	// Machine returns: boot identity changed.
	rig.backend.bootID = func() (string, error) { return strings.Repeat("b", 64), nil }
	result := rig.driveToEnd(t, rec)
	if result.State != "succeeded" {
		t.Fatalf("post-reboot state = %s items=%+v", result.State, result.UpdatesItems)
	}
	if result.UpdatesRebootPerformed == nil || !*result.UpdatesRebootPerformed {
		t.Fatalf("reboot_performed = %v, want true", result.UpdatesRebootPerformed)
	}
	if got := outcomeOf(t, result, "openssl"); got != "installed" {
		t.Fatalf("post-reboot outcome = %s, want installed", got)
	}
	if initiator.count() != 1 {
		t.Fatalf("initiator calls = %d, want exactly 1", initiator.count())
	}
}

func TestUpdatesBackendPreBatchAllowlistRecheck(t *testing.T) {
	// Iteration 3: the category allowlist is re-checked
	// immediately before the batch, with the categories
	// derived from re-collection. Revoking the category
	// during collection fails the record before any
	// native install call.
	allowNow := updatesAllowlist([]string{"security"}, false)
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true}},
		batchOutcomes: map[string]string{"openssl": "installed"},
		batchOK:       true,
	}
	driver.onCollect = func() { allowNow = updatesAllowlist(nil, false) }
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, false))
	rig.backend.allowlistFn = func() *Allowlist { return allowNow }
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if result.State != "failed" || result.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("result = %+v, want failed/helper_rejected", result)
	}
	if driver.installCount() != 0 {
		t.Fatal("revoked category must stop the batch before InstallBatch")
	}
}

func TestUpdatesBackendRevokeMidInstallNoResurrection(t *testing.T) {
	// Iteration 3: a refresh allowlist failure terminalises
	// the record while the batch is in flight; the driver
	// must not resurrect it or make further native calls.
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true}},
		batchOutcomes: map[string]string{"openssl": "installed"},
		batchOK:       true,
		batchGate:     make(chan struct{}),
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	if _, err := rig.backend.Invoke(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for driver.installCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("driver never reached the batch")
		}
		time.Sleep(5 * time.Millisecond)
	}
	loaded, found := rig.store.lookup(rec.OperationID)
	if !found {
		t.Fatal("record missing")
	}
	terminal := applyBackendResult(loaded, operationBackendResult{
		State: "failed", Phase: "terminal",
		ReasonCode: rejection.CodeHelperRejected, Detail: "partial_failure",
	}, rig.now)
	if err := rig.store.update(terminal); err != nil {
		t.Fatalf("terminalising update: %v", err)
	}
	rig.backend.CancelOperation(rec.OperationID)
	close(driver.batchGate)
	deadline = time.Now().Add(5 * time.Second)
	for {
		rig.backend.mu.Lock()
		running := rig.backend.running[rec.OperationID]
		rig.backend.mu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("driver goroutine never stopped")
		}
		time.Sleep(5 * time.Millisecond)
	}
	after, found := rig.store.lookup(rec.OperationID)
	if !found || after.State != "failed" || after.Outcome == nil || after.Outcome.ReasonCode == nil ||
		*after.Outcome.ReasonCode != rejection.CodeHelperRejected {
		t.Fatalf("record after revoke = %+v found=%v, want the refresh failure preserved", after, found)
	}
	if driver.installCount() != 1 {
		t.Fatalf("install calls = %d, want exactly the in-flight batch", driver.installCount())
	}
	if err := rig.store.update(after.clone()); err == nil {
		t.Fatal("store.update on a terminal record must refuse")
	}
}

func TestServiceControlBusyDuringUpdatesInstall(t *testing.T) {
	// Iteration 3: restart_service serialisation consults
	// serviceControlBusy; a non-terminal install_updates
	// record must report busy for any service.
	rig := newUpdatesRig(t, &fakeUpdatesDriver{collectOK: true}, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	srv := &Server{opsStore: rig.store, allowlist: rig.backend.allowlist}
	if !srv.serviceControlBusy("svc1") {
		t.Fatal("serviceControlBusy must be true while install_updates is non-terminal")
	}
	loaded, found := rig.store.lookup(rec.OperationID)
	if !found {
		t.Fatal("record missing")
	}
	terminal := applyBackendResult(loaded, operationBackendResult{State: "failed", Phase: "terminal", ReasonCode: rejection.CodeExecutionFailed}, rig.now)
	if err := rig.store.update(terminal); err != nil {
		t.Fatal(err)
	}
	if srv.serviceControlBusy("svc1") {
		t.Fatal("serviceControlBusy must clear once install_updates is terminal")
	}
}

func TestUpdatesCrossFamilyConflict(t *testing.T) {
	rig := newUpdatesRig(t, &fakeUpdatesDriver{collectOK: true}, updatesAllowlist([]string{"security"}, false))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	srv := &Server{opsStore: rig.store, allowlist: rig.backend.allowlist}
	start := &operationRecord{OperationID: "c0000000-0000-4000-8000-0000000000b1", Operation: helperipc.OperationStartService, Parameters: json.RawMessage(`{"service_name":"svc1"}`)}
	if !srv.operationConflict(start) {
		t.Error("service control registration must conflict with a running updates_install")
	}
	install := &operationRecord{OperationID: "c0000000-0000-4000-8000-0000000000b2", Operation: helperipc.OperationInstallUpdates, Parameters: rec.Parameters}
	// The existing draft itself holds the lock.
	if !srv.operationConflict(install) {
		t.Error("second install_updates must conflict (singleton)")
	}
	_ = rec
}

func TestUpdatesWindowsPerItemRebootOutcomeHonesty(t *testing.T) {
	if got := updatesSucceededItemOutcome(false); got != "installed" {
		t.Errorf("succeeded+global-only = %q, want installed", got)
	}
	if got := updatesSucceededItemOutcome(true); got != "reboot_required" {
		t.Errorf("succeeded+own flag = %q, want reboot_required", got)
	}
	if !updatesAggregateReboot(true, []bool{false}) {
		t.Error("aggregate with global flag must be true")
	}
	if !updatesAggregateReboot(false, []bool{false, true}) {
		t.Error("aggregate with an item flag must be true")
	}
	if updatesAggregateReboot(false, []bool{false, false}) {
		t.Error("aggregate without any flag must be false")
	}
	if updatesAggregateReboot(false, nil) {
		t.Error("aggregate with no items and no global flag must be false")
	}
}

// TestUpdatesBackendBatchRebootFlagFoldsToPending proves
// the batch-level reboot flag returned by InstallBatch is
// folded into the operation-level pending decision even
// when every per-item outcome is plain "installed": the
// global signal restores operation-level RebootPending
// without rewriting the item's own outcome label.
func TestUpdatesBackendBatchRebootFlagFoldsToPending(t *testing.T) {
	driver := &fakeUpdatesDriver{
		collectOK:     true,
		pendingBefore: []updatesNativeItem{{ID: "openssl", Category: "security", CandidateVersion: "3.0.0", EulaAccepted: true}},
		evidence:      map[string]updatesInstalledEvidence{"openssl": {Present: true, Version: "3.0.0"}},
		batchOutcomes: map[string]string{"openssl": "installed"},
		batchReboot:   true,
		batchOK:       true,
	}
	rig := newUpdatesRig(t, driver, updatesAllowlist([]string{"security"}, true))
	rec := rig.draft(t, []string{"openssl"}, "never", rig.now.Add(2*time.Hour))
	result := rig.driveToEnd(t, rec)
	if result.State != "succeeded" {
		t.Fatalf("state = %s items=%+v", result.State, result.UpdatesItems)
	}
	if got := outcomeOf(t, result, "openssl"); got != "installed" {
		t.Fatalf("per-item outcome = %s, want installed (global flag must not rewrite it)", got)
	}
	if result.UpdatesRebootPending == nil || !*result.UpdatesRebootPending {
		t.Fatalf("operation-level reboot pending = %v, want true (batch flag folded)", result.UpdatesRebootPending)
	}
	// The terminal result is what the caller folds into
	// the persisted record (applyBackendResult adopts
	// UpdatesRebootPending), exactly as the existing
	// reboot-policy tests assert at this level.
}
