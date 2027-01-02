package helper

// Issue #70 service-control orchestration tests: the full
// prior-state table against a scripted fake driver, in both
// personalities (Linux jobRef polling and Windows no-job).
// No real service is touched.

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type fakeServiceDriver struct {
	mu        sync.Mutex
	snaps     []serviceDriverSnapshot
	snapIdx   int
	controlK  string
	jobExists []bool
	jobIdx    int
	controls  []string
}

func (f *fakeServiceDriver) Snapshot(_ context.Context, _ string) serviceDriverSnapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.snaps) == 0 {
		return serviceDriverSnapshot{State: "unknown"}
	}
	i := f.snapIdx
	if i >= len(f.snaps) {
		i = len(f.snaps) - 1
	}
	f.snapIdx++
	return f.snaps[i]
}

func (f *fakeServiceDriver) Control(_ context.Context, name, action string) (string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.controls = append(f.controls, action+":"+name)
	if f.controlK == "" {
		return "/job/1", ""
	}
	return "", f.controlK
}

func (f *fakeServiceDriver) JobStatus(_ context.Context, _ string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.jobExists) == 0 {
		return false
	}
	i := f.jobIdx
	if i >= len(f.jobExists) {
		i = len(f.jobExists) - 1
	}
	f.jobIdx++
	return f.jobExists[i]
}

func (f *fakeServiceDriver) controlCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.controls)
}

var svcTestBase = time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)

func svcRecord(op, state, opID string, registeredAt time.Time) operationRecord {
	return operationRecord{
		OperationID: opID, Operation: op, CommandID: "service.start",
		Parameters: json.RawMessage(`{"service_name":"svc1"}`),
		State:      state, Phase: "queued",
		RegisteredAt: formatHelperSeconds(registeredAt), UpdatedAt: formatHelperSeconds(registeredAt),
		ExecuteAt: formatHelperSeconds(registeredAt),
	}
}

func newSvcBackend(driver *fakeServiceDriver, now time.Time) *serviceControlBackend {
	b := newServiceControlBackend(driver)
	b.nowFn = func() time.Time { return now }
	b.dispatched = map[string]serviceDispatch{}
	return b
}

func checkSvcResult(t *testing.T, got operationBackendResult, wantState, wantPhase, wantReason, wantDetail string) {
	t.Helper()
	if got.State != wantState || got.Phase != wantPhase || got.ReasonCode != wantReason || got.Detail != wantDetail {
		t.Fatalf("result = %+v, want state=%s phase=%s reason=%s detail=%s", got, wantState, wantPhase, wantReason, wantDetail)
	}
}

func TestServiceControlPriorStateTable(t *testing.T) {
	now := svcTestBase
	cases := []struct {
		name     string
		op       string
		snaps    []serviceDriverSnapshot
		controlK string
		want     operationBackendResult
		controls int
	}{
		{
			name:  "start already running first sight",
			op:    helperipc.OperationStartService,
			snaps: []serviceDriverSnapshot{{State: "running"}},
			want:  operationBackendResult{State: "succeeded", Phase: "terminal", Detail: "already_running"},
		},
		{
			name:  "stop already stopped first sight",
			op:    helperipc.OperationStopService,
			snaps: []serviceDriverSnapshot{{State: "stopped"}},
			want:  operationBackendResult{State: "succeeded", Phase: "terminal", Detail: "already_stopped"},
		},
		{
			name:  "start not found",
			op:    helperipc.OperationStartService,
			snaps: []serviceDriverSnapshot{{State: "unknown", NotFound: true}},
			want:  svcFailed(rejection.CodeExecutionFailed, "service_not_found"),
		},
		{
			name:  "start masked linux",
			op:    helperipc.OperationStartService,
			snaps: []serviceDriverSnapshot{{State: "stopped", Masked: true}},
			want:  svcFailed(rejection.CodeExecutionFailed, "service_masked"),
		},
		{
			name:  "stop masked linux both actions",
			op:    helperipc.OperationStopService,
			snaps: []serviceDriverSnapshot{{State: "running", Masked: true}},
			want:  svcFailed(rejection.CodeExecutionFailed, "service_masked"),
		},
		{
			name:  "start disabled windows",
			op:    helperipc.OperationStartService,
			snaps: []serviceDriverSnapshot{{State: "stopped", Disabled: true}},
			want:  svcFailed(rejection.CodeExecutionFailed, "service_disabled"),
		},
		{
			name:     "start settled stopped dispatches",
			op:       helperipc.OperationStartService,
			snaps:    []serviceDriverSnapshot{{State: "stopped"}},
			want:     operationBackendResult{State: "running", Phase: "dispatching"},
			controls: 1,
		},
		{
			name:     "stop settled running dispatches",
			op:       helperipc.OperationStopService,
			snaps:    []serviceDriverSnapshot{{State: "running"}},
			want:     operationBackendResult{State: "running", Phase: "dispatching"},
			controls: 1,
		},
		{
			name:     "start failed-state dispatches recovery",
			op:       helperipc.OperationStartService,
			snaps:    []serviceDriverSnapshot{{State: "failed"}},
			want:     operationBackendResult{State: "running", Phase: "dispatching"},
			controls: 1,
		},
		{
			name:  "transitional first sight waits no control",
			op:    helperipc.OperationStartService,
			snaps: []serviceDriverSnapshot{{State: "starting"}},
			want:  operationBackendResult{State: "running", Phase: "waiting_state"},
		},
		{
			name:     "control denied",
			op:       helperipc.OperationStartService,
			snaps:    []serviceDriverSnapshot{{State: "stopped"}},
			controlK: "denied",
			want:     svcFailed(rejection.CodeHelperRejected, "os_authorisation_denied"),
			controls: 1,
		},
		{
			name:     "control generic failure start",
			op:       helperipc.OperationStartService,
			snaps:    []serviceDriverSnapshot{{State: "stopped"}},
			controlK: "failed",
			want:     svcFailed(rejection.CodeExecutionFailed, "service_start_failed"),
			controls: 1,
		},
		{
			name:     "control generic failure stop",
			op:       helperipc.OperationStopService,
			snaps:    []serviceDriverSnapshot{{State: "running"}},
			controlK: "failed",
			want:     svcFailed(rejection.CodeExecutionFailed, "service_stop_failed"),
			controls: 1,
		},
		{
			name:  "snapshot denied",
			op:    helperipc.OperationStopService,
			snaps: []serviceDriverSnapshot{{State: "unknown", Denied: true}},
			want:  svcFailed(rejection.CodeHelperRejected, "os_authorisation_denied"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			driver := &fakeServiceDriver{snaps: tc.snaps, controlK: tc.controlK}
			b := newSvcBackend(driver, now)
			rec := svcRecord(tc.op, "admitted", "11111111-1111-4111-8111-111111111111", now)
			got, err := b.Invoke(context.Background(), rec)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != tc.want.State || got.Phase != tc.want.Phase || got.ReasonCode != tc.want.ReasonCode || got.Detail != tc.want.Detail {
				t.Fatalf("result = %+v, want %+v", got, tc.want)
			}
			if driver.controlCount() != tc.controls {
				t.Fatalf("controls = %d, want %d (%v)", driver.controlCount(), tc.controls, driver.controls)
			}
		})
	}
}

// Multi-invocation sequences: dispatch once, then poll.
func TestServiceControlDispatchSequences(t *testing.T) {
	now := svcTestBase
	opID := "22222222-2222-4222-8222-222222222222"
	t.Run("linux start job done target started", func(t *testing.T) {
		driver := &fakeServiceDriver{
			snaps:     []serviceDriverSnapshot{{State: "stopped"}, {State: "starting"}, {State: "running"}},
			jobExists: []bool{true},
		}
		b := newSvcBackend(driver, now)
		rec := svcRecord(helperipc.OperationStartService, "admitted", opID, now)
		got, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "running", "dispatching", "", "")
		// Refresh: transitional, job exists -> waiting, no second control.
		rec.State = "running"
		rec.Phase = "dispatching"
		got, _ = b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "running", "waiting_state", "", "")
		if driver.controlCount() != 1 {
			t.Fatalf("controls = %d, want exactly 1", driver.controlCount())
		}
		// Refresh: target; jobRef present but job now reports... target check wins first.
		got, _ = b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "succeeded", "terminal", "", "started")
	})
	t.Run("linux stop job done opposite fails", func(t *testing.T) {
		driver := &fakeServiceDriver{
			snaps:     []serviceDriverSnapshot{{State: "running"}, {State: "running"}},
			jobExists: []bool{false},
		}
		b := newSvcBackend(driver, now)
		rec := svcRecord(helperipc.OperationStopService, "admitted", opID, now)
		got, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "running", "dispatching", "", "")
		rec.State = "running"
		rec.Phase = "dispatching"
		got, _ = b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "failed", "terminal", rejection.CodeExecutionFailed, "service_stop_failed")
	})
	t.Run("transitional entry settles target without control", func(t *testing.T) {
		driver := &fakeServiceDriver{
			snaps: []serviceDriverSnapshot{{State: "starting"}, {State: "running"}},
		}
		b := newSvcBackend(driver, now)
		rec := svcRecord(helperipc.OperationStartService, "admitted", opID, now)
		got, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "running", "waiting_state", "", "")
		rec.State = "running"
		rec.Phase = "waiting_state"
		got, _ = b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "succeeded", "terminal", "", "started")
		if driver.controlCount() != 0 {
			t.Fatalf("controls = %d, want 0", driver.controlCount())
		}
	})
	t.Run("transitional past deadline unknown timeout", func(t *testing.T) {
		driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopping"}}}
		b := newSvcBackend(driver, now.Add(121*time.Second))
		rec := svcRecord(helperipc.OperationStopService, "admitted", opID, now)
		got, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout")
	})
	t.Run("map loss target is started not already", func(t *testing.T) {
		driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "running"}}}
		b := newSvcBackend(driver, now)
		rec := svcRecord(helperipc.OperationStartService, "running", opID, now)
		rec.Phase = "waiting_state"
		got, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "succeeded", "terminal", "", "started")
	})
	t.Run("map loss past deadline settled opposite unknown", func(t *testing.T) {
		driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopped"}}}
		b := newSvcBackend(driver, now.Add(121*time.Second))
		rec := svcRecord(helperipc.OperationStartService, "running", opID, now)
		rec.Phase = "waiting_state"
		got, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout")
		if driver.controlCount() != 0 {
			t.Fatalf("controls = %d, want 0 past deadline", driver.controlCount())
		}
	})
	t.Run("windows personality dispatched opposite fails start", func(t *testing.T) {
		// Windows driver returns empty jobRef; simulate by a
		// driver whose Control returns "" jobRef.
		driver := &fakeServiceDriver{
			snaps: []serviceDriverSnapshot{{State: "stopped"}, {State: "stopped"}},
		}
		win := &windowsPersonalityDriver{fakeServiceDriver: driver}
		b := newSvcBackend(driver, now)
		b2 := newServiceControlBackend(win)
		b2.nowFn = func() time.Time { return now }
		_ = b
		rec := svcRecord(helperipc.OperationStartService, "admitted", opID, now)
		got, _ := b2.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "running", "dispatching", "", "")
		rec.State = "running"
		rec.Phase = "dispatching"
		got, _ = b2.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "failed", "terminal", rejection.CodeExecutionFailed, "service_start_failed")
		if driver.controlCount() != 1 {
			t.Fatalf("controls = %d, want 1", driver.controlCount())
		}
	})
}

// windowsPersonalityDriver wraps the fake but returns an
// empty jobRef from Control (the Windows shape).
type windowsPersonalityDriver struct{ fakeServiceDriver *fakeServiceDriver }

func (w *windowsPersonalityDriver) Snapshot(ctx context.Context, name string) serviceDriverSnapshot {
	return w.fakeServiceDriver.Snapshot(ctx, name)
}
func (w *windowsPersonalityDriver) Control(ctx context.Context, name, action string) (string, string) {
	_, kind := w.fakeServiceDriver.Control(ctx, name, action)
	return "", kind
}
func (w *windowsPersonalityDriver) JobStatus(_ context.Context, _ string) bool { return false }

func TestServiceControlSnapshotErrorDeadline(t *testing.T) {
	now := svcTestBase
	cur := now
	driver := &fakeServiceDriver{
		snaps: []serviceDriverSnapshot{{State: "stopped"}, {State: "unknown", Err: true}, {State: "unknown", Err: true}},
	}
	b := newServiceControlBackend(driver)
	b.nowFn = func() time.Time { return cur }
	opID := "44444444-4444-4444-8444-444444444444"
	rec := svcRecord(helperipc.OperationStartService, "admitted", opID, now)
	got, _ := b.Invoke(context.Background(), rec)
	checkSvcResult(t, got, "running", "dispatching", "", "")
	rec.State = "running"
	rec.Phase = "dispatching"
	cur = now.Add(60 * time.Second)
	got, _ = b.Invoke(context.Background(), rec)
	checkSvcResult(t, got, "running", "waiting_state", "", "")
	cur = now.Add(121 * time.Second)
	got, _ = b.Invoke(context.Background(), rec)
	checkSvcResult(t, got, "outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout")
	if _, still := b.dispatchOf(opID); still {
		t.Fatal("dispatch entry must be cleared on timeout")
	}
}

func TestServiceControlMapLossDispatchingGuard(t *testing.T) {
	now := svcTestBase
	opID := "55555555-5555-4555-8555-555555555555"
	t.Run("dispatching phase within deadline waits never dispatches", func(t *testing.T) {
		driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopped"}}}
		b := newSvcBackend(driver, now.Add(60*time.Second))
		rec := svcRecord(helperipc.OperationStartService, "running", opID, now)
		rec.Phase = "dispatching"
		got, _ := b.Invoke(context.Background(), rec)
		// The phase must stay "dispatching": the transition
		// path persists the returned phase, and a rewrite to
		// "waiting_state" would defeat the guard next refresh.
		checkSvcResult(t, got, "running", "dispatching", "", "")
		if driver.controlCount() != 0 {
			t.Fatalf("controls = %d, want 0 (dispatching-phase map loss never re-dispatches)", driver.controlCount())
		}
	})
	t.Run("guard holds across refreshes via persisted phase", func(t *testing.T) {
		driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopped"}, {State: "stopped"}}}
		b := newSvcBackend(driver, now.Add(60*time.Second))
		rec := svcRecord(helperipc.OperationStartService, "running", opID, now)
		rec.Phase = "dispatching"
		first, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, first, "running", "dispatching", "", "")
		// Simulate persistBackendTransition persisting the
		// returned phase, then a second presentation.
		rec.Phase = first.Phase
		second, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, second, "running", "dispatching", "", "")
		if driver.controlCount() != 0 {
			t.Fatalf("controls = %d, want 0 across both refreshes", driver.controlCount())
		}
	})
	t.Run("guard holds through transitional interlude", func(t *testing.T) {
		driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "starting"}, {State: "stopped"}}}
		b := newSvcBackend(driver, now.Add(60*time.Second))
		rec := svcRecord(helperipc.OperationStartService, "running", opID, now)
		rec.Phase = "dispatching"
		first, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, first, "running", "dispatching", "", "")
		rec.Phase = first.Phase
		second, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, second, "running", "dispatching", "", "")
		if driver.controlCount() != 0 {
			t.Fatalf("controls = %d, want 0 across transitional interlude", driver.controlCount())
		}
	})
	t.Run("dispatching phase past deadline outcome_unknown", func(t *testing.T) {
		driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopped"}}}
		b := newSvcBackend(driver, now.Add(121*time.Second))
		rec := svcRecord(helperipc.OperationStartService, "running", opID, now)
		rec.Phase = "dispatching"
		got, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "outcome_unknown", "terminal", rejection.CodeExecutionTimeout, "service_state_timeout")
		if driver.controlCount() != 0 {
			t.Fatalf("controls = %d, want 0", driver.controlCount())
		}
	})
	t.Run("waiting_state phase may still dispatch within deadline", func(t *testing.T) {
		driver := &fakeServiceDriver{snaps: []serviceDriverSnapshot{{State: "stopped"}}}
		b := newSvcBackend(driver, now.Add(60*time.Second))
		rec := svcRecord(helperipc.OperationStartService, "running", opID, now)
		rec.Phase = "waiting_state"
		got, _ := b.Invoke(context.Background(), rec)
		checkSvcResult(t, got, "running", "dispatching", "", "")
		if driver.controlCount() != 1 {
			t.Fatalf("controls = %d, want 1 (waiting_state may dispatch once)", driver.controlCount())
		}
	})
}
