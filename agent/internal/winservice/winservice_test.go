package winservice

import (
	"context"
	"sync"
	"testing"
	"time"
)

// fakeAPI is the faked SCM surface at the syscall boundary.
type fakeAPI struct {
	notService bool

	mu       sync.Mutex
	statuses []Status
	handler  func(control uint32)
}

func (f *fakeAPI) Dispatch(main func()) error {
	if f.notService {
		return ErrNotService
	}
	main()
	return nil
}

func (f *fakeAPI) SetName(string) {}

func (f *fakeAPI) RegisterHandler(handler func(control uint32)) (uintptr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handler = handler
	return 1, nil
}

func (f *fakeAPI) SetStatus(handle uintptr, status Status) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses = append(f.statuses, status)
	return nil
}

func (f *fakeAPI) snapshot() []Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Status(nil), f.statuses...)
}

func (f *fakeAPI) controlHandler() func(control uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.handler
}

func waitForStatus(t *testing.T, f *fakeAPI, state uint32) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, st := range f.snapshot() {
			if st.State == state {
				return
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("status %d never reported; got %+v", state, f.snapshot())
}

type runResult struct {
	handled bool
	code    int
}

func runAsync(name string, api API, run Runner) chan runResult {
	done := make(chan runResult, 1)
	go func() {
		handled, code := runWithAPI(name, api, run)
		done <- runResult{handled: handled, code: code}
	}()
	return done
}

// TestForegroundFallback: when the dispatcher refuses the
// connection the process is not SCM-launched, Main reports
// handled=false, and the runner never runs.
func TestForegroundFallback(t *testing.T) {
	fake := &fakeAPI{notService: true}
	called := false
	handled, code := runWithAPI("Sealrun", fake, func(ctx context.Context, markRunning func()) int {
		called = true
		return 0
	})
	if handled || code != 0 {
		t.Fatalf("handled=%v code=%d, want false/0", handled, code)
	}
	if called {
		t.Fatal("runner ran in foreground fallback detection")
	}
	if len(fake.snapshot()) != 0 {
		t.Fatalf("statuses reported in fallback: %+v", fake.snapshot())
	}
	// The production entry point on this CI OS behaves the
	// same way unless SCM-launched (notServiceAPI off
	// Windows; dispatcher refusal on Windows foreground).
	if handled, _ := Main("Sealrun", func(ctx context.Context, markRunning func()) int {
		t.Error("runner ran without SCM launch")
		return 0
	}); handled && testBinaryNotService() {
		t.Fatal("Main reported handled for a foreground process")
	}
}

// testBinaryNotService reports whether this test process is
// expected to fall back (always, outside a real service).
func testBinaryNotService() bool { return true }

// TestStopLifecycle exercises the pinned sequence: pending
// (checkpoint + wait hint), running (STOP/SHUTDOWN
// accepted), stop pending, stopped with exit code 0, and
// context cancellation draining the runner.
func TestStopLifecycle(t *testing.T) {
	fake := &fakeAPI{}
	done := runAsync("Sealrun", fake, func(ctx context.Context, markRunning func()) int {
		markRunning()
		<-ctx.Done()
		return 0
	})
	waitForStatus(t, fake, StateRunning)
	handler := fake.controlHandler()
	if handler == nil {
		t.Fatal("no control handler registered")
	}
	handler(ControlStop)
	select {
	case res := <-done:
		if !res.handled || res.code != 0 {
			t.Fatalf("handled=%v code=%d, want true/0", res.handled, res.code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("service did not stop after STOP control")
	}
	statuses := fake.snapshot()
	var states []uint32
	for _, st := range statuses {
		states = append(states, st.State)
	}
	want := []uint32{StateStartPending, StateRunning, StateStopPending, StateStopped}
	if len(states) != len(want) {
		t.Fatalf("status sequence = %v, want %v (all %+v)", states, want, statuses)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("status sequence = %v, want %v", states, want)
		}
	}
	pending := statuses[0]
	if pending.CheckPoint == 0 || pending.WaitHint == 0 {
		t.Fatalf("start-pending checkpoint/wait hint = %d/%d, want both non-zero", pending.CheckPoint, pending.WaitHint)
	}
	running := statuses[1]
	if running.ControlsAccepted&AcceptStop == 0 || running.ControlsAccepted&AcceptShutdown == 0 {
		t.Fatalf("running controls accepted = %#x, want STOP|SHUTDOWN", running.ControlsAccepted)
	}
	stopped := statuses[3]
	if stopped.Win32ExitCode != 0 {
		t.Fatalf("stopped Win32 exit code = %d, want 0", stopped.Win32ExitCode)
	}
}

// TestShutdownControlAndRefusalExitCode: SHUTDOWN drains
// like STOP, and a runner returning the fail-closed code 3
// reports STOPPED with Win32 exit code 3 (visible, and with
// the failure-actions flag off it does not restart-loop).
func TestShutdownControlAndRefusalExitCode(t *testing.T) {
	fake := &fakeAPI{}
	done := runAsync("SealrunHelper", fake, func(ctx context.Context, markRunning func()) int {
		markRunning()
		<-ctx.Done()
		return 3
	})
	waitForStatus(t, fake, StateRunning)
	fake.controlHandler()(ControlShutdown)
	select {
	case res := <-done:
		if !res.handled || res.code != 3 {
			t.Fatalf("handled=%v code=%d, want true/3", res.handled, res.code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("service did not stop after SHUTDOWN control")
	}
	statuses := fake.snapshot()
	last := statuses[len(statuses)-1]
	if last.State != StateStopped || last.Win32ExitCode != 3 {
		t.Fatalf("final status = %+v, want STOPPED with Win32 exit 3", last)
	}
}

// TestRefusalBeforeRunning: a runner that refuses during
// startup (never marks running) goes pending -> stopped
// with its exit code.
func TestRefusalBeforeRunning(t *testing.T) {
	fake := &fakeAPI{}
	handled, code := runWithAPI("Sealrun", fake, func(ctx context.Context, markRunning func()) int {
		return 3
	})
	if !handled || code != 3 {
		t.Fatalf("handled=%v code=%d, want true/3", handled, code)
	}
	statuses := fake.snapshot()
	if len(statuses) != 2 || statuses[0].State != StateStartPending || statuses[1].State != StateStopped {
		t.Fatalf("statuses = %+v, want pending then stopped", statuses)
	}
	if statuses[1].Win32ExitCode != 3 {
		t.Fatalf("stopped Win32 exit = %d, want 3", statuses[1].Win32ExitCode)
	}
}

// TestUnknownControlIgnored: unsupported controls do not
// cancel the runner.
func TestUnknownControlIgnored(t *testing.T) {
	fake := &fakeAPI{}
	done := runAsync("Sealrun", fake, func(ctx context.Context, markRunning func()) int {
		markRunning()
		<-ctx.Done()
		return 0
	})
	waitForStatus(t, fake, StateRunning)
	fake.controlHandler()(999)
	select {
	case res := <-done:
		t.Fatalf("unknown control stopped the service: %+v", res)
	case <-time.After(100 * time.Millisecond):
	}
	fake.controlHandler()(ControlInterrogate)
	time.Sleep(20 * time.Millisecond)
	fake.controlHandler()(ControlStop)
	select {
	case res := <-done:
		if !res.handled || res.code != 0 {
			t.Fatalf("handled=%v code=%d, want true/0", res.handled, res.code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("service did not stop after STOP")
	}
}
