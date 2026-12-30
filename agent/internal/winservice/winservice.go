// Package winservice hosts a Sealrun binary as a Windows
// service when the service control manager launches it, with
// a foreground fallback when it does not (phase 3, issue #43
// amendment F'). The same hosting wraps both the agent
// (Sealrun) and the helper (SealrunHelper): the process
// registers a control handler, reports START_PENDING with a
// checkpoint and wait hint, reports RUNNING once the wrapped
// runner signals readiness, accepts STOP and SHUTDOWN by
// reporting STOP_PENDING and cancelling the runner context
// (the runner drains in-flight work inside its grace bound,
// flushes and closes its audit log, then returns its
// process exit code), and finally reports STOPPED carrying
// that exit code as the Win32 exit code.
//
// Detection is never assumed: hosting goes through the
// service dispatcher, which fails with
// ERROR_FAILED_SERVICE_CONTROLLER_CONNECT when the process
// was not started by the service control manager. In that
// case Main reports handled=false and the caller runs in the
// foreground exactly as before (the Linux behaviour). The
// agent never controls other services through this package:
// it only answers control requests for itself.
//
// The state machine is platform-neutral over a small API
// seam so it is unit-tested with a fake control surface on
// every CI operating system; only the dispatcher bindings
// are Windows-only.
package winservice

import (
	"context"
	"errors"
	"sync"
)

// Service states, mirroring the Win32 SERVICE_* constants.
const (
	StateStopped      = 1 // SERVICE_STOPPED
	StateStartPending = 2 // SERVICE_START_PENDING
	StateStopPending  = 3 // SERVICE_STOP_PENDING
	StateRunning      = 4 // SERVICE_RUNNING
)

// Accepted-control bits, mirroring SERVICE_ACCEPT_*.
const (
	AcceptStop     = 0x00000001 // SERVICE_ACCEPT_STOP
	AcceptShutdown = 0x00000004 // SERVICE_ACCEPT_SHUTDOWN
)

// Control codes, mirroring SERVICE_CONTROL_*.
const (
	ControlStop        = 0x00000001 // SERVICE_CONTROL_STOP
	ControlInterrogate = 0x00000004 // SERVICE_CONTROL_INTERROGATE
	ControlShutdown    = 0x00000005 // SERVICE_CONTROL_SHUTDOWN
)

// Wait hints (milliseconds).
const (
	startPendingWaitHintMS = 30000
	stopPendingWaitHintMS  = 5000
)

// ErrNotService reports that the process was not launched
// by the service control manager (the dispatcher refused
// the connection), so the caller must run in the foreground.
var ErrNotService = errors.New("winservice: not launched by the service control manager")

// Status is one service-status report.
type Status struct {
	State            uint32
	ControlsAccepted uint32
	Win32ExitCode    uint32
	CheckPoint       uint32
	WaitHint         uint32
}

// API is the service-control surface the host state machine
// needs. The Windows implementation binds the three calls
// through the standard library only; tests inject a fake.
type API interface {
	// Dispatch hands control to the service dispatcher: it
	// invokes main on a dispatcher-owned thread when the
	// process was SCM-launched and blocks until the service
	// stops. It returns ErrNotService when SCM did not
	// launch this process.
	Dispatch(main func()) error
	// RegisterHandler registers the control callback under
	// the service name and returns an opaque status handle.
	RegisterHandler(handler func(control uint32)) (uintptr, error)
	// SetStatus reports one status.
	SetStatus(handle uintptr, status Status) error
}

// Runner is the wrapped workload. It runs until ctx is
// cancelled (SCM stop/shutdown or, in foreground fallback,
// the caller's own cancellation) or it fails on its own,
// calls markRunning once startup succeeded, and returns the
// process exit code (0 success, 1 internal failure, 2 usage
// error, 3 fail-closed refusal).
type Runner func(ctx context.Context, markRunning func()) int

// Main hosts run as serviceName when launched by the
// service control manager. It reports handled=true with the
// runner's exit code in that case. When not SCM-launched it
// reports handled=false immediately and never calls run.
func Main(serviceName string, run Runner) (bool, int) {
	return runWithAPI(serviceName, platformAPI(), run)
}

func runWithAPI(serviceName string, api API, run Runner) (bool, int) {
	if s, ok := api.(interface{ SetName(string) }); ok {
		s.SetName(serviceName)
	}
	h := &host{
		api:  api,
		name: serviceName,
		run:  run,
	}
	if err := api.Dispatch(h.execute); err != nil {
		// ErrNotService is the expected foreground path;
		// any other dispatcher failure also falls back to
		// foreground operation rather than refusing to run.
		return false, 0
	}
	return true, h.exitCode
}

type host struct {
	api  API
	name string
	run  Runner

	mu         sync.Mutex
	handle     uintptr
	checkpoint uint32
	running    bool
	stopping   bool
	cancel     context.CancelFunc
	lastStatus Status
	exitCode   int
}

// execute is the service main: register, report pending,
// run, report stopped with the pinned exit code.
func (h *host) execute() {
	ctx, cancel := context.WithCancel(context.Background())
	h.mu.Lock()
	h.cancel = cancel
	h.mu.Unlock()
	defer cancel()

	handle, err := h.api.RegisterHandler(h.onControl)
	if err != nil {
		h.exitCode = 1
		return
	}
	h.mu.Lock()
	h.handle = handle
	h.mu.Unlock()

	h.reportPending()

	done := make(chan int, 1)
	go func() { done <- h.run(ctx, h.markRunning) }()
	code := <-done
	h.exitCode = code

	h.mu.Lock()
	h.stopping = true
	st := Status{
		State:            StateStopped,
		ControlsAccepted: 0,
		Win32ExitCode:    win32ExitCode(code),
		CheckPoint:       0,
		WaitHint:         0,
	}
	h.lastStatus = st
	h.mu.Unlock()
	_ = h.api.SetStatus(handle, st)
}

// win32ExitCode maps a process exit code to the reported
// Win32 exit code: the code itself (0 for a clean stop), so
// a deliberate fail-closed exit is visible to tooling while
// the failure-actions flag stays off (actions apply only
// when no STOPPED state was reported).
func win32ExitCode(code int) uint32 {
	if code < 0 {
		return 1
	}
	return uint32(code)
}

func (h *host) reportPending() {
	h.mu.Lock()
	h.checkpoint++
	st := Status{
		State:            StateStartPending,
		ControlsAccepted: 0,
		CheckPoint:       h.checkpoint,
		WaitHint:         startPendingWaitHintMS,
	}
	h.lastStatus = st
	handle := h.handle
	h.mu.Unlock()
	_ = h.api.SetStatus(handle, st)
}

// markRunning reports SERVICE_RUNNING exactly once.
func (h *host) markRunning() {
	h.mu.Lock()
	if h.running || h.stopping {
		h.mu.Unlock()
		return
	}
	h.running = true
	st := Status{
		State:            StateRunning,
		ControlsAccepted: AcceptStop | AcceptShutdown,
		CheckPoint:       0,
		WaitHint:         0,
	}
	h.lastStatus = st
	handle := h.handle
	h.mu.Unlock()
	_ = h.api.SetStatus(handle, st)
}

// onControl handles SCM control codes. STOP and SHUTDOWN
// report STOP_PENDING (once) and cancel the runner context
// so in-flight work drains within the runner's grace bound
// before STOPPED is reported by execute. INTERROGATE
// re-reports the current status (bumping the checkpoint
// while pending). Everything else is ignored.
func (h *host) onControl(control uint32) {
	switch control {
	case ControlStop, ControlShutdown:
		h.mu.Lock()
		already := h.stopping
		h.stopping = true
		cancel := h.cancel
		handle := h.handle
		var st Status
		if !already {
			st = Status{
				State:            StateStopPending,
				ControlsAccepted: 0,
				CheckPoint:       1,
				WaitHint:         stopPendingWaitHintMS,
			}
			h.lastStatus = st
		}
		h.mu.Unlock()
		if !already {
			_ = h.api.SetStatus(handle, st)
		}
		if cancel != nil {
			cancel()
		}
	case ControlInterrogate:
		h.mu.Lock()
		st := h.lastStatus
		if st.State == StateStartPending {
			h.checkpoint++
			st.CheckPoint = h.checkpoint
			h.lastStatus = st
		}
		handle := h.handle
		h.mu.Unlock()
		if handle != 0 {
			_ = h.api.SetStatus(handle, st)
		}
	default:
		// Unknown or unsupported control: ignore.
	}
}
