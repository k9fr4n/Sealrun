// The production long-operation dispatcher (issue #70):
// routes start_service/stop_service to the shared
// service-control orchestration and schedule_reboot to
// presentation-driven initiation. terminate_process routes
// to the terminate backend (issue #71). install_updates
// routes to the asynchronous updates backend (issue #72)
// when one is installed; without one the availability
// pre-check in handleOperation refuses it exactly like a
// missing backend — audited helper_rejected with no
// record created.
package helper

import (
	"context"
	"fmt"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// rebootInitiateKind is the typed initiation outcome.
type rebootInitiateKind int

const (
	rebootOK rebootInitiateKind = iota
	rebootDenied
	rebootFailed
)

// rebootInitiator is the platform initiation seam. The
// reason_code is carried for the Windows reason-flags
// mapping; Linux logind takes no reason.
type rebootInitiator interface {
	Initiate(ctx context.Context, reasonCode string) rebootInitiateKind
}

type productionOperationBackend struct {
	control   *serviceControlBackend
	reboot    rebootInitiator
	terminate *terminateBackend
	updates   *updatesBackend
}

func newProductionOperationBackend(control *serviceControlBackend, reboot rebootInitiator) *productionOperationBackend {
	return &productionOperationBackend{control: control, reboot: reboot}
}

func newProductionOperationBackendWithTerminate(control *serviceControlBackend, reboot rebootInitiator, terminate *terminateBackend) *productionOperationBackend {
	return &productionOperationBackend{control: control, reboot: reboot, terminate: terminate}
}

func newProductionOperationBackendWithUpdates(control *serviceControlBackend, reboot rebootInitiator, terminate *terminateBackend, updates *updatesBackend) *productionOperationBackend {
	return &productionOperationBackend{control: control, reboot: reboot, terminate: terminate, updates: updates}
}

// bind attaches the server's operation store, allowlist
// and clock to the updates backend (issue #72), invoked
// from Config.BindOperationBackend after the store loads.
func (d *productionOperationBackend) bind(s *Server) {
	if d == nil || d.updates == nil || s == nil {
		return
	}
	d.updates.bind(s.opsStore, s.allowlist, s.nowFn)
	s.updatesCanceller = d.updates
}

// Available reports whether the production dispatcher serves
// this operation today.
func (d *productionOperationBackend) Available(operation string) bool {
	if d == nil {
		return false
	}
	switch operation {
	case helperipc.OperationStartService, helperipc.OperationStopService, helperipc.OperationScheduleReboot:
		return true
	case helperipc.OperationTerminateProcess:
		return d.terminate != nil
	case helperipc.OperationInstallUpdates:
		return d.updates != nil
	}
	return false
}

// Backend is the operationBackendFunc seam.
func (d *productionOperationBackend) Backend(ctx context.Context, rec operationRecord) (operationBackendResult, error) {
	switch rec.Operation {
	case helperipc.OperationStartService, helperipc.OperationStopService:
		if d.control == nil {
			return operationBackendResult{}, fmt.Errorf("service control backend unavailable")
		}
		return d.control.Invoke(ctx, rec)
	case helperipc.OperationScheduleReboot:
		return d.invokeReboot(ctx, rec)
	case helperipc.OperationTerminateProcess:
		if d.terminate == nil {
			return operationBackendResult{}, fmt.Errorf("terminate backend unavailable")
		}
		return d.terminate.Invoke(ctx, rec)
	case helperipc.OperationInstallUpdates:
		if d.updates == nil {
			return operationBackendResult{}, fmt.Errorf("updates backend unavailable")
		}
		return d.updates.Invoke(ctx, rec)
	default:
		return operationBackendResult{}, fmt.Errorf("operation backend unavailable for %q", rec.Operation)
	}
}

// invokeReboot implements the presentation-driven reboot
// execution (decision: no helper timer exists; the agent's
// poll loop is the driver):
//
//   - registration (rec.State "admitted"): record the typed
//     intention only — return scheduled, initiate nothing.
//   - due refresh (rec.State "scheduled", reached only when
//     the helper's window due-check confirmed): initiate
//     once — running/awaiting_return on acceptance.
//   - running refresh (rec.State "running"): return
//     running/awaiting_return without re-initiating.
//
// Cancellation serialises with initiation on the helper's
// one-request-at-a-time handling plus the record store: a
// cancel that lands while scheduled wins and initiation
// never runs; an initiation that has already moved the
// record to running makes the cancel refuse.
func (d *productionOperationBackend) invokeReboot(ctx context.Context, rec operationRecord) (operationBackendResult, error) {
	switch rec.State {
	case "admitted":
		return operationBackendResult{State: "scheduled", Phase: "scheduled"}, nil
	case "running":
		return operationBackendResult{State: "running", Phase: "awaiting_return"}, nil
	case "scheduled":
		_, reasonCode, ok := helperipc.OperationRebootParams(rec.Parameters)
		if !ok {
			return svcFailed(rejection.CodeExecutionFailed, "initiation_failed"), nil
		}
		if d.reboot == nil {
			return svcFailed(rejection.CodeExecutionFailed, "initiation_failed"), nil
		}
		switch d.reboot.Initiate(ctx, reasonCode) {
		case rebootOK:
			return operationBackendResult{State: "running", Phase: "awaiting_return"}, nil
		case rebootDenied:
			return svcFailed(rejection.CodeHelperRejected, "os_authorisation_denied"), nil
		default:
			return svcFailed(rejection.CodeExecutionFailed, "initiation_failed"), nil
		}
	default:
		return operationBackendResult{State: rec.State, Phase: rec.Phase}, nil
	}
}

// Windows shutdown reason flags (Microsoft
// InitiateSystemShutdownEx dwReason): each reason is a
// MAJOR|MINOR pair ORed with FLAG_PLANNED (0x80000000).
// MAJOR_OPERATING_SYSTEM 0x00020000, MAJOR_OTHER 0x00050000,
// MINOR_OTHER 0x00000000, MINOR_RECONFIG 0x00000004,
// MINOR_HOTFIX 0x00000005.
const (
	shutdownFlagPlanned          = 0x80000000
	shutdownMajorOperatingSystem = 0x00020000
	shutdownMajorOther           = 0x00050000
	shutdownMinorOther           = 0x00000000
	shutdownMinorReconfig        = 0x00000004
	shutdownMinorHotfix          = 0x00000005
)

func windowsShutdownFlags(reasonCode string) uint32 {
	switch reasonCode {
	case "maintenance":
		return shutdownFlagPlanned | shutdownMajorOperatingSystem | shutdownMinorReconfig
	case "updates":
		return shutdownFlagPlanned | shutdownMajorOperatingSystem | shutdownMinorHotfix
	default: // operator_request
		return shutdownFlagPlanned | shutdownMajorOther | shutdownMinorOther
	}
}

// mapWindowsShutdownError maps an InitiateSystemShutdownEx
// outcome: access denied (5), privilege not held (1314)
// and not-all-assigned (1300) are the OS-authorisation
// refusal; anything else nonzero is an initiation failure.
func mapWindowsShutdownError(code uint32) rebootInitiateKind {
	switch code {
	case 0:
		return rebootOK
	case 5, 1300, 1314:
		return rebootDenied
	default:
		return rebootFailed
	}
}
