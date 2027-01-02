// The Windows service-control driver (issue #70): SCM reads
// through QueryServiceStatusEx and QueryServiceConfig, and
// exactly one StartService / SERVICE_CONTROL_STOP control
// call, over the lazy-DLL bindings in scm_windows.go. The
// restart backend's combined-mask sequence is unchanged;
// this driver opens the service per call with exactly the
// rights that call needs and closes every handle.
//
// Read opens use SERVICE_QUERY_STATUS for the status
// read; the config read then opens a second handle with
// SERVICE_QUERY_CONFIG only, best-effort, so a missing
// query-config grant never loses the whole snapshot.
// Control opens use exactly
// SERVICE_START | SERVICE_QUERY_STATUS for start and
// SERVICE_STOP | SERVICE_QUERY_STATUS for stop.
package helper

import (
	"context"
)

const (
	scServiceQueryConfig = 0x0008 // SERVICE_QUERY_CONFIG
	scErrAlreadyRunning  = 1056   // ERROR_SERVICE_ALREADY_RUNNING
	scStartTypeDisabled  = 4      // SERVICE_DISABLED
)

// serviceSCMAPI extends the restart seam with the
// status-ex and config reads this driver needs. The
// production binding is windowsSCMAPI (scm_windows.go);
// tests inject fakes implementing the same shape.
type serviceSCMAPI interface {
	OpenManager(access uint32) (uintptr, uint32)
	OpenService(manager uintptr, name string, access uint32) (uintptr, uint32)
	QueryStatusEx(service uintptr) (state uint32, win32Exit uint32, errCode uint32)
	QueryConfigStartType(service uintptr) (startType uint32, errCode uint32)
	ControlStop(service uintptr) uint32
	StartService(service uintptr) uint32
	CloseHandle(handle uintptr)
}

type windowsServiceDriver struct {
	api serviceSCMAPI
}

// mapWindowsControlState mirrors the serviceinventory
// Windows mapping, including the failed-state exit-code
// rule and paused-as-unknown.
func mapWindowsControlState(current, win32Exit uint32) string {
	switch current {
	case scStateRunning:
		return "running"
	case scStateStopped:
		if win32Exit != 0 && win32Exit != 1064 {
			return "failed"
		}
		return "stopped"
	case scStateStartPending, scStateContinuePending:
		return "starting"
	case scStateStopPending, scStatePausePending:
		return "stopping"
	}
	return "unknown"
}

func (d *windowsServiceDriver) Snapshot(_ context.Context, name string) serviceDriverSnapshot {
	manager, code := d.api.OpenManager(scManagerConnect)
	if code != 0 {
		if code == scErrAccessDenied {
			return serviceDriverSnapshot{State: "unknown", Denied: true}
		}
		return serviceDriverSnapshot{State: "unknown", Err: true}
	}
	defer d.api.CloseHandle(manager)
	service, code := d.api.OpenService(manager, name, scServiceQuery)
	if code != 0 {
		switch code {
		case scErrNoService:
			return serviceDriverSnapshot{State: "unknown", NotFound: true}
		case scErrAccessDenied:
			return serviceDriverSnapshot{State: "unknown", Denied: true}
		default:
			return serviceDriverSnapshot{State: "unknown", Err: true}
		}
	}
	defer d.api.CloseHandle(service)
	state, win32Exit, qcode := d.api.QueryStatusEx(service)
	if qcode != 0 {
		if qcode == scErrAccessDenied {
			return serviceDriverSnapshot{State: "unknown", Denied: true}
		}
		return serviceDriverSnapshot{State: "unknown", Err: true}
	}
	snap := serviceDriverSnapshot{State: mapWindowsControlState(state, win32Exit)}
	// Close the config handle whenever one was returned,
	// even alongside an error code.
	if cfgService, ccode := d.api.OpenService(manager, name, scServiceQueryConfig); cfgService != 0 {
		if ccode == 0 {
			if startType, qcode := d.api.QueryConfigStartType(cfgService); qcode == 0 && startType == scStartTypeDisabled {
				snap.Disabled = true
			}
		}
		d.api.CloseHandle(cfgService)
	}
	return snap
}

func (d *windowsServiceDriver) Control(_ context.Context, name, action string) (string, string) {
	access := uint32(scServiceStart | scServiceQuery)
	if action == "stop" {
		access = scServiceStop | scServiceQuery
	}
	manager, code := d.api.OpenManager(scManagerConnect)
	if code != 0 {
		if code == scErrAccessDenied {
			return "", "denied"
		}
		return "", "failed"
	}
	defer d.api.CloseHandle(manager)
	service, code := d.api.OpenService(manager, name, access)
	if code != 0 {
		switch code {
		case scErrNoService:
			return "", "notfound"
		case scErrAccessDenied:
			return "", "denied"
		default:
			return "", "failed"
		}
	}
	defer d.api.CloseHandle(service)
	if action == "stop" {
		code = d.api.ControlStop(service)
		if code == scErrServiceNotActive {
			return "", "" // already stopped; state read decides
		}
	} else {
		code = d.api.StartService(service)
		if code == scErrAlreadyRunning {
			return "", "" // already running; state read decides
		}
	}
	if code == 0 {
		return "", ""
	}
	if code == scErrAccessDenied {
		return "", "denied"
	}
	return "", "failed"
}

func (d *windowsServiceDriver) JobStatus(_ context.Context, _ string) bool {
	return false
}
