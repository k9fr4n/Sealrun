// The Linux service-control driver (issue #70): read-only
// unit properties plus the single StartUnit/StopUnit control
// call on the system bus, over the existing minimal D-Bus
// transport (backend_systemd.go owns the vocabulary). Each
// driver call opens one transport, performs its reads or its
// one control call, and closes it; settlement polling happens
// across agent re-presentations, never inside one call.
//
// The caller never supplies a unit type: the unit is built
// here as service_name + ".service" after the pipeline's
// allowlist and denylist checks, and the mode is always
// "replace". No other systemd action method is called.
package helper

import (
	"context"
	"strings"
)

const (
	logindBusName      = "org.freedesktop.login1"
	logindManagerPath  = "/org/freedesktop/login1"
	logindManagerIface = "org.freedesktop.login1.Manager"
)

type linuxServiceDriver struct {
	newTransport func() (dbusTransport, error)
}

// mapLinuxUnitState mirrors the serviceinventory Linux
// mapping (ActiveState/SubState pair) into the normalised
// vocabulary.
func mapLinuxUnitState(activeState, subState string) string {
	switch activeState {
	case "active":
		switch subState {
		case "running", "exited", "reloading":
			return "running"
		}
		return "unknown"
	case "reloading":
		return "running"
	case "activating":
		return "starting"
	case "deactivating":
		return "stopping"
	case "inactive":
		return "stopped"
	case "failed":
		return "failed"
	}
	return "unknown"
}

func isDBusDenied(errName string) bool {
	return errName == dbusAccessDenied || errName == dbusInteractiveAuth ||
		strings.HasSuffix(errName, ".AccessDenied") ||
		strings.Contains(errName, "InteractiveAuthorizationRequired")
}

func (d *linuxServiceDriver) Snapshot(ctx context.Context, name string) serviceDriverSnapshot {
	transport, err := d.newTransport()
	if err != nil {
		return serviceDriverSnapshot{State: "unknown", Err: true}
	}
	defer func() { _ = transport.Close() }()
	unit := name + ".service"
	unitPath, errName, callErr := callManagerString(ctx, transport, "GetUnit", "s", encodeDBusStrings(unit))
	if callErr != nil {
		return serviceDriverSnapshot{State: "unknown", Err: true}
	}
	if errName != "" {
		if errName == systemdNoSuchUnit || strings.HasSuffix(errName, ".NoSuchUnit") {
			return serviceDriverSnapshot{State: "unknown", NotFound: true}
		}
		if isDBusDenied(errName) {
			return serviceDriverSnapshot{State: "unknown", Denied: true}
		}
		return serviceDriverSnapshot{State: "unknown", Err: true}
	}
	active := unitProperty(ctx, transport, unitPath, "ActiveState")
	sub := unitProperty(ctx, transport, unitPath, "SubState")
	snap := serviceDriverSnapshot{State: mapLinuxUnitState(active, sub)}
	if fileState, ferrName, ferr := callManagerString(ctx, transport, "GetUnitFileState", "s", encodeDBusStrings(unit)); ferr == nil && ferrName == "" {
		if fileState == "masked" || fileState == "masked-runtime" {
			snap.Masked = true
		}
	}
	return snap
}

func (d *linuxServiceDriver) Control(ctx context.Context, name, action string) (string, string) {
	transport, err := d.newTransport()
	if err != nil {
		return "", "failed"
	}
	defer func() { _ = transport.Close() }()
	unit := name + ".service"
	member := "StartUnit"
	if action == "stop" {
		member = "StopUnit"
	}
	reply, errName, callErr := transport.Call(ctx, systemdBusName, systemdManagerPath, systemdManagerIface, member, "ss", encodeDBusStrings(unit, "replace"))
	if callErr != nil {
		return "", "failed"
	}
	if errName != "" {
		switch {
		case errName == systemdNoSuchUnit || strings.HasSuffix(errName, ".NoSuchUnit"):
			return "", "notfound"
		case isDBusDenied(errName):
			return "", "denied"
		default:
			return "", "failed"
		}
	}
	values, perr := parseDBusStrings(reply.Body, 1)
	if perr != nil || len(values) != 1 || values[0] == "" {
		return "", "failed"
	}
	return values[0], ""
}

func (d *linuxServiceDriver) JobStatus(ctx context.Context, jobRef string) bool {
	if jobRef == "" {
		return false
	}
	transport, err := d.newTransport()
	if err != nil {
		return true // unknown: keep waiting; the deadline resolves
	}
	defer func() { _ = transport.Close() }()
	_, errName, callErr := transport.Call(ctx, systemdBusName, systemdManagerPath, systemdManagerIface, "GetJob", "o", encodeDBusStrings(jobRef))
	if callErr != nil {
		return true
	}
	if errName == systemdNoSuchJob || strings.HasSuffix(errName, ".NoSuchJob") {
		return false
	}
	return true
}

// callManagerString calls a one-string-argument Manager
// method and parses its single string/object-path reply.
func callManagerString(ctx context.Context, transport dbusTransport, member, signature string, body []byte) (string, string, error) {
	reply, errName, err := transport.Call(ctx, systemdBusName, systemdManagerPath, systemdManagerIface, member, signature, body)
	if err != nil {
		return "", "", err
	}
	if errName != "" {
		return "", errName, nil
	}
	values, perr := parseDBusStrings(reply.Body, 1)
	if perr != nil || len(values) != 1 {
		return "", "", errDBusMalformed
	}
	return values[0], "", nil
}

func unitProperty(ctx context.Context, transport dbusTransport, unitPath, property string) string {
	reply, errName, err := transport.Call(ctx, systemdBusName, unitPath, dbusPropertiesIface, "Get", "ss", encodeDBusStrings(systemdUnitIface, property))
	if err != nil || errName != "" || reply == nil {
		return ""
	}
	value, perr := parseDBusVariantString(reply.Body)
	if perr != nil {
		return ""
	}
	return value
}

// linuxRebootInitiator initiates a reboot through logind
// (issue #70): Manager.Reboot with interactive false. No
// fallback path exists.
type linuxRebootInitiator struct {
	newTransport func() (dbusTransport, error)
}

func (in *linuxRebootInitiator) Initiate(ctx context.Context, _ string) rebootInitiateKind {
	transport, err := in.newTransport()
	if err != nil {
		return rebootFailed
	}
	defer func() { _ = transport.Close() }()
	_, errName, callErr := transport.Call(ctx, logindBusName, logindManagerPath, logindManagerIface, "Reboot", "b", encodeDBusBool(false))
	if callErr != nil {
		return rebootFailed
	}
	if errName != "" {
		if isDBusDenied(errName) {
			return rebootDenied
		}
		return rebootFailed
	}
	return rebootOK
}
