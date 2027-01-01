package serviceinventory

// The Linux backend: read-only systemd queries over the
// system bus. The only Manager methods called are ListUnits,
// ListUnitFiles and GetUnit, plus Properties.Get reads on the
// pinned Unit properties and the Service-interface MainPID
// and ExecMainStatus. No unit-control method exists in
// this code path and no unit description is ever stored.

import (
	"context"
	"errors"
	"strings"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

const (
	systemdBusName      = "org.freedesktop.systemd1"
	systemdManagerPath  = "/org/freedesktop/systemd1"
	systemdManagerIface = "org.freedesktop.systemd1.Manager"
	systemdUnitIface    = "org.freedesktop.systemd1.Unit"
	systemdServiceIface = "org.freedesktop.systemd1.Service"
	dbusPropertiesIface = "org.freedesktop.DBus.Properties"

	errorNoSuchUnitName = "org.freedesktop.systemd1.NoSuchUnit"
	errorAccessDenied   = "org.freedesktop.DBus.Error.AccessDenied"
	errorInteractive    = "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"
)

// dbusCaller is the message seam the systemd sequence runs
// against. Call returns the reply message, or errName for a
// D-Bus error reply, or err for a transport failure.
type dbusCaller interface {
	Call(ctx context.Context, destination, path, iface, member, signature string, body []byte) (reply *dbusMessage, errName string, err error)
	Close() error
}

type linuxBackend struct {
	factory func() (dbusCaller, error)
}

func (b *linuxBackend) dial() (dbusCaller, error) {
	if b.factory == nil {
		return nil, errDBusMalformed
	}
	return b.factory()
}

// List joins ListUnits with ListUnitFiles on the bare service
// name. A unit file with no loaded unit is unknown: its loaded
// state cannot be determined from these calls. A loaded unit
// with no unit file keeps start_mode unknown.
func (b *linuxBackend) List(ctx context.Context) ([]record, []datacontract.Unavailable, error) {
	caller, err := b.dial()
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = caller.Close() }()

	reply, errName, err := caller.Call(ctx, systemdBusName, systemdManagerPath, systemdManagerIface, "ListUnits", "", nil)
	if err != nil {
		return nil, nil, err
	}
	if errName != "" || reply == nil || reply.Type != dbusTypeMethodReturn {
		return nil, nil, errDBusMalformed
	}
	units, unitsTruncated, err := parseListUnitsBody(reply.Body, reply.Signature, maxServices)
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	reply, errName, err = caller.Call(ctx, systemdBusName, systemdManagerPath, systemdManagerIface, "ListUnitFiles", "", nil)
	if err != nil {
		return nil, nil, err
	}
	if errName != "" || reply == nil || reply.Type != dbusTypeMethodReturn {
		return nil, nil, errDBusMalformed
	}
	files, filesTruncated, err := parseListUnitFilesBody(reply.Body, reply.Signature, maxServices)
	if err != nil {
		return nil, nil, err
	}

	aggregated := []datacontract.Unavailable{}
	if unitsTruncated || filesTruncated {
		aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
	}
	records := make([]record, 0, len(units)+len(files))
	byName := make(map[string]int, len(units))
	for _, unit := range units {
		bare := strings.TrimSuffix(unit.name, ".service")
		if _, dup := byName[bare]; dup {
			continue
		}
		byName[bare] = len(records)
		records = append(records, record{
			name:        bare,
			activeState: unit.activeState,
			subState:    unit.subState,
		})
	}
	for _, file := range files {
		if len(file.name) < len(".service") || !strings.HasSuffix(file.name, ".service") {
			continue
		}
		bare := strings.TrimSuffix(file.name, ".service")
		if index, ok := byName[bare]; ok {
			records[index].unitFileState = file.state
			records[index].unitFileKnown = true
			continue
		}
		if len(records) >= maxServices {
			if len(aggregated) == 0 {
				aggregated = append(aggregated, datacontract.Unavailable{Field: "items", Reason: datacontract.ReasonTruncated})
			}
			continue
		}
		byName[bare] = len(records)
		records = append(records, record{
			name:          bare,
			nativeUnknown: true,
			unitFileState: file.state,
			unitFileKnown: true,
		})
	}
	return records, aggregated, nil
}

// Status resolves one unit and reads its pinned properties.
func (b *linuxBackend) Status(ctx context.Context, name string) (record, statusOutcome, error) {
	caller, err := b.dial()
	if err != nil {
		return record{}, statusFound, err
	}
	defer func() { _ = caller.Close() }()

	unitPath, errName, err := callObjectPath(ctx, caller, systemdManagerPath, systemdManagerIface, "GetUnit", "s", encodeDBusStrings(name+".service"))
	if err != nil {
		if ctx.Err() != nil {
			return record{}, statusFound, err
		}
		return record{}, statusFound, err
	}
	switch {
	case errName == errorNoSuchUnitName || strings.HasSuffix(errName, ".NoSuchUnit"):
		return record{}, statusNotFound, nil
	case errName == errorAccessDenied || errName == errorInteractive ||
		strings.HasSuffix(errName, ".AccessDenied") || strings.Contains(errName, "InteractiveAuthorizationRequired"):
		return record{}, statusPermissionDenied, nil
	case errName != "":
		return record{}, statusFound, errors.New("dbus: unit lookup failed")
	}

	rec := record{name: name}
	// ActiveState decides denial: a refused read here is the
	// permission-denied single-service result. Other property
	// reads degrade per field.
	denied := false
	if value, errName, err := getPropertyString(ctx, caller, unitPath, systemdUnitIface, "ActiveState"); err == nil && errName == "" {
		rec.activeState = value
	} else if err == nil && isDenied(errName) {
		denied = true
	} else if err != nil && ctx.Err() == nil {
		// An unreadable ActiveState leaves empty tokens; the
		// mapping reports unknown with invalid_source_data.
		_ = err
	}
	if denied {
		return record{}, statusPermissionDenied, nil
	}
	if err := ctx.Err(); err != nil {
		return record{}, statusFound, err
	}
	if value, errName, err := getPropertyString(ctx, caller, unitPath, systemdUnitIface, "SubState"); err == nil && errName == "" {
		rec.subState = value
	}
	if value, errName, err := getPropertyString(ctx, caller, unitPath, systemdUnitIface, "UnitFileState"); err == nil && errName == "" {
		rec.unitFileState = value
		rec.unitFileKnown = true
	} else if err == nil && errName != "" {
		if isDenied(errName) {
			rec.startModeReason = datacontract.ReasonPermissionDenied
		} else {
			rec.startModeReason = datacontract.ReasonSourceUnavailable
		}
	} else if err != nil && ctx.Err() == nil {
		rec.startModeReason = datacontract.ReasonSourceUnavailable
	}
	if err := ctx.Err(); err != nil {
		return record{}, statusFound, err
	}
	if reply, errName, err := callGet(ctx, caller, unitPath, systemdServiceIface, "MainPID"); err == nil && errName == "" && reply != nil {
		if value, ok := parseVariantUnsigned(reply.Body, "u", "i", "t"); ok {
			rec.mainPID = value
			rec.mainPIDKnown = true
		}
	}
	if reply, errName, err := callGet(ctx, caller, unitPath, systemdServiceIface, "ExecMainStatus"); err == nil && errName == "" && reply != nil {
		if value, ok := parseVariantSigned(reply.Body); ok {
			rec.execMainStatus = value
			rec.execKnown = true
		}
	}
	if reply, errName, err := callGet(ctx, caller, unitPath, systemdUnitIface, "ActiveEnterTimestamp"); err == nil && errName == "" && reply != nil {
		if value, ok := parseVariantUnsigned(reply.Body, "t", "u"); ok && value <= uint64(1<<63-1) {
			rec.activeEnterMicros = int64(value)
			rec.activeEnterKnown = true
		}
	}
	if reply, errName, err := callGet(ctx, caller, unitPath, systemdUnitIface, "InactiveEnterTimestamp"); err == nil && errName == "" && reply != nil {
		if value, ok := parseVariantUnsigned(reply.Body, "t", "u"); ok && value <= uint64(1<<63-1) {
			rec.inactiveEnterMicros = int64(value)
			rec.inactiveEnterKnown = true
		}
	}
	if err := ctx.Err(); err != nil {
		return record{}, statusFound, err
	}
	return rec, statusFound, nil
}

func isDenied(errName string) bool {
	return errName == errorAccessDenied || errName == errorInteractive ||
		strings.HasSuffix(errName, ".AccessDenied") ||
		strings.Contains(errName, "InteractiveAuthorizationRequired")
}

func callObjectPath(ctx context.Context, caller dbusCaller, path, iface, member, signature string, body []byte) (string, string, error) {
	reply, errName, err := caller.Call(ctx, systemdBusName, path, iface, member, signature, body)
	if err != nil {
		return "", "", err
	}
	if errName != "" {
		return "", errName, nil
	}
	if reply == nil || reply.Type != dbusTypeMethodReturn {
		return "", "", errDBusMalformed
	}
	value, perr := parseObjectPathBody(reply.Body)
	if perr != nil {
		return "", "", errDBusMalformed
	}
	return value, "", nil
}

func callGet(ctx context.Context, caller dbusCaller, unitPath, iface, property string) (*dbusMessage, string, error) {
	return caller.Call(ctx, systemdBusName, unitPath, dbusPropertiesIface, "Get", "ss",
		encodeDBusStrings(iface, property))
}

func getPropertyString(ctx context.Context, caller dbusCaller, unitPath, iface, property string) (string, string, error) {
	reply, errName, err := callGet(ctx, caller, unitPath, iface, property)
	if err != nil {
		return "", "", err
	}
	if errName != "" {
		return "", errName, nil
	}
	if reply == nil || reply.Type != dbusTypeMethodReturn {
		return "", "", errDBusMalformed
	}
	value, perr := parseVariantString(reply.Body)
	if perr != nil {
		return "", "", errDBusMalformed
	}
	return value, "", nil
}
