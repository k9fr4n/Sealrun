// The Linux production backend: restart one systemd unit by
// name through the system bus (issue #41). Standard library
// only: the transport is the minimal D-Bus wire client in
// dbus_linux.go, and this file owns the call sequence so it
// can be tested against a fake transport on both CI systems.
//
// The only systemd action method called is
// org.freedesktop.systemd1.Manager.RestartUnit with the unit
// name built here as service_name + ".service" and mode
// "replace": the caller can never supply a unit type, so
// .socket/.timer/.mount and every other unit type are
// unreachable by construction. No StartUnit, StopUnit,
// KillUnit or property write is ever issued. The remaining
// calls are read-only: GetUnit (existence + prior state),
// GetUnitFileState (masked detection), Properties.Get
// ActiveState, and GetJob while polling. Completion waits for
// the JobRemoved signal for the returned job, with the pinned
// polling fallback (250ms minimum interval) interleaved: when
// the job disappears without a signal result, the outcome is
// inferred from the unit's ActiveState. Operating-system
// authorisation is polkit's: a denial is the typed denied
// outcome, never a retry.
package helper

import (
	"context"
	"strings"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

const (
	systemdBusName      = "org.freedesktop.systemd1"
	systemdManagerPath  = "/org/freedesktop/systemd1"
	systemdManagerIface = "org.freedesktop.systemd1.Manager"
	systemdUnitIface    = "org.freedesktop.systemd1.Unit"
	dbusPropertiesIface = "org.freedesktop.DBus.Properties"
	systemdNoSuchUnit   = "org.freedesktop.systemd1.NoSuchUnit"
	systemdNoSuchJob    = "org.freedesktop.systemd1.NoSuchJob"
	dbusAccessDenied    = "org.freedesktop.DBus.Error.AccessDenied"
	dbusInteractiveAuth = "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"
	// systemdPollInterval is the pinned minimum polling
	// interval for job/unit state.
	systemdPollInterval = 250 * time.Millisecond
)

// dbusTransport is the message seam the systemd sequence runs
// against. Call returns the reply message, or errName for a
// D-Bus error reply, or err for a transport failure.
type dbusTransport interface {
	Call(ctx context.Context, destination, path, iface, member, signature string, body []byte) (reply *dbusMessage, errName string, err error)
	WaitSignal(ctx context.Context) (*dbusMessage, error)
	Close() error
}

// systemdController is the production Linux controller. Its
// transport factory is dialSystemBus in production wiring;
// tests inject a fake transport.
type systemdController struct {
	newTransport func() (dbusTransport, error)
	pollInterval time.Duration
}

func (c *systemdController) poll() time.Duration {
	if c.pollInterval > 0 {
		return c.pollInterval
	}
	return systemdPollInterval
}

// RestartService restarts serviceName + ".service" and waits
// for the job to finish or the context deadline to pass.
func (c *systemdController) RestartService(ctx context.Context, serviceName string) RestartOutcome {
	if ctx == nil {
		ctx = context.Background()
	}
	if !helperipc.ServiceNameValid(serviceName) {
		return OutcomeFailed
	}
	transport, err := c.newTransport()
	if err != nil {
		return OutcomeFailed
	}
	defer func() { _ = transport.Close() }()
	unit := serviceName + ".service"

	// Existence and object path. A unit that does not exist
	// is a typed not-found outcome; RestartUnit is never
	// called for it.
	unitPath, errName, callErr := c.callString(ctx, transport, systemdManagerPath, systemdManagerIface, "GetUnit", "s", encodeDBusStrings(unit))
	if callErr != nil {
		if ctx.Err() != nil {
			return RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout}
		}
		return OutcomeFailed
	}
	if errName != "" {
		return mapSystemdError(errName, "")
	}
	priorState := c.activeState(ctx, transport, unitPath)

	// Masked units cannot be started: typed masked outcome,
	// before any restart attempt.
	if fileState, ferrName, ferr := c.callString(ctx, transport, systemdManagerPath, systemdManagerIface, "GetUnitFileState", "s", encodeDBusStrings(unit)); ferr == nil && ferrName == "" && fileState == "masked" {
		return RestartOutcome{Kind: KindMasked, Detail: DetailServiceMasked, PriorState: priorState}
	}
	if ctx.Err() != nil {
		return RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout, PriorState: priorState}
	}

	// The one action call: RestartUnit(unit, "replace").
	reply, errName, callErr := transport.Call(ctx, systemdBusName, systemdManagerPath, systemdManagerIface, "RestartUnit", "ss", encodeDBusStrings(unit, "replace"))
	if callErr != nil {
		if ctx.Err() != nil {
			return RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout, PriorState: priorState}
		}
		return RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: priorState}
	}
	if errName != "" {
		return mapSystemdError(errName, priorState)
	}
	jobValues, perr := parseDBusStrings(reply.Body, 1)
	if perr != nil || len(jobValues) != 1 || jobValues[0] == "" {
		return RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: priorState}
	}
	jobPath := jobValues[0]

	result := c.waitJob(ctx, transport, jobPath, unitPath)
	switch result {
	case "done":
		return RestartOutcome{Kind: KindRestarted, PriorState: priorState}
	case "timeout":
		return RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout, PriorState: priorState}
	default:
		// failed, canceled, dependency and anything else:
		// the restart did not complete.
		return RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: priorState}
	}
}

// waitJob waits for the JobRemoved signal carrying jobPath,
// interleaved with the polling fallback: each iteration waits
// briefly for a signal, then checks whether the job still
// exists. When the job vanishes without its result, the
// outcome is inferred from the unit ActiveState ("active" is
// done after a restart, anything else is a start failure).
// The returned string is the systemd job result vocabulary.
func (c *systemdController) waitJob(ctx context.Context, transport dbusTransport, jobPath, unitPath string) string {
	for {
		if ctx.Err() != nil {
			return "timeout"
		}
		sigCtx, cancel := context.WithTimeout(ctx, c.poll())
		msg, serr := transport.WaitSignal(sigCtx)
		cancel()
		if serr == nil && msg != nil && msg.Member == "JobRemoved" {
			if values, perr := parseDBusStrings(msg.Body, 3); perr == nil && len(values) == 3 && values[0] == jobPath {
				return values[2]
			}
		}
		if ctx.Err() != nil {
			return "timeout"
		}
		// Polling fallback / progress check.
		_, errName, callErr := transport.Call(ctx, systemdBusName, systemdManagerPath, systemdManagerIface, "GetJob", "o", encodeDBusStrings(jobPath))
		if callErr == nil && errName == systemdNoSuchJob {
			if c.activeState(ctx, transport, unitPath) == "active" {
				return "done"
			}
			return "failed"
		}
		timer := time.NewTimer(c.poll())
		select {
		case <-ctx.Done():
			timer.Stop()
			return "timeout"
		case <-timer.C:
		}
	}
}

// activeState reads the unit's ActiveState property (best
// effort: "" when unobservable).
func (c *systemdController) activeState(ctx context.Context, transport dbusTransport, unitPath string) string {
	reply, errName, err := transport.Call(ctx, systemdBusName, unitPath, dbusPropertiesIface, "Get", "ss", encodeDBusStrings(systemdUnitIface, "ActiveState"))
	if err != nil || errName != "" || reply == nil {
		return ""
	}
	value, perr := parseDBusVariantString(reply.Body)
	if perr != nil {
		return ""
	}
	return value
}

// callString calls a Manager method with one string/object
// argument and parses the first string/object-path value of
// the reply.
func (c *systemdController) callString(ctx context.Context, transport dbusTransport, path, iface, member, signature string, body []byte) (string, string, error) {
	reply, errName, err := transport.Call(ctx, systemdBusName, path, iface, member, signature, body)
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

var errDBusMalformed = dbusMalformedError{}

type dbusMalformedError struct{}

func (dbusMalformedError) Error() string { return "dbus: malformed reply" }

// mapSystemdError maps a D-Bus error name to the typed
// outcome: not-found and polkit denial are distinguished,
// everything else is a start failure.
func mapSystemdError(name, priorState string) RestartOutcome {
	switch {
	case name == systemdNoSuchUnit || strings.HasSuffix(name, ".NoSuchUnit"):
		return RestartOutcome{Kind: KindNotFound, Detail: DetailServiceNotFound, PriorState: priorState}
	case name == dbusAccessDenied || name == dbusInteractiveAuth ||
		strings.HasSuffix(name, ".AccessDenied") ||
		strings.Contains(name, "InteractiveAuthorizationRequired"):
		return RestartOutcome{Kind: KindDenied, Detail: DetailOSAuthorisationDenied, PriorState: priorState}
	default:
		return RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: priorState}
	}
}
