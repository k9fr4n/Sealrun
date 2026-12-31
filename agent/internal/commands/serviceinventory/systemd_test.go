package serviceinventory

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/datacontract"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

type recordedCall struct {
	destination, path, iface, member, signature string
	args                                        []string
}

// recordingCaller is a fake D-Bus transport recording every
// call and answering through a scripted handler.
type recordingCaller struct {
	calls   []recordedCall
	handler func(recordedCall) (*dbusMessage, string, error)
	closed  bool
}

func (c *recordingCaller) Call(ctx context.Context, destination, path, iface, member, signature string, body []byte) (*dbusMessage, string, error) {
	call := recordedCall{destination: destination, path: path, iface: iface, member: member, signature: signature}
	// Decode string arguments according to the call signature.
	count := strings.Count(signature, "s") + strings.Count(signature, "o")
	reader := &dbusReader{body: body}
	for i := 0; i < count; i++ {
		value, err := reader.readString()
		if err != nil {
			call.args = append(call.args, "<malformed>")
			break
		}
		call.args = append(call.args, value)
	}
	c.calls = append(c.calls, call)
	if c.handler == nil {
		return nil, "", fmt.Errorf("no handler")
	}
	msg, errName, err := c.handler(call)
	// Mirror the production transport contract: an error-type
	// reply surfaces as (nil, errorName, nil).
	if err == nil && msg != nil && msg.Type == dbusTypeError {
		return nil, msg.ErrorName, nil
	}
	return msg, errName, err
}

func (c *recordingCaller) Close() error { c.closed = true; return nil }

func (c *recordingCaller) members() []string {
	out := make([]string, 0, len(c.calls))
	for _, call := range c.calls {
		out = append(out, call.member)
	}
	return out
}

// wantPropertyIface pins the interface each property must be
// read through: MainPID and ExecMainStatus live on the
// Service interface; everything else on Unit.
func wantPropertyIface(property string) string {
	if property == "MainPID" || property == "ExecMainStatus" {
		return systemdServiceIface
	}
	return systemdUnitIface
}

// assertMethodAllowlist proves only the pinned read methods
// were invoked: ListUnits, ListUnitFiles, GetUnit and the
// Properties.Get read, each property through its pinned
// interface.
func assertMethodAllowlist(t *testing.T, calls []recordedCall) {
	t.Helper()
	allowed := map[string]bool{"ListUnits": true, "ListUnitFiles": true, "GetUnit": true, "Get": true}
	for _, call := range calls {
		if !allowed[call.member] {
			t.Errorf("non-pinned D-Bus method %q invoked on %s %s", call.member, call.iface, call.path)
		}
		if call.member == "Get" && call.iface != dbusPropertiesIface {
			t.Errorf("Get invoked on interface %q, want only the properties interface", call.iface)
		}
		if call.member == "Get" && len(call.args) == 2 && call.args[0] != wantPropertyIface(call.args[1]) {
			t.Errorf("property %s read through %q, want %q", call.args[1], call.args[0], wantPropertyIface(call.args[1]))
		}
	}
}

func appendDBusString(body []byte, value string) []byte {
	body = dbusPad(body, len(body), 4)
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], uint32(len(value)))
	body = append(body, buf[:]...)
	body = append(body, value...)
	body = append(body, 0)
	return body
}

func appendDBusUint32(body []byte, value uint32) []byte {
	body = dbusPad(body, len(body), 4)
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], value)
	body = append(body, buf[:]...)
	return body
}

// synthUnit mirrors the ten ListUnits struct slots in wire
// order: 1 name, 2 description, 3 load state, 4 active state,
// 5 substate, 6 followed-by, 7 unit path, 8 job id, 9 job
// type, 10 job path.
type synthUnit struct {
	name, description, load, active, sub, followed, unitPath string
	jobID                                                    uint32
	jobType, jobPath                                         string
}

// slotSentinel fills every non-asserted slot with a distinct
// sentinel so a slot shift in the builder or parser surfaces
// as wrong retained values.
func slotSentinel(unit *synthUnit) {
	unit.description = "SLOT2-DESCRIPTION"
	unit.load = "SLOT3-LOAD"
	unit.followed = "SLOT6-FOLLOWED"
	unit.unitPath = "/SLOT7/UNIT-PATH"
	unit.jobID = 777001
	unit.jobType = "SLOT9-JOBTYPE"
	unit.jobPath = "/SLOT10/JOB-PATH"
}

func listUnitsBody(units []synthUnit) []byte {
	var elems []byte
	for _, unit := range units {
		elems = dbusPad(elems, len(elems), 8)
		for _, value := range []string{unit.name, unit.description, unit.load, unit.active, unit.sub, unit.followed, unit.unitPath} {
			elems = appendDBusString(elems, value)
		}
		elems = appendDBusUint32(elems, unit.jobID)
		elems = appendDBusString(elems, unit.jobType)
		elems = appendDBusString(elems, unit.jobPath)
	}
	body := make([]byte, 8)
	// Array length covers the padding before the first struct
	// plus the elements.
	binary.LittleEndian.PutUint32(body, uint32(len(elems)+4))
	body = append(body, elems...)
	return body
}

type synthFile struct{ name, state, extra string }

func listUnitFilesBody(files []synthFile, withExtra bool) []byte {
	var elems []byte
	for _, file := range files {
		elems = dbusPad(elems, len(elems), 8)
		elems = appendDBusString(elems, file.name)
		elems = appendDBusString(elems, file.state)
		if withExtra {
			elems = appendDBusString(elems, file.extra)
		}
	}
	body := make([]byte, 8)
	binary.LittleEndian.PutUint32(body, uint32(len(elems)+4))
	body = append(body, elems...)
	return body
}

func replyMessage(signature string, body []byte) *dbusMessage {
	return &dbusMessage{Type: dbusTypeMethodReturn, Signature: signature, Body: body}
}

func errorMessage(name string) *dbusMessage {
	return &dbusMessage{Type: dbusTypeError, ErrorName: name}
}

func variantStringBody(value string) []byte {
	body := []byte{1, 's', 0}
	body = appendDBusString(body, value)
	return body
}

func variantUint32Body(value uint32) []byte {
	body := []byte{1, 'u', 0}
	body = appendDBusUint32(body, value)
	return body
}

func variantInt32Body(value int32) []byte {
	body := []byte{1, 'i', 0}
	body = dbusPad(body, len(body), 4)
	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], uint32(value))
	body = append(body, buf[:]...)
	return body
}

func variantUint64Body(value uint64) []byte {
	body := []byte{1, 't', 0}
	body = dbusPad(body, len(body), 8)
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], value)
	body = append(body, buf[:]...)
	return body
}

func objectPathBody(path string) []byte {
	return appendDBusString(nil, path)
}

func linuxTestBackend(handler func(recordedCall) (*dbusMessage, string, error)) (*linuxBackend, *recordingCaller) {
	caller := &recordingCaller{handler: handler}
	backend := &linuxBackend{factory: func() (dbusCaller, error) { return caller, nil }}
	return backend, caller
}

const secretDescription = "SECRET-DESC /usr/bin/secretserver --token=hunter2"

// TestListUnitsBodySlotLayout pins the ten-slot wire layout:
// every slot carries a distinct sentinel and the parser must
// retain the name from slot 1 and active/substate from slots
// 4/5 only.
func TestListUnitsBodySlotLayout(t *testing.T) {
	unit := synthUnit{name: "slot-svc.service", active: "activating", sub: "start"}
	slotSentinel(&unit)
	units, truncated, err := parseListUnitsBody(listUnitsBody([]synthUnit{unit}), "a(ssssssouso)", 10)
	if err != nil || truncated || len(units) != 1 {
		t.Fatalf("units = %+v truncated=%v err=%v", units, truncated, err)
	}
	if units[0].name != "slot-svc.service" || units[0].activeState != "activating" || units[0].subState != "start" {
		t.Errorf("retained = %+v, want name/active/sub from slots 1/4/5", units[0])
	}
	// The old nine-slot signature is rejected fail-closed.
	if _, _, err := parseListUnitsBody(listUnitsBody([]synthUnit{unit}), "a(ssssouso)", 10); err == nil {
		t.Error("old a(ssssouso) signature accepted, want rejection")
	}
	// An empty signature is rejected too: only the exact real
	// signature is accepted.
	if _, _, err := parseListUnitsBody(listUnitsBody([]synthUnit{unit}), "", 10); err == nil {
		t.Error("empty signature accepted, want rejection")
	}
}

func TestLinuxBackendListJoinAndPurity(t *testing.T) {
	units := []synthUnit{
		{name: "sshd.service", description: secretDescription, active: "active", sub: "running"},
		{name: "cron.service", active: "inactive", sub: "dead"},
		{name: "transient-svc.service", active: "active", sub: "exited"},
		{name: "sshd.socket", active: "active", sub: "listening"},
		{name: "masked-svc.service", active: "inactive", sub: "dead"},
	}
	for i := range units {
		slotSentinel(&units[i])
		if units[i].name == "sshd.service" {
			units[i].description = secretDescription
		}
	}
	files := []synthFile{
		{name: "sshd.service", state: "enabled"},
		{name: "cron.service", state: "disabled"},
		{name: "masked-svc.service", state: "masked"},
		{name: "never-loaded.service", state: "enabled"},
		{name: "other.timer", state: "enabled"},
	}
	backend, caller := linuxTestBackend(func(call recordedCall) (*dbusMessage, string, error) {
		switch call.member {
		case "ListUnits":
			return replyMessage("a(ssssssouso)", listUnitsBody(units)), "", nil
		case "ListUnitFiles":
			return replyMessage("a(sss)", listUnitFilesBody(files, true)), "", nil
		}
		return nil, "", fmt.Errorf("unexpected %s", call.member)
	})
	inv := newInventory("linux", backend, func() time.Time { return fixedTime })
	data := execList(t, inv, `{}`)
	byName := map[string]Item{}
	for _, item := range data.Items {
		byName[item.Name] = item
	}
	if len(data.Items) != 5 {
		t.Fatalf("items = %+v, want 5 services (socket/timer excluded)", data.Items)
	}
	if got := byName["sshd"]; got.State != "running" || got.StartMode != "automatic" || got.NativeState != "active/running" {
		t.Errorf("sshd = %+v", got)
	}
	if got := byName["cron"]; got.State != "stopped" || got.StartMode != "manual" {
		t.Errorf("cron = %+v", got)
	}
	// Loaded with no unit file: start_mode unknown.
	if got := byName["transient-svc"]; got.StartMode != "unknown" || got.State != "running" {
		t.Errorf("transient = %+v", got)
	}
	if got := byName["masked-svc"]; got.StartMode != "masked" {
		t.Errorf("masked = %+v", got)
	}
	// Unit file with no loaded unit: loaded state cannot be
	// determined, so unknown/unknown with its known file state.
	if got := byName["never-loaded"]; got.State != "unknown" || got.NativeState != "unknown" || got.StartMode != "automatic" {
		t.Errorf("never-loaded = %+v", got)
	}
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), "secretserver") || strings.Contains(string(raw), "hunter2") {
		t.Errorf("description leaked into output: %s", raw)
	}
	assertMethodAllowlist(t, caller.calls)
	if !caller.closed {
		t.Error("transport not closed")
	}
}

func TestLinuxBackendListUnitFilesTwoStringSignature(t *testing.T) {
	files := []synthFile{{name: "only.service", state: "static"}}
	backend, _ := linuxTestBackend(func(call recordedCall) (*dbusMessage, string, error) {
		if call.member == "ListUnits" {
			return replyMessage("a(ssssssouso)", listUnitsBody(nil)), "", nil
		}
		return replyMessage("a(ss)", listUnitFilesBody(files, false)), "", nil
	})
	records, _, err := backend.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].name != "only" || records[0].unitFileState != "static" {
		t.Fatalf("records = %+v", records)
	}
}

func TestLinuxBackendListWholesaleFailures(t *testing.T) {
	// Error reply on ListUnits.
	backend, _ := linuxTestBackend(func(call recordedCall) (*dbusMessage, string, error) {
		return errorMessage(errorAccessDenied), "", nil
	})
	inv := newInventory("linux", backend, func() time.Time { return fixedTime })
	if err := execListErr(t, inv, `{}`); err.Error() == "" {
		t.Fatal("want wholesale error")
	} else if got := rejection.CodeOf(err); got != "execution_failed" {
		t.Errorf("code = %q, want execution_failed", got)
	}
	// Transport failure.
	backend2, _ := linuxTestBackend(func(call recordedCall) (*dbusMessage, string, error) {
		return nil, "", fmt.Errorf("dial failed with secret detail")
	})
	inv2 := newInventory("linux", backend2, func() time.Time { return fixedTime })
	_, err := inv2.ListCommand().Execute(context.Background(), json.RawMessage(`{}`))
	if rejection.CodeOf(err) != rejection.CodeExecutionFailed {
		t.Errorf("transport failure code = %q (%v)", rejection.CodeOf(err), err)
	}
	if strings.Contains(err.Error(), "secret detail") {
		t.Errorf("transport error leaked detail: %v", err)
	}
}

func TestLinuxBackendStatusProperties(t *testing.T) {
	props := map[string][]byte{
		"ActiveState":            variantStringBody("active"),
		"SubState":               variantStringBody("running"),
		"UnitFileState":          variantStringBody("enabled"),
		"MainPID":                variantUint32Body(4242),
		"ExecMainStatus":         variantInt32Body(0),
		"ActiveEnterTimestamp":   variantUint64Body(1798614900000000),
		"InactiveEnterTimestamp": variantUint64Body(1798675200000000),
	}
	backend, caller := linuxTestBackend(func(call recordedCall) (*dbusMessage, string, error) {
		switch call.member {
		case "GetUnit":
			if len(call.args) != 1 || call.args[0] != "sshd.service" {
				t.Errorf("GetUnit args = %v, want [sshd.service]", call.args)
			}
			return replyMessage("o", objectPathBody("/org/freedesktop/systemd1/unit/sshd_2eservice")), "", nil
		case "Get":
			if len(call.args) != 2 || call.args[0] != wantPropertyIface(call.args[1]) {
				t.Errorf("Get args = %v, want property interface %q for %q", call.args, wantPropertyIface(call.args[1]), call.args[1])
			}
			body, ok := props[call.args[1]]
			if !ok {
				return nil, "", fmt.Errorf("unscripted property %s", call.args[1])
			}
			return replyMessage("v", body), "", nil
		}
		return nil, "", fmt.Errorf("unexpected %s", call.member)
	})
	inv := newInventory("linux", backend, func() time.Time { return fixedTime })
	data := execStatus(t, inv, `{"service_name":"sshd"}`)
	svc := data.Service
	if svc == nil {
		t.Fatal("nil service")
	}
	if svc.State != "running" || svc.StartMode != "automatic" || svc.NativeState != "active/running" {
		t.Errorf("service = %+v", svc)
	}
	if svc.MainPID == nil || *svc.MainPID != 4242 {
		t.Errorf("pid = %v", svc.MainPID)
	}
	if svc.ExitCode != nil {
		t.Errorf("exit = %v, want null while running", *svc.ExitCode)
	}
	if svc.StateSince == nil || *svc.StateSince != "2026-12-30T07:15:00Z" {
		t.Errorf("since = %v", svc.StateSince)
	}
	if data.Partial {
		t.Errorf("partial with unavailable %+v", data.Unavailable)
	}
	assertMethodAllowlist(t, caller.calls)
	// Exactly the pinned property reads.
	wantProps := map[string]bool{}
	for _, call := range caller.calls {
		if call.member == "Get" {
			wantProps[call.args[1]] = true
		}
	}
	for _, prop := range []string{"ActiveState", "SubState", "UnitFileState", "MainPID", "ExecMainStatus", "ActiveEnterTimestamp", "InactiveEnterTimestamp"} {
		if !wantProps[prop] {
			t.Errorf("property %s never read; reads = %v", prop, wantProps)
		}
	}
	if len(wantProps) != 7 {
		t.Errorf("property reads = %v, want exactly the pinned seven", wantProps)
	}
}

func TestLinuxBackendStatusOutcomes(t *testing.T) {
	newInv := func(handler func(recordedCall) (*dbusMessage, string, error)) *Inventory {
		backend, _ := linuxTestBackend(handler)
		return newInventory("linux", backend, func() time.Time { return fixedTime })
	}
	// NoSuchUnit on GetUnit -> success service:null not_found.
	inv := newInv(func(call recordedCall) (*dbusMessage, string, error) {
		return errorMessage(errorNoSuchUnitName), "", nil
	})
	data := execStatus(t, inv, `{"service_name":"ghost"}`)
	if data.Service != nil || len(data.Unavailable) != 1 || data.Unavailable[0].Reason != datacontract.ReasonNotFound {
		t.Errorf("notfound = %+v", data)
	}
	// AccessDenied on GetUnit -> permission_denied success.
	inv = newInv(func(call recordedCall) (*dbusMessage, string, error) {
		return errorMessage(errorAccessDenied), "", nil
	})
	data = execStatus(t, inv, `{"service_name":"svc"}`)
	if data.Service != nil || len(data.Unavailable) != 1 || data.Unavailable[0].Reason != datacontract.ReasonPermissionDenied {
		t.Errorf("denied = %+v", data)
	}
	// AccessDenied on the ActiveState read -> permission_denied.
	inv = newInv(func(call recordedCall) (*dbusMessage, string, error) {
		if call.member == "GetUnit" {
			return replyMessage("o", objectPathBody("/org/freedesktop/systemd1/unit/svc_2eservice")), "", nil
		}
		return errorMessage(errorAccessDenied), "", nil
	})
	data = execStatus(t, inv, `{"service_name":"svc"}`)
	if data.Service != nil || !hasUnavailable(data, "service", datacontract.ReasonPermissionDenied) {
		t.Errorf("active-denied = %+v", data)
	}
	// Other GetUnit errors are wholesale failures.
	inv = newInv(func(call recordedCall) (*dbusMessage, string, error) {
		return errorMessage("org.freedesktop.DBus.Error.Failed"), "", nil
	})
	if _, err := inv.StatusCommand().Execute(context.Background(), json.RawMessage(`{"service_name":"svc"}`)); rejection.CodeOf(err) != "execution_failed" {
		t.Errorf("generic error code = %q", rejection.CodeOf(err))
	}
	// UnitFileState unreadable degrades only the start mode.
	inv = newInv(func(call recordedCall) (*dbusMessage, string, error) {
		switch call.member {
		case "GetUnit":
			return replyMessage("o", objectPathBody("/org/freedesktop/systemd1/unit/svc_2eservice")), "", nil
		case "Get":
			switch call.args[1] {
			case "ActiveState":
				return replyMessage("v", variantStringBody("inactive")), "", nil
			case "SubState":
				return replyMessage("v", variantStringBody("dead")), "", nil
			case "UnitFileState":
				return errorMessage(errorAccessDenied), "", nil
			case "ExecMainStatus":
				return replyMessage("v", variantInt32Body(0)), "", nil
			case "MainPID":
				return replyMessage("v", variantUint32Body(0)), "", nil
			case "ActiveEnterTimestamp":
				return replyMessage("v", variantUint64Body(1798614900000000)), "", nil
			case "InactiveEnterTimestamp":
				return replyMessage("v", variantUint64Body(1798614900000000)), "", nil
			}
		}
		return nil, "", fmt.Errorf("unexpected")
	})
	data = execStatus(t, inv, `{"service_name":"svc"}`)
	if data.Service.StartMode != "unknown" || !hasUnavailable(data, "service.start_mode", datacontract.ReasonPermissionDenied) {
		t.Errorf("degraded unitfile = %+v %+v", data.Service, data.Unavailable)
	}
}

func TestDBusWireRoundtripAndCaps(t *testing.T) {
	body := listUnitsBody([]synthUnit{{name: "a.service", description: "d", load: "loaded", active: "active", sub: "running"}})
	msg := encodeDBusMessage(dbusTypeMethodReturn, 9, []dbusHeaderField{{Code: dbusFieldSignature, Sig: "g", Str: "a(ssssssouso)"}}, body)
	parsed, err := parseDBusMessage(msg)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Signature != "a(ssssssouso)" || len(parsed.Body) != len(body) {
		t.Fatalf("parsed = %+v", parsed)
	}
	units, truncated, err := parseListUnitsBody(parsed.Body, parsed.Signature, 10)
	if err != nil || truncated || len(units) != 1 || units[0].name != "a.service" {
		t.Fatalf("units = %+v truncated=%v err=%v", units, truncated, err)
	}
	// Oversized declared lengths are rejected before allocation
	// (parse level: the message itself exceeds the cap).
	big := make([]byte, maxDBusMessageBytes+16)
	big[0] = 'l'
	if _, err := parseDBusMessage(big); err == nil {
		t.Fatal("oversized message accepted")
	}
	if messageSizeOK(1<<30, 0) {
		t.Fatal("huge body length accepted by size check")
	}
	if !messageSizeOK(1024, 1024) {
		t.Fatal("small lengths rejected")
	}
	// Malformed bodies error, never panic.
	for _, corrupt := range [][]byte{
		{}, {0}, {255, 255, 255, 255}, {1, 2, 3},
		append([]byte{255, 255, 255, 255}, body...),
	} {
		_, _, _ = parseListUnitsBody(corrupt, "a(ssssssouso)", 10)
		_, _, _ = parseListUnitFilesBody(corrupt, "a(sss)", 10)
		_, _ = parseVariantString(corrupt)
		_, _ = parseVariantUnsigned(corrupt, "u", "i", "t")
		_, _ = parseVariantSigned(corrupt)
		_, _ = parseDBusMessage(corrupt)
	}
}
