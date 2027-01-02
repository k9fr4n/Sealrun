package helper

// Issue #70 dispatcher, reboot-initiation, Linux logind and
// Windows driver tests against fakes (no real service, no
// real reboot).

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type fakeRebootInitiator struct {
	mu    sync.Mutex
	kind  rebootInitiateKind
	calls []string
}

func (f *fakeRebootInitiator) Initiate(_ context.Context, reason string) rebootInitiateKind {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, reason)
	return f.kind
}

func (f *fakeRebootInitiator) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func rebootRecord(state string) operationRecord {
	return operationRecord{
		OperationID: "33333333-3333-4333-8333-333333333333", Operation: helperipc.OperationScheduleReboot,
		CommandID: "system.reboot", Parameters: json.RawMessage(`{"delay_seconds":300,"reason_code":"updates"}`),
		State: state, Phase: "scheduled",
		RegisteredAt: formatHelperSeconds(svcTestBase), UpdatedAt: formatHelperSeconds(svcTestBase),
		ExecuteAt: formatHelperSeconds(svcTestBase.Add(300 * time.Second)),
	}
}

func TestProductionDispatcherAvailability(t *testing.T) {
	d := newProductionOperationBackend(newServiceControlBackend(&fakeServiceDriver{}), &fakeRebootInitiator{kind: rebootOK})
	for op, want := range map[string]bool{
		helperipc.OperationStartService:   true,
		helperipc.OperationStopService:    true,
		helperipc.OperationScheduleReboot: true,
		// Issue #71: terminate_process is available only
		// with the terminate backend installed.
		helperipc.OperationTerminateProcess: false,
		helperipc.OperationInstallUpdates:   false,
		helperipc.OperationCancelReboot:     false,
		helperipc.OperationRestartService:   false,
		"bogus":                             false,
	} {
		if got := d.Available(op); got != want {
			t.Errorf("Available(%q) = %v, want %v", op, got, want)
		}
	}
	withTerm := newProductionOperationBackendWithTerminate(nil, nil, newTerminateBackend(&fakeTerminateDriver{parents: map[int64]int64{}}))
	if !withTerm.Available(helperipc.OperationTerminateProcess) {
		t.Error("terminate unavailable with the terminate backend installed")
	}
	if withTerm.Available(helperipc.OperationInstallUpdates) {
		t.Error("install_updates must stay unavailable")
	}
}

func TestRebootPresentationDrivenInitiation(t *testing.T) {
	init := &fakeRebootInitiator{kind: rebootOK}
	d := newProductionOperationBackend(nil, init)
	ctx := context.Background()
	// Registration: scheduled only, no initiation.
	got, err := d.invokeReboot(ctx, rebootRecord("admitted"))
	if err != nil || got.State != "scheduled" || got.Phase != "scheduled" {
		t.Fatalf("registration = %+v err=%v", got, err)
	}
	if init.count() != 0 {
		t.Fatalf("initiations at registration = %d, want 0", init.count())
	}
	// Due refresh (scheduled): initiate once with the reason.
	got, err = d.invokeReboot(ctx, rebootRecord("scheduled"))
	if err != nil || got.State != "running" || got.Phase != "awaiting_return" {
		t.Fatalf("due = %+v err=%v", got, err)
	}
	if init.count() != 1 || init.calls[0] != "updates" {
		t.Fatalf("initiations = %v, want [updates]", init.calls)
	}
	// Running refresh: never re-initiate.
	rec := rebootRecord("running")
	rec.Phase = "awaiting_return"
	got, err = d.invokeReboot(ctx, rec)
	if err != nil || got.State != "running" || got.Phase != "awaiting_return" {
		t.Fatalf("running refresh = %+v err=%v", got, err)
	}
	if init.count() != 1 {
		t.Fatalf("initiations after running refresh = %d, want 1", init.count())
	}
}

func TestRebootInitiationFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind rebootInitiateKind
		want operationBackendResult
	}{
		{"denied", rebootDenied, svcFailed(rejection.CodeHelperRejected, "os_authorisation_denied")},
		{"failed", rebootFailed, svcFailed(rejection.CodeExecutionFailed, "initiation_failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newProductionOperationBackend(nil, &fakeRebootInitiator{kind: tc.kind})
			got, err := d.invokeReboot(context.Background(), rebootRecord("scheduled"))
			if err != nil {
				t.Fatal(err)
			}
			if got.State != tc.want.State || got.ReasonCode != tc.want.ReasonCode || got.Detail != tc.want.Detail {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
	// Invalid parameters at initiation fail typed, no call.
	init := &fakeRebootInitiator{kind: rebootOK}
	d := newProductionOperationBackend(nil, init)
	rec := rebootRecord("scheduled")
	rec.Parameters = json.RawMessage(`{"delay_seconds":30,"reason_code":"updates"}`)
	got, _ := d.invokeReboot(context.Background(), rec)
	if got.State != "failed" || got.Detail != "initiation_failed" || init.count() != 0 {
		t.Fatalf("invalid params = %+v calls=%d", got, init.count())
	}
}

func TestWindowsShutdownFlagsAndErrorMapping(t *testing.T) {
	cases := map[string]uint32{
		"maintenance":      0x80020004,
		"updates":          0x80020005,
		"operator_request": 0x80050000,
		"anything-else":    0x80050000,
	}
	for reason, want := range cases {
		if got := windowsShutdownFlags(reason); got != want {
			t.Errorf("flags(%q) = %#x, want %#x", reason, got, want)
		}
	}
	if mapWindowsShutdownError(0) != rebootOK || mapWindowsShutdownError(5) != rebootDenied ||
		mapWindowsShutdownError(1300) != rebootDenied || mapWindowsShutdownError(1314) != rebootDenied ||
		mapWindowsShutdownError(50) != rebootFailed {
		t.Error("shutdown error mapping wrong")
	}
}

// fakeLogindTransport records calls and answers the Reboot
// method; signature "b" bodies are checked byte-for-byte.
type fakeLogindTransport struct {
	mu       sync.Mutex
	calls    []recordedDBusCall
	errName  string
	lastBody []byte
	lastSig  string
}

func (f *fakeLogindTransport) Call(_ context.Context, destination, path, iface, member, signature string, body []byte) (*dbusMessage, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, recordedDBusCall{destination, path, iface, member, signature, nil})
	f.lastBody = append([]byte(nil), body...)
	f.lastSig = signature
	if f.errName != "" {
		return nil, f.errName, nil
	}
	return &dbusMessage{Type: dbusTypeMethodReturn}, "", nil
}
func (f *fakeLogindTransport) WaitSignal(_ context.Context) (*dbusMessage, error) { return nil, nil }
func (f *fakeLogindTransport) Close() error                                       { return nil }

func TestLinuxRebootInitiatorCall(t *testing.T) {
	ft := &fakeLogindTransport{}
	in := &linuxRebootInitiator{newTransport: func() (dbusTransport, error) { return ft, nil }}
	if kind := in.Initiate(context.Background(), "maintenance"); kind != rebootOK {
		t.Fatalf("kind = %v, want ok", kind)
	}
	if len(ft.calls) != 1 {
		t.Fatalf("calls = %+v", ft.calls)
	}
	c := ft.calls[0]
	if c.Destination != "org.freedesktop.login1" || c.Path != "/org/freedesktop/login1" ||
		c.Iface != "org.freedesktop.login1.Manager" || c.Member != "Reboot" || c.Signature != "b" {
		t.Errorf("call = %+v", c)
	}
	// Body is one D-Bus boolean false: int32 0.
	if len(ft.lastBody) != 4 || ft.lastBody[0] != 0 || ft.lastBody[1] != 0 || ft.lastBody[2] != 0 || ft.lastBody[3] != 0 {
		t.Errorf("body = %v, want encoded false", ft.lastBody)
	}
	// Polkit denial maps typed.
	ft.errName = dbusAccessDenied
	if kind := in.Initiate(context.Background(), "updates"); kind != rebootDenied {
		t.Errorf("denied kind = %v", kind)
	}
	ft.errName = "org.freedesktop.DBus.Error.Failed"
	if kind := in.Initiate(context.Background(), "updates"); kind != rebootFailed {
		t.Errorf("failed kind = %v", kind)
	}
}

// ---------- fake service SCM API (Windows driver) ----------

type fakeServiceSCM struct {
	mu              sync.Mutex
	openMasks       []uint32
	svcMasks        []uint32
	states          []uint32
	win32Exits      []uint32
	startType       uint32
	openMgrCode     uint32
	denyConfigOpen  bool
	configErrCode   uint32
	configErrHandle uintptr
	closedHandles   []uintptr
	openSvcCode     uint32
	queryCode       uint32
	configCode      uint32
	startCode       uint32
	stopCode        uint32
	openedServices  []string
}

func (f *fakeServiceSCM) OpenManager(access uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openMasks = append(f.openMasks, access)
	if f.openMgrCode != 0 {
		return 0, f.openMgrCode
	}
	return 100, 0
}
func (f *fakeServiceSCM) OpenService(_ uintptr, name string, access uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.svcMasks = append(f.svcMasks, access)
	f.openedServices = append(f.openedServices, name)
	if f.denyConfigOpen && access&scServiceQueryConfig != 0 {
		return 0, scErrAccessDenied
	}
	if f.configErrCode != 0 && access&scServiceQueryConfig != 0 {
		handle := f.configErrHandle
		if handle == 0 {
			handle = 201
		}
		return handle, f.configErrCode
	}
	if f.openSvcCode != 0 {
		return 0, f.openSvcCode
	}
	return 200, 0
}
func (f *fakeServiceSCM) QueryStatusEx(_ uintptr) (uint32, uint32, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.queryCode != 0 {
		return 0, 0, f.queryCode
	}
	// Pop-front scripted replies: each call consumes the
	// front state/exit entries; an exhausted script yields
	// the stopped default below.
	state := uint32(1)
	if len(f.states) > 0 {
		state = f.states[0]
		f.states = f.states[1:]
	}
	exit := uint32(0)
	if len(f.win32Exits) > 0 {
		exit = f.win32Exits[0]
		f.win32Exits = f.win32Exits[1:]
	}
	return state, exit, 0
}
func (f *fakeServiceSCM) QueryConfigStartType(_ uintptr) (uint32, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.startType, f.configCode
}
func (f *fakeServiceSCM) ControlStop(_ uintptr) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stopCode
}
func (f *fakeServiceSCM) StartService(_ uintptr) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.startCode
}
func (f *fakeServiceSCM) CloseHandle(handle uintptr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closedHandles = append(f.closedHandles, handle)
}

func TestWindowsServiceDriverFakeSCM(t *testing.T) {
	ctx := context.Background()
	t.Run("snapshot maps running and records masks", func(t *testing.T) {
		f := &fakeServiceSCM{states: []uint32{scStateRunning}}
		d := &windowsServiceDriver{api: f}
		snap := d.Snapshot(ctx, "Spooler")
		if snap.State != "running" {
			t.Fatalf("snap = %+v", snap)
		}
		if len(f.openMasks) != 1 || f.openMasks[0] != scManagerConnect {
			t.Fatalf("manager masks = %v", f.openMasks)
		}
		if len(f.svcMasks) != 2 || f.svcMasks[0] != uint32(scServiceQuery) || f.svcMasks[1] != uint32(scServiceQueryConfig) {
			t.Fatalf("service masks = %v, want [status-only %#x config-only %#x]", f.svcMasks, scServiceQuery, scServiceQueryConfig)
		}
	})
	t.Run("snapshot disabled and failed-state mapping", func(t *testing.T) {
		f := &fakeServiceSCM{states: []uint32{scStateStopped}, win32Exits: []uint32{0}, startType: scStartTypeDisabled}
		d := &windowsServiceDriver{api: f}
		snap := d.Snapshot(ctx, "svc")
		if snap.State != "stopped" || !snap.Disabled {
			t.Fatalf("snap = %+v", snap)
		}
		f2 := &fakeServiceSCM{states: []uint32{scStateStopped}, win32Exits: []uint32{1066}}
		snap = (&windowsServiceDriver{api: f2}).Snapshot(ctx, "svc")
		if snap.State != "failed" {
			t.Fatalf("failed-state snap = %+v", snap)
		}
		f3 := &fakeServiceSCM{states: []uint32{scStatePaused}}
		snap = (&windowsServiceDriver{api: f3}).Snapshot(ctx, "svc")
		if snap.State != "unknown" {
			t.Fatalf("paused snap = %+v, want unknown", snap)
		}
	})
	t.Run("snapshot not found and denied", func(t *testing.T) {
		f := &fakeServiceSCM{openSvcCode: scErrNoService}
		if snap := (&windowsServiceDriver{api: f}).Snapshot(ctx, "nope"); !snap.NotFound {
			t.Fatalf("snap = %+v", snap)
		}
		f2 := &fakeServiceSCM{openSvcCode: scErrAccessDenied}
		if snap := (&windowsServiceDriver{api: f2}).Snapshot(ctx, "svc"); !snap.Denied {
			t.Fatalf("snap = %+v", snap)
		}
	})
	t.Run("control per-action masks and denied", func(t *testing.T) {
		f := &fakeServiceSCM{}
		d := &windowsServiceDriver{api: f}
		if _, kind := d.Control(ctx, "svc", "start"); kind != "" {
			t.Fatalf("start kind = %q", kind)
		}
		if _, kind := d.Control(ctx, "svc", "stop"); kind != "" {
			t.Fatalf("stop kind = %q", kind)
		}
		wantStart := uint32(scServiceStart | scServiceQuery)
		wantStop := uint32(scServiceStop | scServiceQuery)
		if len(f.svcMasks) != 2 || f.svcMasks[0] != wantStart || f.svcMasks[1] != wantStop {
			t.Fatalf("control masks = %v, want [%#x %#x]", f.svcMasks, wantStart, wantStop)
		}
		// Restart's combined mask is untouched by this driver:
		// the restart controller still opens with all three.
		f2 := &fakeServiceSCM{startCode: scErrAccessDenied}
		if _, kind := (&windowsServiceDriver{api: f2}).Control(ctx, "svc", "start"); kind != "denied" {
			t.Fatalf("denied kind = %q", kind)
		}
	})
}

// fakeLinuxControlTransport answers the read-only calls and
// records StartUnit/StopUnit exactly.
type fakeLinuxControlTransport struct {
	mu          sync.Mutex
	calls       []recordedDBusCall
	active      string
	sub         string
	fileState   string
	controlErr  string
	jobErrName  string
	unitMissing bool
}

func (f *fakeLinuxControlTransport) Call(_ context.Context, destination, path, iface, member, signature string, body []byte) (*dbusMessage, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	switch signature {
	case "ss":
		count = 2
	case "s", "o", "b":
		count = 1
	}
	var args []string
	if signature != "b" {
		args, _ = parseDBusStrings(body, count)
	}
	f.calls = append(f.calls, recordedDBusCall{destination, path, iface, member, signature, args})
	switch member {
	case "GetUnit":
		if f.unitMissing {
			return nil, systemdNoSuchUnit, nil
		}
		return stringReply("/org/freedesktop/systemd1/unit/svc1_2eservice"), "", nil
	case "GetUnitFileState":
		return stringReply(f.fileState), "", nil
	case "Get":
		prop := ""
		if len(args) == 2 {
			prop = args[1]
		}
		v := f.active
		if prop == "SubState" {
			v = f.sub
		}
		return &dbusMessage{Type: dbusTypeMethodReturn, Body: encodeVariantStringForTest(v)}, "", nil
	case "StartUnit", "StopUnit":
		if f.controlErr != "" {
			return nil, f.controlErr, nil
		}
		return stringReply("/org/freedesktop/systemd1/job/7"), "", nil
	case "GetJob":
		if f.jobErrName != "" {
			return nil, f.jobErrName, nil
		}
		return stringReply("/org/freedesktop/systemd1/unit/svc1_2eservice", "start"), "", nil
	default:
		return nil, "org.freedesktop.DBus.Error.UnknownMethod", nil
	}
}
func (f *fakeLinuxControlTransport) WaitSignal(_ context.Context) (*dbusMessage, error) {
	return nil, nil
}
func (f *fakeLinuxControlTransport) Close() error { return nil }

func (f *fakeLinuxControlTransport) members() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.Member)
	}
	return out
}

func TestLinuxServiceDriverCalls(t *testing.T) {
	ctx := context.Background()
	ft := &fakeLinuxControlTransport{active: "inactive", sub: "dead", fileState: "enabled"}
	d := &linuxServiceDriver{newTransport: func() (dbusTransport, error) { return ft, nil }}
	snap := d.Snapshot(ctx, "svc1")
	if snap.State != "stopped" || snap.Masked || snap.NotFound {
		t.Fatalf("snap = %+v", snap)
	}
	jobRef, kind := d.Control(ctx, "svc1", "start")
	if kind != "" || jobRef != "/org/freedesktop/systemd1/job/7" {
		t.Fatalf("control = %q/%q", jobRef, kind)
	}
	// Exactly GetUnit, Get x2, GetUnitFileState, StartUnit.
	want := []string{"GetUnit", "Get", "Get", "GetUnitFileState", "StartUnit"}
	got := ft.members()
	if len(got) != len(want) {
		t.Fatalf("members = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("members = %v, want %v", got, want)
		}
	}
	startCall := ft.calls[len(ft.calls)-1]
	if len(startCall.Args) != 2 || startCall.Args[0] != "svc1.service" || startCall.Args[1] != "replace" {
		t.Fatalf("StartUnit args = %v, want [svc1.service replace]", startCall.Args)
	}
	if startCall.Destination != systemdBusName || startCall.Iface != systemdManagerIface || startCall.Path != systemdManagerPath {
		t.Fatalf("StartUnit routing = %+v", startCall)
	}
	// Stop uses StopUnit only; masked snapshot; not-found; job gone.
	ft2 := &fakeLinuxControlTransport{active: "active", sub: "running", fileState: "masked"}
	d2 := &linuxServiceDriver{newTransport: func() (dbusTransport, error) { return ft2, nil }}
	snap = d2.Snapshot(ctx, "svc1")
	if snap.State != "running" || !snap.Masked {
		t.Fatalf("masked snap = %+v", snap)
	}
	if _, kind := d2.Control(ctx, "svc1", "stop"); kind != "" {
		t.Fatalf("stop kind = %q", kind)
	}
	if m := ft2.members(); len(m) == 0 || m[len(m)-1] != "StopUnit" {
		t.Fatalf("members = %v, want last StopUnit", m)
	}
	ft3 := &fakeLinuxControlTransport{unitMissing: true}
	d3 := &linuxServiceDriver{newTransport: func() (dbusTransport, error) { return ft3, nil }}
	if snap := d3.Snapshot(ctx, "nope"); !snap.NotFound {
		t.Fatalf("notfound snap = %+v", snap)
	}
	ft4 := &fakeLinuxControlTransport{controlErr: dbusAccessDenied}
	d4 := &linuxServiceDriver{newTransport: func() (dbusTransport, error) { return ft4, nil }}
	if _, kind := d4.Control(ctx, "svc1", "start"); kind != "denied" {
		t.Fatalf("denied kind = %q", kind)
	}
	ft5 := &fakeLinuxControlTransport{jobErrName: systemdNoSuchJob}
	d5 := &linuxServiceDriver{newTransport: func() (dbusTransport, error) { return ft5, nil }}
	if exists := d5.JobStatus(ctx, "/org/freedesktop/systemd1/job/7"); exists {
		t.Fatal("job must report gone on NoSuchJob")
	}
	// State mapping mirror spot-checks.
	for _, tc := range []struct{ active, sub, want string }{
		{"active", "running", "running"}, {"active", "exited", "running"},
		{"activating", "start", "starting"}, {"deactivating", "stop", "stopping"},
		{"inactive", "dead", "stopped"}, {"failed", "failed", "failed"},
		{"active", "waiting", "unknown"},
	} {
		if got := mapLinuxUnitState(tc.active, tc.sub); got != tc.want {
			t.Errorf("mapLinuxUnitState(%q,%q) = %q, want %q", tc.active, tc.sub, got, tc.want)
		}
	}
}

func TestMapWindowsControlState(t *testing.T) {
	cases := map[uint32]string{
		scStateRunning: "running", scStateStopped: "stopped",
		scStateStartPending: "starting", scStateContinuePending: "starting",
		scStateStopPending: "stopping", scStatePausePending: "stopping",
		scStatePaused: "unknown", 999: "unknown",
	}
	for state, want := range cases {
		if got := mapWindowsControlState(state, 0); got != want {
			t.Errorf("state %d = %q, want %q", state, got, want)
		}
	}
	if got := mapWindowsControlState(scStateStopped, 5); got != "failed" {
		t.Errorf("stopped+exit = %q, want failed", got)
	}
	if got := mapWindowsControlState(scStateStopped, 1064); got != "stopped" {
		t.Errorf("stopped+specific = %q, want stopped", got)
	}
}

func TestWindowsServiceDriverSnapshotConfigDeniedStillReturnsStatus(t *testing.T) {
	f := &fakeServiceSCM{states: []uint32{scStateRunning}, denyConfigOpen: true}
	snap := (&windowsServiceDriver{api: f}).Snapshot(context.Background(), "svc")
	if snap.State != "running" || snap.Denied || snap.Err || snap.NotFound {
		t.Fatalf("snap = %+v, want running status despite config-open denial", snap)
	}
	if snap.Disabled {
		t.Fatalf("snap = %+v, want Disabled false when config is unavailable", snap)
	}
}

func TestWindowsServiceDriverSnapshotClosesConfigHandleOnError(t *testing.T) {
	f := &fakeServiceSCM{states: []uint32{scStateRunning}, configErrCode: scErrAccessDenied, configErrHandle: 201}
	snap := (&windowsServiceDriver{api: f}).Snapshot(context.Background(), "svc")
	if snap.State != "running" || snap.Disabled {
		t.Fatalf("snap = %+v, want running status with Disabled false", snap)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	found := false
	for _, h := range f.closedHandles {
		if h == 201 {
			found = true
		}
	}
	if !found {
		t.Errorf("config handle 201 returned with an error was not closed: %v", f.closedHandles)
	}
}
