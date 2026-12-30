package helper

// Issue #41 backend tests against fakes: the systemd
// sequence over a fake D-Bus transport and the SCM sequence
// over a fake SCM API, asserting exact calls, access masks,
// typed outcomes (kind + detail + prior state) and handle
// discipline. These fakes are test-only; production wiring
// uses the real wire/DLL transports.

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

// ---------- fake D-Bus transport ----------

type recordedDBusCall struct {
	Destination string
	Path        string
	Iface       string
	Member      string
	Signature   string
	Args        []string
}

type fakeDBusTransport struct {
	mu     sync.Mutex
	calls  []recordedDBusCall
	closed bool

	getUnitErrName string
	unitPath       string
	fileState      string
	activeState    string
	restartErrName string
	jobPath        string
	jobErrName     string // first GetJob error ("" = job exists)
	jobGoneAfter   int    // GetJob calls before NoSuchJob; -1 = job never polls gone via signal path default

	signals   []*dbusMessage
	signalErr error
}

func encodeVariantStringForTest(s string) []byte {
	body := []byte{1, 's', 0, 0}
	return append(body, encodeDBusStrings(s)...)
}

func stringReply(values ...string) *dbusMessage {
	return &dbusMessage{Type: dbusTypeMethodReturn, Body: encodeDBusStrings(values...)}
}

func (f *fakeDBusTransport) Call(_ context.Context, destination, path, iface, member, signature string, body []byte) (*dbusMessage, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	switch signature {
	case "ss":
		count = 2
	case "s", "o":
		count = 1
	}
	args, _ := parseDBusStrings(body, count)
	f.calls = append(f.calls, recordedDBusCall{destination, path, iface, member, signature, args})
	switch member {
	case "GetUnit":
		if f.getUnitErrName != "" {
			return nil, f.getUnitErrName, nil
		}
		return stringReply(f.unitPath), "", nil
	case "GetUnitFileState":
		return stringReply(f.fileState), "", nil
	case "Get":
		if iface != dbusPropertiesIface {
			return nil, "org.freedesktop.DBus.Error.UnknownMethod", nil
		}
		return &dbusMessage{Type: dbusTypeMethodReturn, Body: encodeVariantStringForTest(f.activeState)}, "", nil
	case "RestartUnit":
		if f.restartErrName != "" {
			return nil, f.restartErrName, nil
		}
		return stringReply(f.jobPath), "", nil
	case "GetJob":
		if f.jobGoneAfter >= 0 {
			// Count GetJob calls recorded so far (including this one).
			n := 0
			for _, c := range f.calls {
				if c.Member == "GetJob" {
					n++
				}
			}
			if n > f.jobGoneAfter {
				return nil, systemdNoSuchJob, nil
			}
		}
		if f.jobErrName != "" {
			return nil, f.jobErrName, nil
		}
		return stringReply(f.unitPath, "restart"), "", nil
	default:
		return nil, "org.freedesktop.DBus.Error.UnknownMethod", nil
	}
}

func (f *fakeDBusTransport) WaitSignal(ctx context.Context) (*dbusMessage, error) {
	f.mu.Lock()
	if len(f.signals) > 0 {
		msg := f.signals[0]
		f.signals = f.signals[1:]
		f.mu.Unlock()
		return msg, nil
	}
	err := f.signalErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (f *fakeDBusTransport) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeDBusTransport) members() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.calls))
	for _, c := range f.calls {
		out = append(out, c.Member)
	}
	return out
}

func jobRemovedSignal(jobPath, result string) *dbusMessage {
	return &dbusMessage{
		Type: dbusTypeSignal, Member: "JobRemoved", Interface: systemdManagerIface,
		Body: encodeDBusStrings(jobPath, "/org/freedesktop/systemd1/unit/sshd_2eservice", result),
	}
}

func newFakeSystemd() (*systemdController, *fakeDBusTransport) {
	f := &fakeDBusTransport{
		unitPath:     "/org/freedesktop/systemd1/unit/sshd_2eservice",
		fileState:    "enabled",
		activeState:  "active",
		jobPath:      "/org/freedesktop/systemd1/job/42",
		jobGoneAfter: -1,
	}
	c := &systemdController{
		newTransport: func() (dbusTransport, error) { return f, nil },
		pollInterval: time.Millisecond,
	}
	return c, f
}

func TestSystemdRestartExactCallsAndDone(t *testing.T) {
	c, f := newFakeSystemd()
	f.signals = []*dbusMessage{jobRemovedSignal(f.jobPath, "done")}
	outcome := c.RestartService(context.Background(), "sshd")
	if outcome.Kind != KindRestarted || outcome.PriorState != "active" {
		t.Fatalf("outcome = %+v, want restarted/active", outcome)
	}
	want := []string{"GetUnit", "Get", "GetUnitFileState", "RestartUnit"}
	got := f.members()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
	restart := f.calls[3]
	if restart.Destination != systemdBusName || restart.Path != systemdManagerPath ||
		restart.Iface != systemdManagerIface || restart.Signature != "ss" ||
		len(restart.Args) != 2 || restart.Args[0] != "sshd.service" || restart.Args[1] != "replace" {
		t.Errorf("RestartUnit call = %+v, want (sshd.service, replace) only", restart)
	}
	getUnit := f.calls[0]
	if len(getUnit.Args) != 1 || getUnit.Args[0] != "sshd.service" {
		t.Errorf("GetUnit args = %v", getUnit.Args)
	}
	if !f.closed {
		t.Error("transport not closed")
	}
}

func TestSystemdOutcomeTable(t *testing.T) {
	cases := []struct {
		name    string
		arrange func(f *fakeDBusTransport)
		want    RestartOutcome
	}{
		{"not found", func(f *fakeDBusTransport) { f.getUnitErrName = systemdNoSuchUnit },
			RestartOutcome{Kind: KindNotFound, Detail: DetailServiceNotFound}},
		{"masked", func(f *fakeDBusTransport) { f.fileState = "masked" },
			RestartOutcome{Kind: KindMasked, Detail: DetailServiceMasked, PriorState: "active"}},
		{"polkit access denied", func(f *fakeDBusTransport) { f.restartErrName = dbusAccessDenied },
			RestartOutcome{Kind: KindDenied, Detail: DetailOSAuthorisationDenied, PriorState: "active"}},
		{"polkit interactive auth", func(f *fakeDBusTransport) { f.restartErrName = dbusInteractiveAuth },
			RestartOutcome{Kind: KindDenied, Detail: DetailOSAuthorisationDenied, PriorState: "active"}},
		{"job failed", func(f *fakeDBusTransport) {
			f.signals = []*dbusMessage{jobRemovedSignal(f.jobPath, "failed")}
		}, RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: "active"}},
		{"job canceled", func(f *fakeDBusTransport) {
			f.signals = []*dbusMessage{jobRemovedSignal(f.jobPath, "canceled")}
		}, RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: "active"}},
		{"job timeout", func(f *fakeDBusTransport) {
			f.signals = []*dbusMessage{jobRemovedSignal(f.jobPath, "timeout")}
		}, RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout, PriorState: "active"}},
		{"job dependency", func(f *fakeDBusTransport) {
			f.signals = []*dbusMessage{jobRemovedSignal(f.jobPath, "dependency")}
		}, RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: "active"}},
		{"restart on missing unit race", func(f *fakeDBusTransport) { f.restartErrName = systemdNoSuchUnit },
			RestartOutcome{Kind: KindNotFound, Detail: DetailServiceNotFound, PriorState: "active"}},
		{"prior inactive recorded", func(f *fakeDBusTransport) {
			f.activeState = "inactive"
			f.signals = []*dbusMessage{jobRemovedSignal(f.jobPath, "done")}
		}, RestartOutcome{Kind: KindRestarted, PriorState: "inactive"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, f := newFakeSystemd()
			tc.arrange(f)
			outcome := c.RestartService(context.Background(), "sshd")
			if outcome != tc.want {
				t.Errorf("outcome = %+v, want %+v", outcome, tc.want)
			}
			// No systemd action other than RestartUnit may appear.
			for _, m := range f.members() {
				switch m {
				case "GetUnit", "Get", "GetUnitFileState", "RestartUnit", "GetJob":
				default:
					t.Errorf("unexpected D-Bus method %q in calls %v", m, f.members())
				}
			}
			// Pre-check outcomes (GetUnit not-found, masked)
			// must never reach RestartUnit; a not-found from
			// RestartUnit itself (race) legitimately tried it.
			if tc.name == "not found" || tc.name == "masked" {
				for _, m := range f.members() {
					if m == "RestartUnit" {
						t.Errorf("RestartUnit called for %s outcome", tc.name)
					}
				}
			}
		})
	}
}

func TestSystemdPollingFallbackInfersDone(t *testing.T) {
	c, f := newFakeSystemd()
	// No signals ever; the job vanishes after one GetJob poll
	// and the unit reports active.
	f.signalErr = fmt.Errorf("no signals")
	f.jobGoneAfter = 1
	outcome := c.RestartService(context.Background(), "sshd")
	if outcome.Kind != KindRestarted {
		t.Fatalf("outcome = %+v, want restarted via polling fallback", outcome)
	}
	sawGetJob := false
	for _, m := range f.members() {
		if m == "GetJob" {
			sawGetJob = true
		}
	}
	if !sawGetJob {
		t.Error("polling fallback never called GetJob")
	}
}

func TestSystemdDeadlineIsStateTimeout(t *testing.T) {
	c, _ := newFakeSystemd()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	outcome := c.RestartService(ctx, "sshd")
	if outcome.Kind != KindStateTimeout || outcome.Detail != DetailServiceStateTimeout {
		t.Fatalf("outcome = %+v, want state timeout", outcome)
	}
}

func TestDBusWireRoundTrip(t *testing.T) {
	body := encodeDBusStrings("sshd.service", "replace")
	fields := []dbusHeaderField{
		{Code: dbusFieldPath, Sig: "o", Str: systemdManagerPath},
		{Code: dbusFieldInterface, Sig: "s", Str: systemdManagerIface},
		{Code: dbusFieldMember, Sig: "s", Str: "RestartUnit"},
		{Code: dbusFieldDestination, Sig: "s", Str: systemdBusName},
		{Code: dbusFieldSignature, Sig: "g", Str: "ss"},
	}
	raw := encodeDBusMessage(dbusTypeMethodCall, 7, fields, body)
	msg, err := parseDBusMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Type != dbusTypeMethodCall || msg.Serial != 7 || msg.Path != systemdManagerPath ||
		msg.Interface != systemdManagerIface || msg.Member != "RestartUnit" ||
		msg.Destination != systemdBusName || msg.Signature != "ss" {
		t.Errorf("decoded = %+v", msg)
	}
	args, err := parseDBusStrings(msg.Body, 2)
	if err != nil || len(args) != 2 || args[0] != "sshd.service" || args[1] != "replace" {
		t.Errorf("args = %v err=%v", args, err)
	}
	// Variant string with correct wire padding round-trips.
	variant := encodeVariantStringForTest("active")
	got, err := parseDBusVariantString(variant)
	if err != nil || got != "active" {
		t.Errorf("variant = %q err=%v", got, err)
	}
}

// ---------- fake SCM API ----------

type fakeSCMAPI struct {
	mu        sync.Mutex
	calls     []string
	manager   uint32
	svcCode   uint32
	states    []uint32 // scripted QueryStatus states in order; repeats the last
	stateIdx  int
	stopCode  uint32
	startCode uint32
	closed    []uintptr
	nextH     uintptr
}

func newFakeSCM(states ...uint32) *fakeSCMAPI {
	return &fakeSCMAPI{states: states, nextH: 100}
}

func (f *fakeSCMAPI) OpenManager(access uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("OpenManager(%#x)", access))
	if f.manager != 0 {
		return 0, f.manager
	}
	f.nextH++
	return f.nextH, 0
}

func (f *fakeSCMAPI) OpenService(_ uintptr, name string, access uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf("OpenService(%s,%#x)", name, access))
	if f.svcCode != 0 {
		return 0, f.svcCode
	}
	f.nextH++
	return f.nextH, 0
}

func (f *fakeSCMAPI) QueryStatus(_ uintptr) (uint32, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "QueryStatus")
	if f.stateIdx < len(f.states) {
		s := f.states[f.stateIdx]
		f.stateIdx++
		return s, 0
	}
	if len(f.states) > 0 {
		return f.states[len(f.states)-1], 0
	}
	return scStateStopped, 0
}

func (f *fakeSCMAPI) ControlStop(_ uintptr) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ControlStop")
	return f.stopCode
}

func (f *fakeSCMAPI) StartService(_ uintptr) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "StartService(noargs)")
	return f.startCode
}

func (f *fakeSCMAPI) CloseHandle(h uintptr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "CloseHandle")
	f.closed = append(f.closed, h)
}

func (f *fakeSCMAPI) callLog() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := ""
	for i, c := range f.calls {
		if i > 0 {
			out += " "
		}
		out += c
	}
	return out
}

func newFakeSCMController(api *fakeSCMAPI) *scmController {
	return &scmController{api: api, pollInterval: time.Millisecond}
}

func TestSCMRestartRunningServiceExactSequence(t *testing.T) {
	// running -> (stop) stop_pending -> stopped -> (start)
	// start_pending -> running.
	api := newFakeSCM(scStateRunning, scStateStopPending, scStateStopped, scStateStartPending, scStateRunning)
	c := newFakeSCMController(api)
	outcome := c.RestartService(context.Background(), "Spooler")
	if outcome.Kind != KindRestarted || outcome.PriorState != "running" {
		t.Fatalf("outcome = %+v", outcome)
	}
	log := api.callLog()
	wantPrefix := "OpenManager(0x1) OpenService(Spooler,0x34) QueryStatus ControlStop QueryStatus QueryStatus StartService(noargs)"
	if len(log) < len(wantPrefix) || log[:len(wantPrefix)] != wantPrefix {
		t.Errorf("calls = %s\nwant prefix %s", log, wantPrefix)
	}
	if len(api.closed) != 2 {
		t.Errorf("closed handles = %v, want both manager and service", api.closed)
	}
}

func TestSCMRestartStoppedServiceStartsDirectly(t *testing.T) {
	api := newFakeSCM(scStateStopped, scStateRunning)
	c := newFakeSCMController(api)
	outcome := c.RestartService(context.Background(), "Spooler")
	if outcome.Kind != KindRestarted || outcome.PriorState != "stopped" {
		t.Fatalf("outcome = %+v", outcome)
	}
	log := api.callLog()
	for _, banned := range []string{"ControlStop"} {
		if contains(log, banned) {
			t.Errorf("stopped service was stop-controlled: %s", log)
		}
	}
	if !contains(log, "StartService(noargs)") {
		t.Errorf("no start call: %s", log)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestSCMOutcomeTable(t *testing.T) {
	cases := []struct {
		name    string
		arrange func(api *fakeSCMAPI)
		want    RestartOutcome
	}{
		{"service does not exist", func(api *fakeSCMAPI) { api.svcCode = scErrNoService },
			RestartOutcome{Kind: KindNotFound, Detail: DetailServiceNotFound}},
		{"manager access denied", func(api *fakeSCMAPI) { api.manager = scErrAccessDenied },
			RestartOutcome{Kind: KindDenied, Detail: DetailOSAuthorisationDenied}},
		{"service access denied", func(api *fakeSCMAPI) { api.svcCode = scErrAccessDenied },
			RestartOutcome{Kind: KindDenied, Detail: DetailOSAuthorisationDenied}},
		{"stop access denied", func(api *fakeSCMAPI) {
			api.states = []uint32{scStateRunning}
			api.stopCode = scErrAccessDenied
		}, RestartOutcome{Kind: KindDenied, Detail: DetailOSAuthorisationDenied, PriorState: "running"}},
		{"stop hard failure", func(api *fakeSCMAPI) {
			api.states = []uint32{scStateRunning}
			api.stopCode = 50
		}, RestartOutcome{Kind: KindStopFailed, Detail: DetailServiceStopFailed, PriorState: "running"}},
		{"start hard failure", func(api *fakeSCMAPI) {
			api.states = []uint32{scStateStopped}
			api.startCode = 50
		}, RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: "stopped"}},
		{"start falls back to stopped", func(api *fakeSCMAPI) {
			api.states = []uint32{scStateStopped, scStateStartPending, scStateStopped}
		}, RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed, PriorState: "stopped"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newFakeSCM(scStateStopped, scStateRunning)
			tc.arrange(api)
			c := newFakeSCMController(api)
			outcome := c.RestartService(context.Background(), "Spooler")
			if outcome != tc.want {
				t.Errorf("outcome = %+v, want %+v (calls: %s)", outcome, tc.want, api.callLog())
			}
			// Every opened handle is closed on every path.
			opens := 0
			for _, call := range api.calls {
				if call == "CloseHandle" {
					opens++
				}
			}
			if api.svcCode == 0 && api.manager == 0 && opens != 2 {
				t.Errorf("CloseHandle calls = %d, want 2 (%s)", opens, api.callLog())
			}
		})
	}
}

func TestSCMStopIgnoringServiceTimesOutWithoutForceKill(t *testing.T) {
	// The service reports running forever after ControlStop:
	// the deadline produces a state-timeout outcome and there
	// is no other control call to make (the fake API has no
	// force-kill method at all).
	api := newFakeSCM(scStateRunning)
	c := newFakeSCMController(api)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	outcome := c.RestartService(ctx, "Spooler")
	if outcome.Kind != KindStateTimeout || outcome.Detail != DetailServiceStateTimeout {
		t.Fatalf("outcome = %+v, want state timeout", outcome)
	}
	if !contains(api.callLog(), "ControlStop") || contains(api.callLog(), "StartService") {
		t.Errorf("calls = %s, want stop attempted and start never reached", api.callLog())
	}
}

func TestSCMPendingOnEntrySettlesFirst(t *testing.T) {
	// stop_pending on entry settles to stopped, then starts.
	api := newFakeSCM(scStateStopPending, scStateStopped, scStateRunning)
	c := newFakeSCMController(api)
	outcome := c.RestartService(context.Background(), "Spooler")
	if outcome.Kind != KindRestarted || outcome.PriorState != "stop_pending" {
		t.Fatalf("outcome = %+v", outcome)
	}
	if contains(api.callLog(), "ControlStop") {
		t.Errorf("settled-stopped service was stop-controlled: %s", api.callLog())
	}
}

func TestOutcomeStatusReasonMapping(t *testing.T) {
	cases := []struct {
		outcome RestartOutcome
		status  string
		reason  string
	}{
		{OutcomeRestarted, "ok", ""},
		{OutcomeNotFound, "failed", "execution_failed"},
		{RestartOutcome{Kind: KindMasked, Detail: DetailServiceMasked}, "failed", "execution_failed"},
		{RestartOutcome{Kind: KindStateTimeout, Detail: DetailServiceStateTimeout}, "failed", "execution_timeout"},
		{RestartOutcome{Kind: KindStopFailed, Detail: DetailServiceStopFailed}, "failed", "execution_failed"},
		{RestartOutcome{Kind: KindStartFailed, Detail: DetailServiceStartFailed}, "failed", "execution_failed"},
		{OutcomeDenied, "failed", "helper_rejected"},
		{OutcomeFailed, "failed", "helper_rejected"},
	}
	for _, tc := range cases {
		status, reason := tc.outcome.StatusReason()
		if status != tc.status || reason != tc.reason {
			t.Errorf("%+v -> %q/%q, want %q/%q", tc.outcome, status, reason, tc.status, tc.reason)
		}
	}
}
