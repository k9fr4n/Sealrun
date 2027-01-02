package serviceinventory

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

type fakeWinService struct {
	handle     uintptr
	openErrno  uint32
	status     winStatus
	statusErr  uint32
	startType  uint32
	configErr  uint32
	configNeed uint32
	delayErr   uint32
}

type fakeSCM struct {
	mu              sync.Mutex
	managerAccess   []uint32
	openCalls       []openCall
	enumType        uint32
	enumState       uint32
	enumErr         uint32
	enumBuffer      []byte
	enumBase        uintptr
	enumCount       uint32
	services        map[string]*fakeWinService
	byHandle        map[uintptr]*fakeWinService
	closed          []uintptr
	queryStatusFor  []uintptr
	queryConfigFor  []uintptr
	queryDelayedFor []uintptr
	configCalls     int
	configErrHandle uintptr
	configOpenErr   uint32
	denyConfigOpen  bool
	onOpen          func(name string)
}

type openCall struct {
	name   string
	access uint32
}

func newFakeSCM() *fakeSCM {
	return &fakeSCM{services: map[string]*fakeWinService{}, byHandle: map[uintptr]*fakeWinService{}}
}

var fakeHandleSeq uintptr = 1000

func (f *fakeSCM) addService(name string, svc *fakeWinService) {
	fakeHandleSeq++
	svc.handle = fakeHandleSeq
	f.services[name] = svc
	f.byHandle[svc.handle] = svc
}

func (f *fakeSCM) openManager(access uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.managerAccess = append(f.managerAccess, access)
	return 77, errorSuccess
}

func (f *fakeSCM) openService(manager uintptr, name string, access uint32) (uintptr, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.openCalls = append(f.openCalls, openCall{name: name, access: access})
	if f.onOpen != nil {
		f.onOpen(name)
	}
	svc, ok := f.services[name]
	if !ok {
		return 0, errorServiceNotExist
	}
	if svc.openErrno != 0 {
		return 0, svc.openErrno
	}
	if f.denyConfigOpen && access&serviceQueryConfig != 0 {
		return 0, errorAccessDeniedWin
	}
	if f.configOpenErr != 0 && access&serviceQueryConfig != 0 {
		handle := f.configErrHandle
		if handle == 0 {
			handle = 9999
		}
		return handle, f.configOpenErr
	}
	return svc.handle, errorSuccess
}

func (f *fakeSCM) enumServices(manager uintptr, serviceType, state uint32) ([]byte, uintptr, uint32, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.enumType = serviceType
	f.enumState = state
	if f.enumErr != 0 {
		return nil, 0, 0, f.enumErr
	}
	return f.enumBuffer, f.enumBase, f.enumCount, errorSuccess
}

func putStatusBytes(buffer []byte, status winStatus) {
	fields := []uint32{
		status.serviceType, status.currentState, status.controlsAccepted,
		status.win32ExitCode, status.serviceSpecificExitCode, status.checkPoint,
		status.waitHint, status.processID, status.serviceFlags,
	}
	for i, field := range fields {
		binary.LittleEndian.PutUint32(buffer[i*4:], field)
	}
}

func (f *fakeSCM) queryStatus(service uintptr, buffer []byte) uint32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queryStatusFor = append(f.queryStatusFor, service)
	svc := f.byHandle[service]
	if svc == nil {
		return errorServiceNotExist
	}
	if svc.statusErr != 0 {
		return svc.statusErr
	}
	putStatusBytes(buffer, svc.status)
	return errorSuccess
}

func (f *fakeSCM) queryConfig(service uintptr, buffer []byte) (uint32, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configCalls++
	f.queryConfigFor = append(f.queryConfigFor, service)
	svc := f.byHandle[service]
	if svc == nil {
		return 0, errorServiceNotExist
	}
	if svc.configErr != 0 {
		return svc.configNeed, svc.configErr
	}
	if len(buffer) < 16 {
		return 16, errorInsufficientBuf
	}
	binary.LittleEndian.PutUint32(buffer[0:], 0x30)
	binary.LittleEndian.PutUint32(buffer[4:], svc.startType)
	return 16, errorSuccess
}

func (f *fakeSCM) queryConfigDelayed(service uintptr, buffer []byte) (uint32, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queryDelayedFor = append(f.queryDelayedFor, service)
	svc := f.byHandle[service]
	if svc == nil {
		return 0, errorServiceNotExist
	}
	if svc.delayErr != 0 {
		return 0, svc.delayErr
	}
	if len(buffer) < 8 {
		return 8, errorInsufficientBuf
	}
	binary.LittleEndian.PutUint32(buffer[0:], 1)
	// Sentinel past the BOOL: a decoder reading at offset 4
	// would return this instead of the BOOL at offset 0.
	binary.LittleEndian.PutUint32(buffer[4:], 67)
	return 8, errorSuccess
}

func (f *fakeSCM) closeHandle(handle uintptr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = append(f.closed, handle)
}

type synthEnumService struct {
	name, display       string
	status              winStatus
	corruptNamePointer  bool
	corruptDisplayPoint bool
}

func buildEnumBuffer(services []synthEnumService) ([]byte, uintptr, uint32) {
	structBytes := len(services) * enumEntryStride
	stringsBytes := 0
	offsets := make([][2]int, len(services))
	for i, svc := range services {
		offsets[i][0] = structBytes + stringsBytes
		stringsBytes += 2 * (len(utf16.Encode([]rune(svc.name))) + 1)
		offsets[i][1] = structBytes + stringsBytes
		stringsBytes += 2 * (len(utf16.Encode([]rune(svc.display))) + 1)
		// 8-align each string block.
		if pad := (8 - stringsBytes%8) % 8; pad != 0 {
			stringsBytes += pad
		}
	}
	buffer := make([]byte, structBytes+stringsBytes)
	base := uintptr(unsafe.Pointer(&buffer[0]))
	putUTF16 := func(off int, text string) {
		units := utf16.Encode([]rune(text))
		for i, unit := range units {
			binary.LittleEndian.PutUint16(buffer[off+2*i:], unit)
		}
		binary.LittleEndian.PutUint16(buffer[off+2*len(units):], 0)
	}
	for i, svc := range services {
		off := i * enumEntryStride
		nameOff, displayOff := offsets[i][0], offsets[i][1]
		namePtr, displayPtr := base+uintptr(nameOff), base+uintptr(displayOff)
		if svc.corruptNamePointer {
			namePtr = base + uintptr(len(buffer)) + 8
		}
		if svc.corruptDisplayPoint {
			displayPtr = base - 8
		}
		binary.LittleEndian.PutUint64(buffer[off:], uint64(namePtr))
		binary.LittleEndian.PutUint64(buffer[off+8:], uint64(displayPtr))
		fields := []uint32{
			svc.status.serviceType, svc.status.currentState, svc.status.controlsAccepted,
			svc.status.win32ExitCode, svc.status.serviceSpecificExitCode, svc.status.checkPoint,
			svc.status.waitHint, svc.status.processID, svc.status.serviceFlags,
		}
		for j, field := range fields {
			binary.LittleEndian.PutUint32(buffer[off+16+j*4:], field)
		}
		putUTF16(nameOff, svc.name)
		putUTF16(displayOff, svc.display)
	}
	return buffer, base, uint32(len(services))
}

func spoolerFake() *fakeSCM {
	fake := newFakeSCM()
	svc := &fakeWinService{
		status: winStatus{
			serviceType: serviceWin32, currentState: winServiceRunning,
			win32ExitCode: 0, processID: 4242,
		},
		startType: winAutoStart,
		delayErr:  127, // delayed query unavailable: best-effort only
	}
	fake.addService("Spooler", svc)
	fake.enumBuffer, fake.enumBase, fake.enumCount = buildEnumBuffer([]synthEnumService{
		{name: "Spooler", display: "SECRET DISPLAY Print Spooler", status: svc.status},
	})
	return fake
}

func TestWindowsBackendListAndMaskPurity(t *testing.T) {
	fake := spoolerFake()
	backend := &windowsBackend{api: fake}
	inv := newInventory("windows", backend, func() time.Time { return fixedTime })
	data := execList(t, inv, `{}`)
	if len(data.Items) != 1 {
		t.Fatalf("items = %+v", data.Items)
	}
	item := data.Items[0]
	if item.Name != "Spooler" || item.State != "running" || item.StartMode != "automatic" || item.NativeState != "SERVICE_RUNNING" {
		t.Errorf("item = %+v", item)
	}
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), "Print Spooler") {
		t.Errorf("display name leaked: %s", raw)
	}
	// Pinned masks only.
	if len(fake.managerAccess) != 1 || fake.managerAccess[0] != scManagerAccess {
		t.Errorf("manager access = %v, want [%d]", fake.managerAccess, scManagerAccess)
	}
	if scManagerAccess != 0x0001|0x0004 {
		t.Errorf("manager mask changed: %#x", scManagerAccess)
	}
	if serviceAccess != 0x0001|0x0004 {
		t.Errorf("service access mask = %#x, want query-only %#x", serviceAccess, 0x0001|0x0004)
	}
	for _, call := range fake.openCalls {
		if call.access != serviceQueryStatus && call.access != serviceQueryConfig {
			t.Errorf("open access = %#x, want status-only %#x or config-only %#x", call.access, serviceQueryStatus, serviceQueryConfig)
		}
	}
	if len(fake.openCalls) != 2 || fake.openCalls[0].access != serviceQueryStatus || fake.openCalls[1].access != serviceQueryConfig {
		t.Errorf("open calls = %+v, want status open then config open", fake.openCalls)
	}
	if fake.enumType != serviceWin32 || fake.enumState != serviceStateAll {
		t.Errorf("enum args type=%#x state=%#x", fake.enumType, fake.enumState)
	}
	// Handles closed: manager and the service.
	closedSet := map[uintptr]bool{}
	for _, handle := range fake.closed {
		closedSet[handle] = true
	}
	if !closedSet[77] {
		t.Errorf("manager handle not closed: %v", fake.closed)
	}
	for _, svc := range fake.services {
		if !closedSet[svc.handle] {
			t.Errorf("service handle %d not closed", svc.handle)
		}
	}
	// Best-effort delayed query ran and its failure degraded
	// nothing (item start mode automatic above).
	if len(fake.queryDelayedFor) == 0 {
		t.Error("delayed-auto-start best-effort query never ran")
	}
	if data.Partial {
		t.Errorf("partial = true with %+v, want false (delay failure is silent)", data.Unavailable)
	}
}

func TestWindowsBackendStatusB4AndOutcomes(t *testing.T) {
	statusOf := func(inv *Inventory, name string) StatusData {
		return execStatus(t, inv, fmt.Sprintf(`{"service_name":%q}`, name))
	}
	newInv := func(fake *fakeSCM) *Inventory {
		return newInventory("windows", &windowsBackend{api: fake}, func() time.Time { return fixedTime })
	}
	// B4: stopped + 1064 -> stopped, exit null + entry, and the
	// service-specific code (7777) never substitutes.
	fake := spoolerFake()
	svc := fake.services["Spooler"]
	svc.status = winStatus{serviceType: serviceWin32, currentState: winServiceStopped, win32ExitCode: 1064, serviceSpecificExitCode: 7777}
	data := statusOf(newInv(fake), "Spooler")
	if data.Service.State != "stopped" || data.Service.ExitCode != nil {
		t.Fatalf("B4 service = %+v", data.Service)
	}
	if !hasUnavailable(data, "service.exit_code", datacontract.ReasonSourceUnavailable) {
		t.Errorf("B4 unavailable = %+v", data.Unavailable)
	}
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "7777") || strings.Contains(string(raw), "1064") {
		t.Errorf("B4 leaked a substituted code: %s", raw)
	}
	// Not found (1060 from the open) and permission denied (5).
	fake = newFakeSCM()
	data = statusOf(newInv(fake), "ghost")
	if data.Service != nil || !hasUnavailable(data, "service", datacontract.ReasonNotFound) {
		t.Errorf("notfound = %+v", data)
	}
	fake = spoolerFake()
	fake.services["Spooler"].openErrno = errorAccessDeniedWin
	data = statusOf(newInv(fake), "Spooler")
	if data.Service != nil || !hasUnavailable(data, "service", datacontract.ReasonPermissionDenied) {
		t.Errorf("denied = %+v", data)
	}
	// Status query denied after a successful open.
	fake = spoolerFake()
	fake.services["Spooler"].statusErr = errorAccessDeniedWin
	data = statusOf(newInv(fake), "Spooler")
	if data.Service != nil || !hasUnavailable(data, "service", datacontract.ReasonPermissionDenied) {
		t.Errorf("status-denied = %+v", data)
	}
	// Config failure degrades only the start mode.
	fake = spoolerFake()
	fake.services["Spooler"].configErr = errorAccessDeniedWin
	data = statusOf(newInv(fake), "Spooler")
	if data.Service == nil || data.Service.StartMode != "unknown" ||
		!hasUnavailable(data, "service.start_mode", datacontract.ReasonPermissionDenied) {
		t.Errorf("config-denied = %+v %+v", data.Service, data.Unavailable)
	}
	// Wholesale: manager open failure fails the job.
	fake = spoolerFake()
	failing := &failingManagerSCM{inner: fake}
	invFail := newInventory("windows", &windowsBackend{api: failing}, func() time.Time { return fixedTime })
	if _, err := invFail.StatusCommand().Execute(context.Background(), json.RawMessage(`{"service_name":"Spooler"}`)); rejection.CodeOf(err) != rejection.CodeExecutionFailed {
		t.Errorf("manager failure code = %q (%v)", rejection.CodeOf(err), err)
	}
	if _, err := invFail.ListCommand().Execute(context.Background(), json.RawMessage(`{}`)); rejection.CodeOf(err) != rejection.CodeExecutionFailed {
		t.Errorf("manager failure list code = %q", rejection.CodeOf(err))
	}
}

type failingManagerSCM struct{ inner *fakeSCM }

func (f *failingManagerSCM) openManager(access uint32) (uintptr, uint32) { return 0, 5 }
func (f *failingManagerSCM) openService(mh uintptr, name string, access uint32) (uintptr, uint32) {
	return f.inner.openService(mh, name, access)
}
func (f *failingManagerSCM) enumServices(mh uintptr, t, s uint32) ([]byte, uintptr, uint32, uint32) {
	return f.inner.enumServices(mh, t, s)
}
func (f *failingManagerSCM) queryStatus(h uintptr, b []byte) uint32 { return f.inner.queryStatus(h, b) }
func (f *failingManagerSCM) queryConfig(h uintptr, b []byte) (uint32, uint32) {
	return f.inner.queryConfig(h, b)
}
func (f *failingManagerSCM) queryConfigDelayed(h uintptr, b []byte) (uint32, uint32) {
	return f.inner.queryConfigDelayed(h, b)
}
func (f *failingManagerSCM) closeHandle(h uintptr) { f.inner.closeHandle(h) }

func TestWindowsBackendListDegradedServices(t *testing.T) {
	fake := newFakeSCM()
	deniedSvc := &fakeWinService{
		openErrno: errorAccessDeniedWin,
		status:    winStatus{serviceType: serviceWin32, currentState: winServiceStopped},
	}
	fake.addService("deniedsvc", deniedSvc)
	queryFailSvc := &fakeWinService{
		status:    winStatus{serviceType: serviceWin32, currentState: winServiceRunning, processID: 11},
		startType: winDemandStart,
	}
	fake.addService("querysvc", queryFailSvc)
	// The query-status failure is scripted per handle below by
	// replacing the fake's status error after registration.
	queryFailSvc.statusErr = 6 // ERROR_INVALID_HANDLE-ish generic failure
	fake.enumBuffer, fake.enumBase, fake.enumCount = buildEnumBuffer([]synthEnumService{
		{name: "deniedsvc", display: "Denied", status: deniedSvc.status},
		{name: "querysvc", display: "Query", status: queryFailSvc.status},
	})
	backend := &windowsBackend{api: fake}
	inv := newInventory("windows", backend, func() time.Time { return fixedTime })
	data := execList(t, inv, `{}`)
	if len(data.Items) != 2 {
		t.Fatalf("items = %+v, want both enumerated services kept", data.Items)
	}
	byName := map[string]Item{}
	for _, item := range data.Items {
		byName[item.Name] = item
	}
	if byName["deniedsvc"].State != "stopped" || byName["deniedsvc"].StartMode != "unknown" {
		t.Errorf("deniedsvc = %+v, want enumerated state kept, start unknown", byName["deniedsvc"])
	}
	if byName["querysvc"].State != "running" || byName["querysvc"].StartMode != "unknown" {
		t.Errorf("querysvc = %+v, want enumerated state kept, start unknown", byName["querysvc"])
	}
	foundDenied, foundSource := false, false
	for _, entry := range data.Unavailable {
		if entry.Field == "items.start_mode" && entry.Reason == datacontract.ReasonPermissionDenied {
			foundDenied = true
		}
		if entry.Field == "items.start_mode" && entry.Reason == datacontract.ReasonSourceUnavailable {
			foundSource = true
		}
	}
	if !foundDenied || !foundSource || !data.Partial {
		t.Errorf("unavailable = %+v, want aggregated permission_denied + source_unavailable", data.Unavailable)
	}
}

func TestWindowsBackendDeadlineBetweenServices(t *testing.T) {
	fake := newFakeSCM()
	for _, name := range []string{"one", "two", "three"} {
		svc := &fakeWinService{
			status:    winStatus{serviceType: serviceWin32, currentState: winServiceRunning},
			startType: winAutoStart,
		}
		fake.addService(name, svc)
	}
	fake.enumBuffer, fake.enumBase, fake.enumCount = buildEnumBuffer([]synthEnumService{
		{name: "one", display: "One", status: winStatus{currentState: winServiceRunning}},
		{name: "two", display: "Two", status: winStatus{currentState: winServiceRunning}},
		{name: "three", display: "Three", status: winStatus{currentState: winServiceRunning}},
	})
	ctx, cancel := context.WithCancel(context.Background())
	fake.onOpen = func(name string) {
		if name == "one" {
			cancel()
		}
	}
	backend := &windowsBackend{api: fake}
	inv := newInventory("windows", backend, func() time.Time { return fixedTime })
	data, err := inv.ListCommand().Execute(ctx, json.RawMessage(`{}`))
	if err == nil || data != nil {
		t.Fatalf("deadline list = (%v, %v), want cancelled error and no data", data, err)
	}
}

func TestWindowsEnumBufferParserCorruption(t *testing.T) {
	good, base, count := buildEnumBuffer([]synthEnumService{
		{name: "Spooler", display: "Print Spooler", status: winStatus{currentState: winServiceRunning, processID: 9}},
	})
	entries, err := parseEnumBuffer(good, base, count)
	if err != nil || len(entries) != 1 || entries[0].name != "Spooler" || entries[0].processID != 9 {
		t.Fatalf("entries = %+v err=%v", entries, err)
	}
	// Corrupt name pointer.
	bad, badBase, badCount := buildEnumBuffer([]synthEnumService{
		{name: "x", display: "y", status: winStatus{}, corruptNamePointer: true},
	})
	if _, err := parseEnumBuffer(bad, badBase, badCount); err == nil {
		t.Error("corrupt name pointer accepted")
	}
	// Corrupt display pointer: validated for position.
	bad2, bad2Base, bad2Count := buildEnumBuffer([]synthEnumService{
		{name: "x", display: "y", status: winStatus{}, corruptDisplayPoint: true},
	})
	if _, err := parseEnumBuffer(bad2, bad2Base, bad2Count); err == nil {
		t.Error("corrupt display pointer accepted")
	}
	// Truncated buffer and oversized count.
	if _, err := parseEnumBuffer(good[:10], base, count); err == nil {
		t.Error("truncated buffer accepted")
	}
	if _, err := parseEnumBuffer(good, base, 1<<30); err == nil {
		t.Error("huge count accepted")
	}
	// Zero count is a known-none parse.
	if entries, err := parseEnumBuffer(nil, 0, 0); err != nil || len(entries) != 0 {
		t.Errorf("zero count = %+v err=%v", entries, err)
	}
}

func TestWindowsStatusProcessParser(t *testing.T) {
	buffer := make([]byte, statusProcessBytes)
	want := winStatus{serviceType: 0x30, currentState: 4, controlsAccepted: 5, win32ExitCode: 6, serviceSpecificExitCode: 7, checkPoint: 8, waitHint: 9, processID: 10, serviceFlags: 11}
	putStatusBytes(buffer, want)
	got, ok := parseStatusProcess(buffer)
	if !ok || got != want {
		t.Fatalf("got %+v ok=%v want %+v", got, ok, want)
	}
	if _, ok := parseStatusProcess(buffer[:8]); ok {
		t.Error("short buffer accepted")
	}
}

// The delayed-auto-start reply is a single BOOL at offset 0;
// the decoder must not read past it.
func TestDelayedAutoStartDecodesBoolAtOffsetZero(t *testing.T) {
	fake := spoolerFake()
	svc := fake.services["Spooler"]
	svc.delayErr = 0
	backend := &windowsBackend{api: fake}
	value, errno := backend.configStartType(svc.handle, true)
	if errno != errorSuccess || value != 1 {
		t.Fatalf("delayed decode = (%d, %d), want BOOL 1 at offset 0", value, errno)
	}
}

func TestWindowsConfigBufferCap(t *testing.T) {
	fake := spoolerFake()
	fake.services["Spooler"].configErr = errorInsufficientBuf
	fake.services["Spooler"].configNeed = maxConfigBufferBytes + 1
	backend := &windowsBackend{api: fake}
	inv := newInventory("windows", backend, func() time.Time { return fixedTime })
	data := execStatus(t, inv, `{"service_name":"Spooler"}`)
	if data.Service.StartMode != "unknown" || !hasUnavailable(data, "service.start_mode", datacontract.ReasonSourceUnavailable) {
		t.Errorf("oversized config = %+v %+v", data.Service, data.Unavailable)
	}
}

func TestWindowsBackendConfigOpenDeniedKeepsStatus(t *testing.T) {
	fake := spoolerFake()
	fake.denyConfigOpen = true
	backend := &windowsBackend{api: fake}
	inv := newInventory("windows", backend, func() time.Time { return fixedTime })
	data := execStatus(t, inv, `{"service_name":"Spooler"}`)
	if data.Service == nil {
		t.Fatalf("status denied wholesale by config mask: %+v", data)
	}
	if data.Service.State != "running" || data.Service.StartMode != "unknown" {
		t.Errorf("service = %+v, want running with unknown start mode", data.Service)
	}
	if !hasUnavailable(data, "service.start_mode", datacontract.ReasonPermissionDenied) {
		t.Errorf("unavailable = %+v, want service.start_mode permission_denied", data.Unavailable)
	}
	// List path must also still query status per service.
	fake2 := spoolerFake()
	fake2.denyConfigOpen = true
	inv2 := newInventory("windows", &windowsBackend{api: fake2}, func() time.Time { return fixedTime })
	list := execList(t, inv2, `{}`)
	if len(list.Items) != 1 || list.Items[0].State != "running" || list.Items[0].StartMode != "unknown" {
		t.Errorf("list = %+v, want running item with unknown start mode", list.Items)
	}
	if len(fake2.queryStatusFor) == 0 {
		t.Error("status query never ran when config open is denied")
	}
}

func TestWindowsBackendClosesConfigHandleOnOpenError(t *testing.T) {
	fake := spoolerFake()
	fake.configOpenErr = errorAccessDeniedWin
	fake.configErrHandle = 9999
	inv := newInventory("windows", &windowsBackend{api: fake}, func() time.Time { return fixedTime })
	data := execStatus(t, inv, `{"service_name":"Spooler"}`)
	if data.Service == nil || data.Service.State != "running" || data.Service.StartMode != "unknown" {
		t.Fatalf("service = %+v unavailable=%+v, want running degraded start mode", data.Service, data.Unavailable)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	found := false
	for _, h := range fake.closed {
		if h == 9999 {
			found = true
		}
	}
	if !found {
		t.Errorf("config handle 9999 returned with an error was not closed: %v", fake.closed)
	}
}
