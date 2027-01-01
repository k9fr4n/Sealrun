package checks

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/certificatesinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/securityposture"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/serviceinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/storagevolumes"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systemresources"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatespending"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

const testMachineID = "11111111-2222-4333-8444-555555555555"

var testNow = time.Date(2026, 12, 30, 18, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{t: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *fakeAudit) Write(ev audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
	return nil
}

func (a *fakeAudit) kinds() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, len(a.events))
	for i, ev := range a.events {
		if len(ev.ParameterNames) > 0 {
			out[i] = ev.ParameterNames[0]
		}
	}
	return out
}

func (a *fakeAudit) count(kind string) int {
	n := 0
	for _, k := range a.kinds() {
		if k == kind {
			n++
		}
	}
	return n
}

func (a *fakeAudit) find(kind string) []audit.Event {
	var out []audit.Event
	for _, ev := range a.events {
		if len(ev.ParameterNames) > 0 && ev.ParameterNames[0] == kind {
			out = append(out, ev)
		}
	}
	return out
}

type cpuReading struct {
	busy, total uint64
	ok          bool
}

type fakeCollector struct {
	mu           sync.Mutex
	calls        map[string]int
	volumes      []storagevolumes.Volume
	volTruncated bool
	volErr       error
	resources    systemresources.Data
	resErr       error
	cpu          []cpuReading
	cpuIndex     int
	services     map[string]serviceinventory.StatusData
	svcErr       error
	posture      securityposture.Data
	postureErr   error
	updates      []updatespending.Item
	updTruncated bool
	updErr       error
	certs        []certificatesinventory.Item
	certTrunc    bool
	certErr      error
	panicMethod  string
	blockOn      string
	blockCh      chan struct{}
}

func (f *fakeCollector) enter(method string) {
	f.mu.Lock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[method]++
	f.mu.Unlock()
	if f.panicMethod == method {
		panic("fake collector panic")
	}
}

func (f *fakeCollector) callCount(method string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[method]
}

func (f *fakeCollector) Volumes(ctx context.Context) ([]storagevolumes.Volume, bool, error) {
	f.enter("Volumes")
	if f.blockOn == "Volumes" {
		<-f.blockCh
	}
	return f.volumes, f.volTruncated, f.volErr
}

func (f *fakeCollector) Resources(ctx context.Context) (systemresources.Data, error) {
	f.enter("Resources")
	if f.blockOn == "Resources" {
		select {
		case <-f.blockCh:
		case <-ctx.Done():
			return systemresources.Data{}, ctx.Err()
		}
	}
	return f.resources, f.resErr
}

func (f *fakeCollector) CPUSample(ctx context.Context) (uint64, uint64, bool) {
	f.enter("CPUSample")
	if len(f.cpu) == 0 {
		return 0, 0, false
	}
	idx := min(f.cpuIndex, len(f.cpu)-1)
	f.cpuIndex++
	r := f.cpu[idx]
	return r.busy, r.total, r.ok
}

func (f *fakeCollector) ServiceStatus(ctx context.Context, name string) (serviceinventory.StatusData, error) {
	f.enter("ServiceStatus")
	if f.svcErr != nil {
		return serviceinventory.StatusData{}, f.svcErr
	}
	if data, ok := f.services[name]; ok {
		return data, nil
	}
	return serviceinventory.StatusData{
		Envelope: datacontract.NewEnvelope(1, testNow, []datacontract.Unavailable{
			{Field: "service", Reason: datacontract.ReasonNotFound},
		}),
	}, nil
}

func (f *fakeCollector) Posture(ctx context.Context) (securityposture.Data, error) {
	f.enter("Posture")
	return f.posture, f.postureErr
}

func (f *fakeCollector) Updates(ctx context.Context, category string) ([]updatespending.Item, bool, error) {
	f.enter("Updates")
	return f.updates, f.updTruncated, f.updErr
}

func (f *fakeCollector) Certificates(ctx context.Context, store string, expiringDays *int64) ([]certificatesinventory.Item, bool, error) {
	f.enter("Certificates")
	return f.certs, f.certTrunc, f.certErr
}

type fakeClient struct {
	mu      sync.Mutex
	calls   int
	handler func(call transport.Call) (transport.Result, error)
	bodies  [][]byte
}

func (c *fakeClient) Do(ctx context.Context, call transport.Call) (transport.Result, error) {
	c.mu.Lock()
	c.calls++
	c.bodies = append(c.bodies, append([]byte(nil), call.Body...))
	handler := c.handler
	c.mu.Unlock()
	if handler == nil {
		return transport.Result{}, errors.New("fake client: no handler")
	}
	return handler(call)
}

func (c *fakeClient) Heartbeat(ctx context.Context, provider transport.StatusProvider, startedAt time.Time, configuredInterval time.Duration) (transport.HeartbeatResult, error) {
	return transport.HeartbeatResult{}, nil
}

func (c *fakeClient) ClientCertificateValidAt(t time.Time) bool { return true }
func (c *fakeClient) ServerName() string                        { return "test.invalid" }
func (c *fakeClient) CloseIdleConnections()                     {}

func (c *fakeClient) callCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func u64p(v uint64) *uint64 { return &v }

func strp(s string) *string { return &s }

func resourcesMem(total, used uint64) systemresources.Data {
	return systemresources.Data{
		Envelope:             datacontract.NewEnvelope(1, testNow, nil),
		MemoryTotalBytes:     u64p(total),
		MemoryUsedBytes:      u64p(used),
		MemoryAvailableBytes: u64p(total - used),
	}
}

func emptyResources() systemresources.Data {
	return systemresources.Data{Envelope: datacontract.NewEnvelope(1, testNow, nil)}
}

func resourcesMemBP(bp uint64) systemresources.Data {
	// total 10000 units: used == bp gives exactly bp basis points.
	return resourcesMem(10000, bp)
}

func volumeFixture(id string, total, free uint64) storagevolumes.Volume {
	return storagevolumes.Volume{
		ID: id, TotalBytes: u64p(total), FreeBytes: u64p(free),
		UsedBytes: u64p(total - free), Kind: "local",
	}
}

func serviceFixture(state string) serviceinventory.StatusData {
	return serviceinventory.StatusData{
		Envelope: datacontract.NewEnvelope(1, testNow, nil),
		Service:  &serviceinventory.Service{Name: "svc", State: state},
	}
}

func postureFixture(avState, rtState, rebootState string) securityposture.Data {
	return securityposture.Data{
		Envelope: datacontract.NewEnvelope(1, testNow, nil),
		Checks: securityposture.Checks{
			Antivirus:          securityposture.Check{State: avState},
			RealtimeProtection: securityposture.Check{State: rtState},
			RebootPending:      securityposture.Check{State: rebootState},
		},
	}
}

func testPolicy(t *testing.T, types []string, maxSens string) *policy.Policy {
	t.Helper()
	var b strings.Builder
	b.WriteString("version: 2\nmode: read-only\nallowed_commands: []\n")
	if maxSens != "" {
		b.WriteString("data:\n  max_sensitivity: " + maxSens + "\n")
	}
	if len(types) > 0 {
		b.WriteString("checks:\n  allowed_types: [" + strings.Join(types, ", ") + "]\n")
	}
	pol, err := policy.Parse([]byte(b.String()))
	if err != nil {
		t.Fatalf("policy parse: %v", err)
	}
	return pol
}

func checkDef(id, checkType, params string) catalogue.Check {
	return catalogue.Check{
		ID: id, Type: checkType, Enabled: true, Severity: "warning",
		IntervalSeconds: 60, FailureThreshold: 2, RecoveryThreshold: 1,
		Params: json.RawMessage(params),
	}
}

func catalogueWith(version uint64, defs ...catalogue.Check) *catalogue.Catalogue {
	return &catalogue.Catalogue{
		FormatVersion: 2, Version: version, Checks: defs,
		PayloadSHA256: fmt.Sprintf("%064x", version),
	}
}

type testEngineOpts struct {
	collector *fakeCollector
	client    *fakeClient
	clock     *fakeClock
	audit     *fakeAudit
	dir       string
}

func newTestEngine(t *testing.T, opts testEngineOpts) (*Engine, *fakeAudit, *fakeClient) {
	t.Helper()
	dir := opts.dir
	if dir == "" {
		dir = t.TempDir()
	}
	if opts.clock == nil {
		opts.clock = newFakeClock(testNow)
	}
	if opts.collector == nil {
		opts.collector = &fakeCollector{}
	}
	fa := opts.audit
	if fa == nil {
		fa = &fakeAudit{}
	}
	fc := opts.client
	if fc == nil {
		fc = &fakeClient{}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	engine := NewEngine(Config{
		StateDir:  dir,
		MachineID: testMachineID,
		Collector: opts.collector,
		Client:    fc,
		Signer: func() (ed25519.PrivateKey, ed25519.PublicKey, error) {
			return priv, priv.Public().(ed25519.PublicKey), nil
		},
		Audit: fa,
		Now:   opts.clock.Now,
	})
	return engine, fa, fc
}

// evalOnce drives one synchronous evaluation through the engine
// exactly as a worker would (snapshot inputs, evaluate, apply).
func evalOnce(t *testing.T, e *Engine, def catalogue.Check) EvalOutput {
	t.Helper()
	e.mu.Lock()
	var baseline *CPUSampleState
	if st := e.state.checks[def.ID]; st != nil {
		baseline = st.CPUBaseline
	}
	var rebootFirst *time.Time
	if st := e.state.checks[def.ID]; st != nil {
		rebootFirst = st.RebootFirstObserved
	}
	var lastContact *time.Time
	if e.state.lastContact != nil {
		v := *e.state.lastContact
		lastContact = &v
	}
	e.mu.Unlock()
	out := Evaluate(context.Background(), e.cfg.Collector, def, EvalInput{
		Now: e.now(), CPUBaseline: baseline, RebootFirstObserved: rebootFirst, LastContact: lastContact,
	})
	e.applyOutcome(def, out, e.now())
	return out
}

func queuedEvents(e *Engine) []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	events := make([]Event, len(e.queue.entries))
	for i, entry := range e.queue.entries {
		events[i] = entry.Event
	}
	return events
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func waitIdle(t *testing.T, e *Engine) {
	t.Helper()
	waitFor(t, "evaluations to drain", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.inFlight) == 0
	})
	// wg.Wait would deadlock if called twice after completion is
	// fine; inFlight empty is the observable idle state.
	e.wg.Wait()
}
