package servicerestart

// Issue #41 executor tests against the real jobstate store
// and a recording fake helper client: admission with
// authorisation_id, fsynced dispatch intent, exactly-once
// dispatch, terminal persistence before transmission hooks,
// crash windows through the real recovery path, and the
// 30s dispatch cap. The service name must appear in no audit
// entry and no stderr line.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/helperclient"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	testMachineID = "00000000-0000-4000-8000-0000000000aa"
	testJobID     = "00000000-0000-4000-8000-0000000000b1"
	testAuthID    = "00000000-0000-4000-8000-0000000000c1"
	testRequestID = "00000000-0000-4000-8000-0000000000e1"
	testSignerID  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testService   = "sshd"
)

var testNow = time.Date(2026, 12, 29, 10, 5, 0, 0, time.UTC)

func canonicalDigest(name string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf(`{"service_name":%q}`, name)))
	return hex.EncodeToString(sum[:])
}

type fakeClient struct {
	mu        sync.Mutex
	requests  []helperipc.Request
	result    helperclient.Result
	err       error
	block     chan struct{}
	entered   chan struct{}
	current   int
	maxSeen   int
	enterOnce sync.Once
}

func (f *fakeClient) RestartService(_ context.Context, req helperipc.Request) (helperclient.Result, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	f.current++
	if f.current > f.maxSeen {
		f.maxSeen = f.current
	}
	f.mu.Unlock()
	if f.entered != nil {
		f.enterOnce.Do(func() { close(f.entered) })
	}
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	f.current--
	f.mu.Unlock()
	return f.result, f.err
}

func (f *fakeClient) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *fakeAudit) write(ev audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, ev)
	return nil
}

func (a *fakeAudit) snapshot() []audit.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]audit.Event(nil), a.events...)
}

type testEnv struct {
	dir      string
	store    *jobstate.Store
	client   *fakeClient
	audit    *fakeAudit
	enqueued []*jobstate.Record
	stderr   *bytes.Buffer
	now      time.Time
	exec     *Executor
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	e := &testEnv{
		dir:    t.TempDir(),
		client: &fakeClient{result: helperclient.Result{Status: helperipc.StatusOK}},
		audit:  &fakeAudit{},
		stderr: &bytes.Buffer{},
		now:    testNow,
	}
	store, err := jobstate.Open(jobstate.Config{
		StateDir:  e.dir,
		MachineID: testMachineID,
		Now:       func() time.Time { return e.now },
		Stderr:    e.stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.store = store
	exec, err := New(Config{
		Store:      store,
		Client:     e.client,
		AuditWrite: e.audit.write,
		Enqueue: func(rec *jobstate.Record) error {
			e.enqueued = append(e.enqueued, rec)
			return nil
		},
		Now:          func() time.Time { return e.now },
		Stderr:       e.stderr,
		AgentVersion: "test-1",
		NewRequestID: func() (string, error) { return testRequestID, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	e.exec = exec
	return e
}

func (e *testEnv) reopenStore(t *testing.T) {
	t.Helper()
	store, err := jobstate.Open(jobstate.Config{
		StateDir:  e.dir,
		MachineID: testMachineID,
		Now:       func() time.Time { return e.now },
		Stderr:    e.stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.store = store
	e.exec.cfg.Store = store
}

func testVerifiedSensitive() operatorauth.VerifiedSensitive {
	rawParams := json.RawMessage(`{"service_name":"sshd"}`)
	nonceRaw := sha256.Sum256([]byte("auth-nonce"))
	return operatorauth.VerifiedSensitive{
		JobID:                  testJobID,
		JobNonce:               strings.Repeat("ab", 32),
		MachineID:              testMachineID,
		CommandID:              "service.restart",
		Parameters:             rawParams,
		OperatorAuthorisation:  json.RawMessage(`{"payloadType":"application/vnd.sealrun.operator-authorisation.v1+json","payload":"e30=","signatures":[{"keyid":"aa","sig":"e30="}]}`),
		CanonicalParameters:    []byte(`{"service_name":"sshd"}`),
		ParametersSHA256:       canonicalDigest(testService),
		CatalogueVersion:       7,
		JobCatalogueVersion:    7,
		AuthorisationID:        testAuthID,
		Nonce:                  base64.StdEncoding.EncodeToString(nonceRaw[:]),
		OperatorKeyID:          strings.Repeat("cd", 32),
		AuthorisationIssuedAt:  testNow.Add(-30 * time.Second),
		AuthorisationExpiresAt: testNow.Add(300 * time.Second),
		JobIssuedAt:            testNow.Add(-60 * time.Second),
		JobExpiresAt:           testNow.Add(540 * time.Second),
		SignerKeyID:            testSignerID,
		PayloadSHA256:          strings.Repeat("ef", 32),
		EffectiveTimeout:       120 * time.Second, // above the 30s dispatch cap on purpose
		ReceivedAt:             testNow,
	}
}

func (e *testEnv) assertNoServiceNameLeak(t *testing.T) {
	t.Helper()
	raw, _ := json.Marshal(e.audit.snapshot())
	if strings.Contains(string(raw), testService) {
		t.Errorf("audit contains the service name: %s", raw)
	}
	if strings.Contains(e.stderr.String(), testService) {
		t.Errorf("stderr contains the service name: %q", e.stderr.String())
	}
}

func TestExecutorHappyPathDispatchesOnceAndPersistsTerminal(t *testing.T) {
	e := newTestEnv(t)
	job := testVerifiedSensitive()
	if err := e.exec.ReceiveSensitive(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if got := e.client.calls(); got != 1 {
		t.Fatalf("helper calls = %d, want exactly 1", got)
	}
	req := e.client.requests[0]
	if req.Version != 1 || req.Operation != "restart_service" || req.CommandID != "service.restart" {
		t.Errorf("request identity = %+v", req)
	}
	if req.RequestID != testRequestID || req.JobID != testJobID || req.MachineID != testMachineID {
		t.Errorf("request ids = %+v", req)
	}
	if req.Parameters.ServiceName != testService {
		t.Errorf("request service_name = %q", req.Parameters.ServiceName)
	}
	if req.ParametersSHA256 != canonicalDigest(testService) {
		t.Errorf("request digest = %q", req.ParametersSHA256)
	}
	if req.CatalogueVersion != 7 {
		t.Errorf("request catalogue_version = %d, want 7", req.CatalogueVersion)
	}
	if !bytes.Equal(req.OperatorAuthorisation, job.OperatorAuthorisation) {
		t.Error("request envelope bytes differ from verified envelope")
	}
	// Effective 120s capped at the 30s IPC deadline.
	if want := testNow.Add(30 * time.Second); !req.DeadlineAt.Equal(want) {
		t.Errorf("deadline = %v, want %v (30s cap)", req.DeadlineAt, want)
	}
	rec, ok := e.store.Get(testJobID)
	if !ok {
		t.Fatal("job record missing")
	}
	if rec.State != jobstate.StateCompleted {
		t.Fatalf("state = %q, want completed", rec.State)
	}
	if rec.AuthorisationID == nil || *rec.AuthorisationID != testAuthID {
		t.Errorf("authorisation_id = %v, want %s", rec.AuthorisationID, testAuthID)
	}
	if rec.DispatchIntentAt == nil {
		t.Error("dispatch_intent_at is nil, want persisted intent")
	}
	if rec.Result == nil || rec.Result.Status != "success" || rec.Result.ExitCode != 0 || rec.Result.Error != nil {
		t.Fatalf("result = %+v", rec.Result)
	}
	if string(rec.Result.Data) != `{"service_name":"sshd","action":"restart"}` {
		t.Errorf("result data = %s, want exactly the pinned success object", rec.Result.Data)
	}
	if !rec.AuditRecorded {
		t.Error("audit_recorded = false after completion")
	}
	events := e.audit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1", len(events))
	}
	ev := events[0]
	if ev.Event != audit.EventExecution || ev.Status != "success" || ev.ReasonCode != "" || ev.ExitCode != 0 ||
		ev.CommandID != "service.restart" || ev.JobID != testJobID || ev.CatalogueVersion != 7 ||
		ev.SignerKeyID != testSignerID || ev.ParametersSHA256 != canonicalDigest(testService) ||
		len(ev.ParameterNames) != 1 || ev.ParameterNames[0] != "service_name" {
		t.Errorf("audit event = %+v", ev)
	}
	if len(e.enqueued) != 1 || e.enqueued[0].JobID != testJobID {
		t.Errorf("enqueued = %d, want the terminal record queued once", len(e.enqueued))
	}
	e.assertNoServiceNameLeak(t)
}

func TestExecutorHelperOutcomeMapping(t *testing.T) {
	cases := []struct {
		name       string
		result     helperclient.Result
		err        error
		wantStatus string
		wantCode   string
	}{
		{"execution_failed", helperclient.Result{Status: "failed", ReasonCode: rejection.CodeExecutionFailed}, nil, "failed", rejection.CodeExecutionFailed},
		{"execution_timeout", helperclient.Result{Status: "failed", ReasonCode: rejection.CodeExecutionTimeout}, nil, "timeout", rejection.CodeExecutionTimeout},
		{"helper_rejected", helperclient.Result{Status: "rejected", ReasonCode: rejection.CodeHelperRejected}, nil, "failed", rejection.CodeHelperRejected},
		{"operator mismatch preserved", helperclient.Result{Status: "rejected", ReasonCode: rejection.CodeOperatorAuthorisationMismatch}, nil, "failed", rejection.CodeOperatorAuthorisationMismatch},
		{"unmapped code becomes execution_failed", helperclient.Result{Status: "failed", ReasonCode: "os_text_leak"}, nil, "failed", rejection.CodeExecutionFailed},
		{"client unavailable", helperclient.Result{}, rejection.New(rejection.CodeHelperUnavailable, "cannot connect"), "failed", rejection.CodeHelperUnavailable},
		{"client generic error is unavailable", helperclient.Result{}, fmt.Errorf("boom"), "failed", rejection.CodeHelperUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.client.result = tc.result
			e.client.err = tc.err
			if err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()); err != nil {
				t.Fatal(err)
			}
			rec, _ := e.store.Get(testJobID)
			if rec == nil || rec.Result == nil {
				t.Fatal("no terminal record")
			}
			if rec.Result.Status != tc.wantStatus || rec.Result.Error == nil || rec.Result.Error.Code != tc.wantCode {
				t.Errorf("result = %+v status %q, want %q/%q", rec.Result, rec.Result.Status, tc.wantStatus, tc.wantCode)
			}
			if strings.Contains(rec.Result.Error.Message, testService) {
				t.Errorf("result message leaks the service name: %q", rec.Result.Error.Message)
			}
			events := e.audit.snapshot()
			if len(events) != 1 || events[0].ReasonCode != tc.wantCode || events[0].Status != tc.wantStatus {
				t.Errorf("audit = %+v, want one %q/%q", events, tc.wantStatus, tc.wantCode)
			}
			e.assertNoServiceNameLeak(t)
		})
	}
}

func TestExecutorExpiryRecheckRefusesWithoutDispatch(t *testing.T) {
	e := newTestEnv(t)
	// Executor clock advances past authorisation expiry+skew
	// while the job window is still open.
	job := testVerifiedSensitive()
	e.now = job.AuthorisationExpiresAt.Add(operatorauth.ClockSkew).Add(time.Second)
	e.exec.cfg.Now = func() time.Time { return e.now }
	e.store = mustReopen(t, e)
	e.exec.cfg.Store = e.store
	if err := e.exec.ReceiveSensitive(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if got := e.client.calls(); got != 0 {
		t.Errorf("helper calls = %d, want 0 (expired authorisation never dispatched)", got)
	}
	rec, _ := e.store.Get(testJobID)
	if rec == nil || rec.State != jobstate.StateRejected || rec.RejectionCode != rejection.CodeOperatorAuthorisationExpired {
		t.Fatalf("record = %+v, want rejected/operator_authorisation_expired", rec)
	}
	if rec.DispatchIntentAt != nil {
		t.Error("intent recorded for an expired authorisation")
	}
	events := e.audit.snapshot()
	if len(events) != 1 || events[0].Event != audit.EventRejection || events[0].ReasonCode != rejection.CodeOperatorAuthorisationExpired {
		t.Errorf("audit = %+v", events)
	}
}

func mustReopen(t *testing.T, e *testEnv) *jobstate.Store {
	t.Helper()
	store, err := jobstate.Open(jobstate.Config{
		StateDir:  e.dir,
		MachineID: testMachineID,
		Now:       func() time.Time { return e.now },
		Stderr:    e.stderr,
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestExecutorAuditFailureMeansNoDispatch(t *testing.T) {
	e := newTestEnv(t)
	e.exec.cfg.AuditCheck = func() error { return fmt.Errorf("audit down") }
	if err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()); err != nil {
		t.Fatal(err)
	}
	if got := e.client.calls(); got != 0 {
		t.Errorf("helper calls = %d, want 0 (audit unavailable = no dispatch)", got)
	}
	rec, _ := e.store.Get(testJobID)
	if rec == nil || rec.Result == nil || rec.Result.Error == nil || rec.Result.Error.Code != rejection.CodeAuditUnavailable {
		t.Fatalf("record = %+v, want terminal audit_unavailable", rec)
	}
	events := e.audit.snapshot()
	if len(events) != 1 || events[0].ReasonCode != rejection.CodeAuditUnavailable {
		t.Errorf("audit = %+v", events)
	}
}

func TestExecutorIntentPersistFailureMeansNoDispatch(t *testing.T) {
	e := newTestEnv(t)
	e.exec.afterAdmissionHook = func() {
		// Simulate the disk vanishing between admission and
		// intent persistence.
		_ = os.RemoveAll(e.store.JobsDir())
	}
	err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive())
	if err == nil {
		t.Fatal("intent persist failure must surface as an error (deferred)")
	}
	if got := e.client.calls(); got != 0 {
		t.Errorf("helper calls = %d, want 0 (no intent = no IPC)", got)
	}
}

func runExpectCrash(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Error("expected simulated crash panic")
		}
	}()
	fn()
}

func recoverStore(t *testing.T, e *testEnv) *jobstate.Record {
	t.Helper()
	e.reopenStore(t)
	var appended []jobstate.DeliveryAudit
	err := e.store.Recover(jobstate.RecoveryConfig{
		AuditLogPath:  e.dir + "/audit.log",
		AuditMaxFiles: 5,
		AgentVersion:  "test-1",
		Append: func(d jobstate.DeliveryAudit) error {
			appended = append(appended, d)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("recovery: %v", err)
	}
	rec, ok := e.store.Get(testJobID)
	if !ok {
		t.Fatal("record missing after recovery")
	}
	_ = appended
	return rec
}

func TestExecutorCrashWindows(t *testing.T) {
	t.Run("crash before intent: interrupted, never dispatched", func(t *testing.T) {
		e := newTestEnv(t)
		e.exec.afterAdmissionHook = func() { panic("crash") }
		runExpectCrash(t, func() { _ = e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()) })
		if got := e.client.calls(); got != 0 {
			t.Errorf("helper calls = %d, want 0", got)
		}
		rec := recoverStore(t, e)
		if rec.State != jobstate.StateInterrupted || rec.Result.Error.Message != jobstate.InterruptedResultMessage {
			t.Errorf("recovered = %+v (%+v)", rec.State, rec.Result.Error)
		}
		if rec.DispatchIntentAt != nil {
			t.Error("intent present before-intent crash")
		}
	})
	t.Run("crash after intent before IPC: outcome_unknown, no dispatch", func(t *testing.T) {
		e := newTestEnv(t)
		e.exec.afterIntentHook = func() { panic("crash") }
		runExpectCrash(t, func() { _ = e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()) })
		if got := e.client.calls(); got != 0 {
			t.Errorf("helper calls = %d, want 0", got)
		}
		rec := recoverStore(t, e)
		if rec.State != jobstate.StateInterrupted || rec.Result.Error.Code != rejection.CodeExecutionFailed ||
			rec.Result.Error.Message != jobstate.OutcomeUnknownResultMessage {
			t.Errorf("recovered = %+v (%+v)", rec.State, rec.Result.Error)
		}
		// Redelivery after recovery never re-dispatches.
		e.exec.afterIntentHook = nil
		if err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()); err != nil {
			t.Fatal(err)
		}
		if got := e.client.calls(); got != 0 {
			t.Errorf("helper calls after redelivery = %d, want 0", got)
		}
	})
	t.Run("crash during dispatch after helper acted: outcome_unknown, exactly one call", func(t *testing.T) {
		e := newTestEnv(t)
		e.exec.afterHelperHook = func() { panic("crash") }
		runExpectCrash(t, func() { _ = e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()) })
		if got := e.client.calls(); got != 1 {
			t.Fatalf("helper calls = %d, want exactly 1", got)
		}
		rec := recoverStore(t, e)
		if rec.State != jobstate.StateInterrupted || rec.Result.Error.Message != jobstate.OutcomeUnknownResultMessage {
			t.Errorf("recovered = %+v (%+v)", rec.State, rec.Result.Error)
		}
		e.exec.afterHelperHook = nil
		if err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()); err != nil {
			t.Fatal(err)
		}
		if got := e.client.calls(); got != 1 {
			t.Errorf("helper calls after redelivery = %d, want still 1", got)
		}
	})
	t.Run("duplicate delivery after terminal: no second dispatch", func(t *testing.T) {
		e := newTestEnv(t)
		if err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()); err != nil {
			t.Fatal(err)
		}
		if err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()); err != nil {
			t.Fatal(err)
		}
		if got := e.client.calls(); got != 1 {
			t.Errorf("helper calls = %d, want 1", got)
		}
		if events := e.audit.snapshot(); len(events) != 1 {
			t.Errorf("audit events = %d, want exactly 1", len(events))
		}
	})
}

func TestExecutorAtMostOneRestartAtATime(t *testing.T) {
	e := newTestEnv(t)
	e.client.block = make(chan struct{})
	e.client.entered = make(chan struct{})
	job1 := testVerifiedSensitive()
	job2 := testVerifiedSensitive()
	job2.JobID = "00000000-0000-4000-8000-0000000000b2"
	job2.JobNonce = strings.Repeat("cd", 32)
	job2.AuthorisationID = "00000000-0000-4000-8000-0000000000c2"
	job2.PayloadSHA256 = strings.Repeat("12", 32)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = e.exec.ReceiveSensitive(context.Background(), job1) }()
	<-e.client.entered
	go func() { defer wg.Done(); _ = e.exec.ReceiveSensitive(context.Background(), job2) }()
	// Give the second goroutine ample time to (incorrectly)
	// enter the helper if the mutex were missing.
	time.Sleep(100 * time.Millisecond)
	if got := e.client.calls(); got != 1 {
		t.Errorf("helper calls while first in flight = %d, want 1 (serialised)", got)
	}
	close(e.client.block)
	wg.Wait()
	if e.client.maxSeen != 1 {
		t.Errorf("max concurrent helper calls = %d, want 1", e.client.maxSeen)
	}
	if got := e.client.calls(); got != 2 {
		t.Errorf("helper calls after release = %d, want 2", got)
	}
}

func TestExecutorRefusesWrongCommandAndZeroTimeout(t *testing.T) {
	e := newTestEnv(t)
	job := testVerifiedSensitive()
	job.CommandID = "test.write"
	if err := e.exec.ReceiveSensitive(context.Background(), job); err == nil {
		t.Error("wrong command accepted")
	}
	if _, ok := e.store.Get(testJobID); ok {
		t.Error("record created for wrong command")
	}
	job = testVerifiedSensitive()
	job.EffectiveTimeout = 0
	if err := e.exec.ReceiveSensitive(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	if got := e.client.calls(); got != 0 {
		t.Errorf("helper calls = %d, want 0 for zero effective timeout", got)
	}
	rec, _ := e.store.Get(testJobID)
	if rec == nil || rec.Result == nil || rec.Result.Error.Code != rejection.CodeExecutionFailed {
		t.Errorf("record = %+v, want terminal execution_failed", rec)
	}
}
