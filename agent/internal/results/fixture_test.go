package results

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
)

// Fixed deterministic fixtures. Hashes/bytes asserted in tests are
// computed independently from these values and the pinned spec,
// never by calling production signing code.

var fixtureBase = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

const fixtureMachineID = "22222222-2222-4222-8222-222222222222"
const fixtureAgentVersion = "0.1.0-test"

func fixtureJobID(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
}

func fixtureKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fakeClock is the injected clock; the fake sleeper advances it.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// zeroReader always yields zero bytes: backoff jitter draws 0, so
// delays are exactly nominal/2 (deterministic schedule tests).
type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

// scriptedPoster is the fake at the transport boundary. It records
// every request body so byte-identical retries and FIFO order are
// asserted on what was actually sent.
type posterCall struct {
	JobID string
	Body  []byte
}

type scriptedPoster struct {
	mu      sync.Mutex
	calls   []posterCall
	handler func(jobID string, envelope []byte, callForJob int) (Response, error)
}

func (p *scriptedPoster) PostResult(_ context.Context, jobID string, envelope []byte) (Response, error) {
	p.mu.Lock()
	p.calls = append(p.calls, posterCall{JobID: jobID, Body: append([]byte(nil), envelope...)})
	n := 0
	for _, c := range p.calls {
		if c.JobID == jobID {
			n++
		}
	}
	handler := p.handler
	p.mu.Unlock()
	if handler == nil {
		return storedAckResponse(jobID, envelope), nil
	}
	return handler(jobID, envelope, n)
}

func (p *scriptedPoster) count(jobID string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.calls {
		if jobID == "" || c.JobID == jobID {
			n++
		}
	}
	return n
}

func (p *scriptedPoster) bodies(jobID string) [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out [][]byte
	for _, c := range p.calls {
		if c.JobID == jobID {
			out = append(out, append([]byte(nil), c.Body...))
		}
	}
	return out
}

func (p *scriptedPoster) order() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.calls))
	for _, c := range p.calls {
		out = append(out, c.JobID)
	}
	return out
}

func ackBodyJSON(jobID, sha, status string) []byte {
	return []byte(fmt.Sprintf(
		`{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":%q,"server_time":"2026-12-29T10:00:03Z"}`,
		jobID, sha, status))
}

func storedAckResponse(jobID string, envelope []byte) Response {
	return Response{StatusCode: 200, Body: ackBodyJSON(jobID, envelopeSHA(envelope), "stored")}
}

func duplicateAckResponse(jobID string, envelope []byte) Response {
	return Response{StatusCode: 409, Body: ackBodyJSON(jobID, envelopeSHA(envelope), "duplicate")}
}

func conflictAckResponse(jobID string, envelope []byte) Response {
	other := sha256Hex([]byte("a different recorded result"))
	return Response{StatusCode: 409, Body: ackBodyJSON(jobID, other, "duplicate")}
}

func envelopeSHA(envelope []byte) string {
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil {
		return ""
	}
	raw, err := decodeBase64ForTest(env.Payload)
	if err != nil {
		return ""
	}
	return sha256Hex(raw)
}

func decodeBase64ForTest(s string) ([]byte, error) {
	return canonicalBase64(s)
}

// realHTTPPoster is the poster over a real loopback HTTP server
// (the transport interface is faked at the results boundary; the
// server is real and records the exact bytes).
type realHTTPPoster struct {
	baseURL string
	client  *http.Client
}

func (p *realHTTPPoster) PostResult(ctx context.Context, jobID string, envelope []byte) (Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/v1/jobs/"+jobID+"/result", bytes.NewReader(envelope))
	if err != nil {
		return Response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return Response{}, err
	}
	return Response{StatusCode: resp.StatusCode, Body: body, RetryAfter: resp.Header.Get("Retry-After")}, nil
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// testEnv assembles real dependencies: a real jobstate store, a
// real audit log, a real queue directory, a real Ed25519 machine
// key, and injected clock/sleeper only.
type testEnv struct {
	t         *testing.T
	stateDir  string
	configDir string
	queueDir  string
	machineID string
	priv      ed25519.PrivateKey
	pub       ed25519.PublicKey
	keyID     string
	clock     *fakeClock
	store     *jobstate.Store
	auditLog  *audit.Log
	auditPath string
	stderr    *lockedBuffer

	ackFailures   atomic.Int32
	auditFailures atomic.Int32
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	e := &testEnv{
		t:         t,
		stateDir:  t.TempDir(),
		configDir: t.TempDir(),
		machineID: fixtureMachineID,
		clock:     &fakeClock{t: fixtureBase},
		stderr:    &lockedBuffer{},
	}
	e.queueDir = filepath.Join(e.stateDir, DirName)
	e.priv = fixtureKey(t)
	e.pub = e.priv.Public().(ed25519.PublicKey)
	e.keyID = sha256Hex(e.pub)
	store, err := jobstate.Open(jobstate.Config{
		StateDir:  e.stateDir,
		MachineID: e.machineID,
		Now:       e.clock.Now,
		Stderr:    e.stderr,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	e.store = store
	e.auditPath = filepath.Join(e.stateDir, paths.AuditLogFileName)
	alog, err := audit.Open(e.auditPath, audit.DefaultConfig())
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	e.auditLog = alog
	t.Cleanup(func() { _ = alog.Close() })
	return e
}

// source adapts the real store to RecordSource (test-side mirror
// of the cli adapter, over the real records).
type envSource struct{ e *testEnv }

func (s *envSource) GetRecord(jobID string) (RecordView, bool, error) {
	rec, ok := s.e.store.Get(jobID)
	if !ok {
		return RecordView{}, false, nil
	}
	return viewOf(rec), true, nil
}

func (s *envSource) ListUnacknowledged() ([]RecordView, error) {
	var out []RecordView
	for _, rec := range s.e.store.ListUnacknowledged() {
		out = append(out, viewOf(rec))
	}
	return out, nil
}

func viewOf(rec *jobstate.Record) RecordView {
	view := RecordView{
		JobID:            rec.JobID,
		MachineID:        rec.MachineID,
		CommandID:        rec.CommandID,
		CatalogueVersion: rec.CatalogueVersion,
		State:            rec.State,
		ResultAcked:      rec.ResultAckedAt != nil,
	}
	if rec.Result != nil {
		view.Result = StoredResult{
			JobID:        rec.Result.JobID,
			Status:       rec.Result.Status,
			ExitCode:     rec.Result.ExitCode,
			StartedAt:    rec.Result.StartedAt,
			FinishedAt:   rec.Result.FinishedAt,
			Stdout:       rec.Result.Stdout,
			Stderr:       rec.Result.Stderr,
			Data:         append([]byte(nil), rec.Result.Data...),
			AgentVersion: rec.Result.AgentVersion,
		}
		if rec.Result.Error != nil {
			view.Result.Error = &StoredError{Code: rec.Result.Error.Code, Message: rec.Result.Error.Message}
		}
	}
	return view
}

func (e *testEnv) recordView(jobID string) RecordView {
	rec, ok := e.store.Get(jobID)
	if !ok {
		e.t.Fatalf("record %s missing", jobID)
	}
	return viewOf(rec)
}

// ackFunc is the caller boundary persister over the real store,
// with counted failure injection.
func (e *testEnv) ackFunc() AckFunc {
	return func(jobID string, at time.Time) error {
		if e.ackFailures.Load() > 0 {
			e.ackFailures.Add(-1)
			return errors.New("injected ack persistence failure")
		}
		return e.store.MarkResultAcked(jobID, at)
	}
}

func (e *testEnv) auditAppend() AuditAppend {
	return func(ev AuditEvent) error {
		if e.auditFailures.Load() > 0 {
			e.auditFailures.Add(-1)
			return errors.New("injected audit append failure")
		}
		names := ev.ParameterNames
		if names == nil {
			names = []string{}
		}
		return e.auditLog.Write(audit.Event{
			SchemaVersion:    ev.SchemaVersion,
			TS:               ev.TS,
			JobID:            ev.JobID,
			Event:            ev.Event,
			CommandID:        ev.CommandID,
			CatalogueVersion: ev.CatalogueVersion,
			SignerKeyID:      ev.SignerKeyID,
			ParameterNames:   append([]string{}, names...),
			ParametersSHA256: ev.ParametersSHA256,
			Status:           ev.Status,
			ReasonCode:       ev.ReasonCode,
			ExitCode:         ev.ExitCode,
			DurationMs:       ev.DurationMs,
			AgentVersion:     ev.AgentVersion,
		})
	}
}

func (e *testEnv) sleep(ctx context.Context, d time.Duration) bool {
	e.clock.Advance(d)
	return ctx.Err() == nil
}

func (e *testEnv) newTransmitter(poster Poster) *Transmitter {
	e.t.Helper()
	return e.newTransmitterWithSleep(poster, e.sleep)
}

func (e *testEnv) newTransmitterWithSleep(poster Poster, sleepFn func(ctx context.Context, d time.Duration) bool) *Transmitter {
	e.t.Helper()
	tx, err := NewTransmitter(Config{
		QueueDir:     e.queueDir,
		MachineID:    e.machineID,
		SigningKey:   e.priv,
		Poster:       poster,
		Source:       &envSource{e: e},
		Ack:          e.ackFunc(),
		AuditAppend:  e.auditAppend(),
		AgentVersion: fixtureAgentVersion,
		Stderr:       e.stderr,
		Now:          e.clock.Now,
		Sleep:        sleepFn,
		BackoffRand:  zeroReader{},
	})
	if err != nil {
		e.t.Fatalf("NewTransmitter: %v", err)
	}
	return tx
}

// runTransmitter starts the loop and returns cancel+done.
func (e *testEnv) runTransmitter(poster Poster) (context.CancelFunc, chan struct{}) {
	tx := e.newTransmitter(poster)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tx.Run(ctx)
	}()
	return cancel, done
}

func waitForResultsCond(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func readAuditEntries(t *testing.T, path string) []audit.Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []audit.Event
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line unparseable: %v (%s)", err, line)
		}
		out = append(out, ev)
	}
	return out
}

func transmissionEntries(entries []audit.Event, jobID string) []audit.Event {
	var out []audit.Event
	for _, ev := range entries {
		if ev.Event == "result_transmission" && (jobID == "" || ev.JobID == jobID) {
			out = append(out, ev)
		}
	}
	return out
}

// makeTerminal persists a terminal record through the real store
// (received -> [running] -> terminal -> delivery audit -> flag),
// mirroring the cli completion ordering, and returns its view.
func (e *testEnv) makeTerminal(t *testing.T, jobID string, finished time.Time, result jobstate.Result) RecordView {
	t.Helper()
	return e.makeTerminalCat(t, jobID, finished, result, 1, "system.info")
}

func (e *testEnv) makeTerminalCat(t *testing.T, jobID string, finished time.Time, result jobstate.Result, catVersion uint64, commandID string) RecordView {
	t.Helper()
	e.clock.Set(finished.Add(-10 * time.Second))
	in := jobstate.Input{
		JobID:            jobID,
		MachineID:        e.machineID,
		CommandID:        commandID,
		Nonce:            sha256Hex([]byte("nonce-" + jobID)),
		PayloadSHA256:    sha256Hex([]byte("payload-" + jobID)),
		SignerKeyID:      strings.Repeat("c", 64),
		CatalogueVersion: catVersion,
		IssuedAt:         finished.Add(-time.Hour),
		ExpiresAt:        finished.Add(time.Hour),
	}
	if _, err := e.store.DecideAndPersist(in, 0); err != nil {
		t.Fatalf("accept %s: %v", jobID, err)
	}
	if result.Status != "rejected" {
		e.clock.Set(finished.Add(-2 * time.Second))
		if err := e.store.MarkRunning(jobID); err != nil {
			t.Fatalf("running %s: %v", jobID, err)
		}
	}
	e.clock.Set(finished)
	if err := e.store.PersistTerminal(jobID, result, catVersion); err != nil {
		t.Fatalf("terminal %s: %v", jobID, err)
	}
	// Delivery audit entry (real log), then the flag.
	event := "execution"
	if result.Status == "rejected" {
		event = "rejection"
	}
	reason := ""
	if result.Error != nil {
		reason = result.Error.Code
	}
	ev := audit.Event{
		SchemaVersion:    2,
		TS:               finished.UTC().Format(time.RFC3339Nano),
		JobID:            jobID,
		Event:            event,
		CommandID:        commandID,
		CatalogueVersion: catVersion,
		SignerKeyID:      strings.Repeat("c", 64),
		ParameterNames:   []string{},
		ParametersSHA256: sha256Hex([]byte("{}")),
		Status:           result.Status,
		ReasonCode:       reason,
		ExitCode:         result.ExitCode,
		DurationMs:       2000,
		AgentVersion:     fixtureAgentVersion,
	}
	if err := e.auditLog.Write(ev); err != nil {
		t.Fatalf("delivery audit %s: %v", jobID, err)
	}
	if err := e.store.MarkAuditRecorded(jobID); err != nil {
		t.Fatalf("audit flag %s: %v", jobID, err)
	}
	return e.recordView(jobID)
}

func successResult(jobID string, started, finished time.Time, data string) jobstate.Result {
	return jobstate.Result{
		JobID:        jobID,
		Status:       "success",
		ExitCode:     0,
		StartedAt:    formatUTC(started),
		FinishedAt:   formatUTC(finished),
		Stdout:       "",
		Stderr:       "",
		Data:         json.RawMessage(data),
		AgentVersion: fixtureAgentVersion,
	}
}

func rejectedResult(jobID string, at time.Time, code, message string) jobstate.Result {
	return jobstate.Result{
		JobID:        jobID,
		Status:       "rejected",
		ExitCode:     3,
		StartedAt:    formatUTC(at),
		FinishedAt:   formatUTC(at),
		Stdout:       "",
		Stderr:       "",
		Data:         json.RawMessage("null"),
		AgentVersion: fixtureAgentVersion,
		Error:        &jobstate.ResultError{Code: code, Message: message},
	}
}

func failedResult(jobID string, started, finished time.Time, code, message string) jobstate.Result {
	return jobstate.Result{
		JobID:        jobID,
		Status:       "failed",
		ExitCode:     1,
		StartedAt:    formatUTC(started),
		FinishedAt:   formatUTC(finished),
		Stdout:       "",
		Stderr:       "",
		Data:         json.RawMessage("null"),
		AgentVersion: fixtureAgentVersion,
		Error:        &jobstate.ResultError{Code: code, Message: message},
	}
}

// queueEntryState reads one queue file's persisted state/outcome
// directly from disk (test-local minimal reader).
func queueEntryState(t *testing.T, queueDir, jobID string) (state, outcome string, attempts int, ok bool) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(queueDir, jobID+".json"))
	if err != nil {
		return "", "", 0, false
	}
	var rec struct {
		State       string `json:"state"`
		LastOutcome string `json:"last_outcome"`
		Attempts    int    `json:"attempts"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("read queue entry %s: %v", jobID, err)
	}
	return rec.State, rec.LastOutcome, rec.Attempts, true
}

// newRecordingServer starts a real loopback HTTP server whose
// handler is scripted per test and records request bytes.
type recordingServer struct {
	server *httptest.Server
	mu     sync.Mutex
	bodies []posterCall
	handle func(jobID string, body []byte, callsForJob int) (int, []byte)
}

func newRecordingServer(t *testing.T, handle func(jobID string, body []byte, callsForJob int) (int, []byte)) *recordingServer {
	t.Helper()
	rs := &recordingServer{handle: handle}
	rs.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		jobID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/jobs/"), "/result")
		rs.mu.Lock()
		rs.bodies = append(rs.bodies, posterCall{JobID: jobID, Body: append([]byte(nil), body...)})
		n := 0
		for _, c := range rs.bodies {
			if c.JobID == jobID {
				n++
			}
		}
		handle := rs.handle
		rs.mu.Unlock()
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", r.Header.Get("Content-Type"))
		}
		_ = n
		status, respBody := handle(jobID, body, n)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(respBody)
	}))
	t.Cleanup(rs.server.Close)
	return rs
}

func (rs *recordingServer) URL() string { return rs.server.URL }

func (rs *recordingServer) bodiesFor(jobID string) [][]byte {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	var out [][]byte
	for _, c := range rs.bodies {
		if c.JobID == jobID {
			out = append(out, append([]byte(nil), c.Body...))
		}
	}
	return out
}

var errConnectionRefused = errors.New("dial tcp: connect: connection refused")
