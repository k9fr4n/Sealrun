package jobstate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testMachineID = "11111111-1111-4111-8111-111111111111"

var baseTime = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

func jobID(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
}

func nonceFor(n int) string {
	return fmt.Sprintf("%064x", n+1)
}

func hashFor(n int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("payload-%d", n)))
	return hex.EncodeToString(sum[:])
}

var testSigner = strings.Repeat("a", 64)

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type testEnv struct {
	dir    string
	clock  *testClock
	stderr *bytes.Buffer
	store  *Store
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	e := &testEnv{
		dir:    t.TempDir(),
		clock:  &testClock{t: baseTime},
		stderr: &bytes.Buffer{},
	}
	s, err := Open(Config{
		StateDir:  e.dir,
		MachineID: testMachineID,
		Now:       e.clock.now,
		Stderr:    e.stderr,
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	e.store = s
	return e
}

func (e *testEnv) reopen(t *testing.T) *Store {
	t.Helper()
	s, err := Open(Config{
		StateDir:  e.dir,
		MachineID: testMachineID,
		Now:       e.clock.now,
		Stderr:    e.stderr,
	})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	e.store = s
	return s
}

func validInput(n int) Input {
	return Input{
		JobID:            jobID(n),
		MachineID:        testMachineID,
		CommandID:        "system.info",
		Nonce:            nonceFor(n),
		PayloadSHA256:    hashFor(n),
		SignerKeyID:      testSigner,
		CatalogueVersion: 1,
		IssuedAt:         baseTime.Add(-60 * time.Second),
		ExpiresAt:        baseTime.Add(540 * time.Second),
	}
}

func (e *testEnv) accept(t *testing.T, n int) *Record {
	t.Helper()
	dec, err := e.store.DecideAndPersist(validInput(n), 1)
	if err != nil {
		t.Fatalf("DecideAndPersist(%d): %v", n, err)
	}
	if dec.Kind != DecisionAccept {
		t.Fatalf("DecideAndPersist(%d) kind = %v, want Accept", n, dec.Kind)
	}
	return dec.Record
}

func successResult(id string, started, finished time.Time) Result {
	return Result{
		JobID:        id,
		Status:       "success",
		ExitCode:     0,
		StartedAt:    formatRecordTime(started),
		FinishedAt:   formatRecordTime(finished),
		Stdout:       "",
		Stderr:       "",
		Data:         json.RawMessage(`{"os":"linux"}`),
		AgentVersion: "0.1.0-test",
	}
}

func failedResult(id string, started, finished time.Time, code, message string) Result {
	return Result{
		JobID:        id,
		Status:       "failed",
		ExitCode:     1,
		StartedAt:    formatRecordTime(started),
		FinishedAt:   formatRecordTime(finished),
		Stdout:       "",
		Stderr:       "",
		Data:         nil,
		AgentVersion: "0.1.0-test",
		Error:        &ResultError{Code: code, Message: message},
	}
}

func (e *testEnv) completeSuccess(t *testing.T, n int) *Record {
	t.Helper()
	rec := e.accept(t, n)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatalf("MarkRunning: %v", err)
	}
	e.clock.add(2 * time.Second)
	res := successResult(rec.JobID, baseTime, e.clock.now())
	if err := e.store.PersistTerminal(rec.JobID, res, 1); err != nil {
		t.Fatalf("PersistTerminal: %v", err)
	}
	got, ok := e.store.Get(rec.JobID)
	if !ok {
		t.Fatalf("record %s missing after completion", rec.JobID)
	}
	return got
}

// setAcked simulates the result sibling's later write of
// result_acked_at (white-box: the field exists and pruning must
// honour it before that sibling lands).
func (e *testEnv) setAcked(t *testing.T, id string, at time.Time) {
	t.Helper()
	e.store.mu.Lock()
	defer e.store.mu.Unlock()
	rec, ok := e.store.byID[id]
	if !ok {
		t.Fatalf("setAcked: unknown job %s", id)
	}
	clone := rec.clone()
	clone.ResultAckedAt = strPtr(formatRecordTime(at))
	clone.UpdatedAt = formatRecordTime(at)
	if err := validateRecord(clone, id, testMachineID); err != nil {
		t.Fatalf("setAcked validate: %v", err)
	}
	size, err := e.store.persistLocked(clone)
	if err != nil {
		t.Fatalf("setAcked persist: %v", err)
	}
	e.store.replaceLocked(clone, size)
}

// validRecord builds a baseline received record for load tests.
func validRecord(id string) *Record {
	return &Record{
		SchemaVersion:    1,
		JobID:            id,
		Nonce:            nonceFor(1),
		JobPayloadSHA256: hashFor(1),
		CommandID:        "system.info",
		MachineID:        testMachineID,
		SignerKeyID:      testSigner,
		CatalogueVersion: 0,
		IssuedAt:         formatRecordTime(baseTime.Add(-60 * time.Second)),
		ExpiresAt:        formatRecordTime(baseTime.Add(540 * time.Second)),
		State:            StateReceived,
		ReceivedAt:       formatRecordTime(baseTime),
		RejectionCode:    "",
		AuditRecorded:    false,
		UpdatedAt:        formatRecordTime(baseTime),
	}
}

func validCompletedRecord(id string) *Record {
	rec := validRecord(id)
	rec.State = StateCompleted
	rec.CatalogueVersion = 1
	rec.StartedAt = strPtr(formatRecordTime(baseTime))
	rec.FinishedAt = strPtr(formatRecordTime(baseTime.Add(2 * time.Second)))
	rec.UpdatedAt = formatRecordTime(baseTime.Add(2 * time.Second))
	res := successResult(id, baseTime, baseTime.Add(2*time.Second))
	rec.Result = &res
	return rec
}

// writeRawRecord writes raw bytes as <id>.json under a fresh
// jobs/ in dir and returns the file path.
func writeRawRecord(t *testing.T, dir string, id string, data []byte) string {
	t.Helper()
	jobsDir := filepath.Join(dir, JobsDirName)
	if err := os.MkdirAll(jobsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(jobsDir, id+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeRecord(t *testing.T, dir string, rec *Record) string {
	t.Helper()
	return writeRawRecord(t, dir, rec.JobID, MarshalRecord(rec))
}

// fileAppender is the recovery Append implementation used in
// tests: real JSONL lines in a real file (the appender is the
// caller-side boundary jobstate defines; cli supplies audit.Log).
type fileAppender struct {
	mu    sync.Mutex
	path  string
	calls int
	fail  bool
}

func (a *fileAppender) append(d DeliveryAudit) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if a.fail {
		return fmt.Errorf("test: append unavailable")
	}
	data, err := json.Marshal(d)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(a.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

func readAuditEntries(t *testing.T, path string) []DeliveryAudit {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []DeliveryAudit
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		var ev DeliveryAudit
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line does not parse: %v (%s)", err, line)
		}
		out = append(out, ev)
	}
	return out
}

func countAuditFor(entries []DeliveryAudit, jobID string) int {
	n := 0
	for _, ev := range entries {
		if ev.JobID == jobID {
			n++
		}
	}
	return n
}

// deadPID returns a pid that is dead on this host right now: a
// short-lived child (this test binary running a no-op test)
// started via os.StartProcess (never os/exec) and waited for.
func deadPID(t *testing.T) int {
	t.Helper()
	child := startTestHelper(t, nil)
	if _, err := child.Wait(); err != nil {
		// Exit errors are expected noise for a bare test binary;
		// the pid is still dead after Wait.
		_ = err
	}
	return child.Pid
}

func TestDepartedHelper(t *testing.T) {
	// No-op: exists so deadPID can spawn and reap a child. When
	// run by the normal suite it simply passes.
}

// startTestHelper spawns this test binary running only
// TestDepartedHelper, via os.StartProcess with an argv slice
// (never os/exec, which the no-shell suite forbids under agent/).
func startTestHelper(t *testing.T, _ []string) *os.Process {
	t.Helper()
	bin, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devnull.Close() }()
	proc, err := os.StartProcess(bin, []string{bin, "-test.run=^TestDepartedHelper$"}, &os.ProcAttr{
		Files: []*os.File{devnull, devnull, devnull},
	})
	if err != nil {
		t.Fatalf("StartProcess: %v", err)
	}
	return proc
}
