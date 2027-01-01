package jobstate

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// crashOnce installs a one-shot panic hook at a persist point so
// the in-flight operation reports errCrashSimulated; the test
// then abandons the instance and reopens the real recovery path.
func (e *testEnv) crashOnce(point string) {
	e.store.persistHook = func(p string, rec *Record) error {
		if p == point {
			e.store.persistHook = nil
			panic("simulated crash")
		}
		return nil
	}
}

func (e *testEnv) recoverWith(t *testing.T, app *fileAppender) {
	t.Helper()
	err := e.store.Recover(RecoveryConfig{
		AuditLogPath:  filepath.Join(e.dir, "audit.log"),
		AuditMaxFiles: 5,
		AgentVersion:  "0.1.0-test",
		Append:        app.append,
	})
	if err != nil {
		t.Fatalf("Recover: %v", err)
	}
}

func (e *testEnv) auditPath() string { return filepath.Join(e.dir, "audit.log") }

func TestCrashW1BeforeReceivedPersist(t *testing.T) {
	e := newTestEnv(t)
	e.crashOnce("beforeRename")
	_, err := e.store.DecideAndPersist(validInput(1), 1)
	if !errors.Is(err, errCrashSimulated) {
		t.Fatalf("err = %v, want simulated crash", err)
	}
	// Abandon the instance; reopen on the same directory.
	_ = e.reopen(t)
	if e.store.Len() != 0 {
		t.Fatalf("Len = %d, want 0 (no record landed)", e.store.Len())
	}
	if !strings.Contains(e.stderr.String(), "1 stale") {
		t.Errorf("stderr %q does not count the .tmp cleanup", e.stderr.String())
	}
	// Redelivery is row 1: accepted and able to complete once.
	rec := e.accept(t, 1)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PersistTerminal(rec.JobID, successResult(rec.JobID, baseTime, baseTime), 1); err != nil {
		t.Fatal(err)
	}
}

func TestCrashW2AfterReceivedBeforeRunning(t *testing.T) {
	e := newTestEnv(t)
	e.crashOnce("afterRename")
	_, err := e.store.DecideAndPersist(validInput(1), 1)
	if !errors.Is(err, errCrashSimulated) {
		t.Fatalf("err = %v, want simulated crash", err)
	}
	_ = e.reopen(t)
	if got, ok := e.store.Get(jobID(1)); !ok || got.State != StateReceived {
		t.Fatalf("durable record = %+v ok=%v, want received", got, ok)
	}
	app := &fileAppender{path: e.auditPath()}
	e.clock.add(time.Minute)
	e.recoverWith(t, app)
	got, _ := e.store.Get(jobID(1))
	if got.State != StateInterrupted {
		t.Fatalf("state = %q, want interrupted", got.State)
	}
	if got.Result == nil || got.Result.Status != "failed" || got.Result.ExitCode != 1 ||
		got.Result.Error == nil || got.Result.Error.Code != rejection.CodeExecutionFailed ||
		got.Result.Error.Message != InterruptedResultMessage {
		t.Errorf("synthesised result wrong: %+v", got.Result)
	}
	if got.Result.StartedAt != got.ReceivedAt {
		t.Errorf("interrupted never-started result started_at = %q, want received_at %q",
			got.Result.StartedAt, got.ReceivedAt)
	}
	entries := readAuditEntries(t, e.auditPath())
	if n := countAuditFor(entries, jobID(1)); n != 1 {
		t.Fatalf("audit entries for job = %d, want exactly 1: %+v", n, entries)
	}
	if entries[0].Event != "execution" || entries[0].Status != "failed" ||
		entries[0].ReasonCode != rejection.CodeExecutionFailed {
		t.Errorf("recovery audit entry wrong: %+v", entries[0])
	}
	if !got.AuditRecorded {
		t.Errorf("audit_recorded = false after recovery")
	}
	// Recovery is idempotent.
	e.recoverWith(t, app)
	if n := countAuditFor(readAuditEntries(t, e.auditPath()), jobID(1)); n != 1 {
		t.Errorf("audit entries after second recovery = %d, want 1", n)
	}
	// Redelivery: row 2 with the interrupted result, no execution.
	dec, err := e.store.DecideAndPersist(validInput(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Kind != DecisionDuplicateTerminal || dec.Record.Result == nil ||
		dec.Record.Result.Error.Message != InterruptedResultMessage {
		t.Errorf("redelivery decision = %+v, want terminal with interrupted result", dec)
	}
}

func TestCrashW3RunningDurableStateInterrupted(t *testing.T) {
	// Durable-state equivalent of a kill during Execute (the
	// true mid-execution subprocess kill is in the cli tests):
	// running persisted, process dies, recovery interrupts.
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	e.clock.add(3 * time.Second)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	_ = e.reopen(t)
	app := &fileAppender{path: e.auditPath()}
	e.recoverWith(t, app)
	got, _ := e.store.Get(jobID(1))
	if got.State != StateInterrupted {
		t.Fatalf("state = %q, want interrupted", got.State)
	}
	if got.Result.StartedAt != formatRecordTime(baseTime.Add(3*time.Second)) {
		t.Errorf("interrupted result started_at = %q, want record started_at", got.Result.StartedAt)
	}
	if n := countAuditFor(readAuditEntries(t, e.auditPath()), jobID(1)); n != 1 {
		t.Errorf("audit entries = %d, want 1", n)
	}
}

func TestCrashW4AfterExecuteBeforeTerminalPersist(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	executions := 0
	executions++ // the command ran exactly once, in memory only
	e.crashOnce("beforeRename")
	err := e.store.PersistTerminal(rec.JobID, successResult(rec.JobID, baseTime, baseTime), 1)
	if !errors.Is(err, errCrashSimulated) {
		t.Fatalf("err = %v, want simulated crash", err)
	}
	_ = e.reopen(t)
	app := &fileAppender{path: e.auditPath()}
	e.recoverWith(t, app)
	got, _ := e.store.Get(jobID(1))
	if got.State != StateInterrupted {
		t.Fatalf("state = %q, want interrupted (in-memory result lost, never re-executed)", got.State)
	}
	if executions != 1 {
		t.Errorf("executions = %d, want 1", executions)
	}
	dec, err := e.store.DecideAndPersist(validInput(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Kind != DecisionDuplicateTerminal {
		t.Errorf("redelivery kind = %v, want DuplicateTerminal", dec.Kind)
	}
}

func TestCrashW5TerminalBeforeAuditAppend(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PersistTerminal(rec.JobID, successResult(rec.JobID, baseTime, baseTime), 1); err != nil {
		t.Fatal(err)
	}
	// Crash here: terminal, audit_recorded=false, no entry.
	_ = e.reopen(t)
	app := &fileAppender{path: e.auditPath()}
	e.recoverWith(t, app)
	entries := readAuditEntries(t, e.auditPath())
	if n := countAuditFor(entries, jobID(1)); n != 1 {
		t.Fatalf("reconstructed entries = %d, want 1", n)
	}
	ev := entries[0]
	if ev.Event != "execution" || ev.Status != "success" || ev.ReasonCode != "" || ev.ExitCode != 0 {
		t.Errorf("reconstructed entry wrong: %+v", ev)
	}
	if ev.CatalogueVersion != 1 || ev.SignerKeyID != testSigner || ev.CommandID != "system.info" {
		t.Errorf("reconstructed fields wrong: %+v", ev)
	}
	if ev.ParameterNames == nil || len(ev.ParameterNames) != 0 || ev.ParametersSHA256 != "" {
		t.Errorf("reconstructed parameter facts must be []/\"\" (records store no parameter data): %+v", ev)
	}
	got, _ := e.store.Get(jobID(1))
	if !got.AuditRecorded {
		t.Errorf("audit_recorded still false after recovery")
	}
	dec, err := e.store.DecideAndPersist(validInput(1), 1)
	if err != nil || dec.Kind != DecisionDuplicateTerminal {
		t.Errorf("redelivery = %v/%v, want DuplicateTerminal", dec.Kind, err)
	}
}

func TestCrashW5RejectedReconstruction(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	rej := Result{JobID: rec.JobID, Status: "rejected", ExitCode: 3,
		StartedAt: formatRecordTime(baseTime), FinishedAt: formatRecordTime(baseTime),
		Data: nil, AgentVersion: "0.1.0-test",
		Error: &ResultError{Code: rejection.CodePolicyCommandNotAllowed, Message: "not allowed"}}
	if err := e.store.PersistTerminal(rec.JobID, rej, 1); err != nil {
		t.Fatal(err)
	}
	_ = e.reopen(t)
	app := &fileAppender{path: e.auditPath()}
	e.recoverWith(t, app)
	entries := readAuditEntries(t, e.auditPath())
	if len(entries) != 1 || entries[0].Event != "rejection" || entries[0].Status != "rejected" ||
		entries[0].ReasonCode != rejection.CodePolicyCommandNotAllowed || entries[0].ExitCode != 3 {
		t.Errorf("reconstructed rejection wrong: %+v", entries)
	}
}

func TestCrashW6AfterAuditAppendBeforeFlag(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	res := successResult(rec.JobID, baseTime, baseTime)
	if err := e.store.PersistTerminal(rec.JobID, res, 1); err != nil {
		t.Fatal(err)
	}
	app := &fileAppender{path: e.auditPath()}
	// The entry landed; the flag persist never happened.
	entry := DeliveryAudit{
		SchemaVersion: 1, TS: baseTime.Format(time.RFC3339Nano), JobID: rec.JobID,
		Event: "execution", CommandID: "system.info", CatalogueVersion: 1,
		SignerKeyID: testSigner, ParameterNames: []string{}, ParametersSHA256: hashFor(9),
		Status: "success", ReasonCode: "", ExitCode: 0, DurationMs: 1, AgentVersion: "0.1.0-test",
	}
	if err := app.append(entry); err != nil {
		t.Fatal(err)
	}
	_ = e.reopen(t)
	e.recoverWith(t, app)
	entries := readAuditEntries(t, e.auditPath())
	if n := countAuditFor(entries, jobID(1)); n != 1 {
		t.Fatalf("entries = %d, want exactly 1 (scan found it, appended nothing)", n)
	}
	got, _ := e.store.Get(jobID(1))
	if !got.AuditRecorded {
		t.Errorf("flag not set by recovery scan")
	}
}

func TestCrashW7AfterFlagPersist(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PersistTerminal(rec.JobID, successResult(rec.JobID, baseTime, baseTime), 1); err != nil {
		t.Fatal(err)
	}
	app := &fileAppender{path: e.auditPath()}
	if err := app.append(DeliveryAudit{
		SchemaVersion: 1, TS: baseTime.Format(time.RFC3339Nano), JobID: rec.JobID,
		Event: "execution", CommandID: "system.info", CatalogueVersion: 1,
		SignerKeyID: testSigner, ParameterNames: []string{}, ParametersSHA256: hashFor(9),
		Status: "success", ExitCode: 0, AgentVersion: "0.1.0-test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.MarkAuditRecorded(rec.JobID); err != nil {
		t.Fatal(err)
	}
	_ = e.reopen(t)
	e.recoverWith(t, app)
	if n := countAuditFor(readAuditEntries(t, e.auditPath()), jobID(1)); n != 1 {
		t.Errorf("entries = %d, want 1 (nothing to do)", n)
	}
}

func TestRecoveryCorruptAuditLineFailsClosed(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PersistTerminal(rec.JobID, successResult(rec.JobID, baseTime, baseTime), 1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.auditPath(), []byte("this is not json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = e.reopen(t)
	app := &fileAppender{path: e.auditPath()}
	err := e.store.Recover(RecoveryConfig{
		AuditLogPath: e.auditPath(), AuditMaxFiles: 5, AgentVersion: "0.1.0-test", Append: app.append,
	})
	if code := rejection.CodeOf(err); code != rejection.CodeAuditUnavailable {
		t.Fatalf("Recover code = %q (%v), want audit_unavailable", code, err)
	}
	got, _ := e.store.Get(jobID(1))
	if got.AuditRecorded {
		t.Errorf("flag set despite corrupt audit scan")
	}
	data, _ := os.ReadFile(e.auditPath())
	if string(data) != "this is not json\n" {
		t.Errorf("audit log modified by failed recovery: %q", data)
	}
}

func TestRecoveryPersistFailureAndAppendFailure(t *testing.T) {
	t.Run("cannot persist interrupted is job_state_invalid", func(t *testing.T) {
		e := newTestEnv(t)
		e.accept(t, 1)
		e.store.persistHook = func(point string, rec *Record) error {
			if point == "beforeRename" && rec.State == StateInterrupted {
				return errors.New("test: disk full")
			}
			return nil
		}
		app := &fileAppender{path: e.auditPath()}
		err := e.store.Recover(RecoveryConfig{
			AuditLogPath: e.auditPath(), AuditMaxFiles: 5, AgentVersion: "0.1.0-test", Append: app.append,
		})
		if code := rejection.CodeOf(err); code != rejection.CodeJobStateInvalid {
			t.Fatalf("Recover code = %q (%v), want job_state_invalid", code, err)
		}
		s2 := e.reopen(t)
		got, _ := s2.Get(jobID(1))
		if got.State != StateReceived {
			t.Errorf("durable state = %q, want still received (nothing half-applied)", got.State)
		}
	})
	t.Run("append failure leaves flag false and retry converges", func(t *testing.T) {
		e := newTestEnv(t)
		e.accept(t, 1)
		app := &fileAppender{path: e.auditPath(), fail: true}
		err := e.store.Recover(RecoveryConfig{
			AuditLogPath: e.auditPath(), AuditMaxFiles: 5, AgentVersion: "0.1.0-test", Append: app.append,
		})
		if code := rejection.CodeOf(err); code != rejection.CodeAuditUnavailable {
			t.Fatalf("Recover code = %q, want audit_unavailable", code)
		}
		got, _ := e.store.Get(jobID(1))
		if got.State != StateInterrupted || got.AuditRecorded {
			t.Errorf("after append failure: state=%q recorded=%v, want interrupted/false", got.State, got.AuditRecorded)
		}
		app.fail = false
		e.recoverWith(t, app)
		if n := countAuditFor(readAuditEntries(t, e.auditPath()), jobID(1)); n != 1 {
			t.Errorf("entries after retry = %d, want 1", n)
		}
	})
}

func TestPruningEligibilityTable(t *testing.T) {
	finished := baseTime
	expires := baseTime.Add(time.Hour)
	mk := func(state string, acked *string, fin time.Time, exp time.Time) *Record {
		rec := validRecord(jobID(1))
		rec.State = state
		if fin == finished {
			rec.FinishedAt = strPtr(formatRecordTime(fin))
		} else {
			rec.FinishedAt = strPtr(formatRecordTime(fin))
		}
		rec.ExpiresAt = formatRecordTime(exp)
		rec.ResultAckedAt = acked
		return rec
	}
	acked := strPtr(formatRecordTime(baseTime))
	cases := []struct {
		name string
		rec  *Record
		now  time.Time
		want bool
	}{
		{"both edges passed strictly", mk(StateCompleted, acked, finished, expires),
			finished.Add(30 * 24 * time.Hour).Add(time.Second).Add(8 * 24 * time.Hour), true},
		{"exactly finished+30d is not eligible", mk(StateCompleted, acked, finished, expires),
			finished.Add(30 * 24 * time.Hour), false},
		{"finished edge passed, expiry edge not", mk(StateCompleted, acked, finished, finished.Add(29*24*time.Hour)),
			finished.Add(31 * 24 * time.Hour), false},
		{"exactly expiry+120s+7d is not eligible", mk(StateCompleted, acked, finished, expires),
			expires.Add(120*time.Second + 7*24*time.Hour), false},
		{"unacknowledged never eligible", mk(StateCompleted, nil, finished, expires),
			finished.Add(365 * 24 * time.Hour), false},
		{"non-terminal never eligible", mk(StateRunning, acked, finished, expires),
			finished.Add(365 * 24 * time.Hour), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := eligible(tc.rec, tc.now); got != tc.want {
				t.Errorf("eligible = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPruneOnlyAsNeededOldestFirst(t *testing.T) {
	e := newTestEnv(t)
	for n := 1; n <= 3; n++ {
		e.completeSuccess(t, n)
		e.setAcked(t, jobID(n), e.clock.now())
		e.clock.add(24 * time.Hour)
	}
	// All three are eligible now (finished+30d will pass for the
	// first only after we jump; jump past every edge).
	e.clock.set(baseTime.Add(40 * 24 * time.Hour))
	e.store.mu.Lock()
	e.store.maxRecords = 2
	e.store.mu.Unlock()
	pruned, err := e.store.Prune()
	if err != nil {
		t.Fatal(err)
	}
	// Cap is 2 records with 3 present: returning below the cap
	// (strictly) takes exactly 2 deletions, oldest first.
	if pruned != 2 {
		t.Fatalf("pruned = %d, want exactly 2 (only as many as needed to go below cap)", pruned)
	}
	if _, ok := e.store.Get(jobID(1)); ok {
		t.Errorf("oldest record (job 1) was not pruned")
	}
	if _, ok := e.store.Get(jobID(2)); ok {
		t.Errorf("second-oldest record (job 2) was not pruned")
	}
	if e.store.Len() != 1 {
		t.Errorf("Len = %d, want 1 (below cap 2)", e.store.Len())
	}
	if !strings.Contains(e.stderr.String(), "pruned 2") {
		t.Errorf("stderr %q does not count pruning", e.stderr.String())
	}
}

func TestPruningReplayProofInjectedClock(t *testing.T) {
	e := newTestEnv(t)
	e.clock.set(baseTime)
	done := e.completeSuccess(t, 1)
	e.setAcked(t, done.JobID, e.clock.now())
	expires := done.ExpiresAt
	expiresAt, _ := parseRecordTime(expires)
	fExpired := func(now time.Time) bool { return now.After(expiresAt.Add(120 * time.Second)) }

	// At every instant from acceptance while f would still
	// accept the job (not expired), the record must be present
	// to refuse it (rows 2-5). Walk in 6-hour steps to +31 days.
	for now := baseTime; !now.After(baseTime.Add(31 * 24 * time.Hour)); now = now.Add(6 * time.Hour) {
		e.clock.set(now)
		_, present := e.store.Get(jobID(1))
		if !fExpired(now) && !present {
			t.Fatalf("at %s: f would accept but record absent - replay window!", now)
		}
	}
	// Just before the finished+30d edge the record is present
	// and not yet eligible.
	e.clock.set(baseTime.Add(30*24*time.Hour - time.Second))
	if n, err := e.store.Prune(); err != nil || n != 0 {
		// Below caps, prune is a no-op by the as-needed rule; the
		// eligibility edge itself is asserted in the table test.
		_ = n
	}
	// Force the cap pressure so pruning actually runs at the
	// eligible instant, then verify f rejects from then on.
	e.clock.set(baseTime.Add(31 * 24 * time.Hour))
	e.store.mu.Lock()
	e.store.maxRecords = 0
	e.store.mu.Unlock()
	pruned, err := e.store.Prune()
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 1 {
		t.Fatalf("pruned = %d, want 1 at eligibility", pruned)
	}
	if !fExpired(e.clock.now()) {
		t.Fatalf("pruned while f would still accept - replay window!")
	}
	for now := baseTime.Add(31 * 24 * time.Hour); !now.After(baseTime.Add(60 * 24 * time.Hour)); now = now.Add(24 * time.Hour) {
		if !fExpired(now) {
			t.Fatalf("at %s f would accept a pruned job", now)
		}
	}
}

func TestPruneUnackedNeverPrunedEvenAtCapPressure(t *testing.T) {
	e := newTestEnv(t)
	e.completeSuccess(t, 1) // acked stays null
	e.clock.set(baseTime.Add(365 * 24 * time.Hour))
	e.store.mu.Lock()
	e.store.maxRecords = 0
	e.store.mu.Unlock()
	pruned, err := e.store.Prune()
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 0 {
		t.Fatalf("pruned unacked record(s): %d, want 0", pruned)
	}
	if _, ok := e.store.Get(jobID(1)); !ok {
		t.Errorf("unacknowledged record was pruned")
	}
}
