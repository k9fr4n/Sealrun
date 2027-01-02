package jobstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func (e *testEnv) expectInvalidOpen(t *testing.T, cfg Config) error {
	t.Helper()
	cfg.StateDir = e.dir
	cfg.MachineID = testMachineID
	if cfg.Now == nil {
		cfg.Now = e.clock.now
	}
	if cfg.Stderr == nil {
		cfg.Stderr = e.stderr
	}
	_, err := Open(cfg)
	if err == nil {
		t.Fatalf("Open succeeded, want job_state_invalid")
	}
	if code := rejection.CodeOf(err); code != rejection.CodeJobStateInvalid {
		t.Fatalf("Open error code = %q (%v), want job_state_invalid", code, err)
	}
	return err
}

func TestLoadValidationTable(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(rec *Record)
	}{
		{"schema_version not 1", func(r *Record) { r.SchemaVersion = 2 }},
		{"job_id not uuidv4", func(r *Record) { r.JobID = "not-a-uuid" }},
		{"machine_id of another machine", func(r *Record) { r.MachineID = "22222222-2222-4222-8222-222222222222" }},
		{"nonce uppercase", func(r *Record) { r.Nonce = strings.Repeat("AB", 32) }},
		{"nonce short", func(r *Record) { r.Nonce = "abcd" }},
		{"payload hash short", func(r *Record) { r.JobPayloadSHA256 = "abcd" }},
		{"payload hash uppercase", func(r *Record) { r.JobPayloadSHA256 = strings.Repeat("A", 64) }},
		{"signer key id short", func(r *Record) { r.SignerKeyID = "abcd" }},
		{"command id malformed", func(r *Record) { r.CommandID = "System.Info" }},
		{"expires not after issued", func(r *Record) { r.ExpiresAt = r.IssuedAt }},
		{"issued_at offset form", func(r *Record) { r.IssuedAt = "2026-12-29T09:59:00+01:00" }},
		{"received after updated", func(r *Record) { r.UpdatedAt = formatRecordTime(baseTime.Add(-time.Second)) }},
		{"received with started_at", func(r *Record) { r.StartedAt = strPtr(formatRecordTime(baseTime)) }},
		{"received with result", func(r *Record) {
			res := successResult(r.JobID, baseTime, baseTime)
			r.Result = &res
		}},
		{"running without started_at", func(r *Record) { r.State = StateRunning }},
		{"running with finished_at", func(r *Record) {
			r.State = StateRunning
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
		}},
		{"terminal without result", func(r *Record) {
			r.State = StateCompleted
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			r.UpdatedAt = formatRecordTime(baseTime)
		}},
		{"terminal without finished_at", func(r *Record) {
			r.State = StateCompleted
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			res := successResult(r.JobID, baseTime, baseTime)
			r.Result = &res
		}},
		{"rejected without rejection_code", func(r *Record) {
			r.State = StateRejected
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			r.Result = &Result{JobID: r.JobID, Status: "rejected", ExitCode: 3,
				StartedAt: formatRecordTime(baseTime), FinishedAt: formatRecordTime(baseTime),
				Data: nil, AgentVersion: "0.1.0-test",
				Error: &ResultError{Code: "parameters_invalid", Message: "x"}}
		}},
		{"rejected with unknown code", func(r *Record) {
			r.State = StateRejected
			r.RejectionCode = "bogus_code"
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			r.Result = &Result{JobID: r.JobID, Status: "rejected", ExitCode: 3,
				StartedAt: formatRecordTime(baseTime), FinishedAt: formatRecordTime(baseTime),
				Data: nil, AgentVersion: "0.1.0-test",
				Error: &ResultError{Code: "bogus_code", Message: "x"}}
		}},
		{"non-rejected with rejection_code", func(r *Record) { r.RejectionCode = "job_replay" }},
		{"completed with rejected result status", func(r *Record) {
			r.State = StateCompleted
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			r.Result = &Result{JobID: r.JobID, Status: "rejected", ExitCode: 3,
				StartedAt: formatRecordTime(baseTime), FinishedAt: formatRecordTime(baseTime),
				Data: nil, AgentVersion: "0.1.0-test",
				Error: &ResultError{Code: "parameters_invalid", Message: "x"}}
		}},
		{"interrupted with wrong error code", func(r *Record) {
			r.State = StateInterrupted
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			res := failedResult(r.JobID, baseTime, baseTime, rejection.CodeExecutionTimeout, "x")
			r.Result = &res
		}},
		{"result job_id mismatch", func(r *Record) {
			r.State = StateCompleted
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			res := successResult(jobID(99), baseTime, baseTime)
			r.Result = &res
		}},
		{"success exit_code mismatch", func(r *Record) {
			res := successResult(r.JobID, baseTime, baseTime)
			res.ExitCode = 1
			r.State = StateCompleted
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			r.Result = &res
		}},
		{"success with error", func(r *Record) {
			res := successResult(r.JobID, baseTime, baseTime)
			res.Error = &ResultError{Code: "execution_failed", Message: "x"}
			r.State = StateCompleted
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			r.Result = &res
		}},
		{"failure with data object", func(r *Record) {
			res := failedResult(r.JobID, baseTime, baseTime, "execution_failed", "x")
			res.Data = []byte(`{}`)
			r.State = StateCompleted
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			r.Result = &res
		}},
		{"acked on received", func(r *Record) {
			r.ResultAckedAt = strPtr(formatRecordTime(baseTime))
		}},
		{"started before received", func(r *Record) {
			r.State = StateRunning
			r.StartedAt = strPtr(formatRecordTime(baseTime.Add(-time.Second)))
			r.UpdatedAt = formatRecordTime(baseTime)
		}},
		{"unknown state", func(r *Record) { r.State = "queued" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
			rec := validRecord(jobID(1))
			tc.mutate(rec)
			// Filename stem stays jobID(1) unless the mutation
			// changed JobID: write under jobID(1) so the
			// job_id-not-uuid and mismatch cases both fail closed.
			path := writeRawRecord(t, e.dir, jobID(1), MarshalRecord(rec))
			before, _ := os.ReadFile(path)
			err := e.expectInvalidOpen(t, Config{})
			if !strings.Contains(err.Error(), path) {
				t.Errorf("error %q does not name path %s", err.Error(), path)
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Errorf("corrupt record was modified by failed Open")
			}
		})
	}
}

func TestLoadStrictDecodingRawCases(t *testing.T) {
	valid := MarshalRecord(validCompletedRecord(jobID(1)))
	cases := []struct {
		name string
		data []byte
	}{
		{"unknown field", append(bytes.TrimSuffix(valid, []byte("}\n")), []byte(`,"x_extra":1}`+"\n")...)},
		{"trailing data", append(append([]byte(nil), valid...), []byte(`{}`)...)},
		{"duplicate key", []byte(strings.Replace(string(valid), `"job_id":`, `"job_id":"`+jobID(5)+`","job_id":`, 1))},
		{"malformed json", []byte("{")},
		{"oversized record", func() []byte {
			rec := validCompletedRecord(jobID(1))
			rec.Result.Stdout = strings.Repeat("x", 4096)
			return MarshalRecord(rec)
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
			cfg := Config{}
			if tc.name == "oversized record" {
				cfg.MaxRecordBytes = 512
			}
			path := writeRawRecord(t, e.dir, jobID(1), tc.data)
			before, _ := os.ReadFile(path)
			e.expectInvalidOpen(t, cfg)
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Errorf("record was modified by failed Open")
			}
		})
	}
}

func TestLoadForeignSymlinkAndDuplicateNonce(t *testing.T) {
	t.Run("foreign file", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		jobsDir := filepath.Join(e.dir, JobsDirName)
		if err := os.MkdirAll(jobsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		foreign := filepath.Join(jobsDir, "notes.txt")
		if err := os.WriteFile(foreign, []byte("hi"), 0o600); err != nil {
			t.Fatal(err)
		}
		e.expectInvalidOpen(t, Config{})
		if _, err := os.Stat(foreign); err != nil {
			t.Errorf("foreign file was modified: %v", err)
		}
	})
	t.Run("duplicate nonce", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		writeRecord(t, e.dir, validRecord(jobID(1)))
		rec2 := validRecord(jobID(2)) // same nonce as job 1
		writeRecord(t, e.dir, rec2)
		e.expectInvalidOpen(t, Config{})
	})
	t.Run("record is a directory", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		jobsDir := filepath.Join(e.dir, JobsDirName)
		if err := os.MkdirAll(filepath.Join(jobsDir, jobID(1)+".json"), 0o700); err != nil {
			t.Fatal(err)
		}
		e.expectInvalidOpen(t, Config{})
	})
	t.Run("record symlink", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		target := writeRecord(t, e.dir, validRecord(jobID(1)))
		link := filepath.Join(e.dir, JobsDirName, jobID(2)+".json")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("cannot create symlink on this host: %v", err)
		}
		e.expectInvalidOpen(t, Config{})
	})
	t.Run("jobs dir symlink", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		realDir := filepath.Join(e.dir, "real-jobs")
		if err := os.MkdirAll(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		recPath := filepath.Join(realDir, jobID(1)+".json")
		if err := os.WriteFile(recPath, MarshalRecord(validRecord(jobID(1))), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, filepath.Join(e.dir, JobsDirName)); err != nil {
			t.Skipf("cannot create symlink on this host: %v", err)
		}
		e.expectInvalidOpen(t, Config{})
	})
}

func TestLoadCapsAndTmpCleanup(t *testing.T) {
	t.Run("record count over cap at load", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		writeRecord(t, e.dir, validRecord(jobID(1)))
		rec2 := validRecord(jobID(2))
		rec2.Nonce = nonceFor(2)
		writeRecord(t, e.dir, rec2)
		e.expectInvalidOpen(t, Config{MaxRecords: 1})
	})
	t.Run("total bytes over cap at load", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		writeRecord(t, e.dir, validRecord(jobID(1)))
		e.expectInvalidOpen(t, Config{MaxTotalBytes: 16})
	})
	t.Run("tmp leftovers deleted and counted after valid load", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		writeRecord(t, e.dir, validRecord(jobID(1)))
		tmp := filepath.Join(e.dir, JobsDirName, ".tmp-123456")
		if err := os.WriteFile(tmp, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		s := e.reopen(t)
		if _, err := os.Stat(tmp); !os.IsNotExist(err) {
			t.Errorf("tmp leftover still present after Open")
		}
		if !strings.Contains(e.stderr.String(), "1 stale") {
			t.Errorf("stderr %q does not count tmp cleanup", e.stderr.String())
		}
		if s.Len() != 1 {
			t.Errorf("Len = %d, want 1", s.Len())
		}
	})
	t.Run("tmp leftover kept when a record is corrupt", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		bad := validRecord(jobID(1))
		bad.Nonce = "zz"
		path := writeRecord(t, e.dir, bad)
		tmp := filepath.Join(e.dir, JobsDirName, ".tmp-999")
		if err := os.WriteFile(tmp, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		before, _ := os.ReadFile(path)
		e.expectInvalidOpen(t, Config{})
		if _, err := os.Stat(tmp); err != nil {
			t.Errorf("tmp leftover was deleted despite corrupt store: %v", err)
		}
		after, _ := os.ReadFile(path)
		if !bytes.Equal(before, after) {
			t.Errorf("corrupt record modified")
		}
	})
}

func TestRecordSchemaAndPermissions(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	data, err := os.ReadFile(e.store.RecordPath(rec.JobID))
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	// 19 phase-2 fields plus the two issue-#41 additive fields
	// (authorisation_id, dispatch_intent_at), plus the three
	// issue-#72 updates retention fields — all null here.
	if len(top) != 24 {
		t.Errorf("record has %d fields, want exactly 24: %v", len(top), keys(top))
	}
	if string(top["authorisation_id"]) != "null" || string(top["dispatch_intent_at"]) != "null" {
		t.Errorf("sensitive fields = %s/%s, want null/null for a read-only job", top["authorisation_id"], top["dispatch_intent_at"])
	}
	if string(top["effective_parameters"]) != "null" || string(top["operator_authorisation"]) != "null" || string(top["updates_admission_context"]) != "null" {
		t.Errorf("updates retention fields must be null for a non-updates.install job: %s", data)
	}
	if rec.State != StateReceived || rec.CatalogueVersion != 0 || rec.StartedAt != nil ||
		rec.FinishedAt != nil || rec.Result != nil || rec.AuditRecorded || rec.ResultAckedAt != nil {
		t.Errorf("received record shape wrong: %+v", rec)
	}
	if rec.ReceivedAt != formatRecordTime(baseTime) || rec.UpdatedAt != rec.ReceivedAt {
		t.Errorf("received_at/updated_at = %q/%q, want clock %q", rec.ReceivedAt, rec.UpdatedAt, formatRecordTime(baseTime))
	}
	if strings.Contains(string(data), `"secret_name"`) {
		t.Errorf("record stores parameter data: %s", data)
	}
	if runtime.GOOS == "linux" {
		if info, err := os.Stat(filepath.Join(e.dir, JobsDirName)); err != nil || info.Mode().Perm() != 0o700 {
			t.Errorf("jobs dir mode = %v (%v), want 0700", info, err)
		}
		if info, err := os.Stat(e.store.RecordPath(rec.JobID)); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("record mode = %v (%v), want 0600", info, err)
		}
	}
	// Reopen must validate our own record.
	e.reopen(t)
}

func keys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestDecisionRows(t *testing.T) {
	t.Run("row2 terminal identical returns stored result", func(t *testing.T) {
		e := newTestEnv(t)
		done := e.completeSuccess(t, 1)
		dec, err := e.store.DecideAndPersist(validInput(1), 1)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Kind != DecisionDuplicateTerminal {
			t.Fatalf("kind = %v, want DuplicateTerminal", dec.Kind)
		}
		if dec.Record == nil || dec.Record.Result == nil {
			t.Fatalf("terminal decision carries no stored result")
		}
		a, _ := json.Marshal(dec.Record.Result)
		b, _ := json.Marshal(done.Result)
		if !bytes.Equal(a, b) {
			t.Errorf("stored result mismatch:\n got %s\nwant %s", a, b)
		}
		if len(e.store.byID) != 1 {
			t.Errorf("record count changed on duplicate")
		}
	})
	t.Run("row3 received identical refused in flight", func(t *testing.T) {
		e := newTestEnv(t)
		e.accept(t, 1)
		dec, err := e.store.DecideAndPersist(validInput(1), 1)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Kind != DecisionDuplicateInFlight {
			t.Fatalf("kind = %v, want DuplicateInFlight", dec.Kind)
		}
		if dec.Record.Result != nil {
			t.Errorf("in-flight duplicate must not carry a result")
		}
	})
	t.Run("row3 running identical refused in flight", func(t *testing.T) {
		e := newTestEnv(t)
		rec := e.accept(t, 1)
		if err := e.store.MarkRunning(rec.JobID); err != nil {
			t.Fatal(err)
		}
		dec, err := e.store.DecideAndPersist(validInput(1), 1)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Kind != DecisionDuplicateInFlight {
			t.Fatalf("kind = %v, want DuplicateInFlight", dec.Kind)
		}
	})
	t.Run("row4 different payload same job id", func(t *testing.T) {
		e := newTestEnv(t)
		done := e.completeSuccess(t, 1)
		in := validInput(1)
		in.PayloadSHA256 = hashFor(777)
		dec, err := e.store.DecideAndPersist(in, 1)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Kind != DecisionDuplicateConflict {
			t.Fatalf("kind = %v, want DuplicateConflict", dec.Kind)
		}
		got, _ := e.store.Get(done.JobID)
		a, _ := json.Marshal(got.Result)
		b, _ := json.Marshal(done.Result)
		if !bytes.Equal(a, b) {
			t.Errorf("stored result changed after conflict: %s vs %s", a, b)
		}
	})
	t.Run("row5 nonce reuse creates no record", func(t *testing.T) {
		e := newTestEnv(t)
		e.accept(t, 1)
		in := validInput(2)
		in.Nonce = nonceFor(1)
		dec, err := e.store.DecideAndPersist(in, 1)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Kind != DecisionNonceReuse {
			t.Fatalf("kind = %v, want NonceReuse", dec.Kind)
		}
		if _, err := os.Stat(e.store.RecordPath(jobID(2))); !os.IsNotExist(err) {
			t.Errorf("record created for nonce-reuse job_id")
		}
		if e.store.Len() != 1 {
			t.Errorf("Len = %d, want 1", e.store.Len())
		}
	})
	t.Run("row6 at cap nothing prunable", func(t *testing.T) {
		e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
		s, err := Open(Config{StateDir: e.dir, MachineID: testMachineID, MaxRecords: 1,
			Now: e.clock.now, Stderr: e.stderr})
		if err != nil {
			t.Fatal(err)
		}
		e.store = s
		e.completeSuccess(t, 1) // unacked: never prunable
		dec, err := e.store.DecideAndPersist(validInput(2), 1)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Kind != DecisionAtCapacity {
			t.Fatalf("kind = %v, want AtCapacity", dec.Kind)
		}
		if _, err := os.Stat(e.store.RecordPath(jobID(2))); !os.IsNotExist(err) {
			t.Errorf("record created at capacity")
		}
		// After acknowledgement and both retention edges, the
		// next delivery prunes the old record and is accepted.
		e.setAcked(t, jobID(1), e.clock.now())
		e.clock.set(baseTime.Add(31 * 24 * time.Hour))
		dec, err = e.store.DecideAndPersist(validInput(2), 1)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Kind != DecisionAccept {
			t.Fatalf("kind after prune = %v, want Accept", dec.Kind)
		}
		if _, ok := e.store.Get(jobID(1)); ok {
			t.Errorf("eligible record was not pruned to make room")
		}
	})
	t.Run("acceptance pause at max+10 in flight", func(t *testing.T) {
		e := newTestEnv(t)
		for n := 1; n <= 11; n++ {
			dec, err := e.store.DecideAndPersist(validInput(n), 1)
			if err != nil {
				t.Fatalf("accept %d: %v", n, err)
			}
			if dec.Kind != DecisionAccept {
				t.Fatalf("accept %d kind = %v, want Accept", n, dec.Kind)
			}
		}
		dec, err := e.store.DecideAndPersist(validInput(12), 1)
		if err != nil {
			t.Fatal(err)
		}
		if dec.Kind != DecisionPaused {
			t.Fatalf("kind = %v, want Paused at max_parallel+10 in flight", dec.Kind)
		}
	})
}

func TestStateMachineGuards(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	if err := e.store.MarkRunning(jobID(99)); err == nil {
		t.Errorf("MarkRunning unknown job succeeded")
	}
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	if err := e.store.MarkRunning(rec.JobID); err == nil {
		t.Errorf("second MarkRunning succeeded (must be received->running only)")
	}
	res := successResult(rec.JobID, baseTime, baseTime)
	if err := e.store.PersistTerminal(rec.JobID, res, 3); err != nil {
		t.Fatal(err)
	}
	got, _ := e.store.Get(rec.JobID)
	if got.State != StateCompleted || got.CatalogueVersion != 3 || got.StartedAt == nil {
		t.Errorf("terminal record wrong: %+v", got)
	}
	if err := e.store.PersistTerminal(rec.JobID, res, 3); err == nil {
		t.Errorf("second PersistTerminal succeeded (terminal has no exit)")
	}
	if err := e.store.MarkRunning(rec.JobID); err == nil {
		t.Errorf("MarkRunning on terminal succeeded")
	}
	// Rejected from received: started_at stays null.
	rec2 := e.accept(t, 2)
	rej := Result{JobID: rec2.JobID, Status: "rejected", ExitCode: 3,
		StartedAt: formatRecordTime(baseTime), FinishedAt: formatRecordTime(baseTime),
		Data: nil, AgentVersion: "0.1.0-test",
		Error: &ResultError{Code: rejection.CodePolicySensitiveNotAuthorised, Message: "sensitive command refused by local policy"}}
	if err := e.store.PersistTerminal(rec2.JobID, rej, 0); err != nil {
		t.Fatal(err)
	}
	got2, _ := e.store.Get(rec2.JobID)
	if got2.State != StateRejected || got2.StartedAt != nil || got2.RejectionCode != rejection.CodePolicySensitiveNotAuthorised {
		t.Errorf("rejected record wrong: %+v started=%v", got2, got2.StartedAt)
	}
	// Everything revalidates from disk.
	e.reopen(t)
}

func TestPersistFailureModes(t *testing.T) {
	t.Run("received persist failure degrades without record", func(t *testing.T) {
		e := newTestEnv(t)
		e.store.persistHook = func(point string, rec *Record) error {
			if point == "beforeRename" {
				return errors.New("test: disk full")
			}
			return nil
		}
		_, err := e.store.DecideAndPersist(validInput(1), 1)
		if err == nil {
			t.Fatalf("Decide succeeded despite persist failure")
		}
		if !e.store.Degraded() {
			t.Errorf("store not degraded after received persist failure")
		}
		if _, serr := os.Stat(e.store.RecordPath(jobID(1))); !os.IsNotExist(serr) {
			t.Errorf("record file exists after failed received persist")
		}
		// Degraded refusals carry the Degraded decision.
		dec, derr := e.store.DecideAndPersist(validInput(2), 1)
		if derr != nil || dec.Kind != DecisionDegraded {
			t.Errorf("degraded decision = %v/%v, want Degraded", dec.Kind, derr)
		}
		e.store.persistHook = nil
		e.store.ClearDegraded()
		if _, err := e.store.DecideAndPersist(validInput(1), 1); err != nil {
			t.Errorf("accept after recovery failed: %v", err)
		}
	})
	t.Run("running persist failure leaves received on disk", func(t *testing.T) {
		e := newTestEnv(t)
		rec := e.accept(t, 1)
		e.store.persistHook = func(point string, r *Record) error {
			if point == "beforeRename" && r.State == StateRunning {
				return errors.New("test: disk full")
			}
			return nil
		}
		if err := e.store.MarkRunning(rec.JobID); err == nil {
			t.Fatalf("MarkRunning succeeded despite persist failure")
		}
		got, _ := e.store.Get(rec.JobID)
		if got.State != StateReceived {
			t.Errorf("cached state = %q, want reloaded received", got.State)
		}
		e.store.persistHook = nil
		// Fresh instance sees the same durable received record.
		s2 := e.reopen(t)
		got2, _ := s2.Get(rec.JobID)
		if got2.State != StateReceived {
			t.Errorf("disk state = %q, want received", got2.State)
		}
	})
	t.Run("terminal persist failure leaves running on disk", func(t *testing.T) {
		e := newTestEnv(t)
		rec := e.accept(t, 1)
		if err := e.store.MarkRunning(rec.JobID); err != nil {
			t.Fatal(err)
		}
		e.store.persistHook = func(point string, r *Record) error {
			if point == "beforeRename" && Terminal(r.State) {
				return errors.New("test: disk full")
			}
			return nil
		}
		res := successResult(rec.JobID, baseTime, baseTime)
		if err := e.store.PersistTerminal(rec.JobID, res, 1); err == nil {
			t.Fatalf("PersistTerminal succeeded despite failure")
		}
		got, _ := e.store.Get(rec.JobID)
		if got.State != StateRunning {
			t.Errorf("cached state = %q, want reloaded running", got.State)
		}
	})
}

func TestDuplicateInOneBatchStoreLevel(t *testing.T) {
	e := newTestEnv(t)
	first, err := e.store.DecideAndPersist(validInput(1), 1)
	if err != nil || first.Kind != DecisionAccept {
		t.Fatalf("first = %v/%v", first.Kind, err)
	}
	// Same batch, second occurrence (f step 7 catches this in
	// production; the store decision is the cross-poll analogue).
	second, err := e.store.DecideAndPersist(validInput(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	if second.Kind != DecisionDuplicateInFlight {
		t.Fatalf("second kind = %v, want DuplicateInFlight", second.Kind)
	}
	// Complete, then a third redelivery in a later batch.
	if err := e.store.MarkRunning(first.Record.JobID); err != nil {
		t.Fatal(err)
	}
	res := successResult(first.Record.JobID, baseTime, baseTime)
	if err := e.store.PersistTerminal(first.Record.JobID, res, 1); err != nil {
		t.Fatal(err)
	}
	third, err := e.store.DecideAndPersist(validInput(1), 1)
	if err != nil {
		t.Fatal(err)
	}
	if third.Kind != DecisionDuplicateTerminal {
		t.Fatalf("third kind = %v, want DuplicateTerminal", third.Kind)
	}
}

func TestRecordSizeCapOnWrite(t *testing.T) {
	e := &testEnv{dir: t.TempDir(), clock: &testClock{t: baseTime}, stderr: &bytes.Buffer{}}
	s, err := Open(Config{StateDir: e.dir, MachineID: testMachineID, MaxRecordBytes: 1024,
		Now: e.clock.now, Stderr: e.stderr})
	if err != nil {
		t.Fatal(err)
	}
	e.store = s
	rec := e.accept(t, 1)
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	big := successResult(rec.JobID, baseTime, baseTime)
	big.Stdout = strings.Repeat("x", 4096)
	if err := e.store.PersistTerminal(rec.JobID, big, 1); err == nil {
		t.Fatalf("PersistTerminal succeeded beyond per-record cap")
	}
}

// CI correction round 3: a transient persist failure (e.g. a
// Windows sharing violation under load) is retried and must
// not latch the store degraded when it then succeeds.
func TestPersistTransientFailureRetries(t *testing.T) {
	e := newTestEnv(t)
	failures := 0
	e.store.persistHook = func(point string, rec *Record) error {
		if point == "beforeRename" && failures < 2 {
			failures++
			return errors.New("test: transient lock")
		}
		return nil
	}
	dec, err := e.store.DecideAndPersist(validInput(1), 1)
	if err != nil || dec.Kind != DecisionAccept {
		t.Fatalf("decide = %v/%v, want Accept after transient retries", dec.Kind, err)
	}
	if failures != 2 {
		t.Fatalf("hook failures = %d, want 2 (one per failed attempt)", failures)
	}
	if e.store.Degraded() {
		t.Error("store degraded after recovered transient persist failure")
	}
	e.store.persistHook = nil
}

// CI correction round 3: duplicate decisions are read-only and
// must resolve even while the store is degraded (a redelivery
// of a known job must not wedge in the degraded refusal loop),
// while genuinely new admissions still refuse Degraded.
func TestDegradedDuplicateDecisions(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 1)
	e.store.MarkDegraded()
	dec, err := e.store.DecideAndPersist(validInput(1), 1)
	if err != nil || dec.Kind != DecisionDuplicateInFlight {
		t.Fatalf("in-flight duplicate under degraded = %v/%v, want DuplicateInFlight", dec.Kind, err)
	}
	if err := e.store.MarkRunning(rec.JobID); err != nil {
		t.Fatal(err)
	}
	if err := e.store.PersistTerminal(rec.JobID, successResult(rec.JobID, baseTime, baseTime), 1); err != nil {
		t.Fatal(err)
	}
	dec, err = e.store.DecideAndPersist(validInput(1), 1)
	if err != nil || dec.Kind != DecisionDuplicateTerminal {
		t.Fatalf("terminal duplicate under degraded = %v/%v, want DuplicateTerminal", dec.Kind, err)
	}
	dec, err = e.store.DecideAndPersist(validInput(2), 1)
	if err != nil || dec.Kind != DecisionDegraded {
		t.Fatalf("new admission under degraded = %v/%v, want Degraded", dec.Kind, err)
	}
}
