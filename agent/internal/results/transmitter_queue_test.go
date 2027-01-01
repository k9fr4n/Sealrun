package results

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// TestQueueFullTransitionHysteresisAndPendingInRecord fills the
// pinned 128-entry bound with real records, proves the single
// result_queue_full transition audit, the fetching pause, that no
// unacknowledged result is ever dropped (the 129th pends in its
// record), and the <=96/<=48MiB resume hysteresis, then drains.
func TestQueueFullTransitionHysteresisAndPendingInRecord(t *testing.T) {
	env := newTestEnv(t)
	views := make([]RecordView, 0, MaxQueueEntries+1)
	for i := 1; i <= MaxQueueEntries+1; i++ {
		jobID := fixtureJobID(i)
		finished := fixtureBase.Add(time.Duration(i) * time.Second)
		views = append(views, env.makeTerminal(t, jobID, finished,
			successResult(jobID, finished.Add(-2*time.Second), finished, `{"os":"linux"}`)))
	}
	poster := &scriptedPoster{} // stored acks when run
	tx := env.newTransmitter(poster)
	if err := tx.Reconcile(); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if got := tx.queue.Count(); got != MaxQueueEntries {
		t.Fatalf("entries after reconcile = %d, want %d", got, MaxQueueEntries)
	}
	last := fixtureJobID(MaxQueueEntries + 1)
	if _, _, _, ok := queueEntryState(t, env.queueDir, last); ok {
		t.Fatalf("129th result must pend in its record, not the queue")
	}
	if !tx.FetchPaused() {
		t.Fatalf("fetching must pause at queue full")
	}
	entries := transmissionEntries(readAuditEntries(t, env.auditPath), last)
	if len(entries) != 1 || entries[0].Status != "rejected" ||
		entries[0].ReasonCode != "result_queue_full" || entries[0].ExitCode != 3 ||
		entries[0].SignerKeyID != env.keyID || entries[0].DurationMs != 0 ||
		len(entries[0].ParameterNames) != 0 || entries[0].ParametersSHA256 != "" {
		t.Fatalf("queue-full audit wrong: %+v", entries)
	}
	// Another enqueue attempt while full: no second audit.
	if err := tx.Enqueue(views[0]); err == nil {
		// views[0] already queued (no-op nil path) — use the
		// pending job itself for the refusal assertion.
		if err := tx.Enqueue(views[len(views)-1]); err == nil {
			t.Fatalf("enqueue beyond bound must refuse")
		}
	}
	if n := len(transmissionEntries(readAuditEntries(t, env.auditPath), "")); n != 1 {
		t.Fatalf("transmission audits = %d, want exactly 1 queue-full entry", n)
	}

	// Hysteresis, deterministically, without the loop: deleting
	// down to 97 entries keeps fetching paused; at 96 it resumes
	// (stderr diagnostic, no audit).
	tx.mu.Lock()
	for tx.queue.Count() > 97 {
		jobID := ""
		for id := range tx.queue.entries {
			jobID = id
			break
		}
		if err := tx.queue.removeEntry(jobID); err != nil {
			t.Fatal(err)
		}
	}
	tx.maybeResumeQueueFullLocked()
	if !tx.fetchPaused {
		t.Fatalf("fetching resumed at 97 entries; hysteresis is <=96")
	}
	for id := range tx.queue.entries {
		if err := tx.queue.removeEntry(id); err != nil {
			t.Fatal(err)
		}
		break
	}
	tx.maybeResumeQueueFullLocked()
	if tx.fetchPaused {
		t.Fatalf("fetching still paused at %d entries; want resumed at <=96", tx.queue.Count())
	}
	tx.mu.Unlock()
	if tx.FetchPaused() {
		t.Fatalf("fetching still paused after hysteresis resume")
	}
	if !strings.Contains(env.stderr.String(), "job fetching resumed") {
		t.Errorf("resume must be a stderr diagnostic, stderr=%q", env.stderr.String())
	}
	// NOTE: the manual deletions above removed two entries whose
	// records remain unacknowledged; reconciliation in the run
	// below re-enqueues them (nothing was dropped).
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); tx.Run(ctx) }()
	defer func() { cancel(); <-done }()
	waitForResultsCond(t, "all 129 acked after drain", func() bool {
		for i := 1; i <= MaxQueueEntries+1; i++ {
			if !env.acked(fixtureJobID(i)) {
				return false
			}
		}
		return true
	})
	// The acknowledgement is persisted before its success audit
	// entry is appended (and fsynced), so poll for the audit too
	// instead of reading the file exactly once.
	waitForResultsCond(t, "pending job success audit", func() bool {
		for _, ev := range transmissionEntries(readAuditEntries(t, env.auditPath), last) {
			if ev.Status == "success" {
				return true
			}
		}
		return false
	})
	// The pending job carries two queue-full transition audits
	// (the manual hysteresis resume above is a genuine second
	// transition into full once pendings refill the queue) plus
	// its acknowledgement success audit.
	lastEntries := transmissionEntries(readAuditEntries(t, env.auditPath), last)
	fullAudits, successAudits := 0, 0
	for _, ev := range lastEntries {
		if ev.ReasonCode == "result_queue_full" {
			fullAudits++
		}
		if ev.Status == "success" {
			successAudits++
		}
	}
	if fullAudits != 2 || successAudits != 1 {
		t.Errorf("pending job audits: full=%d success=%d, want 2/1 (%+v)", fullAudits, successAudits, lastEntries)
	}
}

// TestReconciliationTable covers all seven pinned rows, each as a
// named subtest over real records and a real queue directory.
func TestReconciliationTable(t *testing.T) {
	t.Run("terminal unacked absent enqueues", func(t *testing.T) {
		env := newTestEnv(t)
		jobID := fixtureJobID(1)
		env.makeTerminal(t, jobID, fixtureBase,
			successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
		tx := env.newTransmitter(&scriptedPoster{})
		if err := tx.Reconcile(); err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok := queueEntryState(t, env.queueDir, jobID); !ok {
			t.Errorf("reconcile did not enqueue the pending terminal record")
		}
	})

	t.Run("queued present transmits per schedule", func(t *testing.T) {
		env := newTestEnv(t)
		jobID := fixtureJobID(1)
		env.makeTerminal(t, jobID, fixtureBase,
			successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
		poster1 := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
			return Response{StatusCode: 500, Body: []byte(`{}`)}, nil
		}}
		cancel, done := env.runTransmitter(poster1)
		waitForResultsCond(t, "first attempt", func() bool { return env.entryAttempts(jobID) >= 1 })
		cancel()
		<-done
		poster1Bodies := poster1.bodies(jobID)

		poster2 := &scriptedPoster{}
		cancel2, done2 := env.runTransmitter(poster2)
		defer func() { cancel2(); <-done2 }()
		waitForResultsCond(t, "acked after restart", func() bool { return env.acked(jobID) })
		bodies2 := poster2.bodies(jobID)
		if len(bodies2) == 0 || len(poster1Bodies) == 0 || string(bodies2[0]) != string(poster1Bodies[0]) {
			t.Errorf("restart must resend stored envelope bytes verbatim")
		}
	})

	t.Run("conflict present is operator only", func(t *testing.T) {
		env := newTestEnv(t)
		jobID := fixtureJobID(1)
		env.makeTerminal(t, jobID, fixtureBase,
			successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
		poster1 := &scriptedPoster{handler: func(id string, b []byte, n int) (Response, error) {
			return conflictAckResponse(id, b), nil
		}}
		cancel, done := env.runTransmitter(poster1)
		waitForResultsCond(t, "conflict persisted", func() bool {
			state, _, _, ok := queueEntryState(t, env.queueDir, jobID)
			return ok && state == QueueConflict
		})
		cancel()
		<-done

		poster2 := &scriptedPoster{}
		tx2 := env.newTransmitter(poster2)
		if err := tx2.Reconcile(); err != nil {
			t.Fatal(err)
		}
		ctx2, cancel2 := context.WithCancel(context.Background())
		done2 := make(chan struct{})
		go func() { defer close(done2); tx2.Run(ctx2) }()
		defer func() { cancel2(); <-done2 }()
		// Give the restarted loop a bounded chance via a second
		// job's acknowledgement as the liveness signal.
		job2 := fixtureJobID(2)
		view2 := env.makeTerminal(t, job2, fixtureBase.Add(time.Minute),
			successResult(job2, fixtureBase.Add(58*time.Second), fixtureBase.Add(time.Minute), `{"os":"linux"}`))
		if err := tx2.Enqueue(view2); err != nil {
			t.Fatal(err)
		}
		waitForResultsCond(t, "second job acked", func() bool { return env.acked(job2) })
		if poster2.count(jobID) != 0 {
			t.Errorf("conflict entry retransmitted after restart (%d POSTs)", poster2.count(jobID))
		}
		if env.acked(jobID) {
			t.Errorf("conflict record must stay unacknowledged")
		}
	})

	t.Run("acked present deletes and transmits nothing", func(t *testing.T) {
		env := newTestEnv(t)
		jobID := fixtureJobID(1)
		view := env.makeTerminal(t, jobID, fixtureBase,
			successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
		tx := env.newTransmitter(&scriptedPoster{})
		if err := tx.Reconcile(); err != nil {
			t.Fatal(err)
		}
		if err := tx.Enqueue(view); err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok := queueEntryState(t, env.queueDir, jobID); !ok {
			t.Fatal("entry missing before ack")
		}
		// Simulate ack persisted, then crash before deletion.
		if err := env.store.MarkResultAcked(jobID, fixtureBase.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		poster := &scriptedPoster{}
		tx2 := env.newTransmitter(poster)
		if err := tx2.Reconcile(); err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok := queueEntryState(t, env.queueDir, jobID); ok {
			t.Errorf("acked-present entry must be deleted by reconciliation")
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); tx2.Run(ctx) }()
		cancel()
		<-done
		if poster.count("") != 0 {
			t.Errorf("acknowledged result retransmitted (%d POSTs)", poster.count(""))
		}
	})

	t.Run("acked absent is nothing", func(t *testing.T) {
		env := newTestEnv(t)
		jobID := fixtureJobID(1)
		env.makeTerminal(t, jobID, fixtureBase,
			successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
		if err := env.store.MarkResultAcked(jobID, fixtureBase.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		poster := &scriptedPoster{}
		tx := env.newTransmitter(poster)
		if err := tx.Reconcile(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); tx.Run(ctx) }()
		cancel()
		<-done
		if poster.count("") != 0 {
			t.Errorf("acked-absent produced %d POSTs", poster.count(""))
		}
	})

	t.Run("orphan entry fails closed", func(t *testing.T) {
		env := newTestEnv(t)
		jobID := fixtureJobID(1)
		view := env.makeTerminal(t, jobID, fixtureBase,
			successResult(jobID, fixtureBase.Add(-2*time.Second), fixtureBase, `{"os":"linux"}`))
		tx := env.newTransmitter(&scriptedPoster{})
		if err := tx.Reconcile(); err != nil {
			t.Fatal(err)
		}
		if err := tx.Enqueue(view); err != nil {
			t.Fatal(err)
		}
		// Remove the job record from disk and reopen the store:
		// the queue entry is now an orphan.
		recordPath := filepath.Join(env.stateDir, jobstate.JobsDirName, jobID+".json")
		if err := os.Remove(recordPath); err != nil {
			t.Fatal(err)
		}
		store2, err := jobstate.Open(jobstate.Config{
			StateDir: env.stateDir, MachineID: env.machineID,
			Now: env.clock.Now, Stderr: env.stderr,
		})
		if err != nil {
			t.Fatal(err)
		}
		env.store = store2
		poster := &scriptedPoster{}
		tx2 := env.newTransmitter(poster)
		err = tx2.Reconcile()
		if err == nil || !strings.Contains(err.Error(), rejection.CodeJobStateInvalid) {
			t.Fatalf("orphan reconcile err = %v, want job_state_invalid", err)
		}
		if !tx2.FetchPaused() {
			t.Errorf("orphan must pause fetching fail-closed")
		}
		if _, _, _, ok := queueEntryState(t, env.queueDir, jobID); !ok {
			t.Errorf("orphan entry must not be deleted")
		}
		if poster.count("") != 0 {
			t.Errorf("orphan entry must never be transmitted")
		}
		if err := tx2.Enqueue(view); err == nil {
			t.Errorf("Enqueue while invalid-paused must be refused")
		}
	})

	t.Run("non-terminal present fails closed", func(t *testing.T) {
		env := newTestEnv(t)
		jobID := fixtureJobID(1)
		env.clock.Set(fixtureBase)
		in := jobstate.Input{
			JobID: jobID, MachineID: env.machineID, CommandID: "system.info",
			Nonce: strings.Repeat("a", 64), PayloadSHA256: strings.Repeat("b", 64),
			SignerKeyID: strings.Repeat("c", 64), CatalogueVersion: 1,
			IssuedAt: fixtureBase.Add(-time.Hour), ExpiresAt: fixtureBase.Add(time.Hour),
		}
		if _, err := env.store.DecideAndPersist(in, 0); err != nil {
			t.Fatal(err)
		}
		// Craft a syntactically valid, correctly signed entry for
		// the non-terminal job (impossible by construction in
		// production; the loader must still fail closed).
		payload := Payload{
			ProtocolVersion:  ProtocolVersion,
			JobID:            jobID,
			MachineID:        env.machineID,
			CommandID:        "system.info",
			CatalogueVersion: 1,
			Status:           "success",
			ExitCode:         0,
			StartedAt:        formatUTC(fixtureBase.Add(-2 * time.Second)),
			FinishedAt:       formatUTC(fixtureBase),
			Data:             json.RawMessage(`{"os":"linux"}`),
			AgentVersion:     fixtureAgentVersion,
		}
		raw, err := marshalPayload(payload)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := signEnvelope(env.priv, env.pub, raw)
		if err != nil {
			t.Fatal(err)
		}
		entry := &Entry{
			SchemaVersion:    QueueSchemaVersion,
			JobID:            jobID,
			MachineID:        env.machineID,
			CommandID:        "system.info",
			CatalogueVersion: 1,
			ResultSHA256:     payloadSHA256(raw),
			Envelope:         append(json.RawMessage(nil), envelope...),
			State:            QueueQueued,
			QueuedAt:         formatUTC(fixtureBase),
			FinishedAt:       formatUTC(fixtureBase),
			NextAttemptAt:    formatUTC(fixtureBase),
		}
		if err := os.MkdirAll(env.queueDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(env.queueDir, jobID+".json"), MarshalEntry(entry), 0o600); err != nil {
			t.Fatal(err)
		}
		poster := &scriptedPoster{}
		tx := env.newTransmitter(poster)
		err = tx.Reconcile()
		if err == nil || !strings.Contains(err.Error(), rejection.CodeJobStateInvalid) {
			t.Fatalf("non-terminal-present reconcile err = %v, want job_state_invalid", err)
		}
		if !tx.FetchPaused() {
			t.Errorf("non-terminal-present must pause fetching fail-closed")
		}
		if _, _, _, ok := queueEntryState(t, env.queueDir, jobID); !ok {
			t.Errorf("entry must not be deleted on fail-closed")
		}
		if poster.count("") != 0 {
			t.Errorf("entry for non-terminal record must never be transmitted")
		}
	})
}
