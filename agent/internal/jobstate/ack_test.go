package jobstate

import (
	"testing"
	"time"
)

// TestMarkResultAckedAndListUnacknowledged covers the result
// sibling's minimal store extension: result_acked_at written only
// through MarkResultAcked, idempotent, durable across reopen,
// gated by terminal state and timestamp consistency, and the
// FIFO unacknowledged listing reconciliation consumes.
func TestMarkResultAckedAndListUnacknowledged(t *testing.T) {
	e := newTestEnv(t)
	e.completeSuccess(t, 1)
	e.completeSuccess(t, 2)
	e.completeSuccess(t, 3)
	e.accept(t, 4) // received, non-terminal

	// Unacknowledged lists terminal records only, FIFO by
	// (finished_at, job_id).
	unacked := e.store.ListUnacknowledged()
	if len(unacked) != 3 {
		t.Fatalf("unacked = %d, want 3 terminal records", len(unacked))
	}
	for i, rec := range unacked {
		if rec.JobID != jobID(i+1) {
			t.Errorf("unacked[%d] = %s, want FIFO %s", i, rec.JobID, jobID(i+1))
		}
		if rec.ResultAckedAt != nil {
			t.Errorf("unacked record carries result_acked_at")
		}
	}

	// Ack before finished_at is refused and changes nothing.
	rec1, _ := e.store.Get(jobID(1))
	finishedAt, _ := parseRecordTime(*rec1.FinishedAt)
	if err := e.store.MarkResultAcked(jobID(1), finishedAt.Add(-time.Second)); err == nil {
		t.Fatal("ack before finished_at succeeded, want refusal")
	}
	if rec, _ := e.store.Get(jobID(1)); rec.ResultAckedAt != nil {
		t.Fatal("refused ack was persisted")
	}

	// Non-terminal and unknown jobs are refused.
	if err := e.store.MarkResultAcked(jobID(4), finishedAt.Add(time.Hour)); err == nil {
		t.Error("ack of received record succeeded, want refusal")
	}
	if err := e.store.MarkResultAcked(jobID(99), finishedAt.Add(time.Hour)); err == nil {
		t.Error("ack of unknown job succeeded, want refusal")
	}

	// Happy path: persisted, listed no longer, idempotent (the
	// first timestamp wins), durable across reopen.
	ackAt := finishedAt.Add(time.Minute)
	if err := e.store.MarkResultAcked(jobID(1), ackAt); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if err := e.store.MarkResultAcked(jobID(1), ackAt.Add(time.Hour)); err != nil {
		t.Fatalf("second ack must be an idempotent no-op: %v", err)
	}
	rec, _ := e.store.Get(jobID(1))
	if rec.ResultAckedAt == nil || *rec.ResultAckedAt != formatRecordTime(ackAt) {
		t.Errorf("result_acked_at = %v, want %s (first wins)", rec.ResultAckedAt, formatRecordTime(ackAt))
	}
	if updated, _ := parseRecordTime(rec.UpdatedAt); updated.Before(ackAt) {
		t.Errorf("updated_at %s is before result_acked_at %s", rec.UpdatedAt, formatRecordTime(ackAt))
	}
	if got := len(e.store.ListUnacknowledged()); got != 2 {
		t.Errorf("unacked after ack = %d, want 2", got)
	}
	e2 := e.reopen(t)
	rec2, ok := e2.Get(jobID(1))
	if !ok || rec2.ResultAckedAt == nil || *rec2.ResultAckedAt != formatRecordTime(ackAt) {
		t.Errorf("ack not durable across reopen: %+v ok=%v", rec2.ResultAckedAt, ok)
	}
	if got := len(e2.ListUnacknowledged()); got != 2 {
		t.Errorf("unacked after reopen = %d, want 2", got)
	}
}

// TestPruningHonoursResultAckedAt: an unacknowledged terminal
// record is never pruned even past both retention edges and
// under cap pressure; once acknowledged it prunes under the
// existing g rule. (Eligibility itself is covered in
// store_test.go; this pins the ack interaction through the new
// writer.)
func TestPruningHonoursResultAckedAt(t *testing.T) {
	e := newTestEnv(t)
	e.completeSuccess(t, 1)
	rec, _ := e.store.Get(jobID(1))
	finishedAt, _ := parseRecordTime(*rec.FinishedAt)

	// 31 days past finish and expiry: still not prunable while
	// unacknowledged (the ack gate in the internal eligibility
	// rule Prune uses), regardless of the clock.
	e.clock.set(finishedAt.Add(31 * 24 * time.Hour))
	if eligible(rec, e.clock.now()) {
		t.Fatal("unacknowledged record is pruning-eligible; ack gate broken")
	}
	if n, err := e.store.Prune(); err != nil || n != 0 {
		t.Fatalf("prune at no cap pressure = %d, %v; want 0, nil", n, err)
	}
	if err := e.store.MarkResultAcked(jobID(1), e.clock.now()); err != nil {
		t.Fatal(err)
	}
	acked, _ := e.store.Get(jobID(1))
	if !eligible(acked, e.clock.now()) {
		t.Error("acknowledged record past both edges must be eligible")
	}
}
