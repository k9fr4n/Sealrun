package servicerestart

import (
	"context"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func chainErr() error {
	return &auditchain.Error{File: "audit.log", Line: 1, Seq: 1, Reason: auditchain.ReasonHashMismatch}
}

// Phase 3 pre-dispatch gate: a chain-invalid audit check
// refuses dispatch, fabricates no result, leaves the record
// non-terminal, and fires the chain-broken signal.
func TestExecutorChainInvalidGateRefusesDispatch(t *testing.T) {
	e := newTestEnv(t)
	fired := false
	e.exec.cfg.AuditCheck = func() error { return chainErr() }
	e.exec.cfg.OnChainInvalid = func() { fired = true }
	err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive())
	if rejection.CodeOf(err) != rejection.CodeAuditChainInvalid {
		t.Fatalf("ReceiveSensitive err = %v, want audit_chain_invalid", err)
	}
	if e.client.calls() != 0 {
		t.Errorf("helper dispatched on broken chain: calls = %d, want 0", e.client.calls())
	}
	if !fired {
		t.Error("OnChainInvalid not fired")
	}
	rec, ok := e.store.Get(testJobID)
	if !ok {
		t.Fatal("admitted record missing")
	}
	if rec.Result != nil || rec.AuditRecorded {
		t.Errorf("record fabricated a result on gate refusal: %+v", rec.Result)
	}
	if len(e.enqueued) != 0 {
		t.Error("result enqueued on gate refusal")
	}
	_ = audit.EventAuditCheckpoint
}

// Phase 3 held result: dispatch happened (detection is after
// dispatch, honestly), the outcome append fails chain-invalid,
// and the result is held in job state: not enqueued, not
// marked audited, signal fired.
func TestExecutorChainInvalidResultHeld(t *testing.T) {
	e := newTestEnv(t)
	fired := false
	e.exec.cfg.AuditWrite = func(ev audit.Event) error { return chainErr() }
	e.exec.cfg.OnChainInvalid = func() { fired = true }
	if err := e.exec.ReceiveSensitive(context.Background(), testVerifiedSensitive()); err != nil {
		t.Fatalf("ReceiveSensitive: %v", err)
	}
	if e.client.calls() != 1 {
		t.Errorf("helper calls = %d, want 1 (dispatched before detection)", e.client.calls())
	}
	if !fired {
		t.Error("OnChainInvalid not fired")
	}
	if len(e.enqueued) != 0 {
		t.Error("held result was enqueued for transmission")
	}
	rec, ok := e.store.Get(testJobID)
	if !ok || rec.Result == nil {
		t.Fatalf("terminal record missing: ok=%v rec=%+v", ok, rec)
	}
	if rec.AuditRecorded {
		t.Error("held result marked audit_recorded")
	}
}
