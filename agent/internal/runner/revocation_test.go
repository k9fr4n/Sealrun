package runner

import (
	"context"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Issue #45: execution-start revocation re-check for
// queued jobs (admitted before a revocation, started after
// it is treated as not admitted).

func TestRunJobExecutionStartRevokedJobSigning(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	cfg := f.config(registryWith(t, &fakeCommand{id: "system.info"}), "{}")
	cfg.RevocationRevoked = func(role, keyID string) bool {
		return role == "job-signing"
	}
	r := New(cfg)
	req := jobReq("system.info", "{}")
	req.SignerKeyID = "any-admitted-key-id"
	out := r.RunJob(context.Background(), req)
	assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeTrustAnchorRevoked)
	if out.Event != "rejection" {
		t.Errorf("event = %q, want rejection", out.Event)
	}
}

func TestRunJobExecutionStartRevokedCatalogueSigner(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	cfg := f.config(registryWith(t, &fakeCommand{id: "system.info"}), "{}")
	cfg.RevocationRevoked = func(role, keyID string) bool {
		return role == "catalogue"
	}
	r := New(cfg)
	out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
	assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeTrustAnchorRevoked)
}

func TestRunJobExecutionStartReadOnlyStale(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	cfg := f.config(registryWith(t, &fakeCommand{id: "system.info"}), "{}")
	cfg.ReadOnlyOK = func() bool { return false }
	r := New(cfg)
	out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
	assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeTrustStoreInvalid)
}
