package renewal

import (
	"context"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Issue #45 amendment F: the revocation guard runs before
// any renewal attempt and again before commit.

func TestRevocationGuardBlocksRenewalAttempt(t *testing.T) {
	stateDir, mgr, fx, _, _, _ := setup(t)
	called := 0
	mgr.revocationGuard = func(serialCanon, machineID string) bool { return true }
	mgr.onOwnRevoked = func() { called++ }
	mgr.CheckDue(context.Background())
	if fx.calls() != 0 {
		t.Fatalf("renew calls = %d, want 0 (guard before POST /v1/renew)", fx.calls())
	}
	if called != 1 {
		t.Fatalf("OnOwnRevoked called %d times, want 1", called)
	}
	gen, err := identity.LoadGeneration(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Number != 0 {
		t.Fatalf("generation = %d, want still 0", gen.Number)
	}
}

func TestRevocationGuardBlocksCandidateCommit(t *testing.T) {
	stateDir, mgr, fx, _, aud, _ := setup(t)
	gen, err := identity.LoadGeneration(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	activeCanon := canonicalSerialOf(gen.Certificate.SerialNumber)
	mgr.revocationGuard = func(serialCanon, machineID string) bool {
		// Active certificate passes; the renewed candidate
		// (any other serial) is already revoked.
		return serialCanon != activeCanon
	}
	mgr.CheckDue(context.Background())
	if fx.calls() != 1 {
		t.Fatalf("renew calls = %d, want 1 (attempt ran, commit refused)", fx.calls())
	}
	gen2, err := identity.LoadGeneration(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if gen2.Number != 0 {
		t.Fatalf("generation = %d after refused commit, want still 0", gen2.Number)
	}
	found := false
	for _, ev := range aud.find("certificate_renewal") {
		if ev.ReasonCode == rejection.CodeCertificateRevoked {
			found = true
		}
	}
	if !found {
		t.Fatalf("no certificate_revoked renewal audit entry: %+v", aud.find("certificate_renewal"))
	}
}
