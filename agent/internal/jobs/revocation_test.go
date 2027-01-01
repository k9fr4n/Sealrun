package jobs

import (
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Issue #45 amendment J precedence tests at the jobs
// pipeline: unknown and signature-invalid beat revoked;
// revoked beats expiry/policy/parameters, the 72-hour
// grace, and staleness; the sensitive freshness gate sits
// after operator verification and before reservation.

func TestRevocationJobSigningRevokedBeatsExpiry(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	jobKeyID := keyIDOf(jobSigningTestKey())
	e.revocationRevoked = func(role, keyID string) bool {
		return role == "job-signing" && keyID == jobKeyID
	}
	// The job is also expired (step 6); revocation must win.
	expired := e.validEnvelope(t, func(m map[string]any) {
		now := e.nowFn()
		m["issued_at"] = now.Add(-900 * time.Second).UTC().Format(time.RFC3339)
		m["expires_at"] = now.Add(-60 * time.Second).UTC().Format(time.RFC3339)
	})
	e.serveEnvelopes(t, expired)
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeTrustAnchorRevoked)
}

func TestRevocationUnknownKeyBeatsRevoked(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	unknown := unknownTestKey()
	e.revocationRevoked = func(role, keyID string) bool {
		return role == "job-signing" && keyID == keyIDOf(unknown)
	}
	e.serveEnvelopes(t, e.jobEnvelope(t, nil, unknown))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeJobUnknownKey)
}

func TestRevocationSignatureInvalidBeatsRevoked(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	jobKeyID := keyIDOf(jobSigningTestKey())
	e.revocationRevoked = func(role, keyID string) bool {
		return role == "job-signing" && keyID == jobKeyID
	}
	env := string(e.validEnvelope(t, nil))
	// Flip one base64 character of the signature.
	idx := strings.Index(env, `"sig":"`)
	if idx < 0 {
		t.Fatalf("signature not found in envelope %s", env)
	}
	pos := idx + len(`"sig":"`)
	repl := byte('A')
	if env[pos] == 'A' {
		repl = 'B'
	}
	tampered := env[:pos] + string(repl) + env[pos+1:]
	e.serveEnvelopes(t, []byte(tampered))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeJobSignatureInvalid)
}

func TestRevocationCatalogueSignerRevoked(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	catID := catalogue.KeyID(pubOf(e.catKey))
	e.revocationRevoked = func(role, keyID string) bool {
		return role == "catalogue" && keyID == catID
	}
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeTrustAnchorRevoked)
}

func TestRevocationCatalogueRevokedBeatsGrace(t *testing.T) {
	e, notAfter := graceEnv(t, true, false)
	catID := catalogue.KeyID(pubOf(e.catKey))
	e.revocationRevoked = func(role, keyID string) bool {
		return role == "catalogue" && keyID == catID
	}
	// Inside the 72-hour grace the job would otherwise be
	// admitted (see TestGraceHour71ReadOnlyAccepted).
	e.setNow(notAfter.Add(71 * time.Hour))
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeTrustAnchorRevoked)
}

func TestRevocationReadOnlyFreshnessGate(t *testing.T) {
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.readOnlyFresh = func() bool { return false }
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeTrustStoreInvalid)
}

func TestRevocationOperatorKeyRevokedByList(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	opID := keyIDOf(operatorTestKey())
	e.revocationRevoked = func(role, keyID string) bool {
		return role == "operator" && keyID == opID
	}
	authEnv := signAuthBound(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeTrustAnchorRevoked)
	assertNothingDispatched(t, e, fake)
	if e.operatorReplay.Count() != 0 {
		t.Errorf("replay records = %d, want 0 (revoked before reservation)", e.operatorReplay.Count())
	}
}

func TestRevocationSensitiveFreshnessGateBeforeReservation(t *testing.T) {
	e := newEnv(t)
	fake := setupSensitive(t, e)
	fresh := false
	e.sensitiveFresh = func() bool { return fresh }
	authEnv := signAuthBound(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeTrustStoreInvalid)
	assertNothingDispatched(t, e, fake)
	if e.operatorReplay.Count() != 0 {
		t.Fatalf("replay records = %d, want 0 (gate before reservation)", e.operatorReplay.Count())
	}
	// The authorisation was not burned: once fresh data
	// arrives the same delivery verifies and dispatches.
	fresh = true
	e.serveEnvelopes(t, sensitiveJobEnvelope(t, e, authEnv, nil))
	pollOnceExpect(t, e)
	if got := len(fake.received()); got != 1 {
		t.Fatalf("next stage received %d, want 1 after freshness recovered", got)
	}
}
