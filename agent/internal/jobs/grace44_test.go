package jobs

import (
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Issue #44 amendment F grace tests: windowed bundle
// anchors past not_after run a 72-hour read-only grace
// (pre-expiry catalogue only, job expiry inside grace);
// sensitive work always refuses; bootstrap anchors never
// enter grace.

func graceEnv(t *testing.T, catalogueWindow bool, jobWindow bool) (*env, time.Time) {
	t.Helper()
	e := newEnv(t)
	notAfter := testNowTime().Add(10 * 24 * time.Hour)
	e.publishStandard(t, 1)
	if catalogueWindow {
		catID := catalogue.KeyID(pubOf(e.catKey))
		e.catalogueAnchorWindow = func(keyID string) (AnchorWindow, bool) {
			if keyID == catID {
				return AnchorWindow{NotBefore: testNowTime().Add(-24 * time.Hour), NotAfter: notAfter, HasWindow: true}, true
			}
			return AnchorWindow{}, false
		}
	}
	if jobWindow {
		e.jobSigningProvider = func() []JobSigningKey {
			return []JobSigningKey{{
				KeyID:     keyIDOf(jobSigningTestKey()),
				PublicKey: pubOf(jobSigningTestKey()),
				NotBefore: testNowTime().Add(-24 * time.Hour),
				NotAfter:  notAfter,
				HasWindow: true,
			}}
		}
	}
	return e, notAfter
}

func testNowTime() time.Time {
	now, _ := time.Parse(time.RFC3339, testNowText)
	return now
}

func assertSingleRejectionCode(t *testing.T, e *env, code string) {
	t.Helper()
	events := e.faudit.snapshot()
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want exactly 1 rejection", len(events))
	}
	if events[0].ReasonCode != code {
		t.Fatalf("rejection code = %s, want %s", events[0].ReasonCode, code)
	}
	if admitted := e.store.admittedJobs(); len(admitted) != 0 {
		t.Fatalf("store admitted %d jobs, want 0", len(admitted))
	}
}

func TestGraceHour71ReadOnlyAccepted(t *testing.T) {
	e, notAfter := graceEnv(t, true, true)
	e.setNow(notAfter.Add(71 * time.Hour))
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	pollOnceExpect(t, e)
	if admitted := e.store.admittedJobs(); len(admitted) != 1 {
		t.Fatalf("admitted = %d, want 1 (inside 72h grace)", len(admitted))
	}
	if events := e.faudit.snapshot(); len(events) != 0 {
		t.Fatalf("audit events = %+v, want none", events)
	}
}

func TestGraceHour73ReadOnlyRefused(t *testing.T) {
	// Catalogue anchor only: past grace the catalogue
	// refusal fires (with both anchors expired the job-key
	// step-2 refusal would fire first, by pipeline order).
	e, notAfter := graceEnv(t, true, false)
	e.setNow(notAfter.Add(73 * time.Hour))
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeCatalogueUnknownKey)
}

func TestGraceSensitiveAlwaysRefused(t *testing.T) {
	e, notAfter := graceEnv(t, true, true)
	e.setNow(notAfter.Add(time.Hour))
	e.serveEnvelopes(t, e.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "test.sensitive"
	}))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeCatalogueUnknownKey)
}

func TestGraceJobExpiryBeyondWindowRefused(t *testing.T) {
	e, notAfter := graceEnv(t, true, true)
	graceEnd := notAfter.Add(72 * time.Hour)
	// Ten minutes before grace ends: a job expiring after
	// graceEnd (within the job lifetime cap) is refused.
	e.setNow(graceEnd.Add(-10 * time.Minute))
	e.serveEnvelopes(t, e.validEnvelope(t, func(m map[string]any) {
		m["expires_at"] = graceEnd.Add(30 * time.Minute).UTC().Format(time.RFC3339)
	}))
	pollOnceExpect(t, e)
	assertSingleRejectionCode(t, e, rejection.CodeCatalogueUnknownKey)
}

func TestJobSigningGraceOnly(t *testing.T) {
	// Read-only inside job-signing grace: accepted.
	e, notAfter := graceEnv(t, false, true)
	e.setNow(notAfter.Add(time.Hour))
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	pollOnceExpect(t, e)
	if admitted := e.store.admittedJobs(); len(admitted) != 1 {
		t.Fatalf("admitted = %d, want 1", len(admitted))
	}
	// Sensitive inside job-signing grace: refused zero grace.
	e2, notAfter2 := graceEnv(t, false, true)
	e2.setNow(notAfter2.Add(time.Hour))
	e2.serveEnvelopes(t, e2.validEnvelope(t, func(m map[string]any) {
		m["command_id"] = "test.sensitive"
	}))
	pollOnceExpect(t, e2)
	assertSingleRejectionCode(t, e2, rejection.CodeJobUnknownKey)
	// Past job-signing grace: refused at step 2.
	e3, notAfter3 := graceEnv(t, false, true)
	e3.setNow(notAfter3.Add(73 * time.Hour))
	e3.serveEnvelopes(t, e3.validEnvelope(t, nil))
	pollOnceExpect(t, e3)
	assertSingleRejectionCode(t, e3, rejection.CodeJobUnknownKey)
}

func TestBootstrapAnchorsNeverEnterGrace(t *testing.T) {
	// No providers: static pin + windowless catalogue
	// accept jobs at any time (merged semantics).
	e := newEnv(t)
	e.publishStandard(t, 1)
	e.setNow(testNowTime().Add(4000 * 24 * time.Hour))
	// Job expiry defaults to now+540s in basePayloadMap via
	// e.nowFn, so the job is temporally valid.
	e.serveEnvelopes(t, e.validEnvelope(t, nil))
	pollOnceExpect(t, e)
	if admitted := e.store.admittedJobs(); len(admitted) != 1 {
		t.Fatalf("admitted = %d, want 1 (bootstrap never expires)", len(admitted))
	}
}
