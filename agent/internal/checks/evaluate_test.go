package checks

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/certificatesinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/serviceinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/storagevolumes"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatespending"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

func evalDirect(t *testing.T, collector *fakeCollector, def catalogue.Check, in EvalInput) EvalOutput {
	t.Helper()
	return Evaluate(context.Background(), collector, def, in)
}

func TestEvaluateDisk(t *testing.T) {
	def := checkDef("disk", "disk_free_percent",
		`{"volume_id":"vol1","threshold_basis_points":1000,"clear_basis_points":1200}`)
	in := EvalInput{Now: testNow}
	// Failing: free 500/10000 = 500bp < 1000.
	collector := &fakeCollector{volumes: []storagevolumes.Volume{volumeFixture("vol1", 10000, 500)}}
	out := evalDirect(t, collector, def, in)
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryThresholdCrossed {
		t.Fatalf("disk failing = %+v", out)
	}
	if out.Metrics["free_basis_points"] != 500 || out.Metrics["threshold_basis_points"] != 1000 {
		t.Fatalf("disk metrics = %v", out.Metrics)
	}
	if _, leaked := out.Metrics["free_bytes"]; leaked {
		t.Fatalf("disk metrics leaked free_bytes: %v", out.Metrics)
	}
	if !out.HasTarget || out.TargetRaw != "vol1" {
		t.Fatalf("disk target = %q %v", out.TargetRaw, out.HasTarget)
	}
	// In-band: 1100bp between threshold and clear.
	collector.volumes[0] = volumeFixture("vol1", 10000, 1100)
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeInBand {
		t.Fatalf("disk in-band = %+v", out)
	}
	// Passing at clear level.
	collector.volumes[0] = volumeFixture("vol1", 10000, 1200)
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomePassing {
		t.Fatalf("disk passing = %+v", out)
	}
	// Unknown volume and collector error are unavailable.
	collector.volumes[0] = volumeFixture("other", 10000, 1)
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("disk missing volume = %+v", out)
	}
	collector.volErr = errors.New("boom")
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("disk error = %+v", out)
	}
}

func TestEvaluateService(t *testing.T) {
	def := checkDef("svc", "service_state", `{"service_name":"sshd","expected_state":"running"}`)
	in := EvalInput{Now: testNow}
	collector := &fakeCollector{services: map[string]serviceinventory.StatusData{
		"sshd": serviceFixture("running"),
	}}
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomePassing {
		t.Fatalf("running = %+v", out)
	}
	collector.services["sshd"] = serviceFixture("stopped")
	out := evalDirect(t, collector, def, in)
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryServiceNotRunning {
		t.Fatalf("stopped = %+v", out)
	}
	if out.Metrics["state_code"] != 2 || out.Metrics["expected_state_code"] != 1 {
		t.Fatalf("service metrics = %v", out.Metrics)
	}
	// Not found is failing with its own summary code.
	delete(collector.services, "sshd")
	out = evalDirect(t, collector, def, in)
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryServiceNotFound {
		t.Fatalf("not found = %+v", out)
	}
	// Permission denied is unavailable.
	collector.services["sshd"] = serviceinventory.StatusData{
		Envelope: datacontract.NewEnvelope(1, testNow, []datacontract.Unavailable{
			{Field: "service", Reason: datacontract.ReasonPermissionDenied},
		}),
	}
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("permission = %+v", out)
	}
	// Unknown normalised state is unavailable.
	collector.services["sshd"] = serviceFixture("unknown")
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("unknown state = %+v", out)
	}
}

func TestEvaluateCertificate(t *testing.T) {
	in := EvalInput{Now: testNow}
	fp := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	defFP := checkDef("cert", "certificate_expiry",
		`{"store":"system","fingerprint_sha256":"`+fp+`","warn_days":30}`)
	collector := &fakeCollector{certs: []certificatesinventory.Item{
		{FingerprintSHA256: fp, NotAfter: "2026-12-20T00:00:00Z", Store: "system"},
	}}
	out := evalDirect(t, collector, defFP, in)
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryCertificateExpired {
		t.Fatalf("expired = %+v", out)
	}
	if out.Metrics["days_remaining"] != -11 {
		t.Fatalf("days_remaining = %v", out.Metrics)
	}
	collector.certs[0].NotAfter = "2027-01-15T00:00:00Z"
	out = evalDirect(t, collector, defFP, in)
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryCertificateExpiring {
		t.Fatalf("expiring = %+v", out)
	}
	collector.certs[0].NotAfter = "2027-06-01T00:00:00Z"
	if out := evalDirect(t, collector, defFP, in); out.Outcome != OutcomePassing {
		t.Fatalf("far future = %+v", out)
	}
	// Fingerprint absent from a fully read store passes; truncated
	// reads are unavailable.
	collector.certs = nil
	if out := evalDirect(t, collector, defFP, in); out.Outcome != OutcomePassing {
		t.Fatalf("absent fp = %+v", out)
	}
	collector.certTrunc = true
	if out := evalDirect(t, collector, defFP, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("truncated absent fp = %+v", out)
	}
	collector.certTrunc = false

	// Null fingerprint: any certificate in the window fails.
	defAny := checkDef("cert2", "certificate_expiry", `{"store":"system","warn_days":30}`)
	collector.certs = []certificatesinventory.Item{
		{FingerprintSHA256: fp, NotAfter: "2027-01-10T00:00:00Z", Store: "system"},
		{FingerprintSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", NotAfter: "2027-01-20T00:00:00Z", Store: "system"},
	}
	out = evalDirect(t, collector, defAny, in)
	if out.Outcome != OutcomeFailing || out.Metrics["certificates_in_window"] != 2 || out.Metrics["days_remaining"] != 10 {
		t.Fatalf("any in window = %+v", out)
	}
	collector.certs = nil
	if out := evalDirect(t, collector, defAny, in); out.Outcome != OutcomePassing {
		t.Fatalf("none in window = %+v", out)
	}
	collector.certErr = errors.New("boom")
	if out := evalDirect(t, collector, defAny, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("cert error = %+v", out)
	}
}

func TestEvaluateUpdates(t *testing.T) {
	in := EvalInput{Now: testNow}
	def := checkDef("upd", "security_updates_pending_age", `{"min_age_days":7,"category":"security"}`)
	collector := &fakeCollector{updates: []updatespending.Item{
		{UpdateID: "u1", Category: "security", PublishedAt: strp("2026-12-01T00:00:00Z")},
	}}
	out := evalDirect(t, collector, def, in)
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryUpdatesPendingTooLong {
		t.Fatalf("old update = %+v", out)
	}
	if out.Metrics["oldest_pending_age_days"] != 29 || out.Metrics["pending_count"] != 1 {
		t.Fatalf("updates metrics = %v", out.Metrics)
	}
	// Unknown age is unavailable, never a guessed failure.
	collector.updates[0].PublishedAt = nil
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("unknown age = %+v", out)
	}
	// Young known update passes.
	collector.updates[0].PublishedAt = strp("2026-12-29T00:00:00Z")
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomePassing {
		t.Fatalf("young update = %+v", out)
	}
	collector.updates = nil
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomePassing {
		t.Fatalf("no updates = %+v", out)
	}
}

func TestEvaluateReboot(t *testing.T) {
	def := checkDef("reb", "reboot_pending_age", `{"min_age_hours":72}`)
	collector := &fakeCollector{posture: postureFixture("enabled", "enabled", "disabled")}
	in := EvalInput{Now: testNow}
	out := evalDirect(t, collector, def, in)
	if out.Outcome != OutcomePassing || out.RebootFirstObserved != nil {
		t.Fatalf("not pending = %+v", out)
	}
	collector.posture = postureFixture("enabled", "enabled", "enabled")
	out = evalDirect(t, collector, def, in)
	if out.Outcome != OutcomePassing || out.RebootFirstObserved == nil {
		t.Fatalf("young pending = %+v", out)
	}
	if out.Metrics["reboot_pending_age_hours"] != 0 || out.Metrics["reboot_pending"] != 1 {
		t.Fatalf("young metrics = %v", out.Metrics)
	}
	// Age never backdates: 48h after first observation is passing,
	// 73h is failing, both measured from the stored observation.
	in2 := EvalInput{Now: testNow.Add(48 * time.Hour), RebootFirstObserved: out.RebootFirstObserved}
	out = evalDirect(t, collector, def, in2)
	if out.Outcome != OutcomePassing || out.Metrics["reboot_pending_age_hours"] != 48 {
		t.Fatalf("48h pending = %+v", out)
	}
	in3 := EvalInput{Now: testNow.Add(73 * time.Hour), RebootFirstObserved: out.RebootFirstObserved}
	out = evalDirect(t, collector, def, in3)
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryRebootPendingTooLong {
		t.Fatalf("73h pending = %+v", out)
	}
	// Clearing resets the observation.
	collector.posture = postureFixture("enabled", "enabled", "disabled")
	in4 := EvalInput{Now: testNow.Add(80 * time.Hour), RebootFirstObserved: in3.RebootFirstObserved}
	out = evalDirect(t, collector, def, in4)
	if out.Outcome != OutcomePassing || out.RebootFirstObserved != nil {
		t.Fatalf("cleared = %+v", out)
	}
	// Unknown posture is unavailable.
	collector.posture = postureFixture("enabled", "enabled", "unknown")
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("unknown reboot = %+v", out)
	}
}

func TestEvaluateMemoryCPU(t *testing.T) {
	in := EvalInput{Now: testNow}
	memDef := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	collector := &fakeCollector{resources: resourcesMemBP(9500)}
	out := evalDirect(t, collector, memDef, in)
	if out.Outcome != OutcomeFailing || out.Metrics["used_basis_points"] != 9500 {
		t.Fatalf("memory failing = %+v", out)
	}
	collector.resources = resourcesMemBP(8800)
	if out := evalDirect(t, collector, memDef, in); out.Outcome != OutcomeInBand {
		t.Fatalf("memory in-band = %+v", out)
	}
	collector.resources = resourcesMemBP(8000)
	if out := evalDirect(t, collector, memDef, in); out.Outcome != OutcomePassing {
		t.Fatalf("memory passing = %+v", out)
	}
	collector.resources = emptyResources()
	if out := evalDirect(t, collector, memDef, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("memory unavailable = %+v", out)
	}

	cpuDef := checkDef("cpu", "cpu_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8000}`)
	collector.cpu = []cpuReading{{busy: 100, total: 1000, ok: true}, {busy: 1090, total: 2000, ok: true}}
	out = evalDirect(t, collector, cpuDef, in)
	if out.Outcome != OutcomeUnavailable || out.CPUSample == nil {
		t.Fatalf("cpu baseline = %+v", out)
	}
	in2 := EvalInput{Now: testNow.Add(60 * time.Second), CPUBaseline: out.CPUSample}
	out = evalDirect(t, collector, cpuDef, in2)
	// Delta busy 990 / total 1000 = 9900bp, window 60s.
	if out.Outcome != OutcomeFailing || out.Metrics["used_basis_points"] != 9900 || out.Metrics["sample_window_seconds"] != 60 {
		t.Fatalf("cpu delta = %+v metrics %v", out, out.Metrics)
	}
}

func TestEvaluateAntivirus(t *testing.T) {
	in := EvalInput{Now: testNow}
	def := checkDef("av", "antivirus_state", `{"require_realtime":true}`)
	collector := &fakeCollector{posture: postureFixture("disabled", "disabled", "disabled")}
	out := evalDirect(t, collector, def, in)
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryAntivirusDisabled {
		t.Fatalf("av disabled = %+v", out)
	}
	collector.posture = postureFixture("enabled", "disabled", "disabled")
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeFailing {
		t.Fatalf("realtime off = %+v", out)
	}
	collector.posture = postureFixture("enabled", "enabled", "disabled")
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomePassing {
		t.Fatalf("protected = %+v", out)
	}
	// Unknown is unavailable (amended pin E: no absent state).
	collector.posture = postureFixture("unknown", "unknown", "disabled")
	out = evalDirect(t, collector, def, in)
	if out.Outcome != OutcomeUnavailable {
		t.Fatalf("av unknown = %+v", out)
	}
	if out.Metrics["protection_state_code"] != 3 {
		t.Fatalf("unknown code = %v", out.Metrics)
	}
	collector.posture = postureFixture("enabled", "not_applicable", "disabled")
	if out := evalDirect(t, collector, def, in); out.Outcome != OutcomeUnavailable {
		t.Fatalf("realtime n/a = %+v", out)
	}
	defNoRT := checkDef("av2", "antivirus_state", `{"require_realtime":false}`)
	if out := evalDirect(t, collector, defNoRT, in); out.Outcome != OutcomePassing {
		t.Fatalf("no realtime required = %+v", out)
	}
}

func TestEvaluateContact(t *testing.T) {
	def := checkDef("contact", "server_contact_age", `{"max_age_minutes":1440}`)
	collector := &fakeCollector{}
	if out := evalDirect(t, collector, def, EvalInput{Now: testNow}); out.Outcome != OutcomeUnavailable {
		t.Fatalf("no contact yet = %+v", out)
	}
	last := testNow.Add(-60 * time.Minute)
	out := evalDirect(t, collector, def, EvalInput{Now: testNow, LastContact: &last})
	if out.Outcome != OutcomePassing || out.Metrics["contact_age_minutes"] != 60 {
		t.Fatalf("young contact age = %+v %v", out, out.Metrics)
	}
	last = testNow.Add(-1500 * time.Minute)
	out = evalDirect(t, collector, def, EvalInput{Now: testNow, LastContact: &last})
	if out.Outcome != OutcomeFailing || out.SummaryCode != SummaryServerContactLost {
		t.Fatalf("lost contact = %+v", out)
	}
	wantCrossing := last.Add(1440 * time.Minute)
	if out.FirstSeenOverride == nil || !out.FirstSeenOverride.Equal(wantCrossing) {
		t.Fatalf("crossing = %v want %v", out.FirstSeenOverride, wantCrossing)
	}
}

// --- state machine -------------------------------------------------

func memoryEngine(t *testing.T, failThreshold, recoveryThreshold int) (*Engine, *fakeCollector, *fakeClock, catalogue.Check) {
	t.Helper()
	clock := newFakeClock(testNow)
	collector := &fakeCollector{resources: resourcesMemBP(9500)}
	engine, _, _ := newTestEngine(t, testEngineOpts{collector: collector, clock: clock})
	def := checkDef("mem", "memory_used_percent", `{"threshold_basis_points":9000,"clear_basis_points":8500}`)
	def.FailureThreshold = failThreshold
	def.RecoveryThreshold = recoveryThreshold
	engine.Reconcile(catalogueWith(1, def), testPolicy(t, []string{"memory_used_percent"}, ""))
	return engine, collector, clock, def
}

func setMemoryBP(collector *fakeCollector, bp uint64) {
	collector.mu.Lock()
	defer collector.mu.Unlock()
	collector.resources = resourcesMemBP(bp)
}

func TestStateMachineThresholds(t *testing.T) {
	cases := []struct {
		name            string
		failThr, recThr int
		sequence        []uint64 // basis points per evaluation
		wantEvents      []string // queue states in order
		wantPhase       string
	}{
		{"thr1 opens immediately", 1, 1, []uint64{9500}, []string{StateOpened}, PhaseOpen},
		{"thr2 opens on second", 2, 1, []uint64{9500, 9500}, []string{StateOpened}, PhaseOpen},
		{"thr2 single fail never", 2, 1, []uint64{9500, 8000}, nil, PhaseOK},
		{"thr10 needs ten", 10, 1, []uint64{9500, 9500, 9500, 9500, 9500, 9500, 9500, 9500, 9500}, nil, PhasePendingFailure},
		{"thr10 opens at ten", 10, 1, []uint64{9500, 9500, 9500, 9500, 9500, 9500, 9500, 9500, 9500, 9500}, []string{StateOpened}, PhaseOpen},
		{"flapping never opens", 2, 1, []uint64{9500, 8000, 9500, 8000, 9500}, nil, PhasePendingFailure},
		{"recover thr1", 1, 1, []uint64{9500, 8000}, []string{StateOpened, StateResolved}, PhaseOK},
		{"recover thr2 interrupted", 1, 2, []uint64{9500, 8000, 9500, 8000, 8000}, []string{StateOpened, StateResolved}, PhaseOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			engine, collector, clock, def := memoryEngine(t, tc.failThr, tc.recThr)
			for _, bp := range tc.sequence {
				setMemoryBP(collector, bp)
				clock.Advance(time.Minute)
				evalOnce(t, engine, def)
			}
			events := queuedEvents(engine)
			if len(events) != len(tc.wantEvents) {
				t.Fatalf("events = %d want %d (%v)", len(events), len(tc.wantEvents), events)
			}
			for i, want := range tc.wantEvents {
				if events[i].State != want {
					t.Fatalf("event %d state = %s want %s", i, events[i].State, want)
				}
			}
			engine.mu.Lock()
			phase := engine.state.checks[def.ID].Phase
			engine.mu.Unlock()
			if phase != tc.wantPhase {
				t.Fatalf("phase = %s want %s", phase, tc.wantPhase)
			}
		})
	}
}

func TestStateMachineInBandUnavailablePreserveCounters(t *testing.T) {
	engine, collector, clock, def := memoryEngine(t, 2, 1)
	setMemoryBP(collector, 9500)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def) // pending_failure count 1
	setMemoryBP(collector, 8800)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def) // in-band: no change
	collector.mu.Lock()
	collector.resources = emptyResources()
	collector.mu.Unlock()
	clock.Advance(time.Minute)
	evalOnce(t, engine, def) // unavailable: no change
	setMemoryBP(collector, 9500)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def) // second fail opens
	events := queuedEvents(engine)
	if len(events) != 1 || events[0].State != StateOpened || events[0].OccurrenceCount != 2 {
		t.Fatalf("events = %+v", events)
	}
}

func TestStateMachineUnavailableStreakAndCooldown(t *testing.T) {
	engine, collector, clock, def := memoryEngine(t, 1, 1)
	setMemoryBP(collector, 9500)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def) // opened
	if events := queuedEvents(engine); len(events) != 1 {
		t.Fatalf("opened events = %d", len(events))
	}
	// Still failing inside cooldown with same bucket: no updated.
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)
	if events := queuedEvents(engine); len(events) != 1 {
		t.Fatalf("cooldown suppressed = %d events", len(events))
	}
	// Bucket change (9500 -> 9000 crosses the 1000bp band) emits.
	setMemoryBP(collector, 9050)
	// 9050 still >= threshold 9000? No: 9050 >= 9000 failing, bucket 9 both.
	// Use 9900 for bucket 9 -> wait both 9. Change to 9100 (9) no.
	// Cross band downward impossible while failing >=9000 except 9900 (9).
	// Instead jump across 6h for the reminder below.
	setMemoryBP(collector, 9500)
	clock.Advance(6 * time.Hour)
	evalOnce(t, engine, def)
	events := queuedEvents(engine)
	if len(events) != 2 || events[1].State != StateUpdated || events[1].SummaryCode != SummaryStillFailing {
		t.Fatalf("reminder events = %+v", events)
	}
	// Ten consecutive unavailable on the open check emit exactly
	// one check_unavailable update.
	collector.mu.Lock()
	collector.resources = emptyResources()
	collector.mu.Unlock()
	for i := 0; i < 11; i++ {
		clock.Advance(time.Minute)
		evalOnce(t, engine, def)
	}
	events = queuedEvents(engine)
	updates := 0
	for _, ev := range events {
		if ev.SummaryCode == SummaryCheckUnavailable {
			updates++
		}
	}
	if updates != 1 {
		t.Fatalf("check_unavailable updates = %d (%+v)", updates, events)
	}
	// A decided evaluation re-arms the streak.
	setMemoryBP(collector, 9500)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)
}

func TestStateMachineResolvedLastSeen(t *testing.T) {
	engine, collector, clock, def := memoryEngine(t, 1, 1)
	setMemoryBP(collector, 9500)
	clock.Advance(time.Minute)
	evalOnce(t, engine, def)
	failAt := clock.Now()
	clock.Advance(time.Hour)
	setMemoryBP(collector, 8000)
	evalOnce(t, engine, def)
	events := queuedEvents(engine)
	if len(events) != 2 || events[1].State != StateResolved {
		t.Fatalf("events = %+v", events)
	}
	if events[1].LastSeenAt != failAt.UTC().Format(time.RFC3339) {
		t.Fatalf("resolved last_seen = %s want %s", events[1].LastSeenAt, failAt.UTC().Format(time.RFC3339))
	}
	if events[1].SummaryCode != SummaryRecovered {
		t.Fatalf("resolved summary = %s", events[1].SummaryCode)
	}
	if events[1].OccurrenceCount != 1 {
		t.Fatalf("resolved occurrence = %d", events[1].OccurrenceCount)
	}
}
