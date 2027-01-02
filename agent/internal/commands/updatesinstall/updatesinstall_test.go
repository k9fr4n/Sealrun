package updatesinstall

// Issue #72: admission classification table and terminal
// verification merge rules.

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatespending"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

func strp(s string) *string { return &s }

func TestClassifyTable(t *testing.T) {
	aptSnap := func(items []updatespending.SnapshotItem, installed map[string]updatespending.Evidence) updatespending.Snapshot {
		return updatespending.Snapshot{Source: "apt", ItemsKnown: true, Items: items, Installed: installed}
	}
	cases := []struct {
		name    string
		ids     []string
		allowed []string
		snap    updatespending.Snapshot
		outcome string
	}{
		{
			name: "installable", ids: []string{"openssl"}, allowed: []string{"security"},
			snap:    aptSnap([]updatespending.SnapshotItem{{UpdateID: "openssl", Category: "security", AvailableVersion: strp("3.0.0")}}, nil),
			outcome: OutcomeInstallable,
		},
		{
			name: "category forbidden refuses whole", ids: []string{"openssl", "curl"}, allowed: []string{"security"},
			snap: aptSnap([]updatespending.SnapshotItem{
				{UpdateID: "openssl", Category: "security"},
				{UpdateID: "curl", Category: "other"},
			}, nil),
			outcome: OutcomeCategoryForbidden,
		},
		{
			name: "all not applicable", ids: []string{"invented"}, allowed: []string{"security"},
			snap:    aptSnap(nil, nil),
			outcome: OutcomeAllNotApplicable,
		},
		{
			name: "already present by apt version", ids: []string{"openssl"}, allowed: []string{"security"},
			snap: aptSnap(nil, map[string]updatespending.Evidence{
				"openssl": {InstalledVersion: "3.0.1", CandidateVersion: "3.0.0", Known: true},
			}),
			outcome: OutcomeAdmissionOnly,
		},
		{
			name: "apt older installed version is not present", ids: []string{"openssl"}, allowed: []string{"security"},
			snap: aptSnap(nil, map[string]updatespending.Evidence{
				"openssl": {InstalledVersion: "2.9.0", CandidateVersion: "3.0.0", Known: true},
			}),
			outcome: OutcomeAllNotApplicable,
		},
		{
			name: "absence alone never proves presence", ids: []string{"openssl"}, allowed: []string{"security"},
			snap: aptSnap(nil, map[string]updatespending.Evidence{
				"openssl": {CandidateVersion: "3.0.0", Known: true},
			}),
			outcome: OutcomeAllNotApplicable,
		},
		{
			name: "windows installed identity proves presence", ids: []string{"guid:3"}, allowed: []string{"security"},
			snap: updatespending.Snapshot{Source: "windows_update", ItemsKnown: true, Installed: map[string]updatespending.Evidence{
				"guid:3": {Known: true},
			}},
			outcome: OutcomeAdmissionOnly,
		},
		{
			name: "mixed already and not applicable admits only", ids: []string{"openssl", "invented"}, allowed: []string{"security"},
			snap: aptSnap(nil, map[string]updatespending.Evidence{
				"openssl": {InstalledVersion: "3.0.1", CandidateVersion: "3.0.0", Known: true},
			}),
			outcome: OutcomeAdmissionOnly,
		},
		{
			name: "unreadable source", ids: []string{"openssl"}, allowed: []string{"security"},
			snap:    updatespending.Snapshot{Source: "dnf", ItemsKnown: false},
			outcome: OutcomeSourceUnavailable,
		},
		{
			name: "unknown source", ids: []string{"openssl"}, allowed: []string{"security"},
			snap:    updatespending.Snapshot{Source: "unknown", ItemsKnown: false},
			outcome: OutcomeSourceUnavailable,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Classify(tc.ids, tc.allowed, tc.snap)
			if res.Outcome != tc.outcome {
				t.Fatalf("outcome = %s, want %s (items %+v)", res.Outcome, tc.outcome, res.Items)
			}
			if len(res.Items) != len(tc.ids) {
				t.Fatalf("items = %d, want %d", len(res.Items), len(tc.ids))
			}
		})
	}
}

func TestCheckAdmissionFrameAndOutputBounds(t *testing.T) {
	checker := &Checker{GOOS: "windows", SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
		return updatespending.Snapshot{Source: "windows_update", ItemsKnown: true, Items: []updatespending.SnapshotItem{
			{UpdateID: "guid:3", Category: "security"},
		}}, nil
	}}
	params := helperipc.UpdatesParams{UpdateIDs: []string{"guid:3"}, RebootPolicy: "never", MaxDurationMinutes: 240}
	small := checker.CheckAdmission(context.Background(), AdmissionInput{
		Params: params, AllowedCategories: []string{"security"}, WindowEndsAt: "2026-12-29T12:00:00Z",
		OutputCapBytes: 131072,
		MarshalFrame: func(string) ([]byte, error) {
			return make([]byte, 16385), nil
		},
	})
	if small.Outcome != OutcomeRegistrationTooLarge {
		t.Fatalf("oversize frame outcome = %s", small.Outcome)
	}
	tiny := checker.CheckAdmission(context.Background(), AdmissionInput{
		Params: params, AllowedCategories: []string{"security"}, WindowEndsAt: "2026-12-29T12:00:00Z",
		OutputCapBytes: 64,
	})
	if tiny.Outcome != OutcomeOutputTooLarge {
		t.Fatalf("tiny output cap outcome = %s", tiny.Outcome)
	}
	okRes := checker.CheckAdmission(context.Background(), AdmissionInput{
		Params: params, AllowedCategories: []string{"security"}, WindowEndsAt: "2026-12-29T12:00:00Z",
		OutputCapBytes: 131072,
	})
	if okRes.Outcome != OutcomeInstallable {
		t.Fatalf("outcome = %s", okRes.Outcome)
	}
	ctxJSON := okRes.ContextJSON("2026-12-29T12:00:00Z")
	parsed, parsedOK := ParseAdmissionContext(ctxJSON)
	if !parsedOK || parsed.WindowEndsAt != "2026-12-29T12:00:00Z" || len(parsed.Items) != 1 ||
		parsed.Items[0].Admission != AdmissionInstallable || parsed.Items[0].Category != "security" {
		t.Fatalf("context = %s (%+v %v)", ctxJSON, parsed, parsedOK)
	}
}

func TestCheckAdmissionLinuxPackageKitAbsent(t *testing.T) {
	checker := &Checker{
		GOOS: "linux",
		SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
			return updatespending.Snapshot{Source: "apt", ItemsKnown: true, Items: []updatespending.SnapshotItem{
				{UpdateID: "openssl", Category: "security"},
			}}, nil
		},
		PackageKitPresent: func(context.Context) bool { return false },
	}
	res := checker.CheckAdmission(context.Background(), AdmissionInput{
		Params:            helperipc.UpdatesParams{UpdateIDs: []string{"openssl"}, RebootPolicy: "never", MaxDurationMinutes: 240},
		AllowedCategories: []string{"security"},
	})
	if res.Outcome != OutcomeSourceUnavailable {
		t.Fatalf("outcome = %s, want source_unavailable", res.Outcome)
	}
}

func updatesContextJSON(items []AdmissionItem, source string) json.RawMessage {
	res := AdmissionResult{Source: source, Items: items}
	return res.ContextJSON("2026-12-29T12:00:00Z")
}

func helperResultJSON(items []helperipc.TerminalUpdateItem) json.RawMessage {
	raw, _ := json.Marshal(helperipc.TerminalUpdatesResult{
		Source: "packagekit", RebootPolicy: "never", Items: items,
	})
	return raw
}

func TestVerifyTerminalMerge(t *testing.T) {
	params := helperipc.UpdatesParams{UpdateIDs: []string{"openssl", "curl"}, RebootPolicy: "never", MaxDurationMinutes: 240}
	ctxRaw := updatesContextJSON([]AdmissionItem{
		{UpdateID: "openssl", Category: "security", CandidateVersion: "3.0.0", Admission: AdmissionInstallable},
		{UpdateID: "curl", Category: "other", CandidateVersion: "1.0", Admission: AdmissionInstallable},
	}, "apt")
	helperRaw := helperResultJSON([]helperipc.TerminalUpdateItem{
		{UpdateID: "openssl", Category: strp("security"), Outcome: "installed"},
		{UpdateID: "curl", Category: strp("other"), Outcome: "installed"},
	})
	// Verification proves openssl installed; curl still pending.
	checker := &Checker{GOOS: "linux", SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
		return updatespending.Snapshot{Source: "apt", ItemsKnown: true,
			Items: []updatespending.SnapshotItem{{UpdateID: "curl", Category: "other"}},
			Installed: map[string]updatespending.Evidence{
				"openssl": {InstalledVersion: "3.0.0", CandidateVersion: "3.0.0", Known: true},
			}}, nil
	}}
	raw, state, _, detail, ok := checker.VerifyTerminal(context.Background(), params, ctxRaw, helperRaw)
	if !ok || state != "failed" || detail != "partial_failure" {
		t.Fatalf("verify = %s/%s ok=%v raw=%s", state, detail, ok, raw)
	}
	parsed, parsedOK := helperipc.ParseUpdatesTerminalResult(raw)
	if !parsedOK || parsed.Items[0].Outcome != "installed" || parsed.Items[1].Outcome != "failed" {
		t.Fatalf("merged = %+v ok=%v", parsed, parsedOK)
	}
	if parsed.Source != "packagekit" {
		t.Fatalf("source = %s, want packagekit (helper-stated)", parsed.Source)
	}

	// Unreadable verification source: helper success is unprovable.
	unreadable := &Checker{GOOS: "linux", SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
		return updatespending.Snapshot{Source: "apt", ItemsKnown: false}, nil
	}}
	raw, state, _, _, ok = unreadable.VerifyTerminal(context.Background(), params, ctxRaw, helperRaw)
	if !ok || state != "outcome_unknown" {
		t.Fatalf("unreadable verify = %s ok=%v raw=%s", state, ok, raw)
	}

	// EULA outcome is preserved unless verification proves
	// installed: here openssl IS proven (absent + version
	// evidence), curl is still pending, so the EULA item
	// upgrades to installed and curl fails.
	eulaRaw := helperResultJSON([]helperipc.TerminalUpdateItem{
		{UpdateID: "openssl", Category: strp("security"), Outcome: "eula_required"},
		{UpdateID: "curl", Category: strp("other"), Outcome: "installed"},
	})
	raw, state, _, _, ok = checker.VerifyTerminal(context.Background(), params, ctxRaw, eulaRaw)
	if !ok || state != "failed" {
		t.Fatalf("eula verify = %s ok=%v", state, ok)
	}
	parsed, _ = helperipc.ParseUpdatesTerminalResult(raw)
	if parsed.Items[0].Outcome != "installed" || parsed.Items[1].Outcome != "failed" {
		t.Fatalf("eula merged = %+v", parsed.Items)
	}
	// Without installed proof the EULA outcome is preserved.
	unproven := &Checker{GOOS: "linux", SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
		return updatespending.Snapshot{Source: "apt", ItemsKnown: true}, nil
	}}
	raw, state, _, _, ok = unproven.VerifyTerminal(context.Background(), params, ctxRaw, eulaRaw)
	if !ok || state != "failed" {
		t.Fatalf("unproven eula verify = %s ok=%v", state, ok)
	}
	parsed, _ = helperipc.ParseUpdatesTerminalResult(raw)
	if parsed.Items[0].Outcome != "eula_required" {
		t.Fatalf("eula item = %+v, want preserved eula_required", parsed.Items[0])
	}

	// Recovery mode (no helper result): still pending is
	// outcome_unknown, never failed, never reinstalled.
	raw, state, _, _, ok = checker.VerifyTerminal(context.Background(), params, ctxRaw, nil)
	if !ok || state != "outcome_unknown" {
		t.Fatalf("recovery verify = %s ok=%v raw=%s", state, ok, raw)
	}
	parsed, _ = helperipc.ParseUpdatesTerminalResult(raw)
	if parsed.Items[0].Outcome != "installed" || parsed.Items[1].Outcome != "outcome_unknown" {
		t.Fatalf("recovery merged = %+v", parsed.Items)
	}
	if parsed.Source != "packagekit" {
		t.Fatalf("recovery source = %s, want packagekit derived from apt", parsed.Source)
	}
}

func TestVerifyTerminalStillPendingOverrides(t *testing.T) {
	// Iteration 3 pins: still-pending in the agent
	// snapshot is failed regardless of the helper outcome;
	// already_present survives only with agent proof.
	params := helperipc.UpdatesParams{UpdateIDs: []string{"openssl"}, RebootPolicy: "never", MaxDurationMinutes: 240}
	ctxRaw := updatesContextJSON([]AdmissionItem{
		{UpdateID: "openssl", Category: "security", CandidateVersion: "3.0.0", Admission: AdmissionInstallable},
	}, "apt")
	pendingChecker := &Checker{GOOS: "linux", SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
		return updatespending.Snapshot{Source: "apt", ItemsKnown: true,
			Items: []updatespending.SnapshotItem{{UpdateID: "openssl", Category: "security"}}}, nil
	}}
	for _, helperOutcome := range []string{"already_present", "not_applicable", "eula_required", "interaction_required", "installed", "reboot_required"} {
		helperRaw := helperResultJSON([]helperipc.TerminalUpdateItem{
			{UpdateID: "openssl", Category: strp("security"), Outcome: helperOutcome},
		})
		raw, state, _, _, ok := pendingChecker.VerifyTerminal(context.Background(), params, ctxRaw, helperRaw)
		if !ok || state != "failed" {
			t.Fatalf("%s + still pending: state=%s ok=%v raw=%s, want failed", helperOutcome, state, ok, raw)
		}
		parsed, _ := helperipc.ParseUpdatesTerminalResult(raw)
		if parsed.Items[0].Outcome != "failed" {
			t.Errorf("%s + still pending: outcome=%s, want failed", helperOutcome, parsed.Items[0].Outcome)
		}
	}
	// already_present without agent proof (absent, no
	// evidence) is outcome_unknown, never preserved.
	noProof := &Checker{GOOS: "linux", SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
		return updatespending.Snapshot{Source: "apt", ItemsKnown: true}, nil
	}}
	helperRaw := helperResultJSON([]helperipc.TerminalUpdateItem{
		{UpdateID: "openssl", Category: strp("security"), Outcome: "already_present"},
	})
	raw, state, _, _, ok := noProof.VerifyTerminal(context.Background(), params, ctxRaw, helperRaw)
	if !ok || state != "outcome_unknown" {
		t.Fatalf("already_present unproven: state=%s ok=%v raw=%s, want outcome_unknown", state, ok, raw)
	}
	// already_present with proof (absent + evidence at or
	// beyond the candidate) is preserved.
	proof := &Checker{GOOS: "linux", SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
		return updatespending.Snapshot{Source: "apt", ItemsKnown: true,
			Installed: map[string]updatespending.Evidence{
				"openssl": {InstalledVersion: "3.0.0", CandidateVersion: "3.0.0", Known: true},
			}}, nil
	}}
	raw, state, _, _, ok = proof.VerifyTerminal(context.Background(), params, ctxRaw, helperRaw)
	if !ok || state != "succeeded" {
		t.Fatalf("already_present proven: state=%s ok=%v raw=%s, want succeeded", state, ok, raw)
	}
	parsed, _ := helperipc.ParseUpdatesTerminalResult(raw)
	if parsed.Items[0].Outcome != "already_present" {
		t.Fatalf("already_present proven outcome = %s", parsed.Items[0].Outcome)
	}
}

func TestVerifyTerminalContextMismatch(t *testing.T) {
	params := helperipc.UpdatesParams{UpdateIDs: []string{"a", "b"}, RebootPolicy: "never", MaxDurationMinutes: 240}
	checker := &Checker{GOOS: "linux", SnapshotFn: func(context.Context) (updatespending.Snapshot, error) {
		return updatespending.Snapshot{}, nil
	}}
	if _, _, _, _, ok := checker.VerifyTerminal(context.Background(), params, json.RawMessage(`{}`), nil); ok {
		t.Error("bad context accepted")
	}
	_ = time.Now
}
