// Terminal verification (issue #72): the agent
// re-collects the pending set and reconciles every item
// before adopting a helper terminal result, and derives
// the honest per-item record when no helper result can be
// presented (recovery, ceiling sweep, admission-only).
// Native success without verification proof is never
// reported installed.
package updatesinstall

import (
	"context"
	"encoding/json"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatespending"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// VerifyTerminal re-collects and merges one terminal
// record. helperResult is the strict five-field helper
// terminal object, or nil in the recovery/ceiling/
// admission-only modes. It returns the terminal result
// object, the operation state, reason code and detail
// token; ok is false only when no honest record can be
// built (bad inputs or no snapshot source).
func (c *Checker) VerifyTerminal(ctx context.Context, params helperipc.UpdatesParams, admissionContext json.RawMessage, helperResult json.RawMessage) (result json.RawMessage, state string, reasonCode string, detail string, ok bool) {
	if c == nil || c.SnapshotFn == nil {
		return nil, "", "", "", false
	}
	ctxData, ctxOK := ParseAdmissionContext(admissionContext)
	if !ctxOK || len(ctxData.Items) != len(params.UpdateIDs) {
		return nil, "", "", "", false
	}
	var helper *helperipc.TerminalUpdatesResult
	if helperResult != nil {
		parsed, parsedOK := helperipc.ParseUpdatesTerminalResult(helperResult)
		if !parsedOK {
			return nil, "", "", "", false
		}
		helper = &parsed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
	}
	snap, snapErr := c.SnapshotFn(ctx)
	sourceReadable := snapErr == nil && snap.ItemsKnown && snap.Source != updatespending.SourceUnknown

	pendingNow := map[string]updatespending.SnapshotItem{}
	if sourceReadable {
		for _, item := range snap.Items {
			if _, exists := pendingNow[item.UpdateID]; !exists {
				pendingNow[item.UpdateID] = item
			}
		}
	}
	helperByID := map[string]helperipc.TerminalUpdateItem{}
	if helper != nil {
		for _, item := range helper.Items {
			helperByID[item.UpdateID] = item
		}
	}

	merged := make([]helperipc.TerminalUpdateItem, 0, len(params.UpdateIDs))
	for i, id := range params.UpdateIDs {
		ctxItem := ctxData.Items[i]
		helperItem, hasHelper := helperByID[id]
		var category *string
		if hasHelper && helperItem.Category != nil {
			category = helperItem.Category
		} else if ctxItem.Category != "" {
			cat := ctxItem.Category
			category = &cat
		}
		helperOutcome := ""
		if hasHelper {
			helperOutcome = helperItem.Outcome
		}
		_, isPending := pendingNow[id]
		ev, hasEv := snap.Installed[id]
		provenInstalled := sourceReadable && !isPending && hasEv && ev.Known &&
			installedProof(snap.Source, ev, ctxItem.CandidateVersion)
		outcome := mergeItemOutcome(mergeInput{
			sourceReadable:  sourceReadable,
			hasHelper:       helper != nil,
			helperOutcome:   helperOutcome,
			ctxAdmission:    ctxItem.Admission,
			isPending:       isPending,
			provenInstalled: provenInstalled,
		})
		merged = append(merged, helperipc.TerminalUpdateItem{
			UpdateID: id, Category: category, Outcome: outcome,
		})
	}

	source := terminalSource(c.goos(), ctxData.Source, helper)
	rebootPending := anyOutcome(merged, "reboot_required")
	performed := false
	if helper != nil {
		performed = helper.RebootPerformed
		if helper.RebootPending && !performed {
			rebootPending = true
		}
	}
	if performed {
		rebootPending = false
	}
	resultObj := helperipc.TerminalUpdatesResult{
		Source:          source,
		RebootPolicy:    params.RebootPolicy,
		RebootPending:   rebootPending,
		RebootPerformed: performed,
		Items:           merged,
	}
	raw, err := json.Marshal(resultObj)
	if err != nil || !helperipc.ValidateUpdatesTerminalResult(raw) {
		return nil, "", "", "", false
	}
	state, reasonCode, detail = terminalMapping(merged, rebootPending, performed)
	return raw, state, reasonCode, detail, true
}

// installedProof reports whether the evidence proves the
// item installed at or beyond the admission candidate:
// absent from the pending set is a precondition held by
// the caller.
func installedProof(source string, ev updatespending.Evidence, candidateTarget string) bool {
	switch source {
	case updatespending.SourceWindowsUpdate:
		return ev.Known
	case updatespending.SourceAPT:
		if ev.InstalledVersion == "" {
			return false
		}
		target := candidateTarget
		if target == "" {
			target = ev.CandidateVersion
		}
		if target == "" {
			return true
		}
		cmp, ok := updatespending.CompareDebianVersion(ev.InstalledVersion, target)
		return ok && cmp >= 0
	}
	return false
}

type mergeInput struct {
	sourceReadable  bool
	hasHelper       bool
	helperOutcome   string
	ctxAdmission    string
	isPending       bool
	provenInstalled bool
}

// mergeItemOutcome is the total per-item merge table.
// Helper mode pins (issue #72 iteration 3): an item still
// pending in the agent snapshot is failed regardless of
// the helper outcome; already_present is preserved only
// when the agent proof holds (absent + evidence), else
// outcome_unknown; eula/interaction/not_applicable are
// preserved only when the item is not still pending
// (and, for eula/interaction, only until verification
// proves the item installed).
func mergeItemOutcome(in mergeInput) string {
	if in.hasHelper {
		if !in.sourceReadable {
			switch in.helperOutcome {
			case "eula_required", "interaction_required", "failed", "not_applicable":
				return in.helperOutcome
			default:
				// installed, reboot_required,
				// already_present (unproven without
				// a readable source), outcome_unknown
				// and missing items are unprovable.
				return "outcome_unknown"
			}
		}
		if in.isPending {
			return "failed"
		}
		// Absent from the pending set.
		switch in.helperOutcome {
		case "eula_required", "interaction_required":
			if in.provenInstalled {
				return "installed"
			}
			return in.helperOutcome
		case "already_present":
			if in.provenInstalled {
				return "already_present"
			}
			return "outcome_unknown"
		case "not_applicable", "failed":
			if in.provenInstalled {
				return "installed"
			}
			return in.helperOutcome
		case "reboot_required":
			if in.provenInstalled {
				return "reboot_required"
			}
			return "outcome_unknown"
		default: // installed, outcome_unknown, missing
			if in.provenInstalled {
				return "installed"
			}
			return "outcome_unknown"
		}
	}
	// No helper result: recovery / ceiling / admission-only.
	if in.sourceReadable && in.provenInstalled {
		if in.ctxAdmission == AdmissionAlreadyPresent {
			return "already_present"
		}
		return "installed"
	}
	if !in.sourceReadable {
		switch in.ctxAdmission {
		case AdmissionAlreadyPresent:
			return "already_present"
		case AdmissionNotApplicable:
			return "not_applicable"
		default:
			return "outcome_unknown"
		}
	}
	if in.isPending {
		if in.ctxAdmission == AdmissionNotApplicable {
			return "not_applicable"
		}
		return "outcome_unknown"
	}
	switch in.ctxAdmission {
	case AdmissionAlreadyPresent:
		return "already_present"
	case AdmissionNotApplicable:
		return "not_applicable"
	default:
		return "outcome_unknown"
	}
}

func anyOutcome(items []helperipc.TerminalUpdateItem, outcome string) bool {
	for _, item := range items {
		if item.Outcome == outcome {
			return true
		}
	}
	return false
}

func terminalSource(goos, contextSource string, helper *helperipc.TerminalUpdatesResult) string {
	if helper != nil && helper.Source != "" {
		return helper.Source
	}
	if contextSource == updatespending.SourceWindowsUpdate {
		return "windows_update"
	}
	if contextSource == updatespending.SourceAPT || contextSource == updatespending.SourceDNF {
		return "packagekit"
	}
	if goos == "windows" {
		return "windows_update"
	}
	return "packagekit"
}

// terminalMapping is the exact total state mapping over
// merged per-item outcomes.
func terminalMapping(items []helperipc.TerminalUpdateItem, rebootPending, rebootPerformed bool) (state, reasonCode, detail string) {
	failure := false
	unknown := false
	for _, item := range items {
		switch item.Outcome {
		case "not_applicable", "failed", "eula_required", "interaction_required":
			failure = true
		case "outcome_unknown":
			unknown = true
		}
	}
	switch {
	case failure:
		return "failed", "execution_failed", "partial_failure"
	case unknown:
		return "outcome_unknown", "execution_failed", "outcome_unknown"
	default:
		detail := "all_installed"
		if rebootPerformed {
			detail = "reboot_performed"
		} else if rebootPending {
			detail = "reboot_pending"
		}
		return "succeeded", "", detail
	}
}
