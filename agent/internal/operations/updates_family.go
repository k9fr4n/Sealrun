// The updates_install family paths of the executor
// (issue #72): admission-only synthetic terminals,
// terminal adoption gated on agent-side verification
// re-collection, the past-ceiling sweep, and restart
// recovery reconstructed from the retained admitting job
// record. No path re-registers, replays a transaction or
// reinstalls an item to settle uncertainty.
package operations

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// parsedAdmissionContext is the executor's local view of
// the retained admission context object.
type parsedAdmissionContext struct {
	WindowEndsAt string
	Source       string
	Items        []parsedAdmissionItem
}

type parsedAdmissionItem struct {
	Category         *string
	CandidateVersion string
	Admission        string
}

func parseAdmissionContext(raw json.RawMessage) (parsedAdmissionContext, bool) {
	if len(raw) == 0 {
		return parsedAdmissionContext{}, false
	}
	var parsed struct {
		WindowEndsAt string `json:"window_ends_at"`
		Source       string `json:"source"`
		Items        []struct {
			Category         *string `json:"category"`
			CandidateVersion string  `json:"candidate_version"`
			Admission        string  `json:"admission"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed.WindowEndsAt == "" || len(parsed.Items) == 0 {
		return parsedAdmissionContext{}, false
	}
	ctx := parsedAdmissionContext{WindowEndsAt: parsed.WindowEndsAt, Source: parsed.Source}
	for _, item := range parsed.Items {
		ctx.Items = append(ctx.Items, parsedAdmissionItem{
			Category: item.Category, CandidateVersion: item.CandidateVersion, Admission: item.Admission,
		})
	}
	return ctx, true
}

// admissionOnlyContext reports whether the context admits
// with no helper dispatch: no installable item, at least
// one already present.
func admissionOnlyContext(raw json.RawMessage) bool {
	ctx, ok := parseAdmissionContext(raw)
	if !ok {
		return false
	}
	already := false
	for _, item := range ctx.Items {
		switch item.Admission {
		case "installable":
			return false
		case "already_present":
			already = true
		}
	}
	return already
}

// updatesRetention returns the retained parameters and
// admission context for one admitting job.
func (e *Executor) updatesRetention(jobID string) (params helperipc.UpdatesParams, paramsRaw, contextRaw json.RawMessage, ok bool) {
	rec, found := e.cfg.Store.Get(jobID)
	if !found || len(rec.EffectiveParameters) == 0 || len(rec.UpdatesAdmissionContext) == 0 {
		return helperipc.UpdatesParams{}, nil, nil, false
	}
	parsed, parsedOK := helperipc.OperationUpdatesParams(rec.EffectiveParameters)
	if !parsedOK {
		return helperipc.UpdatesParams{}, nil, nil, false
	}
	// Retention integrity (issue #72 iteration 3): when
	// the operation record is known, the retained
	// parameters must digest to its ParametersSHA256 and
	// the retained envelope must name its authorisation;
	// any mismatch treats the retention as absent.
	if opRec, opFound := e.cfg.Manager.LookupByJob(jobID); opFound {
		digest, _, derr := operatorauth.ParametersDigest(rec.EffectiveParameters)
		if derr != nil || digest != opRec.ParametersSHA256 {
			return helperipc.UpdatesParams{}, nil, nil, false
		}
		if authID, authOK := envelopeAuthorisationID(rec.OperatorAuthorisation); authOK && authID != opRec.AuthorisationID {
			return helperipc.UpdatesParams{}, nil, nil, false
		}
	}
	return parsed, rec.EffectiveParameters, rec.UpdatesAdmissionContext, true
}

// envelopeAuthorisationID extracts authorisation_id from
// a DSSE operator-authorisation envelope without
// verifying it (verification already happened at
// admission); ok=false when extraction is impossible.
func envelopeAuthorisationID(raw json.RawMessage) (string, bool) {
	var env struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Payload == "" {
		return "", false
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		// DSSE canonical base64 may use the URL-safe
		// alphabet in fixtures; try it before giving up.
		payload, err = base64.RawURLEncoding.DecodeString(env.Payload)
		if err != nil {
			return "", false
		}
	}
	var claims struct {
		AuthorisationID string `json:"authorisation_id"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.AuthorisationID == "" {
		return "", false
	}
	return claims.AuthorisationID, true
}

// updatesFallbackResult builds the last-resort terminal
// result for one updates_install record from its retained
// job context (issue #72 iteration 3): admission outcomes
// are preserved, everything else is outcome_unknown, and
// with no retention at all the items array is empty —
// still the valid five-field shape, never an outcome
// object.
func (e *Executor) updatesFallbackResult(rec Record) json.RawMessage {
	params, _, contextRaw, _ := e.updatesRetention(rec.JobID)
	ctxParsed, _ := parseAdmissionContext(contextRaw)
	return buildUpdatesFallbackResult(params, ctxParsed)
}

func updatesTerminalSource(contextSource string) string {
	switch contextSource {
	case "windows_update":
		return "windows_update"
	case "apt", "dnf":
		return "packagekit"
	}
	if runtime.GOOS == "windows" {
		return "windows_update"
	}
	return "packagekit"
}

// buildUpdatesFallbackResult builds the honest terminal
// result from the admission context alone: admission
// outcomes are preserved, everything unresolved stays
// outcome_unknown. No item is ever upgraded.
func buildUpdatesFallbackResult(params helperipc.UpdatesParams, ctx parsedAdmissionContext) json.RawMessage {
	policy := params.RebootPolicy
	if policy == "" {
		policy = helperipc.RebootPolicyNever
	}
	result := helperipc.TerminalUpdatesResult{
		Source:          updatesTerminalSource(ctx.Source),
		RebootPolicy:    policy,
		RebootPending:   false,
		RebootPerformed: false,
		Items:           make([]helperipc.TerminalUpdateItem, 0, len(params.UpdateIDs)),
	}
	for i, id := range params.UpdateIDs {
		item := helperipc.TerminalUpdateItem{UpdateID: id, Outcome: "outcome_unknown"}
		if i < len(ctx.Items) {
			entry := ctx.Items[i]
			item.Category = entry.Category
			switch entry.Admission {
			case "already_present":
				item.Outcome = "already_present"
			case "not_applicable":
				item.Outcome = "not_applicable"
			case "category_forbidden":
				item.Outcome = "failed"
			}
		}
		result.Items = append(result.Items, item)
	}
	data, err := json.Marshal(result)
	if err != nil {
		return nil
	}
	return data
}

// mapUpdatesItems is the total terminal mapping over
// fallback per-item outcomes.
func mapUpdatesItems(items []helperipc.TerminalUpdateItem) (state, reasonCode, detail string) {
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
		return StateFailed, rejection.CodeExecutionFailed, "partial_failure"
	case unknown:
		return StateOutcomeUnknown, rejection.CodeExecutionFailed, "outcome_unknown"
	default:
		return StateSucceeded, "", "all_installed"
	}
}

// updatesTerminalPercent applies the percent rule at a
// terminal transition: exactly 100 only at succeeded;
// otherwise the last percent below 100, or null.
func updatesTerminalPercent(state string, rec Record) *int {
	if state == StateSucceeded {
		return intPtr(100)
	}
	if rec.Percent != nil && *rec.Percent < 100 {
		return cloneIntPtr(rec.Percent)
	}
	return nil
}

func updatesOutcome(state, reasonCode, detail string) *Outcome {
	outcome := &Outcome{Result: outcomeResultForState(state)}
	if state == StateFailed || state == StateOutcomeUnknown {
		code := reasonCode
		if !IsReasonCode(code) {
			code = rejection.CodeExecutionFailed
		}
		outcome.ReasonCode = &code
	}
	if isDetailToken(detail) {
		outcome.Detail = &detail
	}
	return outcome
}

// terminateUpdatesWithResult transitions one
// updates_install record terminally carrying its raw
// result, audits it and cleans up any presentation.
func (e *Executor) terminateUpdatesWithResult(rec Record, state, reasonCode, detail string, raw json.RawMessage, names []string, now time.Time) (Record, bool) {
	if !helperipc.ValidateUpdatesTerminalResult(raw) {
		return rec, false
	}
	out, err := e.cfg.Manager.TransitionWithResult(rec.OperationID, state, "terminal",
		updatesTerminalPercent(state, rec), updatesOutcome(state, reasonCode, detail), raw, now)
	if err != nil {
		return rec, false
	}
	e.auditTerminal(out, names, now)
	e.cleanupPresentation(out.OperationID)
	return out, true
}

// verifyUpdates runs the configured verification hook
// when wired.
func (e *Executor) verifyUpdates(ctx context.Context, params helperipc.UpdatesParams, contextRaw, helperResult json.RawMessage) (json.RawMessage, string, string, string, bool) {
	if e.cfg.UpdatesVerify == nil {
		return nil, "", "", "", false
	}
	return e.cfg.UpdatesVerify(ctx, params, contextRaw, helperResult)
}

// adoptUpdatesResult handles one helper re-presentation
// response for an updates_install operation: terminal
// adoption only after agent-side verification, same-state
// progress otherwise.
func (e *Executor) adoptUpdatesResult(ctx context.Context, rec Record, presentation helperipc.OperationRequest, result helperipc.OperationResult, now time.Time) {
	names := parameterNamesOf(presentation.Parameters)
	if IsTerminalState(result.OperationState) {
		params, paramsOK := helperipc.OperationUpdatesParams(presentation.Parameters)
		_, _, contextRaw, _ := e.updatesRetention(rec.JobID)
		if paramsOK && len(result.Result) > 0 && helperipc.ValidateUpdatesTerminalResult(result.Result) {
			if raw, state, reason, detail, okv := e.verifyUpdates(ctx, params, contextRaw, result.Result); okv && IsTerminalState(state) {
				e.terminateUpdatesWithResult(rec, state, reason, detail, raw, names, now)
				return
			}
		}
		// Fallback: the context-derived record. The
		// transition keeps the helper's terminal state
		// and reason where pinned, never a success the
		// verification did not prove beyond the context.
		ctxParsed, _ := parseAdmissionContext(contextRaw)
		raw := buildUpdatesFallbackResult(params, ctxParsed)
		state := result.OperationState
		reason := result.ReasonCode
		if state == StateSucceeded {
			// Unverified success downgrades to
			// outcome_unknown: native success without
			// verification proof is never adopted.
			state = StateOutcomeUnknown
			reason = rejection.CodeExecutionFailed
		}
		e.terminateUpdatesWithResult(rec, state, reason, detailOf(result), raw, names, now)
		return
	}
	// Non-terminal: same-state progress adoption only.
	if result.OperationState != rec.State {
		return
	}
	phase := result.Phase
	if !validPhaseFor(rec.Family, phase) || phase == "terminal" {
		phase = rec.Phase
	}
	percent := result.Percent
	if percent != nil && *percent > 99 {
		capped := 99
		percent = &capped
	}
	_, _ = e.cfg.Manager.Progress(rec.OperationID, phase, percent, now)
}

// pollUpdatesWithoutPresentation terminalises an
// admission-only operation (admitted in this process or
// recovered without a helper record) from its retained
// context. Records whose context names installable items
// are Recover-owned and left alone here.
func (e *Executor) pollUpdatesWithoutPresentation(ctx context.Context, rec Record, now time.Time) {
	params, _, contextRaw, ok := e.updatesRetention(rec.JobID)
	if !ok || !admissionOnlyContext(contextRaw) {
		return
	}
	e.terminateUpdatesFromContext(ctx, rec, params, contextRaw, nil, now)
}

// terminateUpdatesFromContext builds the terminal record
// through verification when wired, else from the context.
func (e *Executor) terminateUpdatesFromContext(ctx context.Context, rec Record, params helperipc.UpdatesParams, contextRaw, helperResult json.RawMessage, now time.Time) {
	names := []string{"max_duration_minutes", "reboot_policy", "update_ids"}
	if raw, state, reason, detail, okv := e.verifyUpdates(ctx, params, contextRaw, helperResult); okv && IsTerminalState(state) {
		e.terminateUpdatesWithResult(rec, state, reason, detail, raw, names, now)
		return
	}
	ctxParsed, _ := parseAdmissionContext(contextRaw)
	raw := buildUpdatesFallbackResult(params, ctxParsed)
	parsed, _ := helperipc.ParseUpdatesTerminalResult(raw)
	state, reason, detail := mapUpdatesItems(parsed.Items)
	e.terminateUpdatesWithResult(rec, state, reason, detail, raw, names, now)
}

// sweepUpdatesCeiling resolves one past-ceiling
// updates_install operation.
func (e *Executor) sweepUpdatesCeiling(ctx context.Context, rec Record, presentation helperipc.OperationRequest, hasPresentation bool, now time.Time) {
	if hasPresentation {
		names := parameterNamesOf(presentation.Parameters)
		if result, callErr := e.queryPresentation(ctx, rec, presentation, now); callErr == nil && IsTerminalState(result.OperationState) {
			e.adoptUpdatesResult(ctx, rec, presentation, result, now)
			if current, ok := e.cfg.Manager.Lookup(rec.OperationID); ok && current.IsTerminal() {
				return
			}
			_ = names
		}
	}
	params, paramsRaw, contextRaw, ok := e.updatesRetention(rec.JobID)
	if !ok && hasPresentation {
		if parsed, parsedOK := helperipc.OperationUpdatesParams(presentation.Parameters); parsedOK {
			params, paramsRaw, ok = parsed, presentation.Parameters, true
		}
	}
	_ = paramsRaw
	if !ok {
		// No retained context and no presentation
		// parameters: the generic honest terminal.
		_, _ = e.terminate(rec.OperationID, StateOutcomeUnknown, "terminal", rec.Percent, rejection.CodeExecutionTimeout, []string{})
		return
	}
	if raw, state, reason, detail, okv := e.verifyUpdates(ctx, params, contextRaw, nil); okv && IsTerminalState(state) {
		if state == StateOutcomeUnknown {
			reason = rejection.CodeExecutionTimeout
			detail = "deadline_exceeded"
		}
		e.terminateUpdatesWithResult(rec, state, reason, detail, raw, []string{"max_duration_minutes", "reboot_policy", "update_ids"}, now)
		return
	}
	ctxParsed, _ := parseAdmissionContext(contextRaw)
	raw := buildUpdatesFallbackResult(params, ctxParsed)
	e.terminateUpdatesWithResult(rec, StateOutcomeUnknown, rejection.CodeExecutionTimeout, "deadline_exceeded", raw, []string{"max_duration_minutes", "reboot_policy", "update_ids"}, now)
}

// --- restart recovery (executor-owned for this family) ---

func (e *Executor) recoverUpdatesFamily() {
	for _, rec := range e.cfg.Manager.List() {
		if rec.Family != FamilyUpdatesInstall || rec.IsTerminal() {
			continue
		}
		e.recoverOneUpdates(rec)
	}
}

func (e *Executor) recoverOneUpdates(rec Record) {
	now := e.now()
	params, paramsRaw, contextRaw, retentionOK := e.updatesRetention(rec.JobID)
	ctxParsed, ctxOK := parseAdmissionContext(contextRaw)
	digestOK := false
	if retentionOK {
		if digest, _, derr := operatorauth.ParametersDigest(paramsRaw); derr == nil {
			digestOK = digest == rec.ParametersSHA256
		}
	}
	if !retentionOK || !ctxOK || !digestOK {
		// No honest reconstruction (issue #72 iteration 3):
		// the merged rules distinguish dispatch intention.
		// With an intention, effect is unprovable either
		// way: outcome_unknown. Without one, nothing was
		// dispatched: failed/operator_authorisation_expired.
		// Both carry the fallback five-field result (empty
		// items only when no parameters are readable).
		raw := e.updatesFallbackResult(rec)
		if rec.DispatchIntentAt != nil {
			e.terminateUpdatesWithResult(rec, StateOutcomeUnknown, rejection.CodeExecutionFailed, "outcome_unknown", raw, nil, now)
		} else {
			e.terminateUpdatesWithResult(rec, StateFailed, rejection.CodeOperatorAuthorisationExpired, "", raw, nil, now)
		}
		return
	}
	jobRec, _ := e.cfg.Store.Get(rec.JobID)
	// Admission-only records never contacted the helper:
	// terminalise from context without any contact.
	if admissionOnlyContext(contextRaw) {
		e.terminateUpdatesFromContext(context.Background(), rec, params, contextRaw, nil, now)
		return
	}
	// Reconstruct the identical presentation.
	executeAt, _ := parseStrictSeconds(rec.ExecuteAt)
	windowEnd, _ := time.Parse(time.RFC3339, ctxParsed.WindowEndsAt)
	requestID, err := e.cfg.NewUUID()
	if err != nil {
		return
	}
	req := helperipc.OperationRequest{
		Version:               helperipc.Version,
		RequestID:             requestID,
		Operation:             helperipc.OperationInstallUpdates,
		Parameters:            append(json.RawMessage(nil), paramsRaw...),
		JobID:                 rec.JobID,
		MachineID:             jobRec.MachineID,
		CommandID:             rec.CommandID,
		CatalogueVersion:      rec.CatalogueVersion,
		ParametersSHA256:      rec.ParametersSHA256,
		OperatorAuthorisation: append(json.RawMessage(nil), jobRec.OperatorAuthorisation...),
		DeadlineAt:            now.Add(30 * time.Second).UTC().Truncate(time.Second),
		OperationID:           rec.OperationID,
		ExecuteAt:             executeAt,
		WindowEndsAt:          windowEnd,
		WindowEndsAtText:      ctxParsed.WindowEndsAt,
	}
	hasIntent := rec.DispatchIntentAt != nil
	result, callErr := e.cfg.HelperClient.RegisterOperation(context.Background(), req)
	if callErr != nil {
		if !hasIntent {
			raw := buildUpdatesFallbackResult(params, ctxParsed)
			e.terminateUpdatesWithResult(rec, StateOutcomeUnknown, rejection.CodeExecutionFailed, "outcome_unknown", raw, nil, now)
			return
		}
		// Case 3: per-item re-collection terminal.
		e.terminateUpdatesFromContext(context.Background(), rec, params, contextRaw, nil, now)
		return
	}
	if result.Status != helperipc.StatusOK {
		if IsTerminalState(result.OperationState) {
			e.adoptUpdatesResult(context.Background(), rec, req, result, now)
			return
		}
		if !hasIntent {
			// Resume registration refused: failed with
			// the mapped code, no effect claimed.
			code := result.ReasonCode
			if !IsReasonCode(code) {
				code = rejection.CodeHelperRejected
			}
			raw := buildUpdatesFallbackResult(params, ctxParsed)
			e.terminateUpdatesWithResult(rec, StateFailed, code, detailOf(result), raw, nil, now)
			return
		}
		e.terminateUpdatesFromContext(context.Background(), rec, params, contextRaw, nil, now)
		return
	}
	if IsTerminalState(result.OperationState) {
		e.adoptUpdatesResult(context.Background(), rec, req, result, now)
		return
	}
	// Helper record still running: restore the
	// presentation and resume polling under the original
	// bounds. Never re-register an installation.
	e.setPresentation(rec.OperationID, req)
	if rec.State == StateAdmitted {
		if !hasIntent {
			_, _ = e.cfg.Manager.MarkDispatchIntent(rec.OperationID, now)
		}
		_, _ = e.cfg.Manager.MarkHelperRegistered(rec.OperationID, now)
		phase := result.Phase
		if !validPhaseFor(rec.Family, phase) || phase == "terminal" {
			phase = "queued"
		}
		percent := result.Percent
		if percent != nil && *percent > 99 {
			capped := 99
			percent = &capped
		}
		_, _ = e.cfg.Manager.Transition(rec.OperationID, StateRunning, phase, percent, nil, now)
		return
	}
	phase := result.Phase
	if !validPhaseFor(rec.Family, phase) || phase == "terminal" {
		phase = rec.Phase
	}
	percent := result.Percent
	if percent != nil && *percent > 99 {
		capped := 99
		percent = &capped
	}
	_, _ = e.cfg.Manager.Progress(rec.OperationID, phase, percent, now)
}

// rebuildDerivedUpdatesTerminals reconstructs terminal
// results for terminal updates_install records whose
// terminal update is not queued (restart gap), from the
// retained job context plus a helper re-presentation,
// falling back to the context alone. It runs before
// RetryUndeliveredTerminals.
func (e *Executor) rebuildDerivedUpdatesTerminals() {
	now := e.now()
	for _, rec := range e.cfg.Manager.List() {
		if rec.Family != FamilyUpdatesInstall || !rec.IsTerminal() {
			continue
		}
		if e.cfg.Manager.TerminalUpdateQueued(rec.OperationID) {
			continue
		}
		params, paramsRaw, contextRaw, ok := e.updatesRetention(rec.JobID)
		if !ok {
			continue
		}
		ctxParsed, ctxOK := parseAdmissionContext(contextRaw)
		if !ctxOK {
			continue
		}
		raw := buildUpdatesFallbackResult(params, ctxParsed)
		// Prefer a verified rebuild when the helper
		// still presents the terminal record.
		jobRec, _ := e.cfg.Store.Get(rec.JobID)
		executeAt, _ := parseStrictSeconds(rec.ExecuteAt)
		windowEnd, _ := time.Parse(time.RFC3339, ctxParsed.WindowEndsAt)
		if requestID, rerr := e.cfg.NewUUID(); rerr == nil {
			req := helperipc.OperationRequest{
				Version:               helperipc.Version,
				RequestID:             requestID,
				Operation:             helperipc.OperationInstallUpdates,
				Parameters:            append(json.RawMessage(nil), paramsRaw...),
				JobID:                 rec.JobID,
				MachineID:             jobRec.MachineID,
				CommandID:             rec.CommandID,
				CatalogueVersion:      rec.CatalogueVersion,
				ParametersSHA256:      rec.ParametersSHA256,
				OperatorAuthorisation: append(json.RawMessage(nil), jobRec.OperatorAuthorisation...),
				DeadlineAt:            now.Add(30 * time.Second).UTC().Truncate(time.Second),
				OperationID:           rec.OperationID,
				ExecuteAt:             executeAt,
				WindowEndsAt:          windowEnd,
				WindowEndsAtText:      ctxParsed.WindowEndsAt,
			}
			if result, callErr := e.cfg.HelperClient.RegisterOperation(context.Background(), req); callErr == nil && len(result.Result) > 0 && helperipc.ValidateUpdatesTerminalResult(result.Result) {
				if verified, _, _, _, okv := e.verifyUpdates(context.Background(), params, contextRaw, result.Result); okv {
					raw = verified
				}
			}
		}
		_ = e.cfg.Manager.SetTerminalResult(rec.OperationID, raw)
	}
	e.cfg.Manager.RetryUndeliveredTerminals(now)
}
