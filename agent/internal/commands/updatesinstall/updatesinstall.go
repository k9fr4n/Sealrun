// Package updatesinstall is the compiled-in registry
// entry for the sensitive updates.install command
// (issue #72) plus the unprivileged agent-side admission
// checker and terminal verifier the jobs pipeline and the
// operations executor consult.
//
// The registry entry is inert and fails closed: the
// agent process never installs anything itself. Managed
// dispatch goes only through the step-21 long-operation
// executor to the privileged helper, which re-collects
// and re-verifies independently.
//
// The checker re-collects the pending set through the
// same internal collector that backs updates.pending and
// classifies every authorised identifier against that
// fresh collection. It installs nothing, resolves
// nothing, contacts no repository, and reads no source
// the inventory command would not read. Where evidence
// cannot prove presence, an item is never upgraded to
// already present.
package updatesinstall

import (
	"context"
	"encoding/json"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatespending"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// CommandID is the catalogue identifier of this command.
const CommandID = "updates.install"

// Command is the inert registry entry.
type Command struct{}

// New returns the registry entry.
func New() *Command { return &Command{} }

// ID returns the command identifier.
func (c *Command) ID() string { return CommandID }

// Execute always fails closed.
func (c *Command) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	return nil, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
}

// Admission classifications (the retained admission
// context vocabulary).
const (
	AdmissionInstallable       = "installable"
	AdmissionAlreadyPresent    = "already_present"
	AdmissionNotApplicable     = "not_applicable"
	AdmissionCategoryForbidden = "category_forbidden"
)

// Admission outcomes of one CheckAdmission call.
const (
	OutcomeInstallable          = "installable"
	OutcomeAdmissionOnly        = "admission_only"
	OutcomeCategoryForbidden    = "category_forbidden"
	OutcomeSourceUnavailable    = "source_unavailable"
	OutcomeAllNotApplicable     = "all_not_applicable"
	OutcomeRegistrationTooLarge = "registration_too_large"
	OutcomeOutputTooLarge       = "output_too_large"
)

// AdmissionItem is one classified authorised identifier.
type AdmissionItem struct {
	UpdateID         string
	Category         string // "" when absent from the pending set
	CandidateVersion string // "" when unstated
	Admission        string
}

// AdmissionResult is the checker's verdict for one job.
type AdmissionResult struct {
	Outcome         string
	Source          string // pending-source vocabulary
	Items           []AdmissionItem
	InstallableIDs  []string
	CacheAgeSeconds *int64
}

// AdmissionContext is the retained admission context
// object {window_ends_at, source, items:[{category,
// candidate_version, admission}]} in authorised order.
type AdmissionContext struct {
	WindowEndsAt string
	Source       string
	Items        []AdmissionItem
}

// AdmissionInput carries one admission check's facts.
type AdmissionInput struct {
	Params            helperipc.UpdatesParams
	AllowedCategories []string
	WindowEndsAt      string
	OutputCapBytes    int
	// MarshalFrame, when set, encodes the helper
	// registration frame for the exact effective
	// parameters (dummy identifiers of identical length
	// are acceptable: only the encoded length is used).
	MarshalFrame func(windowEndsAt string) ([]byte, error)
}

// Checker is the agent-side admission checker. The zero
// value is not usable: NewChecker wires the production
// snapshot source; a nil SnapshotFn fails closed as
// source_unavailable.
type Checker struct {
	SnapshotFn        func(ctx context.Context) (updatespending.Snapshot, error)
	PackageKitPresent func(ctx context.Context) bool
	GOOS              string
}

// NewChecker returns the production checker for the
// running platform.
func NewChecker() *Checker {
	return &Checker{
		SnapshotFn: updatespending.New().Snapshot,
		GOOS:       runtime.GOOS,
	}
}

func (c *Checker) goos() string {
	if c != nil && c.GOOS != "" {
		return c.GOOS
	}
	return runtime.GOOS
}

func (c *Checker) packageKitOK(ctx context.Context) bool {
	if c != nil && c.PackageKitPresent != nil {
		return c.PackageKitPresent(ctx)
	}
	return packageKitPresent(ctx)
}

// Classify classifies authorised identifiers against one
// snapshot, in authorised order. It is pure: no I/O.
func Classify(ids []string, allowedCategories []string, snap updatespending.Snapshot) AdmissionResult {
	items := make([]AdmissionItem, 0, len(ids))
	res := AdmissionResult{Source: snap.Source, CacheAgeSeconds: snap.CacheAgeSeconds}
	if !snap.ItemsKnown || snap.Source == updatespending.SourceUnknown {
		for _, id := range ids {
			items = append(items, AdmissionItem{UpdateID: id, Admission: AdmissionNotApplicable})
		}
		res.Outcome = OutcomeSourceUnavailable
		res.Items = items
		return res
	}
	allowed := map[string]struct{}{}
	for _, cat := range allowedCategories {
		allowed[cat] = struct{}{}
	}
	pending := map[string]updatespending.SnapshotItem{}
	for _, item := range snap.Items {
		if _, exists := pending[item.UpdateID]; !exists {
			pending[item.UpdateID] = item
		}
	}
	installable := 0
	alreadyPresent := 0
	forbidden := false
	for _, id := range ids {
		entry := AdmissionItem{UpdateID: id}
		if item, found := pending[id]; found {
			entry.Category = item.Category
			if item.AvailableVersion != nil {
				entry.CandidateVersion = *item.AvailableVersion
			}
			if _, ok := allowed[item.Category]; !ok {
				entry.Admission = AdmissionCategoryForbidden
				forbidden = true
			} else {
				entry.Admission = AdmissionInstallable
				installable++
				res.InstallableIDs = append(res.InstallableIDs, id)
			}
		} else if ev, hasEv := snap.Installed[id]; hasEv && ev.Known && alreadyPresentEvidence(snap.Source, ev) {
			entry.CandidateVersion = ev.CandidateVersion
			entry.Admission = AdmissionAlreadyPresent
			alreadyPresent++
		} else {
			entry.Admission = AdmissionNotApplicable
		}
		items = append(items, entry)
	}
	res.Items = items
	switch {
	case forbidden:
		res.Outcome = OutcomeCategoryForbidden
	case installable == 0 && alreadyPresent > 0:
		res.Outcome = OutcomeAdmissionOnly
	case installable == 0:
		res.Outcome = OutcomeAllNotApplicable
	default:
		res.Outcome = OutcomeInstallable
	}
	return res
}

// alreadyPresentEvidence reports whether the evidence
// proves the target state already holds at admission:
// Windows identity presence in the installed history, or
// on Linux an installed version at or beyond every
// candidate the cache states.
func alreadyPresentEvidence(source string, ev updatespending.Evidence) bool {
	switch source {
	case updatespending.SourceWindowsUpdate:
		return ev.Known
	case updatespending.SourceAPT:
		if ev.InstalledVersion == "" {
			return false
		}
		if ev.CandidateVersion == "" {
			return true
		}
		cmp, ok := updatespending.CompareDebianVersion(ev.InstalledVersion, ev.CandidateVersion)
		return ok && cmp >= 0
	}
	return false
}

// CheckAdmission runs the pinned step-20f classification:
// bounded re-collection, PackageKit presence on Linux,
// frame fit and output bound. It installs nothing and
// contacts no helper.
func (c *Checker) CheckAdmission(ctx context.Context, in AdmissionInput) AdmissionResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 120*time.Second)
		defer cancel()
	}
	base := func(outcome, source string) AdmissionResult {
		items := make([]AdmissionItem, 0, len(in.Params.UpdateIDs))
		for _, id := range in.Params.UpdateIDs {
			items = append(items, AdmissionItem{UpdateID: id, Admission: AdmissionNotApplicable})
		}
		return AdmissionResult{Outcome: outcome, Source: source, Items: items}
	}
	if c == nil || c.SnapshotFn == nil {
		return base(OutcomeSourceUnavailable, updatespending.SourceUnknown)
	}
	snap, err := c.SnapshotFn(ctx)
	if err != nil {
		return base(OutcomeSourceUnavailable, snap.Source)
	}
	if c.goos() == "linux" && !c.packageKitOK(ctx) {
		// PackageKit absence at admission is a source
		// refusal, never a degraded install.
		res := Classify(in.Params.UpdateIDs, in.AllowedCategories, snap)
		res.Outcome = OutcomeSourceUnavailable
		return res
	}
	res := Classify(in.Params.UpdateIDs, in.AllowedCategories, snap)
	if res.Outcome != OutcomeInstallable && res.Outcome != OutcomeAdmissionOnly {
		return res
	}
	if in.MarshalFrame != nil {
		frame, ferr := in.MarshalFrame(in.WindowEndsAt)
		if ferr != nil || len(frame) > 16384 {
			res.Outcome = OutcomeRegistrationTooLarge
			return res
		}
	}
	if in.OutputCapBytes > 0 && estimateTerminalResultBytes(in.Params, res) > in.OutputCapBytes {
		res.Outcome = OutcomeOutputTooLarge
		return res
	}
	return res
}

// estimateTerminalResultBytes upper-bounds the serialised
// terminal result for this admission: the longest source
// and outcome spellings with the actual identifiers and
// categories, plus slack for the surrounding update.
func estimateTerminalResultBytes(params helperipc.UpdatesParams, res AdmissionResult) int {
	result := helperipc.TerminalUpdatesResult{
		Source:          "windows_update",
		RebootPolicy:    params.RebootPolicy,
		RebootPending:   true,
		RebootPerformed: false,
	}
	categories := map[string]string{}
	for _, item := range res.Items {
		categories[item.UpdateID] = item.Category
	}
	for _, id := range params.UpdateIDs {
		cat := categories[id]
		if cat == "" {
			cat = "security"
		}
		c := cat
		result.Items = append(result.Items, helperipc.TerminalUpdateItem{
			UpdateID: id, Category: &c, Outcome: "interaction_required",
		})
	}
	data, err := json.Marshal(result)
	if err != nil {
		return 1 << 30
	}
	return len(data) + 1024
}

// ContextJSON builds the retained admission context object
// for one admission result and window end.
func (r AdmissionResult) ContextJSON(windowEndsAt string) json.RawMessage {
	type itemJSON struct {
		Category         *string `json:"category"`
		CandidateVersion string  `json:"candidate_version"`
		Admission        string  `json:"admission"`
	}
	type contextJSON struct {
		WindowEndsAt string     `json:"window_ends_at"`
		Source       string     `json:"source"`
		Items        []itemJSON `json:"items"`
	}
	ctx := contextJSON{WindowEndsAt: windowEndsAt, Source: r.Source}
	for _, item := range r.Items {
		var category *string
		if item.Category != "" {
			c := item.Category
			category = &c
		}
		ctx.Items = append(ctx.Items, itemJSON{
			Category: category, CandidateVersion: item.CandidateVersion, Admission: item.Admission,
		})
	}
	data, err := json.Marshal(ctx)
	if err != nil {
		return nil
	}
	return data
}

// ParseAdmissionContext strictly parses one retained
// admission context. Item identifiers are positional
// (authorised order); callers zip with the effective
// parameters.
func ParseAdmissionContext(raw json.RawMessage) (AdmissionContext, bool) {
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
		return AdmissionContext{}, false
	}
	ctx := AdmissionContext{WindowEndsAt: parsed.WindowEndsAt, Source: parsed.Source}
	for _, item := range parsed.Items {
		entry := AdmissionItem{CandidateVersion: item.CandidateVersion, Admission: item.Admission}
		if item.Category != nil {
			entry.Category = *item.Category
		}
		switch entry.Admission {
		case AdmissionInstallable, AdmissionAlreadyPresent, AdmissionNotApplicable, AdmissionCategoryForbidden:
		default:
			return AdmissionContext{}, false
		}
		ctx.Items = append(ctx.Items, entry)
	}
	return ctx, true
}
