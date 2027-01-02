// The install_updates typed parameters, update-identifier
// grammar, sorted-list digest and the five-field terminal
// result object (issue #72). This leaf package is shared by
// the agent pipeline and the privileged helper so both
// sides enforce byte-identical rules; neither side imports
// the other's implementation package.
package helperipc

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
)

// UpdatesParams is the strict typed parameter object for
// updates.install / install_updates. Effective parameters
// always carry all three fields (defaults materialised by
// the agent before hashing), so a legitimate flow always
// presents all three here.
type UpdatesParams struct {
	UpdateIDs          []string
	RebootPolicy       string
	MaxDurationMinutes int64
}

var updatesParamFields = map[string]bool{
	"update_ids":           true,
	"reboot_policy":        true,
	"max_duration_minutes": true,
}

// Reboot policy values (closed set).
const (
	RebootPolicyNever            = "never"
	RebootPolicyInWindow         = "if_required_in_window"
	RebootPolicyScheduleSeparate = "schedule_separately"
)

// RebootPolicyValid reports whether s is one of the three
// pinned reboot policy values.
func RebootPolicyValid(s string) bool {
	switch s {
	case RebootPolicyNever, RebootPolicyInWindow, RebootPolicyScheduleSeparate:
		return true
	}
	return false
}

// UpdateIDValid reports whether s matches the pinned
// update identifier grammar
// ^[A-Za-z0-9][A-Za-z0-9._+:\-]{0,255}$ and is at most 256
// bytes: the Windows guid:revision form and the Linux
// package-name form both fit, and no space, slash or shell
// metacharacter can appear.
func UpdateIDValid(s string) bool {
	if len(s) == 0 || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		if i == 0 {
			if !alpha {
				return false
			}
			continue
		}
		if !alpha && c != '.' && c != '_' && c != '+' && c != ':' && c != '-' {
			return false
		}
	}
	return true
}

// OperationUpdatesParams strictly extracts the typed
// updates.install parameters: exactly update_ids (array of
// 1..200 unique grammar-valid strings), reboot_policy (one
// of the three pinned values) and max_duration_minutes
// (plain integer 15..720), all present. Nulls, unknown
// fields, duplicates and wrong types all reject.
func OperationUpdatesParams(raw json.RawMessage) (UpdatesParams, bool) {
	fields, ok := strictParamsObject(raw, updatesParamFields)
	if !ok || len(fields) != 3 {
		return UpdatesParams{}, false
	}
	idsRaw := bytes.TrimSpace(fields["update_ids"])
	if len(idsRaw) == 0 || idsRaw[0] != '[' {
		return UpdatesParams{}, false
	}
	if err := scanJSON(idsRaw); err != nil {
		return UpdatesParams{}, false
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(idsRaw, &elems); err != nil || elems == nil {
		return UpdatesParams{}, false
	}
	if len(elems) < 1 || len(elems) > 200 {
		return UpdatesParams{}, false
	}
	ids := make([]string, 0, len(elems))
	seen := map[string]struct{}{}
	for _, elem := range elems {
		s, ok := strictStringField(elem)
		if !ok || !UpdateIDValid(s) {
			return UpdatesParams{}, false
		}
		if _, dup := seen[s]; dup {
			return UpdatesParams{}, false
		}
		seen[s] = struct{}{}
		ids = append(ids, s)
	}
	policy, ok := strictStringField(fields["reboot_policy"])
	if !ok || !RebootPolicyValid(policy) {
		return UpdatesParams{}, false
	}
	duration, ok := strictInt64Field(fields["max_duration_minutes"])
	if !ok || duration < 15 || duration > 720 {
		return UpdatesParams{}, false
	}
	return UpdatesParams{UpdateIDs: ids, RebootPolicy: policy, MaxDurationMinutes: duration}, true
}

// UpdatesIDsSHA256 derives the sorted-list digest: SHA-256
// over the canonical JSON array of the bytewise-sorted
// identifiers, lowercase hex. The same set is recognisable
// across orderings without weakening the authorised
// ordered-list digest.
func UpdatesIDsSHA256(ids []string) string {
	sorted := append([]string(nil), ids...)
	sort.Strings(sorted)
	data, err := json.Marshal(sorted)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// TerminalUpdateItem is one per-item entry of the terminal
// result object. Category is nil (JSON null) for an item
// absent from the pending set at admission.
type TerminalUpdateItem struct {
	UpdateID string  `json:"update_id"`
	Category *string `json:"category"`
	Outcome  string  `json:"outcome"`
}

// TerminalUpdatesResult is the strict five-field terminal
// result object for install_updates, present only on a
// terminal response. Field order is the emitted order.
type TerminalUpdatesResult struct {
	Source          string               `json:"source"`
	RebootPolicy    string               `json:"reboot_policy"`
	RebootPending   bool                 `json:"reboot_pending"`
	RebootPerformed bool                 `json:"reboot_performed"`
	Items           []TerminalUpdateItem `json:"items"`
}

// UpdatesOutcomeValid reports whether s is one of the eight
// pinned per-item outcome values.
func UpdatesOutcomeValid(s string) bool {
	switch s {
	case "installed", "already_present", "not_applicable", "failed",
		"reboot_required", "eula_required", "interaction_required", "outcome_unknown":
		return true
	}
	return false
}

// UpdatesCategoryValid reports whether s is one of the
// three pinned update categories.
func UpdatesCategoryValid(s string) bool {
	return s == "security" || s == "critical" || s == "other"
}

var terminalResultFields = map[string]bool{
	"source": true, "reboot_policy": true, "reboot_pending": true,
	"reboot_performed": true, "items": true,
}

var terminalItemFields = map[string]bool{
	"update_id": true, "category": true, "outcome": true,
}

// ValidateUpdatesTerminalResult strictly validates one
// terminal updates_install result object: exactly the five
// pinned fields, source in {windows_update, packagekit},
// reboot_policy in the closed set, strict booleans, and
// at most 200 items each carrying exactly {update_id, category,
// outcome} with a grammar-valid unique identifier, a null
// or pinned category, and a pinned outcome.
func ValidateUpdatesTerminalResult(raw json.RawMessage) bool {
	_, ok := ParseUpdatesTerminalResult(raw)
	return ok
}

// ParseUpdatesTerminalResult strictly validates and decodes
// one terminal result object (see
// ValidateUpdatesTerminalResult).
func ParseUpdatesTerminalResult(raw json.RawMessage) (TerminalUpdatesResult, bool) {
	if err := scanJSON(raw); err != nil {
		return TerminalUpdatesResult{}, false
	}
	fields, ok := objectFields(raw, terminalResultFields)
	if !ok || len(fields) != len(terminalResultFields) {
		return TerminalUpdatesResult{}, false
	}
	source, ok := strictStringField(fields["source"])
	if !ok || (source != "windows_update" && source != "packagekit") {
		return TerminalUpdatesResult{}, false
	}
	policy, ok := strictStringField(fields["reboot_policy"])
	if !ok || !RebootPolicyValid(policy) {
		return TerminalUpdatesResult{}, false
	}
	pending, okPending := strictBoolField(fields["reboot_pending"])
	performed, okPerformed := strictBoolField(fields["reboot_performed"])
	if !okPending || !okPerformed {
		return TerminalUpdatesResult{}, false
	}
	itemsRaw := bytes.TrimSpace(fields["items"])
	if len(itemsRaw) == 0 || itemsRaw[0] != '[' {
		return TerminalUpdatesResult{}, false
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(itemsRaw, &elems); err != nil || elems == nil {
		return TerminalUpdatesResult{}, false
	}
	// Zero items is accepted only for the agent's
	// no-retention fallback synthesis (issue #72
	// iteration 3); helper-generated results always carry
	// the authorised items (1..200).
	if len(elems) > 200 {
		return TerminalUpdatesResult{}, false
	}
	items := make([]TerminalUpdateItem, 0, len(elems))
	seen := map[string]struct{}{}
	for _, elem := range elems {
		if err := scanJSON(elem); err != nil {
			return TerminalUpdatesResult{}, false
		}
		itemFields, ok := objectFields(elem, terminalItemFields)
		if !ok || len(itemFields) != len(terminalItemFields) {
			return TerminalUpdatesResult{}, false
		}
		id, ok := strictStringField(itemFields["update_id"])
		if !ok || !UpdateIDValid(id) {
			return TerminalUpdatesResult{}, false
		}
		if _, dup := seen[id]; dup {
			return TerminalUpdatesResult{}, false
		}
		seen[id] = struct{}{}
		var category *string
		if strings.TrimSpace(string(itemFields["category"])) != "null" {
			cat, ok := strictStringField(itemFields["category"])
			if !ok || !UpdatesCategoryValid(cat) {
				return TerminalUpdatesResult{}, false
			}
			category = &cat
		}
		outcome, ok := strictStringField(itemFields["outcome"])
		if !ok || !UpdatesOutcomeValid(outcome) {
			return TerminalUpdatesResult{}, false
		}
		items = append(items, TerminalUpdateItem{UpdateID: id, Category: category, Outcome: outcome})
	}
	return TerminalUpdatesResult{
		Source: source, RebootPolicy: policy,
		RebootPending: pending, RebootPerformed: performed, Items: items,
	}, true
}

func strictBoolField(raw json.RawMessage) (bool, bool) {
	switch strings.TrimSpace(string(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}
