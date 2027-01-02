package labtool

import (
	"fmt"
	"regexp"
	"strings"
)

// DefaultPolicyYAML renders the lab default policy (policy
// version 3, T5). Both builders in this file emit explicit
// YAML in the grammar the merged policy loader accepts
// (agent/internal/policy; verified by sealrun runs against
// the generated files in the labtool smoke proof).
//
// The default policy is lab-constructed because the shipped
// example policy is version 1, read-only, allowing only
// system.info: it is a distinct file and cannot prove the
// data-ceiling refusal (issue #75 amendment G). The lab default
// therefore lists every compiled command in allowed_commands so
// refusals observed under it are the data and permission gates
// (policy_data_not_allowed for sensitive-data commands), not
// command-not-allowed. Every T5 default is spelled out:
//
//	data ceiling operational, all six data opt-ins false,
//	checks.allowed_types empty, no sensitive_services or
//	sensitive_processes, no update categories, allow_reboot
//	false, process allow_force false, maintenance_windows
//	empty, operations.max_concurrent 1, reboot max delay at
//	the 604800 default, updates max per operation at the
//	50 default.
//
// Sections the merged defaults already cover (limits, logs) are
// omitted, so they take the merged defaults (logs default
// allowed_sources [system]).
func DefaultPolicyYAML() string {
	var b strings.Builder
	b.WriteString("# lab default policy (test-only, issue #75 P-06): policy v3 refusing defaults.\n")
	b.WriteString("version: 3\n")
	b.WriteString("mode: operate\n")
	b.WriteString("allowed_commands: " + yamlFlowList(ContractIDs()) + "\n")
	b.WriteString("sensitive_services: []\n")
	b.WriteString("data:\n")
	b.WriteString("  max_sensitivity: operational\n")
	b.WriteString("  allow_process_owner: false\n")
	b.WriteString("  allow_process_command_line: false\n")
	b.WriteString("  allow_session_identity: false\n")
	b.WriteString("  allow_log_messages: false\n")
	b.WriteString("  allow_mount_paths: false\n")
	b.WriteString("  allow_install_paths: false\n")
	b.WriteString("checks:\n")
	b.WriteString("  allowed_types: []\n")
	b.WriteString("operations:\n")
	b.WriteString("  max_concurrent: 1\n")
	b.WriteString("  maintenance_windows: []\n")
	b.WriteString("sensitive_processes: []\n")
	b.WriteString("updates:\n  allowed_categories: []\n  allow_reboot: false\n  max_updates_per_operation: 50\n")
	b.WriteString("reboot:\n  max_delay_seconds: 604800\n")
	b.WriteString("process:\n  allow_force: false\n")
	return b.String()
}

// Policy list caps mirroring the merged policy loader
// (agent/internal/policy: maxSensitiveServices and
// maxSensitiveProcesses are both 64).
const (
	maxSensitiveServices  = 64
	maxSensitiveProcesses = 64
)

// OptInOptions parameterises the opt-in policy variant.
type OptInOptions struct {
	// Services is the exact sensitive_services allowlist
	// (service.start/stop/restart fixtures).
	Services []string
	// Processes is the exact sensitive_processes allowlist
	// (process.terminate fixtures).
	Processes []string
	// ChecksAllowed is the checks.allowed_types subset of
	// the nine compiled check types. Empty means all nine
	// (the pre-iteration-2 opt-in behaviour).
	ChecksAllowed []string
	// WindowDays is a non-empty subset of mon..sun.
	WindowDays []string
	// WindowStart and WindowEnd are HH:MM, end after start.
	WindowStart string
	WindowEnd   string
	// AllowForce opens process.force; AllowReboot permits an
	// updates reboot policy other than never.
	AllowForce  bool
	AllowReboot bool
	// MaxConcurrent is operations.max_concurrent (1..4).
	MaxConcurrent int
}

// DefaultOptInOptions returns the lab opt-in defaults: every
// data opt-in open, all log sources and check types allowlisted,
// one maintenance window covering nearly the whole UTC day
// (00:00-23:59 — the grammar forbids windows crossing midnight
// and end-exclusive bounds, so the 23:59 minute is outside;
// configure the span to cover the run), no exact-name allowlists
// until the operator names its fixtures.
func DefaultOptInOptions() OptInOptions {
	return OptInOptions{
		WindowDays:    []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
		WindowStart:   "00:00",
		WindowEnd:     "23:59",
		MaxConcurrent: 1,
	}
}

var hhmmRe = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
var weekdaySet = map[string]bool{
	"mon": true, "tue": true, "wed": true, "thu": true,
	"fri": true, "sat": true, "sun": true,
}

// ValidateOptInOptions reports whether opts satisfies the
// merged policy grammar for the fields it controls:
// maintenance window shape, max_concurrent 1..4, and the
// exact-token sensitive_services/sensitive_processes lists
// (grammar, duplicates and the 64-entry caps mirroring the
// merged policy loader), plus checks.allowed_types
// membership in the nine compiled types.
func ValidateOptInOptions(opts OptInOptions) error {
	if len(opts.Services) > maxSensitiveServices {
		return fmt.Errorf("labtool: sensitive_services exceeds %d entries", maxSensitiveServices)
	}
	seenServices := map[string]bool{}
	for _, s := range opts.Services {
		if !ServiceNameValid(s) {
			return fmt.Errorf("labtool: service name %q is outside the pinned grammar", s)
		}
		if seenServices[s] {
			return fmt.Errorf("labtool: duplicate service name %q", s)
		}
		seenServices[s] = true
	}
	if len(opts.Processes) > maxSensitiveProcesses {
		return fmt.Errorf("labtool: sensitive_processes exceeds %d entries", maxSensitiveProcesses)
	}
	seenProcesses := map[string]bool{}
	for _, p := range opts.Processes {
		if !ProcessNameValid(p) {
			return fmt.Errorf("labtool: process name %q is outside the pinned grammar", p)
		}
		if seenProcesses[p] {
			return fmt.Errorf("labtool: duplicate process name %q", p)
		}
		seenProcesses[p] = true
	}
	knownChecks := map[string]bool{}
	for _, t := range CheckTypes {
		knownChecks[t] = true
	}
	seenChecks := map[string]bool{}
	for _, t := range opts.ChecksAllowed {
		if !knownChecks[t] {
			return fmt.Errorf("labtool: unknown check type %q", t)
		}
		if seenChecks[t] {
			return fmt.Errorf("labtool: duplicate check type %q", t)
		}
		seenChecks[t] = true
	}
	if len(opts.WindowDays) == 0 {
		return fmt.Errorf("labtool: maintenance window needs at least one day")
	}
	seen := map[string]bool{}
	for _, d := range opts.WindowDays {
		if !weekdaySet[d] {
			return fmt.Errorf("labtool: unknown maintenance-window day %q", d)
		}
		if seen[d] {
			return fmt.Errorf("labtool: duplicate maintenance-window day %q", d)
		}
		seen[d] = true
	}
	if !hhmmRe.MatchString(opts.WindowStart) || !hhmmRe.MatchString(opts.WindowEnd) {
		return fmt.Errorf("labtool: maintenance window bounds must be HH:MM")
	}
	if opts.WindowEnd <= opts.WindowStart {
		return fmt.Errorf("labtool: maintenance window end must be after start (no window crosses midnight)")
	}
	if opts.MaxConcurrent < 1 || opts.MaxConcurrent > 4 {
		return fmt.Errorf("labtool: max_concurrent %d is outside 1..4", opts.MaxConcurrent)
	}
	return nil
}

// OptInPolicyYAML renders the explicit opt-in variant. It
// returns an error for any option set ValidateOptInOptions
// refuses: there is no silent fallback to defaults (S8), so
// a caller can never provision a policy other than the one
// it asked for.
func OptInPolicyYAML(opts OptInOptions) (string, error) {
	if err := ValidateOptInOptions(opts); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# lab opt-in policy (test-only, issue #75 P-07/P-19): explicit local opt-in.\n")
	b.WriteString("version: 3\n")
	b.WriteString("mode: operate\n")
	b.WriteString("allowed_commands: " + yamlFlowList(ContractIDs()) + "\n")
	b.WriteString("sensitive_services: " + yamlFlowList(opts.Services) + "\n")
	b.WriteString("data:\n")
	b.WriteString("  max_sensitivity: sensitive-data\n")
	b.WriteString("  allow_process_owner: true\n")
	b.WriteString("  allow_process_command_line: true\n")
	b.WriteString("  allow_session_identity: true\n")
	b.WriteString("  allow_log_messages: true\n")
	b.WriteString("  allow_mount_paths: true\n")
	b.WriteString("  allow_install_paths: true\n")
	b.WriteString("logs:\n")
	b.WriteString("  allowed_sources: " + yamlFlowList([]string{"system", "security", "application", "auth", "journal"}) + "\n")
	b.WriteString("checks:\n")
	checksAllowed := opts.ChecksAllowed
	if len(checksAllowed) == 0 {
		checksAllowed = CheckTypes
	}
	b.WriteString("  allowed_types: " + yamlFlowList(checksAllowed) + "\n")
	b.WriteString("operations:\n")
	fmt.Fprintf(&b, "  max_concurrent: %d\n", opts.MaxConcurrent)
	b.WriteString("  maintenance_windows:\n")
	b.WriteString("    - days: " + yamlFlowList(opts.WindowDays) + "\n")
	fmt.Fprintf(&b, "      start: %q\n", opts.WindowStart)
	fmt.Fprintf(&b, "      end: %q\n", opts.WindowEnd)
	b.WriteString("sensitive_processes: " + yamlFlowList(opts.Processes) + "\n")
	b.WriteString("updates:\n  allowed_categories: [security, critical, other]\n")
	fmt.Fprintf(&b, "  allow_reboot: %t\n", opts.AllowReboot)
	b.WriteString("  max_updates_per_operation: 50\n")
	b.WriteString("reboot:\n  max_delay_seconds: 604800\n")
	b.WriteString("process:\n")
	fmt.Fprintf(&b, "  allow_force: %t\n", opts.AllowForce)
	return b.String(), nil
}

// yamlFlowList renders a YAML flow sequence of double-quoted
// strings. All values labtool emits are grammar-checked tokens,
// so quoting needs no escaping beyond the quote itself.
func yamlFlowList(values []string) string {
	if len(values) == 0 {
		return "[]"
	}
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}
