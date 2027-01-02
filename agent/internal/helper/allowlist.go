// The helper allowlist (issue #40 pipeline step 4): a strict
// JSON file in the administrator-owned helper configuration
// location containing exactly version (integer 1), machine_id
// (UUIDv4), allowed_operations (a subset of the operation
// enum, initially at most restart_service),
// allowed_services (exact service names matching the pinned
// grammar — no wildcards, regular expressions, prefixes or
// duplicates; empty is valid and refuses everything), and the
// optional catalogue_version (integer at least 1; when present
// the request catalogue version must equal it exactly).
//
// The allowlist is an independent local veto: even a valid
// operator authorisation for a service the administrator has
// not listed here is refused helper_rejected.
package helper

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

const maxAllowlistBytes = 1 << 20 // 1 MiB

// Allowlist is one validated helper allowlist.
type Allowlist struct {
	MachineID  string
	Operations map[string]bool
	Services   map[string]bool
	// Processes is the optional exact base-name allowlist for
	// terminate_process (issue #71): absent means empty (no
	// process may be terminated). MaxAllowlistProcesses
	// bounds it; invalid or duplicate entries fail the load.
	Processes           map[string]bool
	AllowForceTerminate bool
	// UpdateCategories is the optional exact category
	// allowlist for install_updates (issue #72): absent
	// means empty (no category may be installed).
	// AllowUpdateReboot gates any reboot policy other
	// than never; absent means false.
	UpdateCategories  map[string]bool
	AllowUpdateReboot bool
	CatalogueVersion  *uint64 // nil = unpinned
	// Signed-update policy mirror (amendment C): the helper
	// enforces these independently of the agent configuration.
	// Absent fields default to manual mode, no pin, and the
	// pinned default health window.
	UpdateMode                string
	UpdatePinnedBuild         uint64
	UpdateHealthWindowSeconds int
}

// DefaultUpdateHealthWindowSeconds is the helper-side health
// window used when the allowlist carries no explicit value.
const DefaultUpdateHealthWindowSeconds = 600

// MaxAllowlistProcesses bounds allowed_processes entries.
const MaxAllowlistProcesses = 64

var allowlistFields = map[string]bool{
	"version":                      true,
	"machine_id":                   true,
	"allowed_operations":           true,
	"allowed_services":             true,
	"allowed_processes":            true,
	"allow_force_terminate":        true,
	"allowed_update_categories":    true,
	"allow_update_reboot":          true,
	"catalogue_version":            true,
	"update_mode":                  true,
	"update_pinned_build":          true,
	"update_health_window_seconds": true,
}

// LoadAllowlist strictly loads and validates the allowlist at
// path. Any defect (missing, symlink, non-regular, oversize,
// malformed JSON, unknown or missing fields, wrong types,
// enum violations, grammar violations, duplicates) is an
// error: the helper refuses to start. The file is never
// modified.
func LoadAllowlist(path string) (*Allowlist, error) {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("allowlist: %s", fmt.Sprintf(format, args...))
	}
	if path == "" {
		return nil, fail("path is empty")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fail("cannot stat file")
	}
	if info.Mode()&os.ModeSymlink != 0 || info.IsDir() || !info.Mode().IsRegular() {
		return nil, fail("file is not a regular file")
	}
	if info.Size() > maxAllowlistBytes {
		return nil, fail("file exceeds %d bytes", maxAllowlistBytes)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fail("cannot read file")
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, maxAllowlistBytes+1))
	if err != nil {
		return nil, fail("cannot read file")
	}
	if len(data) > maxAllowlistBytes {
		return nil, fail("file exceeds %d bytes", maxAllowlistBytes)
	}
	if err := scanJSON(data); err != nil {
		return nil, fail("malformed JSON")
	}
	fields, ok := objectFields(data, allowlistFields)
	if !ok {
		return nil, fail("top level fields are not pinned")
	}
	for _, required := range []string{"version", "machine_id", "allowed_operations", "allowed_services"} {
		if _, present := fields[required]; !present {
			return nil, fail("field %q is required", required)
		}
	}
	version, ok := strictUint64Field(fields["version"])
	if !ok || version != 1 {
		return nil, fail("version is not integer 1")
	}
	machineID, ok := strictStringField(fields["machine_id"])
	if !ok || !helperipc.IsUUIDv4(machineID) {
		return nil, fail("machine_id is not UUIDv4")
	}
	rawOps, ok := splitRawArray(fields["allowed_operations"])
	if !ok {
		return nil, fail("allowed_operations is not an array")
	}
	operations := map[string]bool{}
	for _, raw := range rawOps {
		op, ok := strictStringField(raw)
		if !ok || (op != helperipc.OperationRestartService && op != helperipc.OperationApplyUpdate && !helperipc.IsOperationName(op)) {
			return nil, fail("allowed_operations contains a non-enum value")
		}
		if operations[op] {
			return nil, fail("allowed_operations contains a duplicate")
		}
		operations[op] = true
	}
	rawServices, ok := splitRawArray(fields["allowed_services"])
	if !ok {
		return nil, fail("allowed_services is not an array")
	}
	services := map[string]bool{}
	for _, raw := range rawServices {
		name, ok := strictStringField(raw)
		if !ok || !helperipc.ServiceNameValid(name) {
			return nil, fail("allowed_services contains a name outside the pinned grammar")
		}
		if services[name] {
			return nil, fail("allowed_services contains a duplicate")
		}
		services[name] = true
	}
	allow := &Allowlist{
		MachineID: machineID, Operations: operations, Services: services,
		Processes:        map[string]bool{},
		UpdateCategories: map[string]bool{},
		UpdateMode:       "manual", UpdateHealthWindowSeconds: DefaultUpdateHealthWindowSeconds,
	}
	if raw, present := fields["allowed_update_categories"]; present {
		rawCategories, arrOK := splitRawArray(raw)
		if !arrOK {
			return nil, fail("allowed_update_categories is not an array")
		}
		for _, entryRaw := range rawCategories {
			category, strOK := strictStringField(entryRaw)
			if !strOK || !helperipc.UpdatesCategoryValid(category) {
				return nil, fail("allowed_update_categories contains a non-enum value")
			}
			if allow.UpdateCategories[category] {
				return nil, fail("allowed_update_categories contains a duplicate")
			}
			allow.UpdateCategories[category] = true
		}
	}
	if raw, present := fields["allow_update_reboot"]; present {
		switch string(bytes.TrimSpace(raw)) {
		case "true":
			allow.AllowUpdateReboot = true
		case "false":
			allow.AllowUpdateReboot = false
		default:
			return nil, fail("allow_update_reboot is not a boolean")
		}
	}
	if raw, present := fields["allowed_processes"]; present {
		rawProcesses, arrOK := splitRawArray(raw)
		if !arrOK {
			return nil, fail("allowed_processes is not an array")
		}
		if len(rawProcesses) > MaxAllowlistProcesses {
			return nil, fail("allowed_processes exceeds %d entries", MaxAllowlistProcesses)
		}
		for _, entryRaw := range rawProcesses {
			name, strOK := strictStringField(entryRaw)
			if !strOK || !helperipc.ProcessAllowlistNameValid(name) {
				return nil, fail("allowed_processes contains a name outside the pinned grammar")
			}
			if allow.Processes[name] {
				return nil, fail("allowed_processes contains a duplicate")
			}
			allow.Processes[name] = true
		}
	}
	if raw, present := fields["allow_force_terminate"]; present {
		switch string(bytes.TrimSpace(raw)) {
		case "true":
			allow.AllowForceTerminate = true
		case "false":
			allow.AllowForceTerminate = false
		default:
			return nil, fail("allow_force_terminate is not a boolean")
		}
	}
	if raw, present := fields["catalogue_version"]; present {
		v, ok := strictUint64Field(raw)
		if !ok || v < 1 {
			return nil, fail("catalogue_version is not an integer at least 1")
		}
		allow.CatalogueVersion = &v
	}
	if raw, present := fields["update_mode"]; present {
		v, ok := strictStringField(raw)
		if !ok || (v != "manual" && v != "auto") {
			return nil, fail("update_mode is not manual or auto")
		}
		allow.UpdateMode = v
	}
	if raw, present := fields["update_pinned_build"]; present {
		v, ok := strictUint64Field(raw)
		if !ok || v > 999999999 {
			return nil, fail("update_pinned_build is outside 0..999999999")
		}
		allow.UpdatePinnedBuild = v
	}
	if raw, present := fields["update_health_window_seconds"]; present {
		v, ok := strictUint64Field(raw)
		if !ok || v < 180 || v > 3600 {
			return nil, fail("update_health_window_seconds is outside 180..3600")
		}
		allow.UpdateHealthWindowSeconds = int(v)
	}
	return allow, nil
}

// Allows reports whether the quadruple passes the allowlist
// veto (pipeline step 4).
func (a *Allowlist) Allows(operation, serviceName, machineID string, catalogueVersion uint64) bool {
	if a == nil {
		return false
	}
	if !a.Operations[operation] {
		return false
	}
	if !a.Services[serviceName] {
		return false
	}
	if machineID != a.MachineID {
		return false
	}
	if a.CatalogueVersion != nil && catalogueVersion != *a.CatalogueVersion {
		return false
	}
	return true
}

// AllowsTerminate reports whether a terminate_process
// request passes the helper allowlist veto (issue #71): the
// operation must be listed, the exact process name must be in
// allowed_processes, a forced request needs
// allow_force_terminate, and machine/catalogue pin must
// match. Absent fields default to empty/false (refusing).
func (a *Allowlist) AllowsTerminate(processName string, force bool, machineID string, catalogueVersion uint64) bool {
	if a == nil {
		return false
	}
	if !a.Operations[helperipc.OperationTerminateProcess] {
		return false
	}
	if !a.Processes[processName] {
		return false
	}
	if force && !a.AllowForceTerminate {
		return false
	}
	if machineID != a.MachineID {
		return false
	}
	if a.CatalogueVersion != nil && catalogueVersion != *a.CatalogueVersion {
		return false
	}
	return true
}

// CategoryAllowed reports whether one update category is
// in allowed_update_categories.
func (a *Allowlist) CategoryAllowed(category string) bool {
	if a == nil {
		return false
	}
	return a.UpdateCategories[category]
}

// AllowsUpdates reports whether an install_updates
// request passes the helper allowlist veto (issue #72):
// the operation must be listed, every supplied category
// must be allowed (registration supplies none — categories
// are enforced at installation start against the helper
// re-collection), a reboot policy other than never needs
// allow_update_reboot, and machine/catalogue pin must
// match. Agent policy and this allowlist must both say
// yes; neither substitutes for the other.
func (a *Allowlist) AllowsUpdates(categories []string, rebootPolicy, machineID string, catalogueVersion uint64) bool {
	if a == nil {
		return false
	}
	if !a.Operations[helperipc.OperationInstallUpdates] {
		return false
	}
	for _, category := range categories {
		if !a.UpdateCategories[category] {
			return false
		}
	}
	if rebootPolicy != helperipc.RebootPolicyNever && rebootPolicy != "" && !a.AllowUpdateReboot {
		return false
	}
	if machineID != a.MachineID {
		return false
	}
	if a.CatalogueVersion != nil && catalogueVersion != *a.CatalogueVersion {
		return false
	}
	return true
}

// AllowsOperation reports whether a long operation passes the
// helper allowlist veto (issue #69): the operation must be
// listed, the machine must match, the catalogue version pin (if
// any) must match, and start/stop additionally require the
// exact service to be listed. cancel_reboot is deliberately
// not gated here (cancellation only reduces risk).
func (a *Allowlist) AllowsOperation(operation, serviceName, machineID string, catalogueVersion uint64) bool {
	if a == nil {
		return false
	}
	if !a.Operations[operation] {
		return false
	}
	if machineID != a.MachineID {
		return false
	}
	if a.CatalogueVersion != nil && catalogueVersion != *a.CatalogueVersion {
		return false
	}
	if (operation == helperipc.OperationStartService || operation == helperipc.OperationStopService) &&
		!a.Services[serviceName] {
		return false
	}
	return true
}
