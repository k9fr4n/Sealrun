package labtool

import (
	"encoding/json"
	"fmt"
	"strings"
)

// AllHelperOperations is the full merged helper operation enum
// (eight values): restart_service, the six phase-4B
// long-operation values, and apply_update. It is the default
// when HelperAllowlistOptions.Operations is unset, retained
// only for iteration-1 compatibility: least privilege is an
// explicit Operations subset (P-12 service-control runs must
// name theirs, e.g. restart_service,start_service,stop_service).
// The exact service/process/category lists remain the
// administrator's deliberate choices either way.
var AllHelperOperations = []string{
	OpRestartService,
	OpStartService,
	OpStopService,
	OpScheduleReboot,
	OpCancelReboot,
	OpTerminateProcess,
	OpInstallUpdates,
	OpApplyUpdate,
}

// MaxAllowlistProcesses mirrors the merged helper cap
// (agent/internal/helper MaxAllowlistProcesses).
const MaxAllowlistProcesses = 64

// HelperAllowlistOptions parameterises the helper allowlist.
type HelperAllowlistOptions struct {
	MachineID string
	// Operations is the allowed_operations subset. Nil or
	// empty emits all eight (compat default); a non-empty
	// value must be a duplicate-free subset of the enum.
	Operations []string
	// Services is the exact allowed_services list (fixtures).
	Services []string
	// Processes is the exact allowed_processes list (fixtures),
	// at most MaxAllowlistProcesses entries in the pinned
	// process grammar.
	Processes []string
	// UpdateCategories is the allowed_update_categories subset
	// of security/critical/other.
	UpdateCategories []string
	// AllowForce, when true, sets allow_force_terminate.
	AllowForce bool
	// AllowUpdateReboot permits reboot policies other than never.
	AllowUpdateReboot bool
	// CatalogueVersion, when non-zero, pins catalogue_version.
	CatalogueVersion uint64
	// UpdateMode mirrors the signed-update policy mirror:
	// "" omits the field (helper default manual), otherwise
	// exactly manual or auto.
	UpdateMode string
	// UpdatePinnedBuild, when non-nil, emits
	// update_pinned_build (agent range 0..999999999).
	UpdatePinnedBuild *uint64
	// UpdateHealthWindowSeconds, when non-nil, emits
	// update_health_window_seconds (agent range 180..3600).
	UpdateHealthWindowSeconds *int
}

// BuildHelperAllowlist renders one helper allowlist JSON
// document in the merged loader's pinned format
// (agent/internal/helper/allowlist.go). It validates the
// exact-name lists (no empty entries, no duplicates, no
// wildcards) before rendering.
func BuildHelperAllowlist(opts HelperAllowlistOptions) ([]byte, error) {
	if !IsUUIDv4(opts.MachineID) {
		return nil, fmt.Errorf("labtool: machine_id %q is not a UUIDv4", opts.MachineID)
	}
	if err := checkExactList("services", opts.Services); err != nil {
		return nil, err
	}
	if err := checkExactList("processes", opts.Processes); err != nil {
		return nil, err
	}
	for _, s := range opts.Services {
		if !ServiceNameValid(s) {
			return nil, fmt.Errorf("labtool: service name %q is outside the pinned grammar", s)
		}
	}
	if len(opts.Processes) > MaxAllowlistProcesses {
		return nil, fmt.Errorf("labtool: processes exceeds %d entries", MaxAllowlistProcesses)
	}
	for _, p := range opts.Processes {
		if !ProcessNameValid(p) {
			return nil, fmt.Errorf("labtool: process name %q is outside the pinned grammar", p)
		}
	}
	operations := opts.Operations
	if len(operations) == 0 {
		operations = AllHelperOperations
	}
	knownOps := map[string]bool{}
	for _, op := range AllHelperOperations {
		knownOps[op] = true
	}
	seenOps := map[string]bool{}
	for _, op := range operations {
		if !knownOps[op] {
			return nil, fmt.Errorf("labtool: operation %q is not in the helper operation enum", op)
		}
		if seenOps[op] {
			return nil, fmt.Errorf("labtool: operations contains duplicate %q", op)
		}
		seenOps[op] = true
	}
	if opts.UpdateMode != "" && opts.UpdateMode != "manual" && opts.UpdateMode != "auto" {
		return nil, fmt.Errorf("labtool: update_mode %q is not manual or auto", opts.UpdateMode)
	}
	if opts.UpdatePinnedBuild != nil && *opts.UpdatePinnedBuild > 999999999 {
		return nil, fmt.Errorf("labtool: update_pinned_build %d is outside 0..999999999", *opts.UpdatePinnedBuild)
	}
	if opts.UpdateHealthWindowSeconds != nil &&
		(*opts.UpdateHealthWindowSeconds < 180 || *opts.UpdateHealthWindowSeconds > 3600) {
		return nil, fmt.Errorf("labtool: update_health_window_seconds %d is outside 180..3600", *opts.UpdateHealthWindowSeconds)
	}
	for _, c := range opts.UpdateCategories {
		if !UpdateCategoryValid(c) {
			return nil, fmt.Errorf("labtool: update category %q is not security, critical or other", c)
		}
	}
	if err := checkExactList("update_categories", opts.UpdateCategories); err != nil {
		return nil, err
	}
	services := opts.Services
	if services == nil {
		services = []string{}
	}
	processes := opts.Processes
	if processes == nil {
		processes = []string{}
	}
	categories := opts.UpdateCategories
	if categories == nil {
		categories = []string{}
	}
	doc := struct {
		Version                   int      `json:"version"`
		MachineID                 string   `json:"machine_id"`
		AllowedOperations         []string `json:"allowed_operations"`
		AllowedServices           []string `json:"allowed_services"`
		AllowedProcesses          []string `json:"allowed_processes"`
		AllowForceTerminate       bool     `json:"allow_force_terminate"`
		AllowedUpdateCategories   []string `json:"allowed_update_categories"`
		AllowUpdateReboot         bool     `json:"allow_update_reboot"`
		CatalogueVersion          *uint64  `json:"catalogue_version,omitempty"`
		UpdateMode                string   `json:"update_mode,omitempty"`
		UpdatePinnedBuild         *uint64  `json:"update_pinned_build,omitempty"`
		UpdateHealthWindowSeconds *int     `json:"update_health_window_seconds,omitempty"`
	}{
		Version:                   1,
		MachineID:                 opts.MachineID,
		AllowedOperations:         operations,
		AllowedServices:           services,
		AllowedProcesses:          processes,
		AllowForceTerminate:       opts.AllowForce,
		AllowedUpdateCategories:   categories,
		AllowUpdateReboot:         opts.AllowUpdateReboot,
		UpdateMode:                opts.UpdateMode,
		UpdatePinnedBuild:         opts.UpdatePinnedBuild,
		UpdateHealthWindowSeconds: opts.UpdateHealthWindowSeconds,
	}
	if opts.CatalogueVersion != 0 {
		v := opts.CatalogueVersion
		doc.CatalogueVersion = &v
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func checkExactList(field string, values []string) error {
	seen := map[string]bool{}
	for _, v := range values {
		if v == "" {
			return fmt.Errorf("labtool: %s contains an empty entry", field)
		}
		if strings.Contains(v, "*") {
			return fmt.Errorf("labtool: %s entry %q contains a wildcard; exact names only", field, v)
		}
		if seen[v] {
			return fmt.Errorf("labtool: %s contains duplicate entry %q", field, v)
		}
		seen[v] = true
	}
	return nil
}
