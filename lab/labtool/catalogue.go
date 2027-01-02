package labtool

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// Catalogue payload field order follows the merged test
// vectors: format_version, version, issued_at, commands; each
// command: id, schema_version, risk, data_sensitivity,
// platforms, max_timeout_seconds, max_output_bytes, parameters.
// Format 2 also accepts an optional checks[] declaration
// after commands (agent/internal/catalogue payload keys).
type catalogueCommandWire struct {
	ID                string          `json:"id"`
	SchemaVersion     int             `json:"schema_version"`
	Risk              string          `json:"risk"`
	DataSensitivity   string          `json:"data_sensitivity"`
	Platforms         []string        `json:"platforms"`
	MaxTimeoutSeconds int             `json:"max_timeout_seconds"`
	MaxOutputBytes    int             `json:"max_output_bytes"`
	Parameters        json.RawMessage `json:"parameters"`
}

type checkWire struct {
	ID                string          `json:"id"`
	Type              string          `json:"type"`
	Enabled           *bool           `json:"enabled,omitempty"`
	Severity          string          `json:"severity"`
	IntervalSeconds   int             `json:"interval_seconds,omitempty"`
	FailureThreshold  int             `json:"failure_threshold,omitempty"`
	RecoveryThreshold int             `json:"recovery_threshold,omitempty"`
	Params            json.RawMessage `json:"params,omitempty"`
}

type cataloguePayloadWire struct {
	FormatVersion int                    `json:"format_version"`
	Version       uint64                 `json:"version"`
	IssuedAt      string                 `json:"issued_at"`
	Commands      []catalogueCommandWire `json:"commands"`
	Checks        []checkWire            `json:"checks,omitempty"`
}

// CheckDecl is one checks[] declaration in the emitted
// catalogue. Zero optional fields are omitted so the agent
// applies its compiled defaults (enabled true, interval 300,
// failure threshold 2, recovery threshold 1, per-type params
// defaults).
type CheckDecl struct {
	ID                string
	Type              string
	Severity          string
	Enabled           *bool
	IntervalSeconds   int
	FailureThreshold  int
	RecoveryThreshold int
	Params            json.RawMessage // object; omit for per-type defaults
}

// CatalogueOptions parameterises BuildCatalogueWithOptions.
type CatalogueOptions struct {
	// Checks, when non-empty, is emitted as the checks[]
	// section (validated against the agent grammar below).
	Checks []CheckDecl
	// WidenTimeout is the hostile-lab switch (labserver
	// --hostile=catalogue-widen): the first command's
	// max_timeout_seconds is declared one past its compiled
	// cap so the agent must refuse the catalogue. Never set
	// for a catalogue meant to be accepted.
	WidenTimeout bool
}

// BuildCatalogue signs a format_version 2 catalogue declaring
// every compiled command (see contracts.go for the pinned
// table) at its compiled caps. Commands are emitted in sorted
// ID order, so the payload is deterministic for a given
// version and issue time. It returns the envelope bytes and
// the payload SHA-256.
func BuildCatalogue(rk RoleKey, version uint64, issuedAt time.Time) ([]byte, string, error) {
	return BuildCatalogueWithOptions(rk, version, issuedAt, CatalogueOptions{})
}

// BuildCatalogueWithOptions is BuildCatalogue with checks[]
// and hostile-widen options.
func BuildCatalogueWithOptions(rk RoleKey, version uint64, issuedAt time.Time, opts CatalogueOptions) ([]byte, string, error) {
	if version < 1 {
		return nil, "", fmt.Errorf("labtool: catalogue version must be at least 1")
	}
	checks, err := validateAndWireChecks(opts.Checks)
	if err != nil {
		return nil, "", err
	}
	commands := make([]catalogueCommandWire, 0, len(labContracts))
	byID := make(map[string]contract, len(labContracts))
	for _, c := range labContracts {
		byID[c.ID] = c
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for i, id := range ids {
		c := byID[id]
		timeoutCap := c.TimeoutCap
		if opts.WidenTimeout && i == 0 {
			timeoutCap = c.TimeoutCap + 1
		}
		commands = append(commands, catalogueCommandWire{
			ID:                c.ID,
			SchemaVersion:     c.SchemaVersion,
			Risk:              c.Risk,
			DataSensitivity:   c.DataSensitivity,
			Platforms:         []string{"linux", "windows"},
			MaxTimeoutSeconds: timeoutCap,
			MaxOutputBytes:    c.OutputCap,
			Parameters:        json.RawMessage(c.Parameters),
		})
	}
	payload, err := json.Marshal(cataloguePayloadWire{
		FormatVersion: 2,
		Version:       version,
		IssuedAt:      RFC3339UTC(issuedAt),
		Commands:      commands,
		Checks:        checks,
	})
	if err != nil {
		return nil, "", err
	}
	env, err := SignDSSE(rk, PayloadTypeCatalogue, payload)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(payload)
	return env, hex.EncodeToString(sum[:]), nil
}

func validateAndWireChecks(decls []CheckDecl) ([]checkWire, error) {
	if len(decls) == 0 {
		return nil, nil
	}
	if len(decls) > 64 {
		return nil, fmt.Errorf("labtool: checks has %d entries, max 64", len(decls))
	}
	known := map[string]bool{}
	for _, t := range CheckTypes {
		known[t] = true
	}
	seen := map[string]bool{}
	out := make([]checkWire, 0, len(decls))
	for _, d := range decls {
		if !validLabCheckID(d.ID) {
			return nil, fmt.Errorf("labtool: check id %q does not match the check id grammar", d.ID)
		}
		if seen[d.ID] {
			return nil, fmt.Errorf("labtool: duplicate check id %q", d.ID)
		}
		seen[d.ID] = true
		if !known[d.Type] {
			return nil, fmt.Errorf("labtool: check type %q is not a compiled check type", d.Type)
		}
		switch d.Severity {
		case "info", "warning", "critical":
		default:
			return nil, fmt.Errorf("labtool: check %s severity %q is not info, warning or critical", d.ID, d.Severity)
		}
		if d.IntervalSeconds != 0 && (d.IntervalSeconds < 60 || d.IntervalSeconds > 86400) {
			return nil, fmt.Errorf("labtool: check %s interval_seconds %d is outside 60..86400", d.ID, d.IntervalSeconds)
		}
		if d.FailureThreshold != 0 && (d.FailureThreshold < 1 || d.FailureThreshold > 10) {
			return nil, fmt.Errorf("labtool: check %s failure_threshold %d is outside 1..10", d.ID, d.FailureThreshold)
		}
		if d.RecoveryThreshold != 0 && (d.RecoveryThreshold < 1 || d.RecoveryThreshold > 10) {
			return nil, fmt.Errorf("labtool: check %s recovery_threshold %d is outside 1..10", d.ID, d.RecoveryThreshold)
		}
		if len(d.Params) > 0 {
			if err := validateCheckParams(d.Type, d.Params); err != nil {
				return nil, fmt.Errorf("labtool: check %s: %w", d.ID, err)
			}
		}
		out = append(out, checkWire{
			ID: d.ID, Type: d.Type, Enabled: d.Enabled, Severity: d.Severity,
			IntervalSeconds: d.IntervalSeconds, FailureThreshold: d.FailureThreshold,
			RecoveryThreshold: d.RecoveryThreshold, Params: d.Params,
		})
	}
	return out, nil
}

// validLabCheckID mirrors the agent check-id grammar:
// ^[a-z][a-z0-9_-]{0,63}$.
func validLabCheckID(s string) bool {
	if len(s) < 1 || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// validateCheckParams mirrors the agent per-type params
// grammar (agent/internal/catalogue/checks.go resolveParams):
// allowed keys, required keys and integer ranges. It is a
// lab-side pre-check; the agent remains the authority.
func validateCheckParams(checkType string, raw json.RawMessage) error {
	var params map[string]json.RawMessage
	if err := json.Unmarshal(raw, &params); err != nil || params == nil {
		return fmt.Errorf("params is not an object")
	}
	strField := func(name string) (string, bool, error) {
		v, ok := params[name]
		if !ok {
			return "", false, nil
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return "", true, fmt.Errorf("params.%s is not a string", name)
		}
		return s, true, nil
	}
	intField := func(name string) (int64, bool, error) {
		v, ok := params[name]
		if !ok {
			return 0, false, nil
		}
		var n int64
		if err := json.Unmarshal(v, &n); err != nil {
			return 0, true, fmt.Errorf("params.%s is not an integer", name)
		}
		return n, true, nil
	}
	onlyKeys := func(allowed ...string) error {
		set := map[string]bool{}
		for _, a := range allowed {
			set[a] = true
		}
		for name := range params {
			if !set[name] {
				return fmt.Errorf("unknown params field %q", name)
			}
		}
		return nil
	}
	inRange := func(name string, lo, hi int64) error {
		v, present, err := intField(name)
		if err != nil {
			return err
		}
		if present && (v < lo || v > hi) {
			return fmt.Errorf("params.%s %d is outside %d..%d", name, v, lo, hi)
		}
		return nil
	}
	switch checkType {
	case "disk_free_percent":
		if err := onlyKeys("volume_id", "threshold_basis_points", "clear_basis_points"); err != nil {
			return err
		}
		volumeID, present, err := strField("volume_id")
		if err != nil {
			return err
		}
		if !present {
			return fmt.Errorf("params.volume_id is required")
		}
		if !validLabVolumeID(volumeID) || volumeID == "system" {
			return fmt.Errorf("params.volume_id does not match the volume identifier grammar (or is the reserved system shorthand)")
		}
		if err := inRange("threshold_basis_points", 50, 5000); err != nil {
			return err
		}
		if err := inRange("clear_basis_points", 0, 10000); err != nil {
			return err
		}
		threshold, hasThreshold, _ := intField("threshold_basis_points")
		clearBP, hasClear, _ := intField("clear_basis_points")
		if hasThreshold && hasClear && clearBP <= threshold {
			return fmt.Errorf("params.clear_basis_points must be greater than threshold_basis_points")
		}
	case "service_state":
		if err := onlyKeys("service_name", "expected_state"); err != nil {
			return err
		}
		name, present, err := strField("service_name")
		if err != nil {
			return err
		}
		if !present {
			return fmt.Errorf("params.service_name is required")
		}
		if !ServiceNameValid(name) {
			return fmt.Errorf("params.service_name does not match the service-name grammar")
		}
		expected, _, err := strField("expected_state")
		if err != nil {
			return err
		}
		if expected != "" && expected != "running" && expected != "stopped" {
			return fmt.Errorf("params.expected_state is not supported")
		}
	case "certificate_expiry":
		if err := onlyKeys("store", "fingerprint_sha256", "warn_days"); err != nil {
			return err
		}
		store, _, err := strField("store")
		if err != nil {
			return err
		}
		switch store {
		case "", "machine", "trust", "system", "all":
		default:
			return fmt.Errorf("params.store is not supported")
		}
		if fp, present, err := strField("fingerprint_sha256"); err != nil {
			return err
		} else if present && !isLowerHex64(fp) {
			return fmt.Errorf("params.fingerprint_sha256 is malformed")
		}
		return inRange("warn_days", 1, 365)
	case "security_updates_pending_age":
		if err := onlyKeys("min_age_days", "category"); err != nil {
			return err
		}
		if err := inRange("min_age_days", 0, 90); err != nil {
			return err
		}
		category, _, err := strField("category")
		if err != nil {
			return err
		}
		switch category {
		case "", "security", "critical", "all":
			return nil
		}
		return fmt.Errorf("params.category is not supported")
	case "reboot_pending_age":
		if err := onlyKeys("min_age_hours"); err != nil {
			return err
		}
		return inRange("min_age_hours", 1, 720)
	case "memory_used_percent":
		if err := onlyKeys("threshold_basis_points", "clear_basis_points"); err != nil {
			return err
		}
		if err := inRange("threshold_basis_points", 5000, 9900); err != nil {
			return err
		}
		return clearBelowThreshold(params, intField)
	case "cpu_used_percent":
		if err := onlyKeys("threshold_basis_points", "clear_basis_points"); err != nil {
			return err
		}
		if err := inRange("threshold_basis_points", 5000, 10000); err != nil {
			return err
		}
		return clearBelowThreshold(params, intField)
	case "antivirus_state":
		if err := onlyKeys("require_realtime"); err != nil {
			return err
		}
		if v, present := params["require_realtime"]; present {
			var b bool
			if err := json.Unmarshal(v, &b); err != nil {
				return fmt.Errorf("params.require_realtime is not a boolean")
			}
		}
		return nil
	case "server_contact_age":
		if err := onlyKeys("max_age_minutes"); err != nil {
			return err
		}
		return inRange("max_age_minutes", 60, 43200)
	default:
		return fmt.Errorf("unknown check type %q", checkType)
	}
	return nil
}

func clearBelowThreshold(params map[string]json.RawMessage, intField func(string) (int64, bool, error)) error {
	threshold, hasThreshold, err := intField("threshold_basis_points")
	if err != nil {
		return err
	}
	clearBP, hasClear, err := intField("clear_basis_points")
	if err != nil {
		return err
	}
	if hasThreshold && hasClear && (clearBP < 0 || clearBP >= threshold) {
		return fmt.Errorf("params.clear_basis_points must be at least 0 and less than threshold_basis_points")
	}
	return nil
}

func validLabVolumeID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// DefaultLabChecks returns the nine lab-safe check
// declarations (issue #75 execution enablement): wide,
// honest thresholds suited to a lab run, never tuned to
// fire spuriously. volumeID must be a real collector volume
// identifier (from storage.volumes on the target machine);
// serviceName is the fixture service (default SealrunLabSvc
// at call sites). An empty volumeID or invalid service name
// is an error rather than a silently unavailable check.
func DefaultLabChecks(volumeID, serviceName string) ([]CheckDecl, error) {
	if !validLabVolumeID(volumeID) || volumeID == "system" {
		return nil, fmt.Errorf("labtool: checks volume_id %q is not a usable collector volume identifier", volumeID)
	}
	if !ServiceNameValid(serviceName) {
		return nil, fmt.Errorf("labtool: checks service_name %q is outside the pinned grammar", serviceName)
	}
	mk := func(id, typ string, params string) CheckDecl {
		return CheckDecl{
			ID: id, Type: typ, Severity: "warning",
			IntervalSeconds: 300, FailureThreshold: 2, RecoveryThreshold: 1,
			Params: json.RawMessage(params),
		}
	}
	decls := []CheckDecl{
		mk("lab-disk-free", "disk_free_percent",
			fmt.Sprintf(`{"volume_id":%q,"threshold_basis_points":1000}`, volumeID)),
		mk("lab-service-state", "service_state",
			fmt.Sprintf(`{"service_name":%q,"expected_state":"running"}`, serviceName)),
		mk("lab-cert-expiry", "certificate_expiry", `{"store":"system","warn_days":365}`),
		mk("lab-security-updates-age", "security_updates_pending_age", `{"min_age_days":7,"category":"security"}`),
		mk("lab-reboot-pending-age", "reboot_pending_age", `{"min_age_hours":1}`),
		mk("lab-memory-used", "memory_used_percent", `{"threshold_basis_points":9900}`),
		mk("lab-cpu-used", "cpu_used_percent", `{"threshold_basis_points":9900}`),
		mk("lab-antivirus-state", "antivirus_state", `{"require_realtime":false}`),
		mk("lab-server-contact-age", "server_contact_age", `{"max_age_minutes":60}`),
	}
	return decls, nil
}
