// Catalogue format 2 checks[] declarations (issue #68, amended pins
// A-J): a strict, whole-catalogue-validated list of declarative local
// check definitions chosen from nine compiled types. A check is a
// manifest entry only; this package executes nothing and emits
// nothing. Defaults are resolved at acceptance so the effective
// definition (and its hash) is independent of whether an optional
// field was spelled out. Amended pins applied: certificate store
// identifiers are the collector identifiers with default "system"
// (B), updates category "all" replaces "any" (D), and a certificate
// fingerprint is omitted-only, never an explicit null (G), which the
// global no-null payload rule already enforces.
package catalogue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

const maxChecks = 64

// CheckTypes is the compiled set of check type identifiers, in the
// pinned order. Policy parsing carries its own copy of this set
// (the established duplicate-with-tests precedent).
var CheckTypes = []string{
	"disk_free_percent", "service_state", "certificate_expiry",
	"security_updates_pending_age", "reboot_pending_age",
	"memory_used_percent", "cpu_used_percent", "antivirus_state",
	"server_contact_age",
}

// CheckSensitivity returns the pinned data sensitivity of a check
// type. The second result is false for an unknown type.
func CheckSensitivity(checkType string) (string, bool) {
	switch checkType {
	case "disk_free_percent", "service_state",
		"security_updates_pending_age", "reboot_pending_age",
		"memory_used_percent", "cpu_used_percent", "server_contact_age":
		return SensitivityOperational, true
	case "certificate_expiry", "antivirus_state":
		return SensitivitySensitiveData, true
	}
	return "", false
}

// Check is one effective checks[] declaration: every default from
// the per-type schema already applied. Params is the canonical
// resolved parameter object (sorted keys, plain integers).
type Check struct {
	ID                string
	Type              string
	Enabled           bool
	Severity          string
	IntervalSeconds   int
	FailureThreshold  int
	RecoveryThreshold int
	Params            json.RawMessage
}

// DefinitionHash is the canonical SHA-256 (lowercase hex) of the
// effective definition, params included. It is the check identity
// for state purposes across catalogue versions.
func (c Check) DefinitionHash() string {
	return c.hashDefinition(true)
}

// DefinitionHashWithoutSeverity is DefinitionHash over every field
// except severity, letting reconciliation recognise a
// severity-only change on an open check.
func (c Check) DefinitionHashWithoutSeverity() string {
	return c.hashDefinition(false)
}

func (c Check) hashDefinition(withSeverity bool) string {
	type definition struct {
		ID                string          `json:"id"`
		Type              string          `json:"type"`
		Enabled           bool            `json:"enabled"`
		Severity          string          `json:"severity,omitempty"`
		IntervalSeconds   int             `json:"interval_seconds"`
		FailureThreshold  int             `json:"failure_threshold"`
		RecoveryThreshold int             `json:"recovery_threshold"`
		Params            json.RawMessage `json:"params"`
	}
	def := definition{
		ID:                c.ID,
		Type:              c.Type,
		Enabled:           c.Enabled,
		IntervalSeconds:   c.IntervalSeconds,
		FailureThreshold:  c.FailureThreshold,
		RecoveryThreshold: c.RecoveryThreshold,
		Params:            c.Params,
	}
	if withSeverity {
		def.Severity = c.Severity
	}
	canonical, err := json.Marshal(def)
	if err != nil {
		// Params is produced by this package as canonical JSON, so
		// marshaling cannot fail; the zero hash fails closed.
		return strings.Repeat("0", 64)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

func validCheckID(s string) bool {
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

func validVolumeID(s string) bool {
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

// validCheckServiceName mirrors the merged bare service-name rule
// used by the service.status collector (helperipc.ServiceNameValid):
// the pinned grammar plus rejection of the ".service" unit suffix,
// which a bare name never carries.
func validCheckServiceName(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	if len(s) > len(".service") && strings.HasSuffix(s, ".service") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if i == 0 {
			if !(alnum || c == '_') {
				return false
			}
			continue
		}
		if !(alnum || c == '_' || c == '.' || c == '@' || c == '-') {
			return false
		}
	}
	return true
}

func validLowerHex64Text(s string) bool {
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

type checkParamsBuilder struct {
	obj     map[string]any
	present map[string]any
	allowed map[string]struct{}
}

func newParamsBuilder(present map[string]any, allowed []string) (*checkParamsBuilder, error) {
	set := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		set[name] = struct{}{}
	}
	for name := range present {
		if _, ok := set[name]; !ok {
			return nil, fmt.Errorf("unknown params field %q", name)
		}
	}
	return &checkParamsBuilder{obj: map[string]any{}, present: present, allowed: set}, nil
}

func (b *checkParamsBuilder) str(name, def string, required bool) (string, error) {
	raw, ok := b.present[name]
	if !ok {
		if required {
			return "", fmt.Errorf("params.%s is required", name)
		}
		b.obj[name] = def
		return def, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("params.%s is not a string", name)
	}
	b.obj[name] = s
	return s, nil
}

func (b *checkParamsBuilder) integer(name string, def int64) (int64, error) {
	raw, ok := b.present[name]
	if !ok {
		b.obj[name] = def
		return def, nil
	}
	v, err := integerValue(raw)
	if err != nil {
		return 0, fmt.Errorf("params.%s: %v", name, err)
	}
	b.obj[name] = v
	return v, nil
}

func (b *checkParamsBuilder) boolean(name string, def bool) (bool, error) {
	raw, ok := b.present[name]
	if !ok {
		b.obj[name] = def
		return def, nil
	}
	v, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("params.%s is not a boolean", name)
	}
	b.obj[name] = v
	return v, nil
}

func rangeErr(name string, v, lo, hi int64) error {
	if v < lo || v > hi {
		return fmt.Errorf("params.%s %d is outside %d..%d", name, v, lo, hi)
	}
	return nil
}

// resolveParams validates one params object against its compiled
// per-type schema and returns the canonical resolved object.
func resolveParams(checkType string, present map[string]any) (json.RawMessage, error) {
	var b *checkParamsBuilder
	var err error
	switch checkType {
	case "disk_free_percent":
		// Amended pin F: no "system" shorthand; the catalogue must
		// name a concrete collector volume identifier.
		b, err = newParamsBuilder(present, []string{"volume_id", "threshold_basis_points", "clear_basis_points"})
		if err != nil {
			return nil, err
		}
		volumeID, err := b.str("volume_id", "", true)
		if err != nil {
			return nil, err
		}
		if !validVolumeID(volumeID) {
			return nil, fmt.Errorf("params.volume_id does not match the volume identifier grammar")
		}
		if volumeID == "system" {
			// Amended pin F: the "system" shorthand is not a
			// collector identifier and is reserved out of the
			// grammar's usable space.
			return nil, fmt.Errorf("params.volume_id %q is reserved", volumeID)
		}
		threshold, err := b.integer("threshold_basis_points", 1000)
		if err != nil {
			return nil, err
		}
		if err := rangeErr("threshold_basis_points", threshold, 50, 5000); err != nil {
			return nil, err
		}
		clearBP := min(int64(10000), threshold+200)
		if _, ok := present["clear_basis_points"]; ok {
			clearBP, err = b.integer("clear_basis_points", clearBP)
			if err != nil {
				return nil, err
			}
		} else {
			b.obj["clear_basis_points"] = clearBP
		}
		if clearBP <= threshold || clearBP > 10000 {
			return nil, fmt.Errorf("params.clear_basis_points must be greater than threshold_basis_points and at most 10000")
		}
	case "service_state":
		b, err = newParamsBuilder(present, []string{"service_name", "expected_state"})
		if err != nil {
			return nil, err
		}
		name, err := b.str("service_name", "", true)
		if err != nil {
			return nil, err
		}
		if !validCheckServiceName(name) {
			return nil, fmt.Errorf("params.service_name does not match the service-name grammar")
		}
		expected, err := b.str("expected_state", "running", false)
		if err != nil {
			return nil, err
		}
		if expected != "running" && expected != "stopped" {
			return nil, fmt.Errorf("params.expected_state is not supported")
		}
	case "certificate_expiry":
		b, err = newParamsBuilder(present, []string{"store", "fingerprint_sha256", "warn_days"})
		if err != nil {
			return nil, err
		}
		// Amended pin B: the collector identifiers, default "system".
		store, err := b.str("store", "system", false)
		if err != nil {
			return nil, err
		}
		switch store {
		case "machine", "trust", "system", "all":
		default:
			return nil, fmt.Errorf("params.store is not supported")
		}
		// Amended pin G: fingerprint omitted means null (any cert);
		// an explicit null never reaches here (global rule).
		if raw, ok := present["fingerprint_sha256"]; ok {
			fp, ok := raw.(string)
			if !ok || !validLowerHex64Text(fp) {
				return nil, fmt.Errorf("params.fingerprint_sha256 is malformed")
			}
			b.obj["fingerprint_sha256"] = fp
		}
		warn, err := b.integer("warn_days", 30)
		if err != nil {
			return nil, err
		}
		if err := rangeErr("warn_days", warn, 1, 365); err != nil {
			return nil, err
		}
	case "security_updates_pending_age":
		b, err = newParamsBuilder(present, []string{"min_age_days", "category"})
		if err != nil {
			return nil, err
		}
		age, err := b.integer("min_age_days", 7)
		if err != nil {
			return nil, err
		}
		if err := rangeErr("min_age_days", age, 0, 90); err != nil {
			return nil, err
		}
		// Amended pin D: "all" is the collector identifier.
		category, err := b.str("category", "security", false)
		if err != nil {
			return nil, err
		}
		switch category {
		case "security", "critical", "all":
		default:
			return nil, fmt.Errorf("params.category is not supported")
		}
	case "reboot_pending_age":
		b, err = newParamsBuilder(present, []string{"min_age_hours"})
		if err != nil {
			return nil, err
		}
		hours, err := b.integer("min_age_hours", 72)
		if err != nil {
			return nil, err
		}
		if err := rangeErr("min_age_hours", hours, 1, 720); err != nil {
			return nil, err
		}
	case "memory_used_percent":
		b, err = newParamsBuilder(present, []string{"threshold_basis_points", "clear_basis_points"})
		if err != nil {
			return nil, err
		}
		threshold, err := b.integer("threshold_basis_points", 9000)
		if err != nil {
			return nil, err
		}
		if err := rangeErr("threshold_basis_points", threshold, 5000, 9900); err != nil {
			return nil, err
		}
		clearBP := max(int64(0), threshold-500)
		if _, ok := present["clear_basis_points"]; ok {
			clearBP, err = b.integer("clear_basis_points", clearBP)
			if err != nil {
				return nil, err
			}
		} else {
			b.obj["clear_basis_points"] = clearBP
		}
		if clearBP < 0 || clearBP >= threshold {
			return nil, fmt.Errorf("params.clear_basis_points must be at least 0 and less than threshold_basis_points")
		}
	case "cpu_used_percent":
		b, err = newParamsBuilder(present, []string{"threshold_basis_points", "clear_basis_points"})
		if err != nil {
			return nil, err
		}
		threshold, err := b.integer("threshold_basis_points", 9000)
		if err != nil {
			return nil, err
		}
		if err := rangeErr("threshold_basis_points", threshold, 5000, 10000); err != nil {
			return nil, err
		}
		clearBP := max(int64(0), threshold-1000)
		if _, ok := present["clear_basis_points"]; ok {
			clearBP, err = b.integer("clear_basis_points", clearBP)
			if err != nil {
				return nil, err
			}
		} else {
			b.obj["clear_basis_points"] = clearBP
		}
		if clearBP < 0 || clearBP >= threshold {
			return nil, fmt.Errorf("params.clear_basis_points must be at least 0 and less than threshold_basis_points")
		}
	case "antivirus_state":
		b, err = newParamsBuilder(present, []string{"require_realtime"})
		if err != nil {
			return nil, err
		}
		if _, err := b.boolean("require_realtime", true); err != nil {
			return nil, err
		}
	case "server_contact_age":
		b, err = newParamsBuilder(present, []string{"max_age_minutes"})
		if err != nil {
			return nil, err
		}
		minutes, err := b.integer("max_age_minutes", 1440)
		if err != nil {
			return nil, err
		}
		if err := rangeErr("max_age_minutes", minutes, 60, 43200); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown check type %q", checkType)
	}
	raw, err := json.Marshal(b.obj)
	if err != nil {
		return nil, fmt.Errorf("params cannot be encoded")
	}
	return json.RawMessage(raw), nil
}

func decodeCheck(elem any) (Check, error) {
	obj, ok := asObject(elem)
	if !ok {
		return Check{}, fmt.Errorf("check is not an object")
	}
	allowed := keySet("id", "type", "enabled", "severity",
		"interval_seconds", "failure_threshold", "recovery_threshold", "params")
	required := keySet("id", "type", "severity")
	if err := checkObjectKeys(obj, allowed, required); err != nil {
		return Check{}, err
	}
	id, ok := asString(obj["id"])
	if !ok || !validCheckID(id) {
		return Check{}, fmt.Errorf("id does not match the check id grammar")
	}
	checkType, ok := asString(obj["type"])
	if !ok {
		return Check{}, fmt.Errorf("type is not a string")
	}
	if _, known := CheckSensitivity(checkType); !known {
		return Check{}, fmt.Errorf("type %q is not a compiled check type", checkType)
	}
	severity, ok := asString(obj["severity"])
	if !ok {
		return Check{}, fmt.Errorf("severity is not a string")
	}
	switch severity {
	case "info", "warning", "critical":
	default:
		return Check{}, fmt.Errorf("severity is not supported")
	}
	check := Check{ID: id, Type: checkType, Enabled: true, Severity: severity,
		IntervalSeconds: 300, FailureThreshold: 2, RecoveryThreshold: 1}
	if raw, present := obj["enabled"]; present {
		enabled, ok := raw.(bool)
		if !ok {
			return Check{}, fmt.Errorf("enabled is not a boolean")
		}
		check.Enabled = enabled
	}
	if raw, present := obj["interval_seconds"]; present {
		v, err := integerValue(raw)
		if err != nil {
			return Check{}, fmt.Errorf("interval_seconds: %v", err)
		}
		if v < 60 || v > 86400 {
			return Check{}, fmt.Errorf("interval_seconds %d is outside 60..86400", v)
		}
		check.IntervalSeconds = int(v)
	}
	if raw, present := obj["failure_threshold"]; present {
		v, err := integerValue(raw)
		if err != nil {
			return Check{}, fmt.Errorf("failure_threshold: %v", err)
		}
		if v < 1 || v > 10 {
			return Check{}, fmt.Errorf("failure_threshold %d is outside 1..10", v)
		}
		check.FailureThreshold = int(v)
	}
	if raw, present := obj["recovery_threshold"]; present {
		v, err := integerValue(raw)
		if err != nil {
			return Check{}, fmt.Errorf("recovery_threshold: %v", err)
		}
		if v < 1 || v > 10 {
			return Check{}, fmt.Errorf("recovery_threshold %d is outside 1..10", v)
		}
		check.RecoveryThreshold = int(v)
	}
	present := map[string]any{}
	if raw, ok := obj["params"]; ok {
		paramsObj, ok := asObject(raw)
		if !ok {
			return Check{}, fmt.Errorf("params is not an object")
		}
		present = paramsObj
	}
	params, err := resolveParams(checkType, present)
	if err != nil {
		return Check{}, err
	}
	check.Params = params
	return check, nil
}

func decodeChecks(v any) ([]Check, error) {
	arr, ok := asArray(v)
	if !ok {
		return nil, fmt.Errorf("checks is not an array")
	}
	if len(arr) > maxChecks {
		return nil, fmt.Errorf("checks has %d entries, max %d", len(arr), maxChecks)
	}
	checks := make([]Check, 0, len(arr))
	seen := make(map[string]struct{}, len(arr))
	for i, elem := range arr {
		check, err := decodeCheck(elem)
		if err != nil {
			return nil, fmt.Errorf("checks[%d]: %v", i, err)
		}
		if _, dup := seen[check.ID]; dup {
			return nil, fmt.Errorf("duplicate check id %q", check.ID)
		}
		seen[check.ID] = struct{}{}
		checks = append(checks, check)
	}
	return checks, nil
}
