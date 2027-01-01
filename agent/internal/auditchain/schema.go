package auditchain

import (
	"strconv"
	"strings"
)

// AgentSchema is the agent audit log format: the merged
// 14-field schema plus the four chain fields. The semantic
// rules replicate the agent writer's pinned shapes (event
// enum, status vocabulary, empty-identifier shapes) on typed
// values; the audit package's struct validation remains the
// writer-side defence in depth and the two are cross-tested
// by round-trip tests.
func AgentSchema() *Schema {
	legacy := []Field{
		{"schema_version", KindInt},
		{"ts", KindString},
		{"job_id", KindString},
		{"event", KindString},
		{"command_id", KindString},
		{"catalogue_version", KindUint},
		{"signer_key_id", KindString},
		{"parameter_names", KindStringList},
		{"parameters_sha256", KindString},
		{"status", KindString},
		{"reason_code", KindString},
		{"exit_code", KindInt},
		{"duration_ms", KindInt},
		{"agent_version", KindString},
	}
	fields := append(append([]Field{}, legacy...),
		Field{"seq", KindUint},
		Field{"prev_hash", KindString},
		Field{"checkpoint_signature", KindString},
		Field{"entry_hash", KindString},
	)
	sch := &Schema{
		Name:                  "agent",
		Fields:                fields,
		LegacyFields:          legacy,
		SignerField:           "signer_key_id",
		VersionField:          "agent_version",
		EnrolmentSuccessEvent: "enrolment_success",
		Validate:              agentValidate,
		CheckpointBase:        agentCheckpointBase,
	}
	buildIndex(sch)
	return sch
}

func agentCheckpointBase(kind, ts, version, signerFP string, _ func() string) map[string]any {
	return map[string]any{
		"schema_version":       int64(SchemaVersion),
		"ts":                   ts,
		"job_id":               "",
		"event":                "audit_checkpoint",
		"command_id":           kind,
		"catalogue_version":    uint64(0),
		"signer_key_id":        signerFP,
		"parameter_names":      []string{},
		"parameters_sha256":    "",
		"status":               "success",
		"reason_code":          "",
		"exit_code":            int64(0),
		"duration_ms":          int64(0),
		"agent_version":        version,
		"seq":                  uint64(0),
		"prev_hash":            "",
		"checkpoint_signature": "",
		"entry_hash":           "",
	}
}

// agentEmptyShapeCodes mirrors the audit package's pinned
// empty job_id/command_id rejection codes; keep in sync.
var agentEmptyShapeCodes = map[string]bool{
	"server_untrusted": true, "identity_invalid": true,
	"catalogue_invalid": true, "catalogue_signature_invalid": true,
	"catalogue_unknown_key": true, "catalogue_rollback": true,
	"catalogue_state_invalid": true, "trust_store_invalid": true,
	"job_invalid": true, "job_unknown_key": true,
	"job_signature_invalid": true,
	"trust_anchor_revoked":  true, "certificate_revoked": true,
	"operator_authorisation_unknown_key": true,
	"operator_authorisation_invalid":     true, "update_invalid": true,
	"update_rollback": true,
}

// UpdateEvents are the signed-update agent audit event values
// (amendment E). The suffix after "update_" is the transition
// carried in the pinned command_id grammar.
var UpdateEvents = []string{
	"update_offered", "update_rejected", "update_staged", "update_held",
	"update_installing", "update_committed", "update_rolled_back",
	"update_failed",
}

// IsUpdateEvent reports whether event is one of the eight
// signed-update event values.
func IsUpdateEvent(event string) bool {
	switch event {
	case "update_offered", "update_rejected", "update_staged", "update_held",
		"update_installing", "update_committed", "update_rolled_back",
		"update_failed":
		return true
	}
	return false
}

// CheckLifecycleKinds are the closed first-token vocabulary of
// parameter_names for check_lifecycle agent entries (issue #68,
// amended pin I). Later tokens carry the pinned count/summary
// tokens of the entry; the verifier constrains only the kind.
var CheckLifecycleKinds = []string{
	"opened", "resolved", "active_set_changed", "queue_full",
	"state_corrupt", "queue_corrupt", "batch_delivered",
	"batch_rejected", "ack_malformed", "opt_in", "opt_out",
	"collector_panic",
}

// CheckLifecycleKindValid reports whether token is a pinned
// check_lifecycle kind.
func CheckLifecycleKindValid(token string) bool {
	for _, kind := range CheckLifecycleKinds {
		if token == kind {
			return true
		}
	}
	return false
}

// CheckLifecycleCommandIDValid reports whether id is empty (an
// aggregate entry) or matches the check id grammar
// ^[a-z][a-z0-9_-]{0,63}$ carried in command_id (issue #68).
func CheckLifecycleCommandIDValid(id string) bool {
	if id == "" {
		return true
	}
	if len(id) > 64 || id[0] < 'a' || id[0] > 'z' {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// UpdateParameterNames is the exact parameter_names carriage
// of every signed-update agent entry (amendment E).
var UpdateParameterNames = []string{
	"build_number", "from_build", "manifest_payload_sha256", "mode", "version",
}

// ParseUpdateCommandID parses the pinned signed-update
// command_id carriage grammar
// "update:<transition>:<from_build>-><to_build>:<mode>".
// Builds are plain decimal integers 0..999999999 with no
// leading zero unless the value is exactly "0"; mode is
// exactly manual or auto.
func ParseUpdateCommandID(cmdID string) (transition string, fromBuild, toBuild uint64, mode string, ok bool) {
	rest, found := strings.CutPrefix(cmdID, "update:")
	if !found {
		return "", 0, 0, "", false
	}
	parts := strings.Split(rest, ":")
	if len(parts) != 3 {
		return "", 0, 0, "", false
	}
	transition = parts[0]
	switch transition {
	case "offered", "rejected", "staged", "held", "installing", "committed", "rolled_back", "failed":
	default:
		return "", 0, 0, "", false
	}
	bounds := strings.Split(parts[1], "->")
	if len(bounds) != 2 {
		return "", 0, 0, "", false
	}
	fromBuild, ok1 := parseGrammarBuild(bounds[0])
	toBuild, ok2 := parseGrammarBuild(bounds[1])
	if !ok1 || !ok2 {
		return "", 0, 0, "", false
	}
	mode = parts[2]
	if mode != "manual" && mode != "auto" {
		return "", 0, 0, "", false
	}
	return transition, fromBuild, toBuild, mode, true
}

func parseGrammarBuild(s string) (uint64, bool) {
	if s == "" || len(s) > 9 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > 999999999 {
		return 0, false
	}
	return n, true
}

// UpdateCommandID builds the pinned signed-update
// command_id carriage:
// update:<transition>:<from_build>-><to_build>:<mode>.
func UpdateCommandID(transition string, fromBuild, toBuild uint64, mode string) string {
	return "update:" + transition + ":" + strconv.FormatUint(fromBuild, 10) + "->" + strconv.FormatUint(toBuild, 10) + ":" + mode
}

// UpdateCarriageValid reports whether an agent entry carries
// the exact amendment E signed-update shape for its event.
func UpdateCarriageValid(e *Entry) bool {
	if e == nil {
		return false
	}
	transition, _, _, _, ok := ParseUpdateCommandID(e.Str("command_id"))
	if !ok {
		return false
	}
	if "update_"+transition != e.Str("event") {
		return false
	}
	if e.Str("job_id") != "" || e.Uint("catalogue_version") != 0 {
		return false
	}
	names := e.StrList("parameter_names")
	if len(names) != len(UpdateParameterNames) {
		return false
	}
	for i, want := range UpdateParameterNames {
		if names[i] != want {
			return false
		}
	}
	if h := e.Str("parameters_sha256"); h != "" && !IsLowerHex64(h) {
		return false
	}
	if k := e.Str("signer_key_id"); k != "" && !IsLowerHex64(k) {
		return false
	}
	switch transition {
	case "offered", "staged", "held", "installing", "committed":
		return e.Str("status") == "success" && e.Str("reason_code") == ""
	case "rejected":
		return e.Str("status") == "rejected" && e.Str("reason_code") != ""
	case "rolled_back":
		return e.Str("status") == "failed" && e.Str("reason_code") == "update_rollback"
	case "failed":
		return e.Str("status") == "failed" && e.Str("reason_code") != ""
	}
	return false
}

func agentValidate(e *Entry, legacy bool) bool {
	if e == nil {
		return false
	}
	if _, ok := parseTS(e.Str("ts")); !ok {
		return false
	}
	if e.StrList("parameter_names") == nil {
		return false
	}
	if e.Int("duration_ms") < 0 {
		return false
	}
	switch e.Str("status") {
	case "success", "failed", "timeout", "rejected":
	default:
		return false
	}
	jobID, cmdID := e.Str("job_id"), e.Str("command_id")
	if IsUpdateEvent(e.Str("event")) {
		return UpdateCarriageValid(e)
	}
	if strings.HasPrefix(cmdID, "update:") {
		return false
	}
	switch e.Str("event") {
	case "execution", "result_transmission":
		if jobID == "" || cmdID == "" {
			return false
		}
	case "rejection":
		emptyShape := jobID == "" && cmdID == "" &&
			e.Str("status") == "rejected" &&
			agentEmptyShapeCodes[e.Str("reason_code")]
		if !emptyShape && (jobID == "" || cmdID == "") {
			return false
		}
	case "enrolment_success", "enrolment_failure",
		"certificate_renewal", "identity_rotation",
		"trust_rotation_catalogue", "trust_rotation_job_signing",
		"trust_rotation_operator", "trust_rotation_update",
		"trust_rotation_ca",
		"revocation_catalogue", "revocation_job_signing",
		"revocation_operator", "revocation_update",
		"revocation_ca", "revocation_emergency":
		if jobID != "" || cmdID != "" {
			return false
		}
	case "check_lifecycle":
		// Issue #68: jobless entries; command_id is a check
		// id or empty for aggregates; the first
		// parameter_names token is the pinned kind.
		if legacy || jobID != "" || !CheckLifecycleCommandIDValid(cmdID) {
			return false
		}
		names := e.StrList("parameter_names")
		if len(names) == 0 || !CheckLifecycleKindValid(names[0]) {
			return false
		}
	case "audit_checkpoint":
		if legacy {
			return false
		}
		if _, ok := CheckpointKindSuffix(cmdID); !ok {
			return false
		}
		if jobID != "" || e.Str("parameters_sha256") != "" ||
			e.Str("status") != "success" || e.Str("reason_code") != "" ||
			e.Int("exit_code") != 0 || e.Uint("catalogue_version") != 0 ||
			e.Int("duration_ms") != 0 || len(e.StrList("parameter_names")) != 0 {
			return false
		}
	default:
		return false
	}
	return true
}

// HelperSchema is the helper audit log format: the merged
// 18-field schema plus the four chain fields appended in the
// same order as the agent.
func HelperSchema() *Schema {
	legacy := []Field{
		{"schema_version", KindInt},
		{"ts", KindString},
		{"audit_id", KindString},
		{"request_id", KindString},
		{"job_id", KindString},
		{"operation", KindString},
		{"command_id", KindString},
		{"service_name", KindString},
		{"catalogue_version", KindUint},
		{"operator_key_id", KindString},
		{"authorisation_id", KindString},
		{"parameters_sha256", KindString},
		{"peer", KindString},
		{"event", KindString},
		{"status", KindString},
		{"reason_code", KindString},
		{"duration_ms", KindInt},
		{"helper_version", KindString},
	}
	fields := append(append([]Field{}, legacy...),
		Field{"seq", KindUint},
		Field{"prev_hash", KindString},
		Field{"checkpoint_signature", KindString},
		Field{"entry_hash", KindString},
	)
	sch := &Schema{
		Name:           "helper",
		Fields:         fields,
		LegacyFields:   legacy,
		SignerField:    "operator_key_id",
		VersionField:   "helper_version",
		Validate:       helperValidate,
		CheckpointBase: helperCheckpointBase,
	}
	buildIndex(sch)
	return sch
}

func helperCheckpointBase(kind, ts, version, signerFP string, newID func() string) map[string]any {
	id := ""
	if newID != nil {
		id = newID()
	}
	return map[string]any{
		"schema_version":       int64(SchemaVersion),
		"ts":                   ts,
		"audit_id":             id,
		"request_id":           "",
		"job_id":               "",
		"operation":            "",
		"command_id":           kind,
		"service_name":         "",
		"catalogue_version":    uint64(0),
		"operator_key_id":      signerFP,
		"authorisation_id":     "",
		"parameters_sha256":    "",
		"peer":                 "",
		"event":                "audit_checkpoint",
		"status":               "success",
		"reason_code":          "",
		"duration_ms":          int64(0),
		"helper_version":       version,
		"seq":                  uint64(0),
		"prev_hash":            "",
		"checkpoint_signature": "",
		"entry_hash":           "",
	}
}

func helperValidate(e *Entry, legacy bool) bool {
	if e == nil {
		return false
	}
	if _, ok := parseTS(e.Str("ts")); !ok {
		return false
	}
	if !isUUIDv4Text(e.Str("audit_id")) {
		return false
	}
	if e.Int("duration_ms") < 0 {
		return false
	}
	// Signed-update carriage (amendment E, helper side): an
	// apply_update entry carries the update command grammar,
	// an empty service name, no authorisation identity, the
	// manifest hash and the update signer key id in the
	// operator_key_id field. Any other entry carrying the
	// update carriage is invalid, and vice versa.
	if e.Str("operation") == "apply_update" {
		if e.Str("event") == "audit_checkpoint" {
			return false
		}
		if _, _, _, _, ok := ParseUpdateCommandID(e.Str("command_id")); !ok {
			return false
		}
		if e.Str("service_name") != "" || e.Str("authorisation_id") != "" ||
			e.Str("job_id") != "" || e.Uint("catalogue_version") != 0 {
			return false
		}
		if h := e.Str("parameters_sha256"); h != "" && !IsLowerHex64(h) {
			return false
		}
		if k := e.Str("operator_key_id"); k != "" && !IsLowerHex64(k) {
			return false
		}
	} else if strings.HasPrefix(e.Str("command_id"), "update:") {
		return false
	}
	switch e.Str("event") {
	case "intent":
		if e.Str("status") != "pending" {
			return false
		}
	case "refusal", "outcome", "idempotent_retry":
		switch e.Str("status") {
		case "ok", "rejected", "failed":
		default:
			return false
		}
	case "audit_checkpoint":
		if legacy {
			return false
		}
		// The pinned helper checkpoint form, exact.
		if _, ok := CheckpointKindSuffix(e.Str("command_id")); !ok {
			return false
		}
		if e.Str("request_id") != "" || e.Str("job_id") != "" ||
			e.Str("operation") != "" || e.Str("service_name") != "" ||
			e.Str("authorisation_id") != "" || e.Str("parameters_sha256") != "" ||
			e.Str("peer") != "" || e.Str("status") != "success" ||
			e.Str("reason_code") != "" || e.Uint("catalogue_version") != 0 ||
			e.Int("duration_ms") != 0 {
			return false
		}
	default:
		return false
	}
	return true
}
