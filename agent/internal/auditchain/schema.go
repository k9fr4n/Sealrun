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

// OperationEvents are the long-operation agent audit event
// values (phase 4B, issue #69 amendment E): exactly these
// three, following the check_lifecycle precedent.
var OperationEvents = []string{
	"operation_admitted", "operation_terminal", "operation_cancelled",
}

// IsOperationEvent reports whether event is one of the three
// long-operation audit event values.
func IsOperationEvent(event string) bool {
	switch event {
	case "operation_admitted", "operation_terminal", "operation_cancelled":
		return true
	}
	return false
}

// CommandIDValid reports whether id matches the widened
// command-ID grammar ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$
// (segments of a lowercase letter then lowercase letters,
// digits or underscores, at least two segments), at most 128
// characters.
func CommandIDValid(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	segments := strings.Split(id, ".")
	if len(segments) < 2 {
		return false
	}
	for _, segment := range segments {
		if segment == "" || segment[0] < 'a' || segment[0] > 'z' {
			return false
		}
		for i := 1; i < len(segment); i++ {
			c := segment[i]
			if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
				return false
			}
		}
	}
	return true
}

// OperationReasonCodes is the closed 57-code registry mirror
// (19 v0.1 + 14 phase 2 + 13 phase 3 + 5 phase 4A + 6 phase
// 4B), duplicated here because this leaf package imports no
// rejection codes; keep in sync with agent/internal/rejection
// and spec/protocol/README.md section 10, cross-tested by the
// audit round-trip tests.
var OperationReasonCodes = map[string]bool{
	"catalogue_missing": true, "catalogue_invalid": true, "trust_store_invalid": true,
	"catalogue_state_invalid": true, "catalogue_signature_invalid": true,
	"catalogue_unknown_key": true, "catalogue_rollback": true,
	"command_not_in_catalogue": true, "command_not_implemented": true,
	"platform_not_supported": true, "policy_missing": true, "policy_invalid": true,
	"policy_command_not_allowed": true, "policy_sensitive_not_authorised": true,
	"parameters_invalid": true, "audit_unavailable": true, "execution_failed": true,
	"execution_timeout": true, "output_too_large": true,
	"config_missing": true, "config_invalid": true, "identity_missing": true,
	"identity_invalid": true, "enrolment_rejected": true, "server_untrusted": true,
	"job_invalid": true, "job_signature_invalid": true, "job_unknown_key": true,
	"job_wrong_target": true, "job_expired": true, "job_replay": true,
	"job_state_invalid": true, "result_queue_full": true,
	"operator_authorisation_missing": true, "operator_authorisation_invalid": true,
	"operator_authorisation_unknown_key": true, "operator_authorisation_expired": true,
	"operator_authorisation_mismatch": true, "operator_authorisation_replayed": true,
	"helper_unavailable": true, "helper_rejected": true, "trust_anchor_revoked": true,
	"certificate_revoked": true, "update_invalid": true, "update_rollback": true,
	"audit_chain_invalid": true, "policy_data_not_allowed": true,
	"policy_operate_not_authorised": true, "command_rate_limited": true,
	"event_invalid": true, "event_queue_full": true,
	"operation_conflict": true, "operation_channel_unavailable": true,
	"maintenance_window_closed": true, "operation_not_found": true,
	"operation_not_cancellable": true, "process_identity_mismatch": true,
}

// OperationEventValid reports whether an agent entry carries
// the exact phase-4B operation_* shape (amendment E): never on
// a legacy (schema-version-1-chain) entry; status only from
// the merged vocabulary per event; exit_code and duration_ms
// 0; signer_key_id empty; job_id non-empty; command_id in the
// widened grammar; catalogue_version at least 1; parameters a
// 64-lowercase-hex digest; parameter_names sorted unique
// property tokens (the empty list allowed).

// OperationAggregateKinds are the closed kind tokens of the
// jobless operation_terminal aggregate form (issue #69
// iteration 2, major 1): counts-only aggregates following the
// check_lifecycle precedent, never per-operation detail.
var OperationAggregateKinds = map[string]bool{
	"rejected_updates":      true,
	"undelivered_terminals": true,
	"update_dropped":        true,
}

// OperationAggregateValid reports whether an entry carries the
// exact jobless aggregate form of operation_terminal: empty
// job/command, catalogue_version 0, status failed, reason
// operation_channel_unavailable, exit/duration 0, empty
// signer and digest, and sorted unique parameter_names holding
// exactly one aggregate kind token plus count_N /
// reason_<enum>_N tokens only.
func OperationAggregateValid(e *Entry) bool {
	if e == nil || e.Str("event") != "operation_terminal" {
		return false
	}
	if e.Str("job_id") != "" || e.Str("command_id") != "" || e.Uint("catalogue_version") != 0 {
		return false
	}
	if e.Str("status") != "failed" || e.Str("reason_code") != "operation_channel_unavailable" {
		return false
	}
	if e.Str("signer_key_id") != "" || e.Int("exit_code") != 0 || e.Int("duration_ms") != 0 {
		return false
	}
	if e.Str("parameters_sha256") != "" {
		return false
	}
	return OperationAggregateTokensValid(e.StrList("parameter_names"))
}

// OperationAggregateTokensValid reports whether names is a
// sorted unique token list holding exactly one aggregate kind
// token and otherwise count_<n> / reason_<enum>_<n> tokens.
func OperationAggregateTokensValid(names []string) bool {
	if len(names) == 0 || !sortedUniquePropertyTokens(names) {
		return false
	}
	kinds := 0
	for _, name := range names {
		if OperationAggregateKinds[name] {
			kinds++
			continue
		}
		if !isAggregateCountToken(name) {
			return false
		}
	}
	return kinds == 1
}

func isAggregateCountToken(s string) bool {
	allDigits := func(v string) bool {
		if v == "" {
			return false
		}
		for _, c := range v {
			if c < '0' || c > '9' {
				return false
			}
		}
		return true
	}
	if rest, ok := strings.CutPrefix(s, "count_"); ok {
		return allDigits(rest)
	}
	rest, ok := strings.CutPrefix(s, "reason_")
	if !ok {
		return false
	}
	// reason_<enum>_<digits>: a non-empty enum name then the
	// final underscore-separated count.
	i := strings.LastIndexByte(rest, '_')
	if i <= 0 || !allDigits(rest[i+1:]) {
		return false
	}
	return isPropertyToken(rest[:i])
}

func OperationEventValid(e *Entry, legacy bool) bool {
	if e == nil || legacy {
		return false
	}
	// The jobless aggregate form is the only operation event
	// permitted an empty job_id/command_id.
	if e.Str("event") == "operation_terminal" && e.Str("job_id") == "" {
		return OperationAggregateValid(e)
	}
	if e.Str("job_id") == "" || !CommandIDValid(e.Str("command_id")) {
		return false
	}
	if e.Uint("catalogue_version") < 1 {
		return false
	}
	if e.Str("signer_key_id") != "" || e.Int("exit_code") != 0 || e.Int("duration_ms") != 0 {
		return false
	}
	if !IsLowerHex64(e.Str("parameters_sha256")) {
		return false
	}
	names := e.StrList("parameter_names")
	if names == nil || !sortedUniquePropertyTokens(names) {
		return false
	}
	switch e.Str("event") {
	case "operation_admitted":
		return e.Str("status") == "success" && e.Str("reason_code") == ""
	case "operation_terminal":
		switch e.Str("status") {
		case "success":
			return e.Str("reason_code") == ""
		case "failed":
			return OperationReasonCodes[e.Str("reason_code")]
		}
		return false
	case "operation_cancelled":
		return e.Str("status") == "success" && e.Str("reason_code") == ""
	}
	return false
}

func sortedUniquePropertyTokens(names []string) bool {
	for i, name := range names {
		if !isPropertyToken(name) {
			return false
		}
		if i > 0 && names[i-1] >= name {
			return false
		}
	}
	return true
}

func isPropertyToken(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '_') {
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
	case "operation_admitted", "operation_terminal", "operation_cancelled":
		// Phase 4B (issue #69 amendment E), exact shape in
		// OperationEventValid; legacy entries invalid.
		if !OperationEventValid(e, legacy) {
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
