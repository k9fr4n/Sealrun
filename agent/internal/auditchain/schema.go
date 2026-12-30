package auditchain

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
