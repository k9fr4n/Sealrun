package auditchain

import (
	"strings"
	"testing"
)

func operationEntry(event, status, reason string) *Entry {
	return &Entry{Values: map[string]any{
		"schema_version":       int64(2),
		"ts":                   "2026-12-28T20:15:04.123456789Z",
		"job_id":               "3f6b0f5e-1234-4abc-8def-0123456789ab",
		"event":                event,
		"command_id":           "service.start",
		"catalogue_version":    uint64(7),
		"signer_key_id":        "",
		"parameter_names":      []string{"service_name"},
		"parameters_sha256":    strings.Repeat("a", 64),
		"status":               status,
		"reason_code":          reason,
		"exit_code":            int64(0),
		"duration_ms":          int64(0),
		"agent_version":        "0.1.0-dev",
		"seq":                  uint64(2),
		"prev_hash":            strings.Repeat("0", 64),
		"checkpoint_signature": "",
		"entry_hash":           strings.Repeat("c", 64),
	}}
}

// TestOperationEventValidChainSide pins the auditchain mirror
// of the operation_* rules, including legacy ineligibility.
func TestOperationEventValidChainSide(t *testing.T) {
	if !OperationEventValid(operationEntry("operation_admitted", "success", ""), false) {
		t.Fatal("valid admitted entry refused")
	}
	if !OperationEventValid(operationEntry("operation_terminal", "failed", "maintenance_window_closed"), false) {
		t.Fatal("valid terminal entry refused")
	}
	cancelled := operationEntry("operation_cancelled", "success", "")
	cancelled.Values["command_id"] = "system.reboot_cancel"
	if !OperationEventValid(cancelled, false) {
		t.Fatal("valid cancelled entry (underscore command) refused")
	}
	if OperationEventValid(operationEntry("operation_admitted", "success", ""), true) {
		t.Fatal("legacy operation entry must be invalid")
	}
	if OperationEventValid(operationEntry("operation_terminal", "failed", "bogus_code"), false) {
		t.Fatal("terminal with unregistered reason must be invalid")
	}
	if OperationEventValid(operationEntry("operation_terminal", "timeout", "execution_timeout"), false) {
		t.Fatal("terminal timeout status must be invalid for operation events")
	}
	bad := operationEntry("operation_admitted", "success", "")
	bad.Values["signer_key_id"] = strings.Repeat("d", 64)
	if OperationEventValid(bad, false) {
		t.Fatal("signer-carrying operation entry must be invalid")
	}
	unsorted := operationEntry("operation_admitted", "success", "")
	unsorted.Values["parameter_names"] = []string{"service_name", "count"}
	if OperationEventValid(unsorted, false) {
		t.Fatal("unsorted parameter_names must be invalid")
	}
}

// TestAgentValidateOperationEventsWiring proves the agent
// schema validator routes the three events through the
// operation rules (and rejects them legacy).
func TestAgentValidateOperationEventsWiring(t *testing.T) {
	e := operationEntry("operation_terminal", "failed", "operation_conflict")
	if !agentValidate(e, false) {
		t.Fatal("agentValidate must accept a valid operation_terminal")
	}
	if agentValidate(e, true) {
		t.Fatal("agentValidate must reject a legacy operation_terminal")
	}
}

func aggregateEntry() *Entry {
	e := operationEntry("operation_terminal", "failed", "operation_channel_unavailable")
	e.Values["job_id"] = ""
	e.Values["command_id"] = ""
	e.Values["catalogue_version"] = uint64(0)
	e.Values["parameter_names"] = []string{"count_2", "reason_unknown_operation_1", "rejected_updates"}
	e.Values["parameters_sha256"] = ""
	return e
}

// TestOperationAggregateChainSide pins the auditchain mirror of
// the jobless aggregate form (iteration 2, major 1).
func TestOperationAggregateChainSide(t *testing.T) {
	if !OperationAggregateValid(aggregateEntry()) {
		t.Fatal("valid aggregate refused")
	}
	if !OperationEventValid(aggregateEntry(), false) {
		t.Fatal("aggregate via OperationEventValid refused")
	}
	if OperationEventValid(aggregateEntry(), true) {
		t.Fatal("legacy aggregate must be invalid")
	}
	if !agentValidate(aggregateEntry(), false) {
		t.Fatal("agentValidate must accept the aggregate form")
	}
	bad := aggregateEntry()
	bad.Values["reason_code"] = "execution_failed"
	if OperationAggregateValid(bad) {
		t.Fatal("aggregate with wrong reason must be invalid")
	}
	bad2 := aggregateEntry()
	bad2.Values["parameter_names"] = []string{"count_1"}
	if OperationAggregateValid(bad2) {
		t.Fatal("aggregate without kind token must be invalid")
	}
	// Any other empty-job operation_terminal shape is invalid.
	bad3 := operationEntry("operation_terminal", "failed", "execution_failed")
	bad3.Values["job_id"] = ""
	if OperationEventValid(bad3, false) {
		t.Fatal("non-aggregate empty-job terminal must be invalid")
	}
}
