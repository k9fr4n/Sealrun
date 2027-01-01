package audit

import (
	"path/filepath"
	"strings"
	"testing"
)

func operationBaseEvent(event string) Event {
	return Event{
		SchemaVersion:    2,
		TS:               "2026-12-28T20:15:04.123456789Z",
		JobID:            "3f6b0f5e-1234-4abc-8def-0123456789ab",
		Event:            event,
		CommandID:        "service.start",
		CatalogueVersion: 7,
		SignerKeyID:      "",
		ParameterNames:   []string{"service_name"},
		ParametersSHA256: strings.Repeat("a", 64),
		Status:           "success",
		ReasonCode:       "",
		ExitCode:         0,
		DurationMs:       0,
		AgentVersion:     "0.1.0-dev",
	}
}

// TestOperationEventsRoundTrip proves the three phase-4B
// operation_* events pass both the writer validator and the
// auditchain verifier on reopen (chain verification), with
// the pinned field rules.
func TestOperationEventsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())

	admitted := operationBaseEvent(EventOperationAdmitted)
	if err := log.Write(admitted); err != nil {
		t.Fatalf("admitted write: %v", err)
	}
	terminal := operationBaseEvent(EventOperationTerminal)
	terminal.Status = "failed"
	terminal.ReasonCode = "maintenance_window_closed"
	if err := log.Write(terminal); err != nil {
		t.Fatalf("terminal write: %v", err)
	}
	cancelled := operationBaseEvent(EventOperationCancelled)
	cancelled.CommandID = "system.reboot_cancel"
	cancelled.ParameterNames = []string{"operation_id"}
	if err := log.Write(cancelled); err != nil {
		t.Fatalf("cancelled write: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen verifies the retained chain (auditchain side).
	reopened := openLog(t, path, DefaultConfig())
	if err := reopened.Check(); err != nil {
		t.Fatalf("chain check after reopen: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOperationEventsInvalidShapesWriteNothing(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Event)
	}{
		{"admitted failed status", func(ev *Event) { ev.Event = EventOperationAdmitted; ev.Status = "failed" }},
		{"admitted with reason", func(ev *Event) { ev.Event = EventOperationAdmitted; ev.ReasonCode = "execution_failed" }},
		{"terminal success with reason", func(ev *Event) {
			ev.Event = EventOperationTerminal
			ev.ReasonCode = "execution_failed"
		}},
		{"terminal failed without reason", func(ev *Event) {
			ev.Event = EventOperationTerminal
			ev.Status = "failed"
		}},
		{"terminal failed bogus reason", func(ev *Event) {
			ev.Event = EventOperationTerminal
			ev.Status = "failed"
			ev.ReasonCode = "bogus_code"
		}},
		{"terminal timeout status", func(ev *Event) {
			ev.Event = EventOperationTerminal
			ev.Status = "timeout"
			ev.ReasonCode = "execution_timeout"
		}},
		{"cancelled status token", func(ev *Event) {
			ev.Event = EventOperationCancelled
			ev.Status = "cancelled"
		}},
		{"signer present", func(ev *Event) { ev.SignerKeyID = strings.Repeat("b", 64) }},
		{"exit code nonzero", func(ev *Event) { ev.ExitCode = 3 }},
		{"duration nonzero", func(ev *Event) { ev.DurationMs = 5 }},
		{"catalogue version zero", func(ev *Event) { ev.CatalogueVersion = 0 }},
		{"short digest", func(ev *Event) { ev.ParametersSHA256 = "abc" }},
		{"empty digest", func(ev *Event) { ev.ParametersSHA256 = "" }},
		{"uppercase digest", func(ev *Event) { ev.ParametersSHA256 = strings.Repeat("A", 64) }},
		{"unsorted names", func(ev *Event) { ev.ParameterNames = []string{"service_name", "count"} }},
		{"duplicate names", func(ev *Event) { ev.ParameterNames = []string{"count", "count"} }},
		{"nil names", func(ev *Event) { ev.ParameterNames = nil }},
		{"empty job id", func(ev *Event) { ev.JobID = "" }},
		{"bad command grammar", func(ev *Event) { ev.CommandID = "system_info" }},
		{"command without dot", func(ev *Event) { ev.CommandID = "reboot" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			log := openLog(t, path, DefaultConfig())
			defer func() { _ = log.Close() }()
			ev := operationBaseEvent(EventOperationAdmitted)
			tc.mutate(&ev)
			if err := log.Write(ev); err == nil {
				t.Fatalf("invalid operation event accepted: %+v", ev)
			}
		})
	}
}

func operationAggregateEvent() Event {
	return Event{
		SchemaVersion:    2,
		TS:               "2026-12-28T20:15:04.123456789Z",
		JobID:            "",
		Event:            EventOperationTerminal,
		CommandID:        "",
		CatalogueVersion: 0,
		SignerKeyID:      "",
		ParameterNames:   []string{"count_2", "reason_unknown_operation_1", "rejected_updates"},
		ParametersSHA256: "",
		Status:           "failed",
		ReasonCode:       "operation_channel_unavailable",
		ExitCode:         0,
		DurationMs:       0,
		AgentVersion:     "0.1.0-dev",
	}
}

// TestOperationAggregateRoundTrip proves the jobless aggregate
// form (iteration 2, major 1) passes both validators on reopen.
func TestOperationAggregateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	if err := log.Write(operationAggregateEvent()); err != nil {
		t.Fatalf("aggregate write: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openLog(t, path, DefaultConfig())
	if err := reopened.Check(); err != nil {
		t.Fatalf("chain check after reopen: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestOperationAggregateInvalidShapes(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Event)
	}{
		{"wrong reason", func(ev *Event) { ev.ReasonCode = "execution_failed" }},
		{"catalogue version present", func(ev *Event) { ev.CatalogueVersion = 3 }},
		{"digest present", func(ev *Event) { ev.ParametersSHA256 = strings.Repeat("a", 64) }},
		{"command present", func(ev *Event) { ev.CommandID = "service.start" }},
		{"success status", func(ev *Event) { ev.Status = "success" }},
		{"missing kind token", func(ev *Event) { ev.ParameterNames = []string{"count_1"} }},
		{"two kind tokens", func(ev *Event) {
			ev.ParameterNames = []string{"count_1", "rejected_updates", "undelivered_terminals"}
		}},
		{"unsorted tokens", func(ev *Event) {
			ev.ParameterNames = []string{"rejected_updates", "count_1"}
		}},
		{"unknown token", func(ev *Event) {
			ev.ParameterNames = []string{"count_1", "rejected_updates", "target_sshd"}
		}},
		{"signer present", func(ev *Event) { ev.SignerKeyID = strings.Repeat("b", 64) }},
		{"exit nonzero", func(ev *Event) { ev.ExitCode = 1 }},
		{"job id present only", func(ev *Event) { ev.JobID = "3f6b0f5e-1234-4abc-8def-0123456789ab" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			log := openLog(t, path, DefaultConfig())
			defer func() { _ = log.Close() }()
			ev := operationAggregateEvent()
			tc.mutate(&ev)
			if err := log.Write(ev); err == nil {
				t.Fatalf("invalid aggregate accepted: %+v", ev)
			}
		})
	}
}
