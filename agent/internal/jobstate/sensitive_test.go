package jobstate

// Issue #41: authorisation_id admission field, dispatch
// intent transition, phase-3 result codes, and backward
// decoding of pre-#41 (19-field) records.

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const testAuthorisationID = "22222222-2222-4222-8222-222222222222"

func TestSensitiveAdmissionAndDispatchIntent(t *testing.T) {
	e := newTestEnv(t)
	in := validInput(41)
	in.CommandID = "service.restart"
	in.AuthorisationID = testAuthorisationID
	dec, err := e.store.DecideAndPersist(in, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dec.Kind != DecisionAccept {
		t.Fatalf("kind = %v, want Accept", dec.Kind)
	}
	rec := dec.Record
	if rec.AuthorisationID == nil || *rec.AuthorisationID != testAuthorisationID {
		t.Errorf("authorisation_id = %v, want %s", rec.AuthorisationID, testAuthorisationID)
	}
	if rec.DispatchIntentAt != nil {
		t.Error("dispatch_intent_at set at admission, want nil")
	}
	if err := e.store.MarkDispatchIntent(rec.JobID); err != nil {
		t.Fatalf("MarkDispatchIntent: %v", err)
	}
	got, _ := e.store.Get(rec.JobID)
	if got.State != StateRunning || got.DispatchIntentAt == nil || got.StartedAt == nil ||
		*got.DispatchIntentAt != *got.StartedAt {
		t.Errorf("after intent: %+v", got)
	}
	// A second intent (or intent after running) is invalid.
	if err := e.store.MarkDispatchIntent(rec.JobID); err == nil {
		t.Error("second MarkDispatchIntent succeeded, want error")
	}
	// Bad authorisation id is refused at admission validation.
	bad := validInput(42)
	bad.AuthorisationID = "not-a-uuid"
	if _, err := e.store.DecideAndPersist(bad, 0); err == nil {
		t.Error("bad authorisation_id admitted")
	}
	// Reopen validates our own sensitive record.
	e.reopen(t)
}

func TestPre41RecordWithoutNewFieldsStillLoads(t *testing.T) {
	e := newTestEnv(t)
	rec := e.accept(t, 43)
	data, err := os.ReadFile(e.store.RecordPath(rec.JobID))
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	delete(top, "authorisation_id")
	delete(top, "dispatch_intent_at")
	stripped, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.store.RecordPath(rec.JobID), append(stripped, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	e.reopen(t)
}

func TestSensitiveRecordValidationTable(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(r *Record)
	}{
		{"authorisation_id not uuid", func(r *Record) {
			r.AuthorisationID = strPtr("bogus")
		}},
		{"intent on received record", func(r *Record) {
			r.DispatchIntentAt = strPtr(formatRecordTime(baseTime))
		}},
		{"intent without started_at", func(r *Record) {
			r.State = StateRunning
			r.DispatchIntentAt = strPtr(formatRecordTime(baseTime))
		}},
		{"intent unequal started_at", func(r *Record) {
			r.State = StateRunning
			r.StartedAt = strPtr(formatRecordTime(baseTime))
			r.DispatchIntentAt = strPtr(formatRecordTime(baseTime.Add(1_000_000_000)))
			r.UpdatedAt = formatRecordTime(baseTime.Add(2_000_000_000))
		}},
		{"rejected with helper code but unknown result code", func(r *Record) {
			r.State = StateRejected
			r.RejectionCode = rejection.CodeHelperUnavailable
			r.FinishedAt = strPtr(formatRecordTime(baseTime))
			r.Result = &Result{JobID: r.JobID, Status: "rejected", ExitCode: 3,
				StartedAt: formatRecordTime(baseTime), FinishedAt: formatRecordTime(baseTime),
				Data: nil, AgentVersion: "0.1.0-test",
				Error: &ResultError{Code: rejection.CodeHelperRejected, Message: "x"}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			rec := e.accept(t, 44)
			clone := rec.clone()
			tc.mutate(clone)
			if err := validateRecord(clone, clone.JobID, testMachineID); err == nil {
				t.Errorf("validateRecord accepted %q mutation", tc.name)
			}
		})
	}
	// The phase-3 helper codes are pinned for sensitive
	// terminal records (positive control via the last case's
	// rejection_code shape is covered by executor tests).
	if !pinnedCodes[rejection.CodeHelperUnavailable] || !pinnedCodes[rejection.CodeOperatorAuthorisationExpired] {
		t.Error("phase-3 result codes missing from pinnedCodes")
	}
}
