// The persistent outbound update queue (issue #69):
// operations-updates.json schema 1, at most 256 updates and
// 4 MiB, strict decoding with the same corruption posture as
// the operation state. Each entry stores its update verbatim
// (never mutated in place); batch_id/sent_at stay null until
// the entry is assigned to a prepared batch, and that
// assignment is persisted (fsynced) before the batch is sent,
// so a retransmitted batch is byte-identical.
package operations

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
)

// Update is one signed outbound operation update: exactly the
// twelve pinned fields. Result is null for non-terminal
// updates and the outcome object for terminal updates.
type Update struct {
	OperationID string          `json:"operation_id"`
	JobID       string          `json:"job_id"`
	CommandID   string          `json:"command_id"`
	Family      string          `json:"family"`
	Seq         int64           `json:"seq"`
	State       string          `json:"state"`
	Phase       string          `json:"phase"`
	Percent     *int            `json:"percent"`
	ExecuteAt   string          `json:"execute_at"`
	UpdatedAt   string          `json:"updated_at"`
	Cancellable bool            `json:"cancellable"`
	Result      json.RawMessage `json:"result"`
}

// QueueEntry is one persisted queue record: exactly
// {operation_id, seq, enqueued_at, attempts, batch_id,
// sent_at, update} (amendment F).
type QueueEntry struct {
	OperationID string  `json:"operation_id"`
	Seq         int64   `json:"seq"`
	EnqueuedAt  string  `json:"enqueued_at"`
	Attempts    int64   `json:"attempts"`
	BatchID     *string `json:"batch_id"`
	SentAt      *string `json:"sent_at"`
	Update      Update  `json:"update"`
}

type queueFile struct {
	SchemaVersion int          `json:"schema_version"`
	MachineID     string       `json:"machine_id"`
	Updates       []QueueEntry `json:"updates"`
}

var queueTopFields = map[string]bool{
	"schema_version": true, "machine_id": true, "updates": true,
}

var queueEntryFields = map[string]bool{
	"operation_id": true, "seq": true, "enqueued_at": true,
	"attempts": true, "batch_id": true, "sent_at": true, "update": true,
}

var updateFields = map[string]bool{
	"operation_id": true, "job_id": true, "command_id": true,
	"family": true, "seq": true, "state": true, "phase": true,
	"percent": true, "execute_at": true, "updated_at": true,
	"cancellable": true, "result": true,
}

func encodeQueue(machineID string, entries []QueueEntry) ([]byte, error) {
	if len(entries) > MaxQueueUpdates {
		return nil, fmt.Errorf("operations: queue exceeds update cap")
	}
	if entries == nil {
		entries = []QueueEntry{}
	}
	data, err := json.Marshal(queueFile{SchemaVersion: 1, MachineID: machineID, Updates: entries})
	if err != nil {
		return nil, err
	}
	if len(data) > MaxQueueBytes {
		return nil, fmt.Errorf("operations: queue exceeds size cap")
	}
	return data, nil
}

func decodeQueue(data []byte, machineID string) ([]QueueEntry, error) {
	if len(data) > MaxQueueBytes {
		return nil, fmt.Errorf("operations: queue file oversized")
	}
	if err := scanJSON(data); err != nil {
		return nil, err
	}
	fields, ok := objectFields(data, queueTopFields)
	if !ok || len(fields) != len(queueTopFields) {
		return nil, fmt.Errorf("operations: queue top level fields invalid")
	}
	version, ok := strictInt64Field(fields["schema_version"])
	if !ok || version != 1 {
		return nil, fmt.Errorf("operations: queue schema version invalid")
	}
	machine, ok := strictStringField(fields["machine_id"])
	if !ok || machine != machineID || !isUUIDv4(machine) {
		return nil, fmt.Errorf("operations: queue machine mismatch")
	}
	rawEntries, ok := splitRawArray(fields["updates"])
	if !ok {
		return nil, fmt.Errorf("operations: updates is not an array")
	}
	if len(rawEntries) > MaxQueueUpdates {
		return nil, fmt.Errorf("operations: queue holds %d entries", len(rawEntries))
	}
	entries := make([]QueueEntry, 0, len(rawEntries))
	seen := map[[2]any]struct{}{}
	for _, raw := range rawEntries {
		entry, err := decodeQueueEntry(raw)
		if err != nil {
			return nil, err
		}
		key := [2]any{entry.OperationID, entry.Seq}
		if _, dup := seen[key]; dup {
			return nil, fmt.Errorf("operations: duplicate queued update")
		}
		seen[key] = struct{}{}
		entries = append(entries, entry)
	}
	return entries, nil
}

func decodeQueueEntry(raw []byte) (QueueEntry, error) {
	invalid := func(msg string) (QueueEntry, error) {
		return QueueEntry{}, fmt.Errorf("operations: queue entry: %s", msg)
	}
	fields, ok := objectFields(raw, queueEntryFields)
	if !ok || len(fields) != len(queueEntryFields) {
		return invalid("must contain exactly the seven pinned fields")
	}
	for _, name := range []string{"operation_id", "seq", "enqueued_at", "attempts", "update"} {
		if isNullRaw(fields[name]) {
			return invalid("field " + name + " must not be null")
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var entry QueueEntry
	if err := dec.Decode(&entry); err != nil {
		return invalid("does not match the pinned schema")
	}
	if _, ok := strictInt64Field(fields["seq"]); !ok {
		return invalid("seq is not a plain integer")
	}
	if _, ok := strictInt64Field(fields["attempts"]); !ok {
		return invalid("attempts is not a plain integer")
	}
	if entry.Attempts < 0 {
		return invalid("attempts is negative")
	}
	if _, ok := parseStrictSeconds(entry.EnqueuedAt); !ok {
		return invalid("enqueued_at is not RFC 3339 UTC seconds")
	}
	if (entry.BatchID == nil) != (entry.SentAt == nil) {
		return invalid("batch_id and sent_at must be null together or set together")
	}
	if entry.BatchID != nil {
		if !isUUIDv4(*entry.BatchID) {
			return invalid("batch_id is not UUIDv4")
		}
		if _, ok := parseStrictSeconds(*entry.SentAt); !ok {
			return invalid("sent_at is not RFC 3339 UTC seconds")
		}
	}
	if err := validateUpdate(entry.Update); err != nil {
		return invalid(err.Error())
	}
	if entry.OperationID != entry.Update.OperationID || entry.Seq != entry.Update.Seq {
		return invalid("entry identity does not match its update")
	}
	return entry, nil
}

func validateUpdate(u Update) error {
	bad := func(msg string) error { return fmt.Errorf("%s", msg) }
	if !isUUIDv4(u.OperationID) {
		return bad("operation_id is not UUIDv4")
	}
	if !isUUIDv4(u.JobID) {
		return bad("job_id is not UUIDv4")
	}
	if !isCommandID(u.CommandID) {
		return bad("command_id is outside the grammar")
	}
	if !validFamily(u.Family) {
		return bad("family is not a pinned value")
	}
	if u.Seq < 1 {
		return bad("seq is below 1")
	}
	if !validState(u.State) {
		return bad("state is not a pinned value")
	}
	terminal := IsTerminalState(u.State)
	if terminal {
		if u.Phase != "terminal" {
			return bad("terminal update phase must be terminal")
		}
		if len(u.Result) == 0 || isNullRaw(u.Result) {
			return bad("terminal update result must be an object")
		}
		// Per-family terminal result (issue #72): the
		// outcome object for the existing families, the
		// strict five-field object for updates_install.
		if u.Family == FamilyUpdatesInstall {
			if !helperipc.ValidateUpdatesTerminalResult(u.Result) {
				return bad("terminal updates result is invalid")
			}
		} else if err := validateOutcomeRaw(u.Result, u.State); err != nil {
			return err
		}
	} else {
		if u.Phase == "terminal" || !validPhaseFor(u.Family, u.Phase) {
			return bad("phase is not a pinned value for the family")
		}
		if len(u.Result) != 0 && !isNullRaw(u.Result) {
			return bad("non-terminal update result must be null")
		}
	}
	if u.Percent != nil && (*u.Percent < 0 || *u.Percent > 100) {
		return bad("percent is outside 0..100")
	}
	if _, ok := parseStrictSeconds(u.ExecuteAt); !ok {
		return bad("execute_at is not RFC 3339 UTC seconds")
	}
	if _, ok := parseStrictSeconds(u.UpdatedAt); !ok {
		return bad("updated_at is not RFC 3339 UTC seconds")
	}
	wantCancellable := u.Family == FamilySystemReboot && u.State == StateScheduled
	if u.Cancellable != wantCancellable {
		return bad("cancellable does not match the family/state rule")
	}
	return nil
}

// decodeUpdate strictly decodes one update object (used for
// acknowledgement-adjacent fixtures and fuzz targets).
func decodeUpdate(raw []byte) (Update, error) {
	if err := scanJSON(raw); err != nil {
		return Update{}, err
	}
	fields, ok := objectFields(raw, updateFields)
	if !ok || len(fields) != len(updateFields) {
		return Update{}, fmt.Errorf("operations: update must contain exactly the twelve pinned fields")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var u Update
	if err := dec.Decode(&u); err != nil {
		return Update{}, fmt.Errorf("operations: update does not match the pinned schema")
	}
	if _, ok := strictInt64Field(fields["seq"]); !ok {
		return Update{}, fmt.Errorf("operations: seq is not a plain integer")
	}
	if !isNullRaw(fields["percent"]) {
		if _, ok := strictInt64Field(fields["percent"]); !ok {
			return Update{}, fmt.Errorf("operations: percent is not a plain integer")
		}
	}
	if err := validateUpdate(u); err != nil {
		return Update{}, err
	}
	return u, nil
}

// loadQueueFile reads and strictly decodes the queue file. An
// absent file is an empty queue; anything present but invalid
// is corruption (corrupt=true, file untouched).
func loadQueueFile(dir, machineID string) (entries []QueueEntry, corrupt bool) {
	path := filepath.Join(dir, OperationsUpdatesFileName)
	data, err := readCappedFile(path, MaxQueueBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return []QueueEntry{}, false
		}
		return nil, true
	}
	entries, err = decodeQueue(data, machineID)
	if err != nil {
		return nil, true
	}
	return entries, false
}

// isProgressEntry classifies a queued entry at index idx:
// progress iff an earlier queued update for the same operation
// exists with the same state. The first update for an
// operation, and every state change, is a transition.
func isProgressEntry(entries []QueueEntry, idx int) bool {
	for j := idx - 1; j >= 0; j-- {
		if entries[j].OperationID == entries[idx].OperationID {
			return entries[j].Update.State == entries[idx].Update.State
		}
	}
	return false
}

func cloneEntry(e QueueEntry) QueueEntry {
	out := e
	out.BatchID = cloneStrPtr(e.BatchID)
	out.SentAt = cloneStrPtr(e.SentAt)
	out.Update.Percent = cloneIntPtr(e.Update.Percent)
	out.Update.Result = append(json.RawMessage(nil), e.Update.Result...)
	return out
}

func cloneEntries(entries []QueueEntry) []QueueEntry {
	out := make([]QueueEntry, len(entries))
	for i, e := range entries {
		out[i] = cloneEntry(e)
	}
	return out
}
