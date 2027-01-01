package checks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// queueEntry is one persisted queue record: the event exactly as
// emitted (never mutated), its payload hash, enqueue time and
// delivery attempt count.
type queueEntry struct {
	Event       Event     `json:"event"`
	PayloadHash string    `json:"payload_hash"`
	EnqueuedAt  time.Time `json:"enqueued_at"`
	Attempts    int       `json:"attempts"`
}

type queueFile struct {
	SchemaVersion int          `json:"schema_version"`
	Entries       []queueEntry `json:"entries"`
}

// Queue is the persistent bounded event queue. All methods are
// called under the engine mutex.
type Queue struct {
	dir     string
	machine string
	entries []queueEntry
	corrupt bool
	now     func() time.Time
}

var errQueueFull = errors.New("checks: event queue full")

// EnqueueResult reports what one enqueue did, for counters and
// aggregate audit.
type EnqueueResult struct {
	Enqueued       bool
	Coalesced      int
	DroppedUpdated int
	Full           bool
}

func newQueue(dir, machine string, now func() time.Time) *Queue {
	q := &Queue{dir: dir, machine: machine, now: now}
	q.load()
	return q
}

func (q *Queue) load() {
	path := filepath.Join(q.dir, eventsQueueFileName)
	data, err := readCappedStateFile(path, MaxQueueBytes)
	if err != nil {
		if os.IsNotExist(err) {
			q.entries = nil
			return
		}
		q.corrupt = true
		return
	}
	entries, err := decodeQueue(data, q.machine)
	if err != nil {
		q.corrupt = true
		return
	}
	q.entries = entries
}

func decodeQueue(data []byte, machine string) ([]queueEntry, error) {
	if len(data) > MaxQueueBytes {
		return nil, fmt.Errorf("queue file oversized")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var file queueFile
	if err := dec.Decode(&file); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("queue file has trailing data")
	}
	if file.SchemaVersion != 1 {
		return nil, fmt.Errorf("queue schema version %d", file.SchemaVersion)
	}
	if len(file.Entries) > MaxQueueEvents {
		return nil, fmt.Errorf("queue holds %d entries", len(file.Entries))
	}
	seen := map[string]struct{}{}
	for _, e := range file.Entries {
		ev := e.Event
		if ev.ProtocolVersion != ProtocolVersion || ev.MachineID != machine ||
			ev.EventID == "" || ev.CheckID == "" || ev.CheckType == "" {
			return nil, fmt.Errorf("queue entry identity invalid")
		}
		switch ev.State {
		case StateOpened, StateUpdated, StateResolved:
		default:
			return nil, fmt.Errorf("queue entry state invalid")
		}
		if len(ev.Metrics) > 8 {
			return nil, fmt.Errorf("queue entry metrics oversized")
		}
		if _, dup := seen[ev.EventID]; dup {
			return nil, fmt.Errorf("queue entry duplicated")
		}
		seen[ev.EventID] = struct{}{}
		if payloadHashOf(ev) != e.PayloadHash {
			return nil, fmt.Errorf("queue entry hash mismatch")
		}
	}
	return file.Entries, nil
}

func (q *Queue) encode() ([]byte, error) {
	file := queueFile{SchemaVersion: 1, Entries: q.entries}
	if file.Entries == nil {
		file.Entries = []queueEntry{}
	}
	data, err := json.Marshal(file)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxQueueBytes {
		return nil, errQueueFull
	}
	return data, nil
}

func (q *Queue) save() error {
	if q.corrupt {
		return errors.New("checks: corrupt queue is never rewritten")
	}
	data, err := q.encode()
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(q.dir, eventsQueueFileName), data)
}

func (q *Queue) size() int {
	data, err := q.encode()
	if err != nil {
		return MaxQueueBytes + 1
	}
	return len(data)
}

// Enqueue adds one event under the coalescence and cap rules.
// Persistence is the caller's job (save after mutation); on a
// Full result the queue is unchanged apart from any coalescing
// already applied for this enqueue's check, which the caller
// persists either way.
func (q *Queue) Enqueue(ev Event) EnqueueResult {
	var res EnqueueResult
	entry := queueEntry{Event: ev, PayloadHash: payloadHashOf(ev), EnqueuedAt: q.now().UTC()}
	// Coalescence: a newer updated supersedes an unsent updated
	// for the same check. Opened/resolved are never coalesced.
	if ev.State == StateUpdated {
		kept := q.entries[:0]
		for _, e := range q.entries {
			if e.Event.CheckID == ev.CheckID && e.Event.State == StateUpdated {
				res.Coalesced++
				continue
			}
			kept = append(kept, e)
		}
		q.entries = kept
	}
	candidate := append(append([]queueEntry{}, q.entries...), entry)
	for len(candidate) > MaxQueueEvents || !queueFits(candidate) {
		// Drop the oldest updated entry that is not the
		// candidate itself until the queue fits.
		idx := -1
		for i, e := range candidate[:len(candidate)-1] {
			if e.Event.State == StateUpdated {
				idx = i
				break
			}
		}
		if idx < 0 {
			break
		}
		candidate = append(candidate[:idx], candidate[idx+1:]...)
		res.DroppedUpdated++
	}
	if len(candidate) > MaxQueueEvents || !queueFits(candidate) {
		q.entries = candidate[:len(candidate)-1]
		// A superseded-candidate updated event dropped whole is
		// a dropped updated, not a full stop.
		if ev.State == StateUpdated {
			res.DroppedUpdated++
			return res
		}
		res.Full = true
		return res
	}
	q.entries = candidate
	res.Enqueued = true
	return res
}

func queueFits(entries []queueEntry) bool {
	data, err := json.Marshal(queueFile{SchemaVersion: 1, Entries: entries})
	if err != nil {
		return false
	}
	return len(data) <= MaxQueueBytes
}

// Remove deletes the given event ids (an exact acknowledgement).
// It reports how many were actually present.
func (q *Queue) Remove(ids map[string]bool) int {
	kept := q.entries[:0]
	removed := 0
	for _, e := range q.entries {
		if ids[e.Event.EventID] {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	q.entries = kept
	return removed
}

// Peek returns up to limit oldest entries in emission order.
func (q *Queue) Peek(limit int) []queueEntry {
	if limit > len(q.entries) {
		limit = len(q.entries)
	}
	if limit < 0 {
		limit = 0
	}
	out := make([]queueEntry, limit)
	copy(out, q.entries[:limit])
	return out
}

func (q *Queue) Len() int { return len(q.entries) }

// MarkAttempts increments delivery attempt counts for a batch
// that is about to be transmitted.
func (q *Queue) MarkAttempts(ids map[string]bool) {
	for i := range q.entries {
		if ids[q.entries[i].Event.EventID] {
			q.entries[i].Attempts++
		}
	}
}
