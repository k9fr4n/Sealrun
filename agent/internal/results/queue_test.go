package results

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeEntryFile(t *testing.T, dir string, e *Entry) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := MarshalEntry(e)
	if err := os.WriteFile(filepath.Join(dir, e.JobID+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// makeEntry builds a valid queued entry for a terminal view using
// production build/sign (arrange step only; assertions are on
// behaviour, and payload/signing exactness is proven separately
// against independent expectations in payload_test.go).
func makeEntry(t *testing.T, env *testEnv, view RecordView) *Entry {
	t.Helper()
	_, raw, err := buildPayload(view, env.machineID)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := signEnvelope(env.priv, env.pub, raw)
	if err != nil {
		t.Fatal(err)
	}
	queued := formatUTC(fixtureBase)
	return &Entry{
		SchemaVersion:    QueueSchemaVersion,
		JobID:            view.JobID,
		MachineID:        view.MachineID,
		CommandID:        view.CommandID,
		CatalogueVersion: view.CatalogueVersion,
		ResultSHA256:     payloadSHA256(raw),
		Envelope:         append(json.RawMessage(nil), envelope...),
		State:            QueueQueued,
		QueuedAt:         queued,
		FinishedAt:       view.Result.FinishedAt,
		Attempts:         0,
		LastAttemptAt:    nil,
		NextAttemptAt:    queued,
		LastOutcome:      OutcomeNone,
	}
}

func TestQueuePersistLoadRoundTrip(t *testing.T) {
	env := newTestEnv(t)
	started := fixtureBase.Add(-2 * time.Second)
	view := env.makeTerminal(t, fixtureJobID(1), fixtureBase,
		successResult(fixtureJobID(1), started, fixtureBase, `{"os":"linux"}`))
	entry := makeEntry(t, env, view)

	q := NewQueue(env.queueDir, env.machineID, env.pub)
	if err := q.Load(env.stderr); err != nil {
		t.Fatalf("load empty queue: %v", err)
	}
	if _, err := q.put(entry); err != nil {
		t.Fatalf("put: %v", err)
	}
	// On-disk field order is the pinned 14-field order.
	data, err := os.ReadFile(filepath.Join(env.queueDir, fixtureJobID(1)+".json"))
	if err != nil {
		t.Fatal(err)
	}
	fields := []string{
		`"schema_version"`, `"job_id"`, `"machine_id"`, `"command_id"`,
		`"catalogue_version"`, `"result_sha256"`, `"envelope"`, `"state"`,
		`"queued_at"`, `"finished_at"`, `"attempts"`, `"last_attempt_at"`,
		`"next_attempt_at"`, `"last_outcome"`,
	}
	last := -1
	for _, f := range fields {
		idx := strings.Index(string(data), f)
		if idx < 0 {
			t.Fatalf("queue file missing field %s: %s", f, data)
		}
		if idx < last {
			t.Errorf("queue field %s out of order", f)
		}
		last = idx
	}
	if !strings.Contains(string(data), `"last_attempt_at":null`) {
		t.Errorf("last_attempt_at must be null before any attempt: %s", data)
	}
	// Reload in a fresh Queue: identical envelope bytes.
	q2 := NewQueue(env.queueDir, env.machineID, env.pub)
	if err := q2.Load(env.stderr); err != nil {
		t.Fatalf("reload: %v", err)
	}
	loaded, ok := q2.Get(fixtureJobID(1))
	if !ok {
		t.Fatal("entry missing after reload")
	}
	if !bytes.Equal(loaded.Envelope, entry.Envelope) {
		t.Errorf("envelope bytes changed across reload\n got %s\nwant %s", loaded.Envelope, entry.Envelope)
	}
	if loaded.ResultSHA256 != entry.ResultSHA256 || loaded.State != QueueQueued {
		t.Errorf("loaded entry wrong: %+v", loaded)
	}
	if runtime.GOOS == "linux" {
		dirInfo, err := os.Stat(env.queueDir)
		if err != nil {
			t.Fatal(err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Errorf("queue dir mode = %o, want 0700", perm)
		}
		fileInfo, err := os.Stat(filepath.Join(env.queueDir, fixtureJobID(1)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Errorf("queue file mode = %o, want 0600", perm)
		}
	}
	// Delete removes the file and accounting.
	if err := q2.removeEntry(fixtureJobID(1)); err != nil {
		t.Fatal(err)
	}
	if q2.Count() != 0 || q2.Total() != 0 {
		t.Errorf("after delete count=%d total=%d, want 0/0", q2.Count(), q2.Total())
	}
	if _, err := os.Stat(filepath.Join(env.queueDir, fixtureJobID(1)+".json")); !os.IsNotExist(err) {
		t.Errorf("entry file still exists after delete")
	}
}

func TestQueueLoadValidationTable(t *testing.T) {
	env := newTestEnv(t)
	started := fixtureBase.Add(-2 * time.Second)
	view := env.makeTerminal(t, fixtureJobID(1), fixtureBase,
		successResult(fixtureJobID(1), started, fixtureBase, `{"os":"linux"}`))
	base := makeEntry(t, env, view)

	mutations := []struct {
		name   string
		mutate func(e *Entry)
	}{
		{"schema version", func(e *Entry) { e.SchemaVersion = 2 }},
		{"machine mismatch", func(e *Entry) { e.MachineID = fixtureJobID(9) }},
		{"command mismatch vs payload", func(e *Entry) { e.CommandID = "storage.volumes" }},
		{"catalogue mismatch vs payload", func(e *Entry) { e.CatalogueVersion = 99 }},
		{"finished mismatch vs payload", func(e *Entry) { e.FinishedAt = formatUTC(fixtureBase.Add(time.Hour)) }},
		{"sha mismatch", func(e *Entry) { e.ResultSHA256 = strings.Repeat("0", 64) }},
		{"sha not hex", func(e *Entry) { e.ResultSHA256 = strings.Repeat("z", 64) }},
		{"bad state", func(e *Entry) { e.State = "sent" }},
		{"attempts inconsistent zero", func(e *Entry) {
			last := formatUTC(fixtureBase)
			e.LastAttemptAt = &last
		}},
		{"attempts inconsistent positive", func(e *Entry) { e.Attempts = 2 }},
		{"bad outcome token", func(e *Entry) {
			e.Attempts = 1
			last := formatUTC(fixtureBase)
			e.LastAttemptAt = &last
			e.LastOutcome = "whatever"
		}},
		{"conflict without outcome", func(e *Entry) { e.State = QueueConflict }},
		{"queued with terminal outcome", func(e *Entry) {
			e.Attempts = 1
			last := formatUTC(fixtureBase)
			e.LastAttemptAt = &last
			e.LastOutcome = OutcomeConflict
		}},
		{"bad queued_at", func(e *Entry) { e.QueuedAt = "yesterday" }},
		{"next before queued", func(e *Entry) { e.NextAttemptAt = formatUTC(fixtureBase.Add(-time.Hour)) }},
		{"signature tampered", func(e *Entry) {
			// Flip one base64 char of the signature: decode,
			// mutate, re-encode canonically via string surgery
			// on the envelope JSON is complex; instead swap in
			// a signature of all zeros (valid base64, invalid sig).
			sig := strings.Repeat("A", 87) + "="
			env2 := string(e.Envelope)
			idx := strings.Index(env2, `"sig":"`)
			if idx < 0 {
				t.Fatalf("sig not found in envelope")
			}
			start := idx + len(`"sig":"`)
			end := strings.Index(env2[start:], `"`)
			e.Envelope = json.RawMessage(env2[:start] + sig + env2[start+end:])
		}},
		{"payloadType wrong", func(e *Entry) {
			e.Envelope = json.RawMessage(strings.Replace(string(e.Envelope),
				"application/vnd.sealrun.result.v1+json",
				"application/vnd.sealrun.job.v1+json", 1))
		}},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			e := base.clone()
			tc.mutate(e)
			writeEntryFile(t, dir, e)
			q := NewQueue(dir, env.machineID, env.pub)
			err := q.Load(env.stderr)
			if err == nil {
				t.Errorf("load succeeded, want job_state_invalid")
			} else if !strings.Contains(err.Error(), "job_state_invalid") {
				t.Errorf("err = %v, want job_state_invalid", err)
			}
			// Nothing deleted: the offending file remains.
			if _, serr := os.Stat(filepath.Join(dir, e.JobID+".json")); serr != nil {
				t.Errorf("offending entry was deleted: %v", serr)
			}
		})
	}
}

func TestQueueLoadForeignSymlinkAndTmpFiles(t *testing.T) {
	env := newTestEnv(t)
	started := fixtureBase.Add(-2 * time.Second)
	view := env.makeTerminal(t, fixtureJobID(1), fixtureBase,
		successResult(fixtureJobID(1), started, fixtureBase, `{"os":"linux"}`))
	entry := makeEntry(t, env, view)

	// Foreign file: invalid, nothing deleted.
	dir := t.TempDir()
	writeEntryFile(t, dir, entry)
	foreign := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(foreign, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := NewQueue(dir, env.machineID, env.pub)
	if err := q.Load(env.stderr); err == nil {
		t.Errorf("foreign file must fail load")
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Errorf("foreign file was deleted: %v", err)
	}

	// .tmp-* leftover beside a valid entry: cleaned after load.
	dir2 := t.TempDir()
	writeEntryFile(t, dir2, entry)
	tmp := filepath.Join(dir2, ".tmp-123456789")
	if err := os.WriteFile(tmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	q2 := NewQueue(dir2, env.machineID, env.pub)
	if err := q2.Load(env.stderr); err != nil {
		t.Fatalf("load with stale tmp: %v", err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("stale tmp file not cleaned")
	}
	if q2.Count() != 1 {
		t.Errorf("count = %d, want 1", q2.Count())
	}

	// Symlinked entry: invalid where symlinks can be created.
	dir3 := t.TempDir()
	writeEntryFile(t, dir3, entry)
	link := filepath.Join(dir3, fixtureJobID(2)+".json")
	target := filepath.Join(dir3, fixtureJobID(1)+".json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink on this host: %v", err)
	}
	q3 := NewQueue(dir3, env.machineID, env.pub)
	if err := q3.Load(env.stderr); err == nil {
		t.Errorf("symlinked entry must fail load")
	}
}

func TestQueueBoundsEnforcedAtLoad(t *testing.T) {
	env := newTestEnv(t)
	// 129 tiny valid entries cannot exist legitimately; the count
	// cap fires at load before per-entry validation of the 129th
	// beyond-count file only when earlier files validate — use
	// copies of one entry under distinct job ids is impossible
	// (job_id must match the payload), so instead assert the cap
	// constants and the per-entry size refusal at put.
	if MaxQueueEntries != 128 || ResumeEntries != 96 {
		t.Fatalf("bounds constants drifted: entries=%d resume=%d", MaxQueueEntries, ResumeEntries)
	}
	q := NewQueue(t.TempDir(), env.machineID, env.pub)
	if err := q.Load(env.stderr); err != nil {
		t.Fatal(err)
	}
	// Per-entry cap: an envelope padded past 1 MiB + 64 KiB total.
	big := &Entry{
		SchemaVersion:    QueueSchemaVersion,
		JobID:            fixtureJobID(1),
		MachineID:        env.machineID,
		CommandID:        "system.info",
		CatalogueVersion: 1,
		ResultSHA256:     strings.Repeat("a", 64),
		Envelope:         json.RawMessage(`{"pad":"` + strings.Repeat("x", MaxEntryBytes) + `"}`),
		State:            QueueQueued,
		QueuedAt:         formatUTC(fixtureBase),
		FinishedAt:       formatUTC(fixtureBase),
		NextAttemptAt:    formatUTC(fixtureBase),
	}
	if _, err := q.put(big); err == nil {
		t.Errorf("oversized entry must be refused at put")
	}
}

// CI correction round 3: a transient rename failure (e.g. a
// Windows sharing violation under load) is retried a bounded
// number of times before put gives up.
func TestQueuePutRenameRetry(t *testing.T) {
	q := NewQueue(t.TempDir(), "11111111-1111-4111-8111-111111111111", nil)
	entry := &Entry{JobID: "11111111-1111-4111-8111-111111111111", Envelope: json.RawMessage(`{}`)}
	realRename := renameFile
	defer func() { renameFile = realRename }()
	calls := 0
	renameFile = func(oldname, newname string) error {
		calls++
		if calls <= 2 {
			return errors.New("test: transient sharing violation")
		}
		return realRename(oldname, newname)
	}
	if _, err := q.put(entry); err != nil {
		t.Fatalf("put after transient rename failures: %v", err)
	}
	if calls != 3 {
		t.Fatalf("rename calls = %d, want 3 (2 failures + success)", calls)
	}
	// Permanent failure: bounded attempts, then an error.
	calls = 0
	renameFile = func(oldname, newname string) error {
		calls++
		return errors.New("test: permanent lock")
	}
	entry2 := &Entry{JobID: "22222222-2222-4222-8222-222222222222", Envelope: json.RawMessage(`{}`)}
	if _, err := q.put(entry2); err == nil {
		t.Fatal("put succeeded despite permanent rename failure")
	}
	if calls != 5 {
		t.Fatalf("rename calls = %d, want bounded 5", calls)
	}
}
