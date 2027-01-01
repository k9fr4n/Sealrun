package operatorauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func sampleRecord(id, nonce string, expires time.Time) Record {
	return Record{
		AuthorisationID: id,
		Nonce:           nonce,
		JobID:           testJobID,
		OperatorKeyID:   keyIDOf(operatorTestKey()),
		ExpiresAt:       expires.UTC().Format(time.RFC3339),
		ReservedAt:      testNow.UTC().Format(time.RFC3339),
		OutcomeStage:    OutcomeReserved,
	}
}

func TestReplayStoreReservePersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	nowFn := func() time.Time { return testNow }
	store, err := OpenReplayStore(dir, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	rec := sampleRecord(testAuthID, testNonce("n1"), testNow.Add(300*time.Second))
	replayed, err := store.Reserve(rec)
	if err != nil || replayed {
		t.Fatalf("Reserve = %v/%v, want ok", replayed, err)
	}
	if _, err := os.Stat(filepath.Join(dir, replayFileName)); err != nil {
		t.Fatalf("store file not persisted before Reserve returned: %v", err)
	}
	// Restart: a fresh store over the same directory still hits
	// both indexes (crash after reservation burns the
	// authorisation; same id/different nonce and different
	// id/same nonce are both replays).
	reopened, err := OpenReplayStore(dir, nowFn)
	if err != nil {
		t.Fatal(err)
	}
	if hit, corrupt := reopened.Check(testAuthID, testNonce("other")); !hit || corrupt {
		t.Error("same authorisation_id after restart not a replay")
	}
	if hit, corrupt := reopened.Check(testAuthID2, testNonce("n1")); !hit || corrupt {
		t.Error("same nonce after restart not a replay")
	}
	if hit, _ := reopened.Check(testAuthID2, testNonce("other")); hit {
		t.Error("fresh id+nonce reported replay")
	}
	// Duplicate Reserve through the reopened store also replays.
	replayed, err = reopened.Reserve(rec)
	if err != nil || !replayed {
		t.Errorf("duplicate Reserve = %v/%v, want replayed", replayed, err)
	}
}

func TestReplayStoreCorruptFailsClosedUntouched(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, replayFileName)
	garbage := []byte(`{"records":[{"authorisation_id":`)
	if err := os.WriteFile(path, garbage, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenReplayStore(dir, func() time.Time { return testNow })
	if err == nil {
		t.Fatal("corrupt store opened without error")
	}
	if got := rejection.CodeOf(err); got != rejection.CodeJobStateInvalid {
		t.Errorf("code = %q, want job_state_invalid", got)
	}
	if !store.Corrupt() {
		t.Fatal("store not flagged corrupt")
	}
	if _, corrupt := store.Check(testAuthID, testNonce("n1")); !corrupt {
		t.Error("Check on corrupt store did not report corrupt")
	}
	if _, err := store.Reserve(sampleRecord(testAuthID, testNonce("n1"), testNow.Add(time.Hour))); err == nil {
		t.Error("Reserve on corrupt store succeeded")
	}
	after, _ := os.ReadFile(path)
	if string(after) != string(garbage) {
		t.Errorf("corrupt store file was modified: %q", after)
	}
}

func TestReplayStorePruningBounds(t *testing.T) {
	dir := t.TempDir()
	bound := func(expires time.Time) time.Time {
		return expires.Add(ClockSkew).Add(time.Duration(ReplayGraceSeconds) * time.Second)
	}
	// Written with a clock far in the past via direct file
	// content, then reopened at testNow.
	oldExpires := testNow.Add(-2 * time.Hour)           // bound < now: prunable on next write
	boundaryExpires := testNow.Add(-3720 * time.Second) // bound == now: kept
	futureExpires := testNow.Add(time.Hour)
	records := []Record{
		sampleRecord(testAuthID, testNonce("old"), oldExpires),
		sampleRecord(testAuthID2, testNonce("boundary"), boundaryExpires),
		sampleRecord("00000000-0000-4000-8000-0000000000a3", testNonce("future"), futureExpires),
	}
	raw, _ := json.Marshal(replayFile{Records: records})
	if err := os.WriteFile(filepath.Join(dir, replayFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := OpenReplayStore(dir, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	if store.Count() != 3 {
		t.Fatalf("loaded records = %d, want 3 (no pruning on load)", store.Count())
	}
	// Sanity: boundaryExpires bound is exactly testNow.
	if !bound(boundaryExpires).Equal(testNow) {
		t.Fatalf("test setup: bound = %v, want testNow", bound(boundaryExpires))
	}
	newRec := sampleRecord("00000000-0000-4000-8000-0000000000a4", testNonce("new"), testNow.Add(time.Hour))
	if _, err := store.Reserve(newRec); err != nil {
		t.Fatal(err)
	}
	// Only the past-bound record was pruned, during the write.
	if hit, _ := store.Check(testAuthID, testNonce("old")); hit {
		t.Error("past-bound record not pruned on successful write")
	}
	if hit, _ := store.Check(testAuthID2, testNonce("boundary")); !hit {
		t.Error("record exactly at bound pruned, want kept")
	}
	if hit, _ := store.Check("00000000-0000-4000-8000-0000000000a3", testNonce("future")); !hit {
		t.Error("future record pruned")
	}
	// Persisted file agrees.
	reopened, err := OpenReplayStore(dir, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Count() != 3 {
		t.Errorf("persisted records = %d, want 3 (boundary+future+new)", reopened.Count())
	}
}

func TestReplayStoreConcurrentReserveExactlyOnce(t *testing.T) {
	store := openTestReplay(t)
	rec := sampleRecord(testAuthID, testNonce("race"), testNow.Add(300*time.Second))
	var wg sync.WaitGroup
	results := make(chan bool, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			replayed, err := store.Reserve(rec)
			if err != nil {
				t.Error(err)
			}
			results <- replayed
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for replayed := range results {
		if !replayed {
			successes++
		}
	}
	if successes != 1 {
		t.Errorf("concurrent successes = %d, want exactly 1", successes)
	}
	if store.Count() != 1 {
		t.Errorf("records = %d, want 1", store.Count())
	}
}

func TestReplayStoreSchemaInvalidVariants(t *testing.T) {
	good := sampleRecord(testAuthID, testNonce("n1"), testNow.Add(time.Hour))
	marshal := func(recs []Record) []byte {
		raw, _ := json.Marshal(replayFile{Records: recs})
		return raw
	}
	dupNonce := good
	dupNonce.AuthorisationID = testAuthID2
	cases := map[string][]byte{
		"duplicate nonce":     marshal([]Record{good, dupNonce}),
		"unknown outcome":     marshal([]Record{{good.AuthorisationID, good.Nonce, good.JobID, good.OperatorKeyID, good.ExpiresAt, good.ReservedAt, "bogus"}}),
		"extra top-level":     []byte(`{"records":[],"extra":1}`),
		"records not array":   []byte(`{"records":{}}`),
		"truncated":           []byte(`{"records":[{`),
		"non-canonical nonce": marshal([]Record{{good.AuthorisationID, "AAAA", good.JobID, good.OperatorKeyID, good.ExpiresAt, good.ReservedAt, OutcomeReserved}}),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, replayFileName), content, 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := OpenReplayStore(dir, func() time.Time { return testNow })
			if err == nil || !store.Corrupt() {
				t.Errorf("%s: opened err=%v corrupt=%v, want corrupt + err", name, err, store.Corrupt())
			}
		})
	}
}

// TestReplayStoreFailedReserveDoesNotPrune pins that pruning
// happens only during a successful write: a duplicate (failed)
// reservation leaves a prunable record untouched.
func TestReplayStoreFailedReserveDoesNotPrune(t *testing.T) {
	store := openTestReplay(t)
	old := sampleRecord(testAuthID, testNonce("old"), testNow.Add(-2*time.Hour))
	if _, err := store.Reserve(old); err != nil {
		t.Fatal(err)
	}
	// Duplicate reservation fails (replayed) and must not prune.
	if replayed, err := store.Reserve(old); err != nil || !replayed {
		t.Fatalf("duplicate Reserve = %v/%v, want replayed", replayed, err)
	}
	if hit, _ := store.Check(testAuthID, testNonce("old")); !hit {
		t.Error("failed reservation pruned a record (side effect of failed verification)")
	}
	if store.Count() != 1 {
		t.Errorf("records = %d, want 1", store.Count())
	}
}
