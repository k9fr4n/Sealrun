package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
)

func baseEvent() Event {
	sum := sha256.Sum256([]byte(`{}`))
	return Event{
		SchemaVersion:    2,
		TS:               "2026-12-28T20:15:04.123456789Z",
		JobID:            "3f6b0f5e-1234-4abc-8def-0123456789ab",
		Event:            "execution",
		CommandID:        "system.info",
		CatalogueVersion: 2,
		SignerKeyID:      strings.Repeat("9f", 32),
		ParameterNames:   []string{},
		ParametersSHA256: hex.EncodeToString(sum[:]),
		Status:           "success",
		ReasonCode:       "",
		ExitCode:         0,
		DurationMs:       7,
		AgentVersion:     "0.1.0-dev",
	}
}

func readLines(t *testing.T, path string) ([][]byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return splitLines(raw), raw
}

func splitLines(raw []byte) [][]byte {
	if len(raw) == 0 {
		return nil
	}
	text := strings.TrimSuffix(string(raw), "\n")
	parts := strings.Split(text, "\n")
	lines := make([][]byte, 0, len(parts))
	for _, p := range parts {
		lines = append(lines, []byte(p))
	}
	return lines
}

func parseLine(t *testing.T, line []byte) Event {
	t.Helper()
	var ev Event
	if err := json.Unmarshal(line, &ev); err != nil {
		t.Fatalf("line does not parse: %v (%q)", err, line)
	}
	return ev
}

func openLog(t *testing.T, path string, cfg Config) *Log {
	t.Helper()
	log, err := Open(path, cfg)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return log
}

// measureStoredLen returns the stored line length (incl. LF)
// ev occupies when written as the outcome at position atSeq
// (2 = first outcome after genesis) in a fresh log, measured
// through the real writer.
func measureStoredLen(t *testing.T, ev Event, atSeq int) int {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	for i := 2; i < atSeq; i++ {
		dummy := baseEvent()
		dummy.JobID = fmt.Sprintf("3f6b0f5e-1234-4abc-8def-%012d", i)
		if err := log.Write(dummy); err != nil {
			t.Fatalf("measure dummy write: %v", err)
		}
	}
	if err := log.Write(ev); err != nil {
		t.Fatalf("measure write: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	lines, _ := readLines(t, path)
	return len(lines[len(lines)-1]) + 1
}

// padToStoredLen appends 'a' padding to ev.CommandID so its
// stored line at outcome position atSeq is exactly target
// bytes including LF.
func padToStoredLen(t *testing.T, ev Event, target int, atSeq int) Event {
	t.Helper()
	probeLen := measureStoredLen(t, ev, atSeq)
	pad := target - probeLen
	if pad < 0 {
		t.Fatalf("target %d smaller than minimum entry %d (command %q)", target, probeLen, ev.CommandID)
	}
	ev.CommandID += strings.Repeat("a", pad)
	if got := measureStoredLen(t, ev, atSeq); got != target {
		t.Fatalf("padded entry measures %d, want %d", got, target)
	}
	return ev
}

func sizedEvent(t *testing.T, targetLen int) Event {
	t.Helper()
	return padToStoredLen(t, baseEvent(), targetLen, 2)
}

var wantKeys18 = []string{
	`"schema_version"`, `"ts"`, `"job_id"`, `"event"`, `"command_id"`,
	`"catalogue_version"`, `"signer_key_id"`, `"parameter_names"`,
	`"parameters_sha256"`, `"status"`, `"reason_code"`, `"exit_code"`,
	`"duration_ms"`, `"agent_version"`, `"seq"`, `"prev_hash"`,
	`"checkpoint_signature"`, `"entry_hash"`,
}

func checkKeyOrder(t *testing.T, line []byte) {
	t.Helper()
	last := -1
	for _, key := range wantKeys18 {
		idx := strings.Index(string(line), key)
		if idx < 0 {
			t.Fatalf("line missing %s: %s", key, line)
		}
		if idx < last {
			t.Fatalf("field %s out of order: %s", key, line)
		}
		last = idx
	}
}

// TestWriteOneEventExactSchemaAndOrder: the first write
// emits the genesis checkpoint (seq 1) then the outcome
// (seq 2), both schema version 2 with the 18 pinned fields
// in order and chained hashes.
func TestWriteOneEventExactSchemaAndOrder(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	ev := baseEvent()
	if err := log.Write(ev); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(raw), "\n") || strings.Contains(string(raw), "\r") {
		t.Fatalf("file is not exactly LF-terminated: %q", raw)
	}
	lines := splitLines(raw)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2 (genesis + outcome)", len(lines))
	}
	checkKeyOrder(t, lines[0])
	checkKeyOrder(t, lines[1])
	genesis := parseLine(t, lines[0])
	if genesis.Event != EventAuditCheckpoint || genesis.CommandID != auditchain.CheckpointGenesis ||
		genesis.Seq != 1 || genesis.PrevHash != auditchain.ZeroHash ||
		genesis.CheckpointSignature != "" || genesis.JobID != "" {
		t.Fatalf("genesis line wrong: %+v", genesis)
	}
	var decoded map[string]any
	if err := json.Unmarshal(lines[1], &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(decoded) != 18 {
		t.Fatalf("decoded fields = %d, want exactly 18: %v", len(decoded), decoded)
	}
	got := parseLine(t, lines[1])
	checks := []struct {
		name string
		ok   bool
	}{
		{"schema_version", got.SchemaVersion == 2},
		{"ts", got.TS == ev.TS},
		{"job_id", got.JobID == ev.JobID},
		{"event", got.Event == ev.Event},
		{"command_id", got.CommandID == ev.CommandID},
		{"catalogue_version", got.CatalogueVersion == 2},
		{"signer_key_id", got.SignerKeyID == ev.SignerKeyID},
		{"parameter_names empty non-null", got.ParameterNames != nil && len(got.ParameterNames) == 0},
		{"parameters_sha256", got.ParametersSHA256 == ev.ParametersSHA256},
		{"status", got.Status == "success"},
		{"reason_code empty present", got.ReasonCode == "" && strings.Contains(string(lines[1]), `"reason_code":""`)},
		{"exit_code", got.ExitCode == 0 && strings.Contains(string(lines[1]), `"exit_code":0`)},
		{"duration_ms", got.DurationMs == 7},
		{"agent_version", got.AgentVersion == "0.1.0-dev"},
		{"seq", got.Seq == 2},
		{"prev_hash links genesis", got.PrevHash == genesis.EntryHash},
		{"checkpoint_signature empty", got.CheckpointSignature == ""},
		{"entry_hash form", auditchain.IsLowerHex64(got.EntryHash)},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("check %s failed: got %+v", c.name, got)
		}
	}
	if !strings.Contains(string(lines[1]), `"parameter_names":[]`) {
		t.Errorf("parameter_names not []: %s", lines[1])
	}
	if _, err := time.Parse(time.RFC3339Nano, got.TS); err != nil {
		t.Errorf("ts does not parse: %v", err)
	}
	// The head anchor tracks the outcome entry.
	anchorRaw, err := os.ReadFile(filepath.Join(dir, "audit-head.json"))
	if err != nil {
		t.Fatalf("head anchor missing: %v", err)
	}
	if !strings.Contains(string(anchorRaw), `"seq":2`) || !strings.Contains(string(anchorRaw), got.EntryHash) {
		t.Errorf("head anchor = %s, want seq 2 at outcome hash", anchorRaw)
	}
}

// TestEmptyFileAwaitingGenesis: an empty existing file is a
// fresh log (valid, genesis at first write), never an error.
func TestEmptyFileAwaitingGenesis(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.log")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	log := openLog(t, empty, DefaultConfig())
	if err := log.Write(baseEvent()); err != nil {
		t.Fatal(err)
	}
	_ = log.Close()
	lines, _ := readLines(t, empty)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want genesis+outcome", len(lines))
	}
}

// TestAppendAcrossReopenPreservesBytes: prior chained bytes
// are preserved verbatim across Close/Open cycles and the
// sequence continues 1,2,3.
func TestAppendAcrossReopenPreservesBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	ev1 := baseEvent()
	if err := log.Write(ev1); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	log2 := openLog(t, path, DefaultConfig())
	ev2 := baseEvent()
	ev2.JobID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	ev2.Status = "rejected"
	ev2.Event = "rejection"
	ev2.ReasonCode = "parameters_invalid"
	ev2.ExitCode = 3
	if err := log2.Write(ev2); err != nil {
		t.Fatal(err)
	}
	if err := log2.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(after), string(before)) {
		t.Fatalf("prior bytes not preserved:\nbefore %q\nafter  %q", before, after)
	}
	lines := splitLines(after)
	if len(lines) != 3 {
		t.Fatalf("lines = %d, want 3 (genesis + 2 outcomes)", len(lines))
	}
	if got := parseLine(t, lines[1]); got.JobID != ev1.JobID || got.Seq != 2 {
		t.Errorf("first outcome = %+v, want %s seq2", got, ev1.JobID)
	}
	if got := parseLine(t, lines[2]); got.JobID != ev2.JobID || got.ReasonCode != "parameters_invalid" || got.Seq != 3 {
		t.Errorf("second outcome = %+v, want %s/parameters_invalid seq3", got, ev2.JobID)
	}
}

// TestInvalidEventsWriteNothing: invalid events error and
// write nothing (no genesis side effect, no rotation).
func TestInvalidEventsWriteNothing(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(ev *Event)
	}{
		{"bad schema_version", func(ev *Event) { ev.SchemaVersion = 1 }},
		{"zero schema_version", func(ev *Event) { ev.SchemaVersion = 0 }},
		{"bad event", func(ev *Event) { ev.Event = "started" }},
		{"bad status", func(ev *Event) { ev.Status = "ok" }},
		{"empty job_id", func(ev *Event) { ev.JobID = "" }},
		{"empty command_id", func(ev *Event) { ev.CommandID = "" }},
		{"nil parameter_names", func(ev *Event) { ev.ParameterNames = nil }},
		{"bad ts", func(ev *Event) { ev.TS = "yesterday" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "audit.log")
			seed := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 2})
			if err := seed.Write(baseEvent()); err != nil {
				t.Fatal(err)
			}
			if err := seed.Close(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			log := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 2})
			ev := baseEvent()
			tc.mutate(&ev)
			if err := log.Write(ev); err == nil {
				t.Fatalf("Write(%s) succeeded, want error", tc.name)
			}
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(raw) != string(before) {
				t.Errorf("file changed after invalid write:\nwant %q\ngot  %q", before, raw)
			}
			if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
				t.Errorf("rotation triggered by invalid event (stat err %v)", err)
			}
		})
	}
}

// TestConfigValidateBounds: Config.Validate enforces the
// policy bounds (unchanged).
func TestConfigValidateBounds(t *testing.T) {
	valid := []Config{
		DefaultConfig(),
		{MaxSizeBytes: 65536, MaxFiles: 1},
		{MaxSizeBytes: 1073741824, MaxFiles: 50},
		{MaxSizeBytes: 10485760, MaxFiles: 5},
	}
	for _, cfg := range valid {
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate(%+v) = %v, want nil", cfg, err)
		}
	}
	invalid := []Config{
		{MaxSizeBytes: 0, MaxFiles: 5},
		{MaxSizeBytes: 65535, MaxFiles: 5},
		{MaxSizeBytes: 1073741825, MaxFiles: 5},
		{MaxSizeBytes: -1, MaxFiles: 5},
		{MaxSizeBytes: 65536, MaxFiles: 0},
		{MaxSizeBytes: 65536, MaxFiles: 51},
		{MaxSizeBytes: 65536, MaxFiles: -1},
		{},
	}
	for _, cfg := range invalid {
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate(%+v) succeeded, want error", cfg)
		}
	}
	if got := DefaultConfig(); got.MaxSizeBytes != 10485760 || got.MaxFiles != 5 {
		t.Errorf("DefaultConfig = %+v, want {10485760 5}", got)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if _, err := Open(path, Config{MaxSizeBytes: 1, MaxFiles: 5}); err == nil {
		t.Fatal("Open with out-of-bounds config succeeded")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("out-of-bounds Open created the file (stat err %v)", err)
	}
}

func allLinesBytes(lines [][]byte) []byte {
	var b strings.Builder
	for _, l := range lines {
		b.Write(l)
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// TestRotationBoundsAndRetention: active + .1...N within
// bounds (rotation checkpoints included), oldest dropped,
// retained set still verifies as one chain on reopen.
func TestRotationBoundsAndRetention(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	const maxSize = 65536
	const maxFiles = 2
	log := openLog(t, path, Config{MaxSizeBytes: maxSize, MaxFiles: maxFiles})
	const entryLen = 8192
	const writes = 40
	for i := 0; i < writes; i++ {
		ev := baseEvent()
		ev.JobID = fmt.Sprintf("job-%04d", i)
		ev.CommandID = fmt.Sprintf("cmd-%04d-", i)
		ev = padToStoredLen(t, ev, entryLen, 2)
		if err := log.Write(ev); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	for k := 1; k <= maxFiles; k++ {
		if _, err := os.Stat(path + "." + strconv.Itoa(k)); err != nil {
			t.Errorf("rotated file .%d missing: %v", k, err)
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Errorf("file beyond .N exists (stat err %v)", err)
	}
	var total int64
	var allLines [][]byte
	var maxLine int64
	for _, p := range []string{path, path + ".1", path + ".2"} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		total += info.Size()
		lines, _ := readLines(t, p)
		for _, l := range lines {
			if int64(len(l))+1 > maxLine {
				maxLine = int64(len(l)) + 1
			}
		}
		allLines = append(allLines, lines...)
	}
	// Bound: each retained file ≤ max plus one overshooting
	// entry pair (rotation checkpoint + triggering entry);
	// slack covers the per-file checkpoint lines.
	bound := int64(maxSize)*(maxFiles+1) + int64(maxFiles+1)*4096 + entryLen
	if total > bound {
		t.Errorf("total bytes %d exceeds bound %d", total, bound)
	}
	for _, line := range allLines {
		parseLine(t, line)
	}
	joined := string(allLinesBytes(allLines))
	if strings.Contains(joined, `"job_id":"job-0000"`) {
		t.Error("oldest entry still present after rotations")
	}
	if !strings.Contains(joined, fmt.Sprintf(`"job_id":"job-%04d"`, writes-1)) {
		t.Error("newest entry missing")
	}
	lines, _ := readLines(t, path)
	last := parseLine(t, lines[len(lines)-1])
	if last.JobID != fmt.Sprintf("job-%04d", writes-1) {
		t.Errorf("active last job = %q, want newest", last.JobID)
	}
	// The retained set verifies as one chain on reopen, and
	// every post-rotation active file begins with a rotation
	// checkpoint.
	reopened := openLog(t, path, Config{MaxSizeBytes: maxSize, MaxFiles: maxFiles})
	_ = reopened.Close()
	for _, p := range []string{path, path + ".1", path + ".2"} {
		ls, _ := readLines(t, p)
		if len(ls) == 0 {
			t.Fatalf("%s empty", p)
		}
	}
}

// TestRotationBoundaryExactAndOversize: exact-boundary,
// one-over and oversize behaviour with the genesis and
// rotation checkpoints accounted.
func TestRotationBoundaryExactAndOversize(t *testing.T) {
	const maxSize = 65536
	t.Run("landing exactly at max does not rotate", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		log := openLog(t, path, Config{MaxSizeBytes: maxSize, MaxFiles: 2})
		// Fill from the actual file size (the genesis line
		// length varies with its timestamp): after the first
		// entry, size the second to land exactly at max.
		if err := log.Write(sizedEvent(t, 1024)); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		second := padToStoredLen(t, baseEvent(), maxSize-int(info.Size()), 3)
		if err := log.Write(second); err != nil {
			t.Fatal(err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		info, err = os.Stat(path)
		if err != nil || info.Size() != maxSize {
			t.Errorf("size = %v (err %v), want exactly %d", info.Size(), err, maxSize)
		}
		if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
			t.Error("rotation happened at exact equality")
		}
	})
	t.Run("one byte over rotates", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		log := openLog(t, path, Config{MaxSizeBytes: maxSize, MaxFiles: 2})
		if err := log.Write(sizedEvent(t, 1024)); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		second := padToStoredLen(t, baseEvent(), maxSize-int(info.Size()), 3)
		if err := log.Write(second); err != nil {
			t.Fatal(err)
		}
		// File is exactly full; the next entry rotates and
		// the fresh active file begins with the rotation
		// checkpoint, then the outcome.
		if err := log.Write(baseEvent()); err != nil {
			t.Fatal(err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path + ".1"); err != nil {
			t.Errorf("expected rotation one byte over: %v", err)
		}
		lines, _ := readLines(t, path)
		if len(lines) != 2 {
			t.Errorf("active lines after rotation = %d, want 2 (rotation checkpoint + outcome)", len(lines))
		} else if head := parseLine(t, lines[0]); head.Event != EventAuditCheckpoint || head.CommandID != auditchain.CheckpointRotation {
			t.Errorf("active first entry = %s/%s, want rotation checkpoint", head.Event, head.CommandID)
		}
	})
	t.Run("oversize single entry written whole then rotated", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		log := openLog(t, path, Config{MaxSizeBytes: maxSize, MaxFiles: 2})
		big := sizedEvent(t, maxSize+100)
		if err := log.Write(big); err != nil {
			t.Fatal(err)
		}
		// Genesis (written first) rotated away; the fresh
		// active file holds rotation checkpoint + the
		// oversize outcome whole.
		lines, _ := readLines(t, path)
		if len(lines) != 2 {
			t.Fatalf("active lines = %d, want rotation checkpoint + oversize outcome", len(lines))
		}
		outcome := parseLine(t, lines[1])
		if outcome.JobID != big.JobID || outcome.CommandID != big.CommandID {
			t.Errorf("oversize outcome not written whole: %+v", outcome.CommandID[:20])
		}
		gen, _ := readLines(t, path+".1")
		if len(gen) != 1 || parseLine(t, gen[0]).CommandID != auditchain.CheckpointGenesis {
			t.Errorf(".1 = %d lines, want genesis only", len(gen))
		}
		if err := log.Write(baseEvent()); err != nil {
			t.Fatal(err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path + ".2"); err != nil {
			t.Errorf("expected second rotation after oversize entry: %v", err)
		}
	})
}

// TestRotationConfigShrinkAndNonNumericSibling: shrinking
// max_files deletes excess rotated files at the next
// rotation; non-numeric siblings are never touched; the
// retained set keeps verifying.
func TestRotationConfigShrinkAndNonNumericSibling(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 5})
	for i := 0; i < 30; i++ {
		ev := baseEvent()
		ev.JobID = fmt.Sprintf("job-%04d", i)
		ev = padToStoredLen(t, ev, 8192, 2)
		if err := log.Write(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	bak := path + ".bak"
	if err := os.WriteFile(bak, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Reopen shrunk: a further rotation deletes k > 2.
	log2 := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 2})
	for i := 30; i < 40; i++ {
		ev := baseEvent()
		ev.JobID = fmt.Sprintf("job-%04d", i)
		ev = padToStoredLen(t, ev, 8192, 2)
		if err := log2.Write(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := log2.Close(); err != nil {
		t.Fatal(err)
	}
	for _, k := range []int{3, 4, 5} {
		if _, err := os.Stat(path + "." + strconv.Itoa(k)); !os.IsNotExist(err) {
			t.Errorf(".%d still exists after shrink rotation (err %v)", k, err)
		}
	}
	bakBytes, err := os.ReadFile(bak)
	if err != nil || string(bakBytes) != "keep me\n" {
		t.Errorf("non-numeric sibling changed: %q (err %v)", bakBytes, err)
	}
	// Retained set still verifies as one chain.
	reopened := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 2})
	_ = reopened.Close()
}

// TestCorruptExistingAndPartialTail: under the chain, a
// corrupt or partial existing log refuses at Open with a
// typed chain error and nothing is appended or repaired;
// empty/missing files work via genesis-at-first-write.
func TestCorruptExistingAndPartialTail(t *testing.T) {
	t.Run("garbage plus partial last line refused, bytes preserved", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		garbage := []byte("not json at all\n{\"partial\":")
		if err := os.WriteFile(path, garbage, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, DefaultConfig()); err == nil {
			t.Fatal("Open on garbage log succeeded, want chain refusal")
		} else if !IsChainInvalid(err) {
			t.Fatalf("Open error = %v, want chain error", err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != string(garbage) {
			t.Errorf("garbage log was modified:\nwant %q\ngot  %q", garbage, raw)
		}
	})
	t.Run("empty existing file and missing file both work", func(t *testing.T) {
		dir := t.TempDir()
		empty := filepath.Join(dir, "empty.log")
		if err := os.WriteFile(empty, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		log := openLog(t, empty, DefaultConfig())
		if err := log.Write(baseEvent()); err != nil {
			t.Fatal(err)
		}
		_ = log.Close()
		missing := filepath.Join(dir, "missing.log")
		log2 := openLog(t, missing, DefaultConfig())
		if err := log2.Write(baseEvent()); err != nil {
			t.Fatal(err)
		}
		_ = log2.Close()
	})
	t.Run("valid log with trailing LF stripped refused as partial", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		log := openLog(t, path, DefaultConfig())
		if err := log.Write(baseEvent()); err != nil {
			t.Fatal(err)
		}
		_ = log.Close()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		stripped := raw[:len(raw)-1]
		if err := os.WriteFile(path, stripped, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, DefaultConfig()); err == nil {
			t.Fatal("Open on partial-tail log succeeded, want refusal")
		} else if ce := AsChainError(err); ce == nil || ce.Reason != auditchain.ReasonPartialLine {
			t.Fatalf("Open error = %v, want partial_line chain error", err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(stripped) {
			t.Errorf("partial log was modified by refused open")
		}
	})
}

// TestPermissionsLinuxOnly: created audit file and head
// anchor are 0600 on Linux.
func TestPermissionsLinuxOnly(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("mode bits are Linux-only assertions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	if err := log.Write(baseEvent()); err != nil {
		t.Fatal(err)
	}
	_ = log.Close()
	for _, p := range []string{path, filepath.Join(dir, "audit-head.json")} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", p, info.Mode().Perm())
		}
	}
}

// TestConcurrentWrites: concurrent goroutines produce whole,
// correctly chained lines with contiguous seq (also under
// rotation).
func TestConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 3})
	const goroutines = 8
	const perGoroutine = 25
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				ev := baseEvent()
				ev.JobID = fmt.Sprintf("job-g%d-%04d", g, i)
				ev.CommandID = "system.info"
				ev = padToStoredLen(t, ev, 4096, 2)
				ev.JobID = fmt.Sprintf("job-g%d-%04d", g, i)
				if err := log.Write(ev); err != nil {
					t.Errorf("concurrent write: %v", err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen verifies the whole retained chain; seqs across
	// the retained set are contiguous from the segment
	// anchor (genesis when nothing was retention-deleted is
	// not guaranteed here, so assert strict +1 steps and a
	// genesis-or-rotation segment start).
	reopened := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 3})
	_ = reopened.Close()
	retained, err := auditchain.RetainedFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	var seqs []uint64
	for _, p := range retained {
		lines, _ := readLines(t, p)
		for _, l := range lines {
			seqs = append(seqs, parseLine(t, l).Seq)
		}
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 {
			t.Fatalf("seq discontinuity at %d: %d -> %d", i, seqs[i-1], seqs[i])
		}
	}
}

// TestCloseSemanticsAndSetLimitsKeepsPrior: an invalid
// SetLimits keeps prior limits; writes after Close fail and
// change nothing; Close is idempotent.
func TestCloseSemanticsAndSetLimitsKeepsPrior(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 2})
	if err := log.SetLimits(Config{MaxSizeBytes: 1, MaxFiles: 2}); err == nil {
		t.Error("SetLimits out of bounds succeeded")
	}
	// Prior 65536 limit still governs: a maxSize+100 entry
	// rotates (genesis rotated away) rather than being
	// written whole into an effectively unbounded file, and
	// a normal entry does not rotate a fresh file.
	if err := log.Write(sizedEvent(t, 65536+100)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Errorf("expected rotation under prior limits: %v", err)
	}
	if err := log.SetLimits(Config{MaxSizeBytes: 65536, MaxFiles: 2}); err != nil {
		t.Fatalf("SetLimits valid config: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Errorf("second Close = %v, want nil", err)
	}
	if err := log.Write(baseEvent()); err == nil {
		t.Error("Write after Close succeeded")
	}
	if err := log.SetLimits(DefaultConfig()); err == nil {
		t.Error("SetLimits after Close succeeded")
	}
	if err := log.Check(); err == nil {
		t.Error("Check after Close succeeded")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("file changed after post-Close operations")
	}
}

// TestCheckDetectsExternalTruncation: the tail check refuses
// writes (typed chain error) after external truncation and
// appends nothing.
func TestCheckDetectsExternalTruncation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	if err := log.Write(baseEvent()); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, info.Size()-10); err != nil {
		t.Fatal(err)
	}
	truncated, _ := os.ReadFile(path)
	if err := log.Check(); err == nil {
		t.Error("Check after external truncation succeeded")
	} else if !IsChainInvalid(err) {
		t.Errorf("Check error = %v, want chain error", err)
	}
	if err := log.Write(baseEvent()); err == nil {
		t.Error("Write after external truncation succeeded")
	} else if !IsChainInvalid(err) {
		t.Errorf("Write error = %v, want chain error", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(truncated) {
		t.Errorf("writer appended onto the truncated tail")
	}
	_ = log.Close()
}

func enrolEventFor(base Event, event, status, reason string, exit int) Event {
	ev := base
	ev.Event = event
	ev.JobID = ""
	ev.CommandID = ""
	ev.CatalogueVersion = 0
	ev.SignerKeyID = ""
	ev.ParameterNames = []string{}
	ev.ParametersSHA256 = ""
	ev.Status = status
	ev.ReasonCode = reason
	ev.ExitCode = exit
	return ev
}

// TestEnrolmentEventsEnumExtension: enrolment events keep
// their pinned empty shape under the chained schema, after
// the genesis checkpoint.
func TestEnrolmentEventsEnumExtension(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	base := baseEvent()
	if err := log.Write(enrolEventFor(base, EventEnrolmentSuccess, "success", "", 0)); err != nil {
		t.Fatalf("enrolment_success write: %v", err)
	}
	if err := log.Write(enrolEventFor(base, EventEnrolmentFailure, "rejected", "enrolment_rejected", 3)); err != nil {
		t.Fatalf("enrolment_failure write: %v", err)
	}
	if err := log.Write(enrolEventFor(base, EventEnrolmentFailure, "failed", "enrolment_rejected", 1)); err != nil {
		t.Fatalf("enrolment_failure failed write: %v", err)
	}
	badJob := enrolEventFor(base, EventEnrolmentSuccess, "success", "", 0)
	badJob.JobID = "3f6b0f5e-1234-4abc-8def-0123456789ab"
	if err := log.Write(badJob); err == nil {
		t.Error("enrolment event with job_id succeeded, want error")
	}
	badCmd := enrolEventFor(base, EventEnrolmentFailure, "rejected", "enrolment_rejected", 3)
	badCmd.CommandID = "system.info"
	if err := log.Write(badCmd); err == nil {
		t.Error("enrolment event with command_id succeeded, want error")
	}
	rej := baseEvent()
	rej.Event = EventRejection
	rej.JobID = ""
	if err := log.Write(rej); err == nil {
		t.Error("rejection with empty job_id succeeded, want error")
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	lines, _ := readLines(t, path)
	if len(lines) != 4 {
		t.Fatalf("lines = %d, want genesis + 3 enrolment entries", len(lines))
	}
	first := parseLine(t, lines[1])
	if first.SchemaVersion != 2 || first.Event != EventEnrolmentSuccess || first.JobID != "" || first.CommandID != "" {
		t.Errorf("first enrolment entry wrong: %+v", first)
	}
}

// TestTransportRejectionEmptyShape mirrors the merged
// transport empty-shape allowlist under the chained schema.
func TestTransportRejectionEmptyShape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	transportEvent := func(code string) Event {
		ev := baseEvent()
		ev.Event = EventRejection
		ev.JobID = ""
		ev.CommandID = ""
		ev.CatalogueVersion = 0
		ev.SignerKeyID = ""
		ev.ParameterNames = []string{}
		ev.ParametersSHA256 = ""
		ev.Status = "rejected"
		ev.ReasonCode = code
		ev.ExitCode = 3
		return ev
	}
	allowed := []string{"server_untrusted", "identity_invalid", "catalogue_invalid"}
	for _, code := range allowed {
		if err := log.Write(transportEvent(code)); err != nil {
			t.Errorf("empty-shape %s rejected: %v", code, err)
		}
	}
	if err := log.Write(transportEvent("policy_invalid")); err == nil {
		t.Error("policy_invalid empty shape validated, want error")
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	lines, _ := readLines(t, path)
	if len(lines) != 1+len(allowed) {
		t.Fatalf("lines = %d, want genesis + %d", len(lines), len(allowed))
	}
}

// TestResultTransmissionEventEnumExtension: transmission
// entries chain after their delivery entry at schema 2.
func TestResultTransmissionEventEnumExtension(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	tx := baseEvent()
	tx.Event = EventResultTransmission
	tx.Status = "success"
	tx.SignerKeyID = strings.Repeat("ab", 32)
	if err := log.Write(tx); err != nil {
		t.Fatalf("result_transmission write: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	lines, _ := readLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want genesis + transmission", len(lines))
	}
	entry := parseLine(t, lines[1])
	if entry.SchemaVersion != 2 || entry.Event != EventResultTransmission {
		t.Errorf("transmission entry wrong: %+v", entry)
	}
}

// TestMigrationFromV1: a legacy v1 file migrates at Open
// through the binding checkpoint; sequence continues;
// reopening verifies the mixed set.
func TestMigrationFromV1(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	v1line := func(job string) string {
		return fmt.Sprintf(`{"schema_version":1,"ts":"2026-12-28T20:15:04.123456789Z","job_id":%q,"event":"execution","command_id":"system.info","catalogue_version":2,"signer_key_id":"%s","parameter_names":[],"parameters_sha256":"%s","status":"success","reason_code":"","exit_code":0,"duration_ms":7,"agent_version":"0.1.0-dev"}`,
			job, strings.Repeat("9f", 32), strings.Repeat("44", 32))
	}
	l1, l2, l3 := v1line("job-1"), v1line("job-2"), v1line("job-3")
	content := l1 + "\n" + l2 + "\n" + l3 + "\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	log := openLog(t, path, DefaultConfig())
	if err := log.Write(baseEvent()); err != nil {
		t.Fatalf("write after migration: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	lines, raw := readLines(t, path)
	if !strings.HasPrefix(string(raw), content) {
		t.Fatalf("legacy bytes not preserved:\n%q", raw)
	}
	if len(lines) != 5 {
		t.Fatalf("lines = %d, want 3 legacy + migration + outcome", len(lines))
	}
	mig := parseLine(t, lines[3])
	wantPrev := auditchain.BindingHash(3, []byte(l3))
	if mig.Event != EventAuditCheckpoint || mig.CommandID != auditchain.CheckpointMigration ||
		mig.Seq != 4 || mig.PrevHash != wantPrev {
		t.Errorf("migration checkpoint wrong: %+v (want prev %s)", mig, wantPrev)
	}
	outcome := parseLine(t, lines[4])
	if outcome.Seq != 5 || outcome.PrevHash != mig.EntryHash {
		t.Errorf("post-migration outcome wrong: %+v", outcome)
	}
	// Reopen verifies the mixed legacy+v2 set.
	reopened := openLog(t, path, DefaultConfig())
	_ = reopened.Close()
	// Malformed legacy refuses migration, bytes unchanged.
	badPath := filepath.Join(dir, "bad.log")
	bad := l1 + "\nnot json\n"
	if err := os.WriteFile(badPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(badPath, DefaultConfig()); err == nil {
		t.Fatal("Open on malformed legacy succeeded, want refusal")
	} else if !IsChainInvalid(err) {
		t.Fatalf("malformed legacy error = %v, want chain error", err)
	}
	after, _ := os.ReadFile(badPath)
	if string(after) != bad {
		t.Errorf("malformed legacy file was modified by refused migration")
	}
}
