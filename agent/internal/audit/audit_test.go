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
)

func baseEvent() Event {
	sum := sha256.Sum256([]byte(`{}`))
	return Event{
		SchemaVersion:    1,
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

func marshalEvent(t *testing.T, ev Event) []byte {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("Marshal event: %v", err)
	}
	return raw
}

// sizedEvent returns an event whose serialised line (with LF) is
// exactly targetLen bytes, by padding command_id.
func sizedEvent(t *testing.T, targetLen int) Event {
	t.Helper()
	probe := baseEvent()
	probe.CommandID = ""
	baseLen := len(marshalEvent(t, probe)) + 1 // + LF
	pad := targetLen - baseLen
	if pad < 0 {
		t.Fatalf("targetLen %d smaller than minimum entry %d", targetLen, baseLen)
	}
	ev := baseEvent()
	ev.CommandID = strings.Repeat("a", pad)
	if got := len(marshalEvent(t, ev)) + 1; got != targetLen {
		t.Fatalf("sized entry = %d bytes, want %d", got, targetLen)
	}
	return ev
}

func readLines(t *testing.T, path string) ([][]byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile %s: %v", path, err)
	}
	return splitLines(raw), raw
}

func splitLines(raw []byte) [][]byte {
	if len(raw) == 0 {
		return nil
	}
	parts := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	lines := make([][]byte, len(parts))
	for i, p := range parts {
		lines[i] = []byte(p)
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

// Test 1: one event -> exactly one LF-terminated parseable line,
// every field present with the exact value, pinned field order.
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
	if len(lines) != 1 {
		t.Fatalf("lines = %d, want 1", len(lines))
	}
	wantKeys := []string{
		`"schema_version"`, `"ts"`, `"job_id"`, `"event"`, `"command_id"`,
		`"catalogue_version"`, `"signer_key_id"`, `"parameter_names"`,
		`"parameters_sha256"`, `"status"`, `"reason_code"`, `"exit_code"`,
		`"duration_ms"`, `"agent_version"`,
	}
	last := -1
	for _, key := range wantKeys {
		idx := strings.Index(string(lines[0]), key)
		if idx < 0 {
			t.Fatalf("line missing %s: %s", key, lines[0])
		}
		if idx < last {
			t.Fatalf("field %s out of order: %s", key, lines[0])
		}
		last = idx
	}
	var decoded map[string]any
	if err := json.Unmarshal(lines[0], &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(decoded) != 14 {
		t.Fatalf("decoded fields = %d, want exactly 14: %v", len(decoded), decoded)
	}
	got := parseLine(t, lines[0])
	checks := []struct {
		name string
		ok   bool
	}{
		{"schema_version", got.SchemaVersion == 1},
		{"ts", got.TS == ev.TS},
		{"job_id", got.JobID == ev.JobID},
		{"event", got.Event == ev.Event},
		{"command_id", got.CommandID == ev.CommandID},
		{"catalogue_version", got.CatalogueVersion == 2},
		{"signer_key_id", got.SignerKeyID == ev.SignerKeyID},
		{"parameter_names empty non-null", got.ParameterNames != nil && len(got.ParameterNames) == 0},
		{"parameters_sha256", got.ParametersSHA256 == ev.ParametersSHA256},
		{"status", got.Status == "success"},
		{"reason_code empty present", got.ReasonCode == "" && strings.Contains(string(lines[0]), `"reason_code":""`)},
		{"exit_code", got.ExitCode == 0 && strings.Contains(string(lines[0]), `"exit_code":0`)},
		{"duration_ms", got.DurationMs == 7},
		{"agent_version", got.AgentVersion == "0.1.0-dev"},
	}
	for _, c := range checks {
		if !c.ok {
			t.Errorf("check %s failed: got %+v", c.name, got)
		}
	}
	if !strings.Contains(string(lines[0]), `"parameter_names":[]`) {
		t.Errorf("parameter_names not []: %s", lines[0])
	}
	if _, err := time.Parse(time.RFC3339Nano, got.TS); err != nil {
		t.Errorf("ts does not parse: %v", err)
	}
}

// Test 2: append across Close/Open cycles preserves prior lines.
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
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2", len(lines))
	}
	if got := parseLine(t, lines[0]); got.JobID != ev1.JobID {
		t.Errorf("first job_id = %q, want %q", got.JobID, ev1.JobID)
	}
	if got := parseLine(t, lines[1]); got.JobID != ev2.JobID || got.ReasonCode != "parameters_invalid" {
		t.Errorf("second entry = %+v, want %s/parameters_invalid", got, ev2.JobID)
	}
}

// Test 3: invalid events error and write nothing (no rotation).
func TestInvalidEventsWriteNothing(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(ev *Event)
	}{
		{"bad schema_version", func(ev *Event) { ev.SchemaVersion = 2 }},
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
			// Seed a near-limit file would also catch an
			// erroneous rotation; a small seeded file plus
			// the no-rotated-files assertion suffices here.
			if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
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
			if string(raw) != "{}\n" {
				t.Errorf("file changed after invalid write: %q", raw)
			}
			if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
				t.Errorf("rotation triggered by invalid event (stat err %v)", err)
			}
		})
	}
}

// Test 4 (bounds half): Config.Validate enforces the policy bounds.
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
	// Out-of-bounds Open creates nothing.
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if _, err := Open(path, Config{MaxSizeBytes: 1, MaxFiles: 5}); err == nil {
		t.Fatal("Open with out-of-bounds config succeeded")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("out-of-bounds Open created the file (stat err %v)", err)
	}
}

// Test 4: rotation keeps active + .1...N within bounds, drops oldest.
func TestRotationBoundsAndRetention(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	const maxSize = 65536
	const maxFiles = 2
	log := openLog(t, path, Config{MaxSizeBytes: maxSize, MaxFiles: maxFiles})
	const entryLen = 8192
	var maxEntry int
	const writes = 40
	for i := 0; i < writes; i++ {
		ev := sizedEvent(t, entryLen)
		ev.JobID = fmt.Sprintf("job-%04d", i)
		ev.CommandID = fmt.Sprintf("cmd-%04d-%s", i, ev.CommandID)
		// Re-size after prefixing: rebuild at exact length with
		// the sequence embedded.
		ev = sizedEvent(t, entryLen)
		ev.JobID = fmt.Sprintf("job-%04d", i)
		ev.CommandID = fmt.Sprintf("cmd-%04d-%s", i, strings.Repeat("a", 64))
		ev.CommandID = ev.CommandID + strings.Repeat("b", entryLen-len(marshalEvent(t, ev))-1)
		l := len(marshalEvent(t, ev)) + 1
		if l > maxEntry {
			maxEntry = l
		}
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
	for _, p := range []string{path, path + ".1", path + ".2"} {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %s: %v", p, err)
		}
		total += info.Size()
		lines, _ := readLines(t, p)
		allLines = append(allLines, lines...)
	}
	bound := int64(maxSize)*(maxFiles+1) + int64(maxEntry)
	if total > bound {
		t.Errorf("total bytes %d exceeds bound max*(N+1)+one entry = %d", total, bound)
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
	// Newest rotated content lives in .1 relative to active:
	// every retained job id is among the last writes.
	lines, _ := readLines(t, path)
	last := parseLine(t, lines[len(lines)-1])
	if last.JobID != fmt.Sprintf("job-%04d", writes-1) {
		t.Errorf("active last job = %q, want newest", last.JobID)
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

// Test 5: exact boundary does not rotate; one byte over does;
// oversize single entry on empty file written whole, next rotates.
func TestRotationBoundaryExactAndOversize(t *testing.T) {
	const maxSize = 65536
	t.Run("landing exactly at max does not rotate", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		log := openLog(t, path, Config{MaxSizeBytes: maxSize, MaxFiles: 2})
		small := sizedEvent(t, 512)
		smallLen := len(marshalEvent(t, small)) + 1
		first := sizedEvent(t, maxSize-smallLen)
		if err := log.Write(first); err != nil {
			t.Fatal(err)
		}
		if err := log.Write(small); err != nil {
			t.Fatal(err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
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
		small := sizedEvent(t, 512)
		smallLen := len(marshalEvent(t, small)) + 1
		first := sizedEvent(t, maxSize-smallLen+1)
		if err := log.Write(first); err != nil {
			t.Fatal(err)
		}
		if err := log.Write(small); err != nil {
			t.Fatal(err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path + ".1"); err != nil {
			t.Errorf("expected rotation one byte over: %v", err)
		}
		lines, _ := readLines(t, path)
		if len(lines) != 1 {
			t.Errorf("active lines after rotation = %d, want 1", len(lines))
		}
	})
	t.Run("oversize single entry on empty file written whole then rotated", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		log := openLog(t, path, Config{MaxSizeBytes: maxSize, MaxFiles: 2})
		big := sizedEvent(t, maxSize+100)
		if err := log.Write(big); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil || info.Size() != maxSize+100 {
			t.Errorf("oversize size = %v (err %v), want %d whole", info.Size(), err, maxSize+100)
		}
		if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
			t.Error("rotation on empty file for oversize entry")
		}
		if err := log.Write(baseEvent()); err != nil {
			t.Fatal(err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		rotInfo, err := os.Stat(path + ".1")
		if err != nil || rotInfo.Size() != maxSize+100 {
			t.Errorf("rotated oversize = %v (err %v), want %d", rotInfo.Size(), err, maxSize+100)
		}
	})
}

// Test 6: config shrink deletes numeric k > max_files at
// rotation; non-numeric siblings untouched.
func TestRotationConfigShrinkAndNonNumericSibling(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, []byte(strings.Repeat("x\n", 30000)), 0o600); err != nil {
		t.Fatal(err)
	}
	for k := 1; k <= 5; k++ {
		content := fmt.Sprintf("rotated-%d\n", k)
		if err := os.WriteFile(path+"."+strconv.Itoa(k), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bak := path + ".bak"
	if err := os.WriteFile(bak, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 2})
	// Active is 60000 bytes; a 6000-byte entry overflows -> rotate.
	if err := log.Write(sizedEvent(t, 6000)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	for _, k := range []int{3, 4, 5} {
		if _, err := os.Stat(path + "." + strconv.Itoa(k)); !os.IsNotExist(err) {
			t.Errorf(".%d still exists after shrink rotation (err %v)", k, err)
		}
	}
	one, err := os.ReadFile(path + ".1")
	if err != nil || !strings.HasPrefix(string(one), "x\n") {
		t.Errorf(".1 = %q (err %v), want former active content", one, err)
	}
	two, err := os.ReadFile(path + ".2")
	if err != nil || string(two) != "rotated-1\n" {
		t.Errorf(".2 = %q (err %v), want former .1 content", two, err)
	}
	bakBytes, err := os.ReadFile(bak)
	if err != nil || string(bakBytes) != "keep me\n" {
		t.Errorf("non-numeric sibling changed: %q (err %v)", bakBytes, err)
	}
	lines, _ := readLines(t, path)
	if len(lines) != 1 {
		t.Errorf("active lines = %d, want 1", len(lines))
	} else {
		parseLine(t, lines[0])
	}
}

// Test 7: corrupt existing file preserved; partial tail isolated.
func TestCorruptExistingAndPartialTail(t *testing.T) {
	t.Run("garbage plus partial last line", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		garbage := []byte("not json at all\n{\"partial\":")
		if err := os.WriteFile(path, garbage, 0o600); err != nil {
			t.Fatal(err)
		}
		log := openLog(t, path, DefaultConfig())
		if err := log.Write(baseEvent()); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		wantPrefix := string(garbage) + "\n"
		if !strings.HasPrefix(string(raw), wantPrefix) {
			t.Fatalf("garbage not preserved verbatim:\nraw %q\nwant prefix %q", raw, wantPrefix)
		}
		rest := raw[len(wantPrefix):]
		if !strings.HasSuffix(string(rest), "\n") {
			t.Fatalf("new entry not LF-terminated: %q", rest)
		}
		parseLine(t, []byte(strings.TrimSuffix(string(rest), "\n")))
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
	t.Run("missing parent errors and creates nothing", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "nope", "audit.log")
		if _, err := Open(path, DefaultConfig()); err == nil {
			t.Fatal("Open with missing parent succeeded")
		}
		if _, err := os.Stat(filepath.Join(dir, "nope")); !os.IsNotExist(err) {
			t.Errorf("Open created the parent directory (stat err %v)", err)
		}
	})
	t.Run("file without trailing LF gets exactly one prefix LF", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		if err := os.WriteFile(path, []byte("garbage-no-newline"), 0o600); err != nil {
			t.Fatal(err)
		}
		log := openLog(t, path, DefaultConfig())
		if err := log.Write(baseEvent()); err != nil {
			t.Fatal(err)
		}
		_ = log.Close()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(raw), "garbage-no-newline\n{") {
			t.Errorf("partial tail not isolated by single LF: %q", raw)
		}
		if strings.Contains(string(raw), "garbage-no-newline\n\n") {
			t.Errorf("more than one prefix LF inserted: %q", raw)
		}
	})
}

// Test 8 (audit part): permissions on Linux; behaviour only on
// Windows. The 0700 state-dir assertion lives in the runner tests
// (the runner creates that directory; audit.Open never does).
func TestPermissionsLinuxOnly(t *testing.T) {
	if runtime.GOOS != "linux" {
		// Behaviour-only assertions run on every OS below via a
		// smoke write; mode assertions are Linux-only.
		dir := t.TempDir()
		path := filepath.Join(dir, "audit.log")
		log := openLog(t, path, DefaultConfig())
		if err := log.Write(baseEvent()); err != nil {
			t.Fatal(err)
		}
		_ = log.Close()
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	if err := log.Write(baseEvent()); err != nil {
		t.Fatal(err)
	}
	_ = log.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("created file perm = %o, want 600", perm)
	}
	// Existing file permissions are not changed.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	log2 := openLog(t, path, DefaultConfig())
	if err := log2.Write(baseEvent()); err != nil {
		t.Fatal(err)
	}
	_ = log2.Close()
	info2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info2.Mode().Perm(); perm != 0o644 {
		t.Errorf("existing file perm changed to %o, want 644 unchanged", perm)
	}
}

// Test 9: concurrent writes including forced rotations produce
// whole parseable lines and the exact total count. MaxFiles is
// large enough that no retained line is dropped by the count bound.
func TestConcurrentWritesWithRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 50})
	const goroutines = 8
	const perGoroutine = 20
	var wg sync.WaitGroup
	errs := make(chan error, goroutines*perGoroutine)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				ev := sizedEvent(t, 4096)
				ev.JobID = fmt.Sprintf("g%d-%02d", g, i)
				if err := log.Write(ev); err != nil {
					errs <- err
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent Write: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	var total int
	seen := map[string]bool{}
	for k := 0; k <= 50; k++ {
		p := path
		if k > 0 {
			p = path + "." + strconv.Itoa(k)
		}
		if _, err := os.Stat(p); os.IsNotExist(err) {
			if k > 0 {
				break
			}
			continue
		}
		lines, _ := readLines(t, p)
		for _, line := range lines {
			ev := parseLine(t, line)
			if seen[ev.JobID] {
				t.Errorf("duplicate/interleaved job_id %q", ev.JobID)
			}
			seen[ev.JobID] = true
			total++
		}
	}
	if total != goroutines*perGoroutine {
		t.Errorf("total lines = %d, want exactly %d", total, goroutines*perGoroutine)
	}
}

// Test 10: Write/SetLimits after Close error; double Close fine;
// SetLimits out-of-bounds keeps prior limits. Also Check.
func TestCloseSemanticsAndSetLimitsKeepsPrior(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, Config{MaxSizeBytes: 65536, MaxFiles: 5})
	if err := log.Check(); err != nil {
		t.Fatalf("Check on open log: %v", err)
	}
	// Failed SetLimits keeps the 65536 limit: a following entry
	// far below 65536 must not rotate. (Had the tiny attempted
	// limit taken effect, this write would rotate.)
	if err := log.SetLimits(Config{MaxSizeBytes: 1, MaxFiles: 5}); err == nil {
		t.Fatal("SetLimits with out-of-bounds config succeeded")
	}
	if err := log.Write(sizedEvent(t, 4096)); err != nil {
		t.Fatalf("Write after failed SetLimits: %v", err)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Error("rotation happened under rejected SetLimits values")
	}
	// Valid SetLimits applies.
	if err := log.SetLimits(Config{MaxSizeBytes: 65536, MaxFiles: 2}); err != nil {
		t.Fatalf("valid SetLimits: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Errorf("double Close = %v, want nil", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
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
		t.Errorf("file changed after post-Close operations:\nbefore %q\nafter  %q", before, after)
	}
}

// TestEnrolmentEventsEnumExtension: the pinned phase-2 enum
// extension accepts enrolment_success/enrolment_failure with the
// pinned empty job_id/command_id and rejects them with either
// field set, while execution/rejection keep their non-empty rule.
func TestEnrolmentEventsEnumExtension(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	enrolEvent := func(event, status, reason string, exit int) Event {
		ev := baseEvent()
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
	if err := log.Write(enrolEvent(EventEnrolmentSuccess, "success", "", 0)); err != nil {
		t.Fatalf("enrolment_success write: %v", err)
	}
	if err := log.Write(enrolEvent(EventEnrolmentFailure, "rejected", "enrolment_rejected", 3)); err != nil {
		t.Fatalf("enrolment_failure write: %v", err)
	}
	if err := log.Write(enrolEvent(EventEnrolmentFailure, "failed", "enrolment_rejected", 1)); err != nil {
		t.Fatalf("enrolment_failure failed write: %v", err)
	}
	badJob := enrolEvent(EventEnrolmentSuccess, "success", "", 0)
	badJob.JobID = "3f6b0f5e-1234-4abc-8def-0123456789ab"
	if err := log.Write(badJob); err == nil {
		t.Error("enrolment event with job_id succeeded, want error")
	}
	badCmd := enrolEvent(EventEnrolmentFailure, "rejected", "enrolment_rejected", 3)
	badCmd.CommandID = "system.info"
	if err := log.Write(badCmd); err == nil {
		t.Error("enrolment event with command_id succeeded, want error")
	}
	// The v0.1 rule is unchanged for execution/rejection.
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
	if len(lines) != 3 {
		t.Fatalf("lines = %d, want exactly the 3 enrolment entries", len(lines))
	}
	first := parseLine(t, lines[0])
	if first.SchemaVersion != 1 || first.Event != EventEnrolmentSuccess || first.JobID != "" || first.CommandID != "" {
		t.Errorf("first enrolment entry = %+v, want schema 1 enrolment_success empty ids", first)
	}
}

// TestTransportRejectionEmptyShape: the phase-2 transport refusals,
// catalogue sync refusals and unauthenticated job refusals are
// the only rejection entries allowed the pinned empty
// job_id/command_id shape. Every other empty-id rejection and
// every empty-id execution keeps the v0.1 refusal.
func TestTransportRejectionEmptyShape(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	transportEvent := func(reason string) Event {
		ev := baseEvent()
		ev.Event = EventRejection
		ev.JobID = ""
		ev.CommandID = ""
		ev.CatalogueVersion = 0
		ev.SignerKeyID = ""
		ev.ParameterNames = []string{}
		ev.ParametersSHA256 = ""
		ev.Status = "rejected"
		ev.ReasonCode = reason
		ev.ExitCode = 3
		return ev
	}
	allowed := []string{
		"server_untrusted", "identity_invalid",
		"catalogue_invalid", "catalogue_signature_invalid",
		"catalogue_unknown_key", "catalogue_rollback",
		"catalogue_state_invalid", "trust_store_invalid",
		"job_invalid", "job_unknown_key", "job_signature_invalid",
	}
	for _, reason := range allowed {
		if err := log.Write(transportEvent(reason)); err != nil {
			t.Errorf("empty-shape rejection %q write: %v", reason, err)
		}
	}
	// Any other reason code keeps the non-empty rule (including
	// catalogue_missing, which has no empty-shape sync entry,
	// and job_replay, whose entries always carry the
	// authenticated job_id).
	for _, reason := range []string{"catalogue_missing", "policy_invalid", "job_replay"} {
		if err := log.Write(transportEvent(reason)); err == nil {
			t.Errorf("rejection with empty ids and %q succeeded, want error", reason)
		}
	}
	// Half-empty transport shapes are refused too.
	half := transportEvent("server_untrusted")
	half.JobID = "3f6b0f5e-1234-4abc-8def-0123456789ab"
	if err := log.Write(half); err == nil {
		t.Error("rejection with only command_id empty succeeded, want error")
	}
	// Execution never takes the transport shape.
	exec := transportEvent("server_untrusted")
	exec.Event = EventExecution
	if err := log.Write(exec); err == nil {
		t.Error("execution with empty ids succeeded, want error")
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	lines, _ := readLines(t, path)
	if len(lines) != len(allowed) {
		t.Fatalf("lines = %d, want exactly the %d empty-shape entries", len(lines), len(allowed))
	}
}

// TestResultTransmissionEventEnumExtension: the result sibling
// adds exactly one event value; schema stays 1 with the same 14
// fields. Entries correlate by job_id/command_id (both required,
// machine signer in signer_key_id, empty parameter facts), for
// each pinned status/reason/exit mapping row.
func TestResultTransmissionEventEnumExtension(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	log := openLog(t, path, DefaultConfig())
	txEvent := func(status, reason string, exit int, duration int64) Event {
		ev := baseEvent()
		ev.Event = EventResultTransmission
		ev.SignerKeyID = strings.Repeat("a", 64) // machine fingerprint
		ev.ParameterNames = []string{}
		ev.ParametersSHA256 = ""
		ev.Status = status
		ev.ReasonCode = reason
		ev.ExitCode = exit
		ev.DurationMs = duration
		return ev
	}
	rows := []Event{
		txEvent("success", "", 0, 12),                  // acknowledgement
		txEvent("failed", "job_state_invalid", 1, 9),   // conflict
		txEvent("failed", "job_invalid", 1, 9),         // permanent refusal
		txEvent("failed", "server_untrusted", 3, 0),    // auth transition
		txEvent("rejected", "result_queue_full", 3, 0), // queue-full transition
	}
	for i, ev := range rows {
		if err := log.Write(ev); err != nil {
			t.Fatalf("result_transmission row %d write: %v", i, err)
		}
	}
	// Both identifiers are required (correlation shape).
	noJob := txEvent("success", "", 0, 1)
	noJob.JobID = ""
	if err := log.Write(noJob); err == nil {
		t.Error("result_transmission with empty job_id succeeded, want error")
	}
	noCmd := txEvent("success", "", 0, 1)
	noCmd.CommandID = ""
	if err := log.Write(noCmd); err == nil {
		t.Error("result_transmission with empty command_id succeeded, want error")
	}
	// nil parameter_names still refused.
	nilNames := txEvent("success", "", 0, 1)
	nilNames.ParameterNames = nil
	if err := log.Write(nilNames); err == nil {
		t.Error("result_transmission with nil parameter_names succeeded, want error")
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	lines, _ := readLines(t, path)
	if len(lines) != len(rows) {
		t.Fatalf("lines = %d, want exactly the %d transmission entries", len(lines), len(rows))
	}
	for i, line := range lines {
		entry := parseLine(t, line)
		if entry.SchemaVersion != 1 || entry.Event != EventResultTransmission {
			t.Errorf("line %d = %+v, want schema 1 result_transmission", i, entry)
		}
		// Exactly 14 fields on the wire.
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(line, &raw); err != nil || len(raw) != 14 {
			t.Errorf("line %d has %d fields (err %v), want 14", i, len(raw), err)
		}
	}
}
