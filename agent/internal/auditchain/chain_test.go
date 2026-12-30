package auditchain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- golden vectors (independently derived, see testdata) ---

type goldenVector struct {
	Name      string         `json:"name"`
	Values    map[string]any `json:"values"`
	Canonical string         `json:"canonical"`
	EntryHash string         `json:"entry_hash"`
}

func loadVectors(t *testing.T) []goldenVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vecs []goldenVector
	if err := json.Unmarshal(raw, &vecs); err != nil {
		t.Fatal(err)
	}
	return vecs
}

func goldenVals(sch *Schema, raw map[string]any) map[string]any {
	out := map[string]any{}
	for _, f := range sch.Fields[:len(sch.Fields)-1] {
		switch f.Kind {
		case KindInt:
			out[f.Name] = int64(raw[f.Name].(float64))
		case KindUint:
			out[f.Name] = uint64(raw[f.Name].(float64))
		case KindString:
			out[f.Name] = raw[f.Name].(string)
		case KindStringList:
			arr := raw[f.Name].([]any)
			list := make([]string, 0, len(arr))
			for _, a := range arr {
				list = append(list, a.(string))
			}
			out[f.Name] = list
		}
	}
	return out
}

func TestCanonicalGoldenVectors(t *testing.T) {
	sch := AgentSchema()
	for _, v := range loadVectors(t) {
		vals := goldenVals(sch, v.Values)
		canonical := CanonicalBytes(sch, vals, true)
		if string(canonical) != v.Canonical {
			t.Errorf("%s canonical:\n got %s\nwant %s", v.Name, canonical, v.Canonical)
		}
		prev, _ := vals["prev_hash"].(string)
		if got := EntryHashHex(prev, canonical); got != v.EntryHash {
			t.Errorf("%s entry_hash = %s, want %s", v.Name, got, v.EntryHash)
		}
	}
}

// --- helpers ---

func testKey(t *testing.T, seedByte byte) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = seedByte
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, pub, Fingerprint(pub)
}

func agentOutcomeVals(ts, jobID string) map[string]any {
	return map[string]any{
		"schema_version":       int64(2),
		"ts":                   ts,
		"job_id":               jobID,
		"event":                "execution",
		"command_id":           "system.info",
		"catalogue_version":    uint64(2),
		"signer_key_id":        strings.Repeat("9f", 32),
		"parameter_names":      []string{},
		"parameters_sha256":    strings.Repeat("44", 32),
		"status":               "success",
		"reason_code":          "",
		"exit_code":            int64(0),
		"duration_ms":          int64(7),
		"agent_version":        "0.1.0-dev",
		"seq":                  uint64(0),
		"prev_hash":            "",
		"checkpoint_signature": "",
		"entry_hash":           "",
	}
}

func openTestWriter(t *testing.T, path string, cfg WriterConfig) *Writer {
	t.Helper()
	cfg.Schema = AgentSchema()
	cfg.LogPath = path
	if cfg.MaxSizeBytes == 0 {
		cfg.MaxSizeBytes = 65536
	}
	if cfg.MaxFiles == 0 {
		cfg.MaxFiles = 5
	}
	if cfg.Version == "" {
		cfg.Version = "0.1.0-dev"
	}
	w, err := OpenWriter(cfg)
	if err != nil {
		t.Fatalf("OpenWriter: %v", err)
	}
	return w
}

func writeOutcomes(t *testing.T, w *Writer, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		vals := agentOutcomeVals("2026-12-28T20:15:04.123456789Z", fmt.Sprintf("job-%d", i))
		if err := w.Write(vals); err != nil {
			t.Fatalf("Write %d: %v", i, err)
		}
	}
}

func verifyPath(t *testing.T, path string, keys map[string]ed25519.PublicKey) (*Result, *Error) {
	t.Helper()
	retained, err := RetainedFiles(path)
	if err != nil {
		t.Fatal(err)
	}
	files := make([]File, 0, len(retained))
	for _, p := range retained {
		pp := p
		files = append(files, File{
			Name: filepath.Base(pp), Path: pp,
			Open: func() (io.ReadCloser, error) { return os.Open(pp) },
		})
	}
	res, cerr, ioErr := VerifyFiles(files, VerifyOptions{
		Schema: AgentSchema(), Keys: keys,
		CheckAnchor: true, AnchorPath: anchorPathForTest(path),
	})
	if ioErr != nil {
		t.Fatalf("verify io: %v", ioErr)
	}
	return res, cerr
}

func anchorPathForTest(logPath string) string {
	dir := filepath.Dir(logPath)
	base := filepath.Base(logPath)
	if strings.HasSuffix(base, ".log") {
		base = strings.TrimSuffix(base, ".log") + "-head.json"
	} else {
		base += "-head.json"
	}
	return filepath.Join(dir, base)
}

func readLinesOf(t *testing.T, path string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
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

func writeLines(t *testing.T, path string, lines [][]byte) {
	t.Helper()
	var b strings.Builder
	for _, l := range lines {
		b.Write(l)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func parseStored(t *testing.T, line []byte) *Entry {
	t.Helper()
	e, ok := ParseLine(AgentSchema(), line)
	if !ok {
		t.Fatalf("stored line does not parse: %s", line)
	}
	return e
}

// --- writer round trips ---

func TestWriterSignedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	priv, pub, fp := testKey(t, 1)
	keys := map[string]ed25519.PublicKey{fp: pub}
	w := openTestWriter(t, path, WriterConfig{Signer: priv, Keys: keys, RequireSigner: true})
	writeOutcomes(t, w, 3)
	if err := w.WriteCheckpoint(CheckpointStartup); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	res, cerr := verifyPath(t, path, keys)
	if cerr != nil {
		t.Fatalf("verify: %v", cerr)
	}
	// genesis + 3 outcomes + startup
	if res.Entries != 5 || res.HeadSeq != 5 || res.CheckpointsTotal != 2 || res.CheckpointsSigned != 2 {
		t.Fatalf("result = %+v, want entries/head 5 checkpoints 2/2", res)
	}
	lines := readLinesOf(t, path)
	genesis := parseStored(t, lines[0])
	if genesis.Str("signer_key_id") != fp || genesis.Str("checkpoint_signature") == "" {
		t.Errorf("genesis not signed by test key: %+v", genesis.Values)
	}
	// Reopen with the same keyring succeeds and continues.
	w2 := openTestWriter(t, path, WriterConfig{Signer: priv, Keys: keys, RequireSigner: true})
	writeOutcomes(t, w2, 1)
	_ = w2.Close()
	res, cerr = verifyPath(t, path, keys)
	if cerr != nil || res.HeadSeq != 6 {
		t.Fatalf("after reopen verify = %+v err %v", res, cerr)
	}
}

func TestWriterUnsignedPreEnrolmentAccepted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	w := openTestWriter(t, path, WriterConfig{})
	writeOutcomes(t, w, 2)
	_ = w.Close()
	res, cerr := verifyPath(t, path, nil)
	if cerr != nil {
		t.Fatalf("verify unsigned pre-enrolment: %v", cerr)
	}
	if res.CheckpointsSigned != 0 || res.CheckpointsTotal != 1 {
		t.Fatalf("checkpoints = %d/%d, want 0/1", res.CheckpointsSigned, res.CheckpointsTotal)
	}
}

func TestUnsignedAfterEnrolmentEntryRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	w := openTestWriter(t, path, WriterConfig{})
	enrol := agentOutcomeVals("2026-12-28T20:15:04.123456789Z", "")
	enrol["event"] = "enrolment_success"
	enrol["job_id"] = ""
	enrol["command_id"] = ""
	enrol["catalogue_version"] = uint64(0)
	enrol["signer_key_id"] = ""
	enrol["parameters_sha256"] = ""
	if err := w.Write(enrol); err != nil {
		t.Fatal(err)
	}
	// Unsigned startup checkpoint after enrolment_success.
	if err := w.WriteCheckpoint(CheckpointStartup); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	_, cerr := verifyPath(t, path, nil)
	if cerr == nil || cerr.Reason != ReasonCheckpointSigInvalid {
		t.Fatalf("verify = %v, want checkpoint_signature_invalid", cerr)
	}
	if cerr.Seq != 3 {
		t.Errorf("failure seq = %d, want 3 (genesis, enrolment, startup)", cerr.Seq)
	}
}

func TestEmptyFileAndMissingAnchor(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, cerr := verifyPath(t, path, nil)
	if cerr != nil {
		t.Fatalf("empty verify: %v", cerr)
	}
	if res.Entries != 0 || res.HeadSeq != 0 || res.HeadHash != ZeroHash || res.CheckpointsTotal != 0 {
		t.Fatalf("empty result = %+v", res)
	}
	// Missing anchor repaired by writer open.
	priv, pub, fp := testKey(t, 2)
	keys := map[string]ed25519.PublicKey{fp: pub}
	w := openTestWriter(t, path, WriterConfig{Signer: priv, Keys: keys, RequireSigner: true})
	writeOutcomes(t, w, 2)
	_ = w.Close()
	anchor := anchorPathForTest(path)
	if err := os.Remove(anchor); err != nil {
		t.Fatal(err)
	}
	res, cerr = verifyPath(t, path, keys)
	if cerr != nil {
		t.Fatalf("verify with missing anchor: %v", cerr)
	}
	w2 := openTestWriter(t, path, WriterConfig{Signer: priv, Keys: keys, RequireSigner: true})
	_ = w2.Close()
	if _, err := os.Stat(anchor); err != nil {
		t.Fatalf("anchor not repaired: %v", err)
	}
}

func TestMalformedAnchorRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	w := openTestWriter(t, path, WriterConfig{})
	writeOutcomes(t, w, 1)
	_ = w.Close()
	anchor := anchorPathForTest(path)
	if err := os.WriteFile(anchor, []byte("{\"format_version\":1,\"seq\":9"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, cerr := verifyPath(t, path, nil)
	if cerr == nil || cerr.Reason != ReasonHeadAnchorMismatch {
		t.Fatalf("verify = %v, want head_anchor_mismatch", cerr)
	}
	if cerr.File != "audit-head.json" || cerr.Line != 0 {
		t.Errorf("coordinates = %s line %d, want audit-head.json line 0", cerr.File, cerr.Line)
	}
	if _, err := OpenWriter(WriterConfig{Schema: AgentSchema(), LogPath: path, MaxSizeBytes: 65536, MaxFiles: 5}); err == nil {
		t.Fatal("OpenWriter on malformed anchor succeeded")
	}
}

func TestClockSkewCounted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	fixed := time.Date(2026, 12, 28, 20, 0, 0, 0, time.UTC)
	w := openTestWriter(t, path, WriterConfig{Now: func() time.Time { return fixed }})
	tsList := []string{
		"2026-12-28T19:00:00Z", // genesis ts = fixed 20:00 -> skew 1
		"2026-12-28T18:00:00Z", // skew 2
		"2026-12-28T21:00:00Z", // forward, no skew
	}
	for i, ts := range tsList {
		vals := agentOutcomeVals(ts, fmt.Sprintf("job-%d", i))
		if err := w.Write(vals); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.Close()
	res, cerr := verifyPath(t, path, nil)
	if cerr != nil {
		t.Fatalf("verify: %v", cerr)
	}
	if res.ClockSkewWarnings != 2 {
		t.Errorf("clock_skew_warnings = %d, want 2", res.ClockSkewWarnings)
	}
}

// --- tamper table ---

func signedLog(t *testing.T, outcomes int) (string, map[string]ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	priv, pub, fp := testKey(t, 3)
	keys := map[string]ed25519.PublicKey{fp: pub}
	w := openTestWriter(t, path, WriterConfig{Signer: priv, Keys: keys, RequireSigner: true})
	writeOutcomes(t, w, outcomes)
	if err := w.WriteCheckpoint(CheckpointStartup); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	return path, keys, priv
}

func TestTamperEditFieldHashMismatch(t *testing.T) {
	path, keys, _ := signedLog(t, 3)
	lines := readLinesOf(t, path)
	// lines: genesis, o1, o2, o3, startup. Edit duration of o2 (index2).
	target := string(lines[2])
	edited := strings.Replace(target, `"duration_ms":7`, `"duration_ms":8`, 1)
	if edited == target {
		t.Fatal("edit did not apply")
	}
	lines[2] = []byte(edited)
	writeLines(t, path, lines)
	_, cerr := verifyPath(t, path, keys)
	if cerr == nil || cerr.Reason != ReasonHashMismatch || cerr.Seq != 3 || cerr.Line != 3 || cerr.File != "audit.log" {
		t.Fatalf("verify = %+v, want hash_mismatch audit.log line3 seq3", cerr)
	}
}

func TestTamperDeleteInsertDuplicateReorder(t *testing.T) {
	setup := func() (string, map[string]ed25519.PublicKey, [][]byte) {
		path, keys, _ := signedLog(t, 3)
		return path, keys, readLinesOf(t, path)
	}
	t.Run("delete", func(t *testing.T) {
		path, keys, lines := setup()
		// Remove outcome index2 (seq3): next seq4 arrives expecting 3.
		lines = append(lines[:2], lines[3:]...)
		writeLines(t, path, lines)
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil || cerr.Reason != ReasonSeqGap || cerr.Seq != 3 {
			t.Fatalf("verify = %+v, want seq_gap seq3", cerr)
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		path, keys, lines := setup()
		dup := append([][]byte{}, lines...)
		dup = append(dup[:3], append([][]byte{lines[2]}, dup[3:]...)...)
		writeLines(t, path, dup)
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil || cerr.Reason != ReasonSeqDuplicate || cerr.Seq != 3 {
			t.Fatalf("verify = %+v, want seq_duplicate seq3", cerr)
		}
	})
	t.Run("reorder", func(t *testing.T) {
		path, keys, lines := setup()
		lines[2], lines[3] = lines[3], lines[2]
		writeLines(t, path, lines)
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil {
			t.Fatal("reordered chain verified")
		}
		if cerr.Reason != ReasonSeqGap && cerr.Reason != ReasonPrevHashMismatch && cerr.Reason != ReasonSeqDuplicate {
			t.Fatalf("reorder reason = %s, want gap/prev/duplicate", cerr.Reason)
		}
	})
	t.Run("insert garbage line", func(t *testing.T) {
		path, keys, lines := setup()
		lines = append(lines[:2], append([][]byte{[]byte("garbage")}, lines[2:]...)...)
		writeLines(t, path, lines)
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil || cerr.Reason != ReasonSchemaInvalid {
			t.Fatalf("verify = %+v, want schema_invalid", cerr)
		}
	})
}

func TestTamperRewriteSuffixDetectedAtCheckpoint(t *testing.T) {
	path, keys, _ := signedLog(t, 3)
	lines := readLinesOf(t, path)
	// Edit outcome o2 (index2), then recompute every later
	// entry_hash/link honestly, keeping checkpoint signatures.
	sch := AgentSchema()
	for i := 2; i < len(lines); i++ {
		e := parseStored(t, lines[i])
		vals := e.Values
		if i == 2 {
			vals["duration_ms"] = int64(99)
		}
		vals["prev_hash"] = parseStored(t, lines[i-1]).Str("entry_hash")
		if i == 2 {
			// prev for i==2 is genesis hash: recompute from lines[1] above (already set)
		}
		vals["entry_hash"] = EntryHashHex(vals["prev_hash"].(string), CanonicalBytes(sch, vals, true))
		lines[i] = StoredLine(sch, vals)
	}
	writeLines(t, path, lines)
	_, cerr := verifyPath(t, path, keys)
	if cerr == nil || cerr.Reason != ReasonCheckpointSigInvalid {
		t.Fatalf("verify = %+v, want checkpoint_signature_invalid at startup checkpoint", cerr)
	}
	if cerr.Seq != 5 {
		t.Errorf("failure seq = %d, want 5 (startup checkpoint)", cerr.Seq)
	}
}

func TestTruncateTailThreeWays(t *testing.T) {
	t.Run("no anchor no expect valid shorter", func(t *testing.T) {
		path, keys, _ := signedLog(t, 3)
		lines := readLinesOf(t, path)
		writeLines(t, path, lines[:3]) // genesis + 2 outcomes
		if err := os.Remove(anchorPathForTest(path)); err != nil {
			t.Fatal(err)
		}
		res, cerr := verifyPath(t, path, keys)
		if cerr != nil {
			t.Fatalf("verify: %v", cerr)
		}
		if res.HeadSeq != 3 || res.Entries != 3 {
			t.Fatalf("head = %d entries %d, want 3/3", res.HeadSeq, res.Entries)
		}
	})
	t.Run("anchor intact mismatch", func(t *testing.T) {
		path, keys, _ := signedLog(t, 3)
		lines := readLinesOf(t, path)
		writeLines(t, path, lines[:3])
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil || cerr.Reason != ReasonHeadAnchorMismatch || cerr.Seq != 5 || cerr.File != "audit-head.json" || cerr.Line != 0 {
			t.Fatalf("verify = %+v, want head_anchor_mismatch audit-head.json line0 seq5", cerr)
		}
	})
	t.Run("expect-head mismatch", func(t *testing.T) {
		path, keys, _ := signedLog(t, 3)
		lines := readLinesOf(t, path)
		headHash := parseStored(t, lines[4]).Str("entry_hash")
		writeLines(t, path, lines[:3])
		if err := os.Remove(anchorPathForTest(path)); err != nil {
			t.Fatal(err)
		}
		retained, _ := RetainedFiles(path)
		files := []File{{Name: filepath.Base(path), Path: path, Open: func() (io.ReadCloser, error) { return os.Open(path) }}}
		_ = retained
		_, cerr, ioErr := VerifyFiles(files, VerifyOptions{
			Schema: AgentSchema(), Keys: keys,
			CheckAnchor: true, AnchorPath: anchorPathForTest(path),
			HasExpect: true, ExpectSeq: 5, ExpectHash: headHash,
		})
		if ioErr != nil {
			t.Fatal(ioErr)
		}
		if cerr == nil || cerr.Reason != ReasonExpectedHeadMismatch || cerr.Seq != 5 || cerr.Line != 0 || cerr.File != "audit.log" {
			t.Fatalf("verify = %+v, want expected_head_mismatch audit.log line0 seq5", cerr)
		}
	})
}

func TestPartialLineAndOverCapAndUnknownField(t *testing.T) {
	t.Run("partial final line", func(t *testing.T) {
		path, keys, _ := signedLog(t, 1)
		raw, _ := os.ReadFile(path)
		raw = append(raw, []byte("{\"schema_version\":2,\"ts\":")...)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil || cerr.Reason != ReasonPartialLine {
			t.Fatalf("verify = %+v, want partial_line", cerr)
		}
		if cerr.Seq != 4 { // genesis, outcome, startup, partial expects 4
			t.Errorf("partial seq = %d, want expected next 4", cerr.Seq)
		}
	})
	t.Run("over cap line", func(t *testing.T) {
		path, keys, _ := signedLog(t, 1)
		f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
		_, _ = f.WriteString(strings.Repeat("a", MaxLineBytes+10) + "\n")
		_ = f.Close()
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil || cerr.Reason != ReasonSchemaInvalid {
			t.Fatalf("verify = %+v, want schema_invalid over cap", cerr)
		}
	})
	t.Run("unknown field", func(t *testing.T) {
		path, keys, _ := signedLog(t, 1)
		lines := readLinesOf(t, path)
		lines[1] = []byte(strings.Replace(string(lines[1]), `,"seq":`, `,"bogus":1,"seq":`, 1))
		writeLines(t, path, lines)
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil || cerr.Reason != ReasonSchemaInvalid {
			t.Fatalf("verify = %+v, want schema_invalid unknown field", cerr)
		}
	})
	t.Run("duplicate key", func(t *testing.T) {
		path, keys, _ := signedLog(t, 1)
		lines := readLinesOf(t, path)
		lines[1] = []byte(strings.Replace(string(lines[1]), `"seq":2`, `"seq":2,"seq":2`, 1))
		writeLines(t, path, lines)
		_, cerr := verifyPath(t, path, keys)
		if cerr == nil || cerr.Reason != ReasonSchemaInvalid {
			t.Fatalf("verify = %+v, want schema_invalid duplicate key", cerr)
		}
	})
}

func TestWrongAndUnknownCheckpointKey(t *testing.T) {
	path, _, _ := signedLog(t, 1)
	_, otherPub, _ := testKey(t, 9)
	other := map[string]ed25519.PublicKey{Fingerprint(otherPub): otherPub}
	_, cerr := verifyPath(t, path, other)
	if cerr == nil || cerr.Reason != ReasonCheckpointSigInvalid || cerr.Seq != 1 {
		t.Fatalf("wrong-key verify = %+v, want checkpoint_signature_invalid seq1", cerr)
	}
	_, cerr = verifyPath(t, path, nil)
	if cerr == nil || cerr.Reason != ReasonCheckpointSigInvalid {
		t.Fatalf("unknown-signer verify = %+v, want checkpoint_signature_invalid", cerr)
	}
}

func TestRotationChainAndRetentionSegment(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	priv, pub, fp := testKey(t, 4)
	keys := map[string]ed25519.PublicKey{fp: pub}
	w := openTestWriter(t, path, WriterConfig{
		Signer: priv, Keys: keys, RequireSigner: true,
		MaxSizeBytes: 4096, MaxFiles: 2,
	})
	writeOutcomes(t, w, 60)
	_ = w.Close()
	res, cerr := verifyPath(t, path, keys)
	if cerr != nil {
		t.Fatalf("verify rotated set: %v", cerr)
	}
	// seq counts checkpoints too: head seq is absolute
	// (genesis + 60 outcomes + rotation checkpoints) and
	// exceeds the retained entry count after retention.
	if res.HeadSeq <= 61 {
		t.Fatalf("head seq = %d, want > 61 (checkpoints counted)", res.HeadSeq)
	}
	retained, _ := RetainedFiles(path)
	if len(retained) != 3 {
		t.Fatalf("retained files = %d, want 3 (.2,.1,active)", len(retained))
	}
	oldest := readLinesOf(t, retained[0])
	first := parseStored(t, oldest[0])
	if first.Str("event") != "audit_checkpoint" || first.Str("command_id") != CheckpointRotation {
		t.Errorf("segment start = %s/%s, want rotation checkpoint", first.Str("event"), first.Str("command_id"))
	}
}

func TestEmptyActiveAfterRotationCrash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	priv, pub, fp := testKey(t, 5)
	keys := map[string]ed25519.PublicKey{fp: pub}
	w := openTestWriter(t, path, WriterConfig{
		Signer: priv, Keys: keys, RequireSigner: true,
		MaxSizeBytes: 4096, MaxFiles: 3,
	})
	writeOutcomes(t, w, 30)
	_ = w.Close()
	// Simulate crash after rotation rename, before checkpoint:
	// active file empty, tail in .1, anchor at .1 tail seq.
	lines1 := readLinesOf(t, path+".1")
	tailHash := parseStored(t, lines1[len(lines1)-1]).Str("entry_hash")
	tailSeq := parseStored(t, lines1[len(lines1)-1]).Uint("seq")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	// Anchor currently points past .1 tail (active had later
	// entries) — rewrite anchor to the .1 tail, exactly the
	// state a crash between rename and checkpoint leaves
	// when the anchor update for the checkpoint never ran
	// and the renamed file's last anchor update was its tail.
	if err := WriteAnchorAtomic(anchorPathForTest(path), tailSeq, tailHash, "2026-12-28T20:00:00Z"); err != nil {
		t.Fatal(err)
	}
	w2 := openTestWriter(t, path, WriterConfig{
		Signer: priv, Keys: keys, RequireSigner: true,
		MaxSizeBytes: 4096, MaxFiles: 3,
	})
	writeOutcomes(t, w2, 1)
	_ = w2.Close()
	lines := readLinesOf(t, path)
	if len(lines) != 2 {
		t.Fatalf("active lines = %d, want rotation checkpoint + outcome", len(lines))
	}
	ckpt := parseStored(t, lines[0])
	if ckpt.Str("command_id") != CheckpointRotation || ckpt.Uint("seq") != tailSeq+1 || ckpt.Str("prev_hash") != tailHash {
		t.Errorf("resume checkpoint wrong: %+v", ckpt.Values)
	}
	if _, cerr := verifyPath(t, path, keys); cerr != nil {
		t.Fatalf("verify after resume: %v", cerr)
	}
}

// --- export bundle ---

func TestExportBundleRoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	path, keys, priv := signedLog(t, 3)
	out := filepath.Join(dir, "bundle.tar")
	exportedAt := time.Date(2026, 12, 28, 21, 0, 0, 0, time.UTC)
	var signerFP string
	for fp := range keys {
		signerFP = fp
	}
	res, cerr, ioErr := ExportBundle(ExportOptions{
		Schema: AgentSchema(), LogPath: path, Keys: keys,
		SignPriv: priv, MachineID: "11111111-2222-4333-8444-555555555555", Now: exportedAt,
	}, out)
	if cerr != nil || ioErr != nil {
		t.Fatalf("export: cerr=%v io=%v", cerr, ioErr)
	}
	if !res.ManifestSigned {
		t.Error("manifest not signed")
	}
	// Existing output refused.
	if _, _, err := ExportBundle(ExportOptions{Schema: AgentSchema(), LogPath: path, Keys: keys, SignPriv: priv, MachineID: "m", Now: exportedAt}, out); err == nil {
		t.Error("export over existing output succeeded")
	}
	// Verify bundle.
	bres, bcerr, bioErr := VerifyBundle(out, VerifyBundleOptions{Schema: AgentSchema()})
	if bioErr != nil || bcerr != nil {
		t.Fatalf("verify bundle: %v %v", bcerr, bioErr)
	}
	if bres.HeadSeq != 5 || bres.CheckpointsSigned != 2 {
		t.Fatalf("bundle result = %+v", bres)
	}
	_ = signerFP

	// Export on invalid chain writes nothing.
	badPath, badKeys, badPriv := signedLog(t, 1)
	blines := readLinesOf(t, badPath)
	blines[1] = []byte(strings.Replace(string(blines[1]), `"duration_ms":7`, `"duration_ms":8`, 1))
	writeLines(t, badPath, blines)
	badOut := filepath.Join(dir, "bad.tar")
	if _, cerr, _ := ExportBundle(ExportOptions{Schema: AgentSchema(), LogPath: badPath, Keys: badKeys, SignPriv: badPriv, MachineID: "m", Now: exportedAt}, badOut); cerr == nil {
		t.Error("export of invalid chain succeeded")
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Error("export of invalid chain wrote output")
	}
}

func TestVerifyBundleTamperedMembers(t *testing.T) {
	dir := t.TempDir()
	path, keys, priv := signedLog(t, 2)
	out := filepath.Join(dir, "bundle.tar")
	if _, cerr, ioErr := ExportBundle(ExportOptions{
		Schema: AgentSchema(), LogPath: path, Keys: keys,
		SignPriv: priv, MachineID: "m", Now: time.Date(2026, 12, 28, 21, 0, 0, 0, time.UTC),
	}, out); cerr != nil || ioErr != nil {
		t.Fatalf("export: %v %v", cerr, ioErr)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	// Flip one byte inside the audit member payload region:
	// find a duration value in the tar bytes and mutate it.
	idx := bytes.Index(raw, []byte(`"duration_ms":7`))
	if idx < 0 {
		t.Fatal("duration marker not found in bundle")
	}
	mutated := append([]byte(nil), raw...)
	mutated[idx+len(`"duration_ms":`)] = '8'
	mutPath := filepath.Join(dir, "mut.tar")
	if err := os.WriteFile(mutPath, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	_, cerr, ioErr := VerifyBundle(mutPath, VerifyBundleOptions{Schema: AgentSchema()})
	if ioErr != nil {
		t.Fatalf("verify mutated bundle io: %v", ioErr)
	}
	if cerr == nil || cerr.Reason != ReasonHashMismatch {
		t.Fatalf("mutated bundle verify = %+v, want hash_mismatch", cerr)
	}
}

// --- performance / memory ---

func generateChainFile(t testing.TB, path string, n int) {
	t.Helper()
	sch := AgentSchema()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	prev := ZeroHash
	for seq := 1; seq <= n; seq++ {
		var vals map[string]any
		if seq == 1 {
			vals = sch.CheckpointBase(CheckpointGenesis, "2026-12-28T20:15:04.123456789Z", "0.1.0-dev", "", nil)
		} else {
			vals = agentOutcomeVals("2026-12-28T20:15:04.123456789Z", fmt.Sprintf("job-%d", seq))
		}
		vals["seq"] = uint64(seq)
		vals["prev_hash"] = prev
		vals["entry_hash"] = EntryHashHex(prev, CanonicalBytes(sch, vals, true))
		prev = vals["entry_hash"].(string)
		line := append(StoredLine(sch, vals), '\n')
		if _, err := f.Write(line); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyStreamingMemoryAndCompletion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	generateChainFile(t, path, 10000)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	res, cerr := verifyPath(t, path, nil)
	runtime.ReadMemStats(&after)
	if cerr != nil {
		t.Fatalf("verify 10k: %v", cerr)
	}
	if res.Entries != 10000 {
		t.Fatalf("entries = %d, want 10000", res.Entries)
	}
	// Generous bound: streaming verification must not retain
	// the log; heap growth across the scan stays far below
	// the ~3 MiB file size times any quadratic factor.
	growth := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if growth > 32<<20 {
		t.Errorf("heap growth = %d bytes, want bounded (<32MiB)", growth)
	}
}

func BenchmarkVerify100k(b *testing.B) {
	dir := b.TempDir()
	path := filepath.Join(dir, "audit.log")
	generateChainFile(b, path, 100000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, cerr := verifyPathForBenchmark(path)
		if cerr != nil {
			b.Fatalf("verify: %v", cerr)
		}
		if res.Entries != 100000 {
			b.Fatalf("entries = %d", res.Entries)
		}
	}
}

func verifyPathForBenchmark(path string) (*Result, *Error) {
	files := []File{{Name: filepath.Base(path), Path: path, Open: func() (io.ReadCloser, error) { return os.Open(path) }}}
	res, cerr, ioErr := VerifyFiles(files, VerifyOptions{Schema: AgentSchema(), Keys: nil})
	if ioErr != nil {
		return nil, &Error{File: "benchmark", Reason: ReasonSchemaInvalid}
	}
	return res, cerr
}

var _ = sha256.Sum256
