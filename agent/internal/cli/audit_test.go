package cli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
)

// auditTestLog builds a signed chained log in stateDir:
// genesis + 2 outcomes + startup checkpoint (seq 1..4).
func auditTestLog(t *testing.T, stateDir string) (string, identity.Identity, uint64, string) {
	t.Helper()
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(stateDir, "audit.log")
	keys := identity.PublicKeyHistory(stateDir)
	log, err := audit.OpenWithOptions(path, audit.DefaultConfig(), audit.OpenOptions{
		Keys: keys, Signer: id.PrivateKey, SignerFingerprint: id.Fingerprint,
		RequireSigner: true, AgentVersion: "0.1.0-test",
		Now: func() time.Time {
			return time.Date(2026, 12, 28, 20, 15, 4, 123456789, time.UTC)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		ev := audit.Event{
			SchemaVersion: 2, TS: "2026-12-28T20:15:04.123456789Z",
			JobID: "3f6b0f5e-1234-4abc-8def-0123456789ab", Event: audit.EventExecution,
			CommandID: "system.info", CatalogueVersion: 1,
			ParameterNames: []string{}, ParametersSHA256: strings.Repeat("44", 32),
			Status: "success", ExitCode: 0, DurationMs: 1, AgentVersion: "0.1.0-test",
		}
		if err := log.Write(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.WriteCheckpoint(auditchain.CheckpointStartup); err != nil {
		t.Fatal(err)
	}
	headSeq, headHash := log.Head()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	return path, id, headSeq, headHash
}

func runAuditCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestAuditVerifyHumanAndJSON(t *testing.T) {
	stateDir := t.TempDir()
	_, _, headSeq, headHash := auditTestLog(t, stateDir)

	code, stdout, stderr := runAuditCLI(t, "audit", "verify", "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("verify exit = %d, want 0 (stderr %q)", code, stderr)
	}
	want := "audit chain valid\n" +
		"entries: 4\n" +
		"head_seq: 4\n" +
		"head_hash: " + headHash + "\n" +
		"checkpoints: 2/2 signed\n" +
		"clock_skew_warnings: 0\n"
	if stdout != want {
		t.Errorf("human output = %q, want %q", stdout, want)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want empty", stderr)
	}

	code, stdout, _ = runAuditCLI(t, "audit", "verify", "--state-dir", stateDir, "--json")
	if code != 0 {
		t.Fatalf("verify --json exit = %d, want 0", code)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	if out["valid"] != true || out["entries"] != float64(4) || out["head_seq"] != float64(4) ||
		out["head_hash"] != headHash || out["checkpoints_signed"] != float64(2) ||
		out["checkpoints_total"] != float64(2) || out["clock_skew_warnings"] != float64(0) {
		t.Errorf("json = %v", out)
	}
	// Field order is pinned as listed.
	order := []string{`"valid"`, `"entries"`, `"head_seq"`, `"head_hash"`, `"checkpoints_signed"`, `"checkpoints_total"`, `"clock_skew_warnings"`}
	last := -1
	for _, k := range order {
		idx := strings.Index(stdout, k)
		if idx < last {
			t.Errorf("json field %s out of order: %s", k, stdout)
		}
		last = idx
	}
	_ = headSeq

	// --expect-head matched appends exactly one line.
	expect := "4:" + headHash
	code, stdout, _ = runAuditCLI(t, "audit", "verify", "--state-dir", stateDir, "--expect-head", expect)
	if code != 0 || !strings.HasSuffix(stdout, "expected_head: matched\n") {
		t.Errorf("expect-head exit=%d stdout=%q, want matched line", code, stdout)
	}
}

func TestAuditVerifyTamperCoordinates(t *testing.T) {
	stateDir := t.TempDir()
	path, _, _, _ := auditTestLog(t, stateDir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	lines[2] = strings.Replace(lines[2], `"duration_ms":1`, `"duration_ms":9`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runAuditCLI(t, "audit", "verify", "--state-dir", stateDir)
	if code != 3 {
		t.Fatalf("exit = %d, want 3", code)
	}
	want := "audit chain invalid: audit.log line 3 seq 3: hash_mismatch\n"
	if stderr != want || stdout != "" {
		t.Errorf("output = stdout %q stderr %q, want stderr %q only", stdout, stderr, want)
	}
	code, stdout, stderr = runAuditCLI(t, "audit", "verify", "--state-dir", stateDir, "--json")
	if code != 3 || stderr != "" {
		t.Fatalf("json exit = %d stderr %q, want 3/empty", code, stderr)
	}
	var out struct {
		Valid   bool `json:"valid"`
		Failure struct {
			File   string `json:"file"`
			Line   int    `json:"line"`
			Seq    uint64 `json:"seq"`
			Reason string `json:"reason"`
		} `json:"failure"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	if out.Valid || out.Failure.File != "audit.log" || out.Failure.Line != 3 || out.Failure.Seq != 3 || out.Failure.Reason != "hash_mismatch" {
		t.Errorf("json failure = %+v stdout %s", out.Failure, stdout)
	}
}

func TestAuditVerifyUsageAndNotFound(t *testing.T) {
	stateDir := t.TempDir()
	auditTestLog(t, stateDir)
	cases := []struct {
		name string
		args []string
	}{
		{"json with value", []string{"audit", "verify", "--state-dir", stateDir, "--json=true"}},
		{"unknown flag", []string{"audit", "verify", "--state-dir", stateDir, "--bogus", "x"}},
		{"bundle conflict", []string{"audit", "verify", "--bundle", "b.tar", "--audit-log", "a.log"}},
		{"malformed expect-head", []string{"audit", "verify", "--state-dir", stateDir, "--expect-head", "4:nothex"}},
		{"missing subcommand", []string{"audit"}},
		{"unknown subcommand", []string{"audit", "frobnicate"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, _ := runAuditCLI(t, tc.args...)
			if code != 2 {
				t.Errorf("exit = %d, want 2 (stdout %q)", code, stdout)
			}
		})
	}
	// Missing log: not_found exit 3, human and JSON forms.
	code, _, stderr := runAuditCLI(t, "audit", "verify", "--audit-log", filepath.Join(stateDir, "nope.log"))
	if code != 3 || !strings.Contains(stderr, ": not_found\n") {
		t.Errorf("missing exit=%d stderr=%q, want not_found/3", code, stderr)
	}
	code, stdout, _ := runAuditCLI(t, "audit", "verify", "--audit-log", filepath.Join(stateDir, "nope.log"), "--json")
	if code != 3 || !strings.Contains(stdout, `"reason":"not_found"`) {
		t.Errorf("missing json exit=%d stdout=%q", code, stdout)
	}
}

func TestAuditVerifyPublicKeyForms(t *testing.T) {
	stateDir := t.TempDir()
	path, id, _, _ := auditTestLog(t, stateDir)
	// Canonical key file works standalone (--audit-log copy
	// elsewhere with explicit key).
	pubPath := filepath.Join(stateDir, "key.pub")
	formed, _ := auditchain.FormatPublicKey(id.PublicKey)
	if err := os.WriteFile(pubPath, formed, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runAuditCLI(t, "audit", "verify", "--audit-log", path, "--public-key", pubPath)
	if code != 0 {
		t.Fatalf("verify with canonical --public-key exit=%d stderr=%q", code, stderr)
	}
	// Non-canonical (PEM armour) rejected exit 3.
	badPath := filepath.Join(stateDir, "bad.pub")
	if err := os.WriteFile(badPath, []byte("-----BEGIN PUBLIC KEY-----\nQUJD\n-----END PUBLIC KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runAuditCLI(t, "audit", "verify", "--audit-log", path, "--public-key", badPath)
	if code != 3 || !strings.Contains(stderr, "checkpoint_signature_invalid") {
		t.Errorf("non-canonical exit=%d stderr=%q, want 3 checkpoint_signature_invalid", code, stderr)
	}
	// Missing key file is not_found exit 3.
	code, _, stderr = runAuditCLI(t, "audit", "verify", "--audit-log", path, "--public-key", filepath.Join(stateDir, "absent.pub"))
	if code != 3 || !strings.Contains(stderr, ": not_found") {
		t.Errorf("missing key exit=%d stderr=%q, want not_found", code, stderr)
	}
}

func TestAuditExportRoundTripAndRefusals(t *testing.T) {
	stateDir := t.TempDir()
	path, _, headSeq, headHash := auditTestLog(t, stateDir)
	out := filepath.Join(stateDir, "bundle.tar")
	code, stdout, stderr := runAuditCLI(t, "audit", "export", "--state-dir", stateDir, "--output", out)
	if code != 0 {
		t.Fatalf("export exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if stdout != "" || stderr != "" {
		t.Errorf("export success output = %q/%q, want silent", stdout, stderr)
	}
	if runtime.GOOS == "linux" {
		info, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("bundle mode = %o, want 600", info.Mode().Perm())
		}
	}
	// Verify the bundle.
	code, stdout, stderr = runAuditCLI(t, "audit", "verify", "--bundle", out)
	if code != 0 || !strings.Contains(stdout, "audit chain valid") {
		t.Fatalf("verify bundle exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	// --expect-head against the bundle (match and mismatch).
	code, _, stderr = runAuditCLI(t, "audit", "verify", "--bundle", out, "--expect-head", "4:"+headHash)
	if code != 0 {
		t.Errorf("bundle expect-head exit=%d stderr=%q", code, stderr)
	}
	code, _, stderr = runAuditCLI(t, "audit", "verify", "--bundle", out, "--expect-head", "99:"+strings.Repeat("f", 64))
	if code != 3 || !strings.Contains(stderr, "expected_head_mismatch") {
		t.Errorf("bundle expect mismatch exit=%d stderr=%q", code, stderr)
	}
	_ = headSeq
	// Existing output refused, nothing overwritten.
	before, _ := os.ReadFile(out)
	code, _, stderr = runAuditCLI(t, "audit", "export", "--state-dir", stateDir, "--output", out)
	if code != 3 {
		t.Errorf("export existing exit=%d, want 3 (stderr %q)", code, stderr)
	}
	after, _ := os.ReadFile(out)
	if string(after) != string(before) {
		t.Error("existing bundle overwritten by refused export")
	}
	// Tampered bundle detected.
	raw := append([]byte(nil), before...)
	idx := strings.Index(string(raw), `"duration_ms":1`)
	if idx < 0 {
		idx = strings.Index(string(raw), `"duration_ms":`)
	}
	if idx < 0 {
		t.Fatal("duration marker not in bundle")
	}
	raw[idx+len(`"duration_ms":`)] = '9'
	mut := filepath.Join(stateDir, "mut.tar")
	if err := os.WriteFile(mut, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runAuditCLI(t, "audit", "verify", "--bundle", mut)
	if code != 3 || !strings.Contains(stderr, "hash_mismatch") {
		t.Errorf("tampered bundle exit=%d stderr=%q, want hash_mismatch", code, stderr)
	}
	// Export of an invalid chain writes nothing.
	lines := strings.Split(strings.TrimSuffix(string(mustRead(t, path)), "\n"), "\n")
	lines[1] = strings.Replace(lines[1], `"duration_ms":1`, `"duration_ms":9`, 1)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Export verifies with the identity history keyring; the
	// tampered outcome breaks the chain hash at seq 2.
	badOut := filepath.Join(stateDir, "bad.tar")
	code, _, _ = runAuditCLI(t, "audit", "export", "--state-dir", stateDir, "--output", badOut)
	if code != 3 {
		t.Errorf("export invalid chain exit=%d, want 3", code)
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Error("export of invalid chain wrote output")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAuditVerifyReadOnlyAndMissingAnchor(t *testing.T) {
	stateDir := t.TempDir()
	path, _, _, _ := auditTestLog(t, stateDir)
	snapshot := func() map[string]string {
		out := map[string]string{}
		for _, p := range []string{path, filepath.Join(stateDir, "audit-head.json")} {
			raw, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			out[p] = string(raw)
		}
		return out
	}
	before := snapshot()
	if code, _, _ := runAuditCLI(t, "audit", "verify", "--state-dir", stateDir); code != 0 {
		t.Fatalf("verify exit=%d", code)
	}
	after := snapshot()
	if len(before) != len(after) {
		t.Fatalf("verify changed file set: %v -> %v", before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("verify modified %s", k)
		}
	}
	// Missing anchor: verify stays valid and read-only.
	if err := os.Remove(filepath.Join(stateDir, "audit-head.json")); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runAuditCLI(t, "audit", "verify", "--state-dir", stateDir)
	if code != 0 {
		t.Fatalf("verify missing-anchor exit=%d, want 0", code)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "audit-head.json")); !os.IsNotExist(err) {
		t.Error("verify recreated the missing anchor (must stay read-only)")
	}
}

// TestEnrolThenServeGenesisSigned proves amendment B at the
// writer level exactly as enrolment drives it: the log opens
// before the identity exists, the identity is ensured, and
// the first write (the enrolment outcome) is preceded by a
// *signed* genesis; a subsequent managed-style open with
// RequireSigner plus startup checkpoint succeeds.
func TestEnrolThenServeGenesisSigned(t *testing.T) {
	stateDir := t.TempDir()
	path := filepath.Join(stateDir, "audit.log")
	// Open before identity exists (enrol order), signer
	// reloads from the state directory at write time.
	log, err := audit.OpenWithOptions(path, audit.DefaultConfig(), audit.OpenOptions{
		ReloadSigner: func() (ed25519.PrivateKey, string, bool) {
			id, err := identity.Load(stateDir)
			if err != nil {
				return nil, "", false
			}
			return id.PrivateKey, id.Fingerprint, true
		},
		AgentVersion: "0.1.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	ev := audit.Event{
		SchemaVersion: 2, TS: "2026-12-28T20:15:04.123456789Z",
		Event: audit.EventEnrolmentSuccess, Status: "success",
		ParameterNames: []string{}, AgentVersion: "0.1.0-test",
	}
	if err := log.Write(ev); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(mustRead(t, path)), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%d, want genesis+enrolment_success", len(lines))
	}
	var genesis audit.Event
	if err := json.Unmarshal([]byte(lines[0]), &genesis); err != nil {
		t.Fatal(err)
	}
	if genesis.Event != audit.EventAuditCheckpoint || genesis.SignerKeyID != id.Fingerprint || genesis.CheckpointSignature == "" {
		t.Fatalf("genesis not signed by the enrolled identity: %+v", genesis)
	}
	// Managed-style reopen: history keyring + RequireSigner +
	// startup checkpoint must succeed (no self-brick).
	log2, err := audit.OpenWithOptions(path, audit.DefaultConfig(), audit.OpenOptions{
		Keys: identity.PublicKeyHistory(stateDir), Signer: id.PrivateKey,
		SignerFingerprint: id.Fingerprint, RequireSigner: true, AgentVersion: "0.1.0-test",
	})
	if err != nil {
		t.Fatalf("serve-style reopen: %v", err)
	}
	if err := log2.WriteCheckpoint(auditchain.CheckpointStartup); err != nil {
		t.Fatalf("startup checkpoint: %v", err)
	}
	_ = log2.Close()
	if code, _, stderr := runAuditCLI(t, "audit", "verify", "--state-dir", stateDir); code != 0 {
		t.Errorf("verify after enrol-then-serve: exit=%d stderr=%q", code, stderr)
	}
}
