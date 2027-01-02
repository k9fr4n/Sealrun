package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func manifestJSON(substrate, verdict string, extraArtefactHash string) string {
	artefacts := "[]"
	if extraArtefactHash != "" {
		artefacts = `[{"path": "logs/run.log", "sha256": "` + extraArtefactHash + `"}]`
	}
	return `{
  "scenario_id": "P-06",
  "matrix_row": "L1",
  "substrate": "` + substrate + `",
  "run_started_at": "2027-01-02T10:00:00Z",
  "run_finished_at": "2027-01-02T10:05:00Z",
  "base_commit": "` + strings.Repeat("a", 40) + `",
  "artefact_name": "sealrun_0.1.0_amd64.deb",
  "artefact_version": "0.1.0",
  "artefact_sha256": "` + strings.Repeat("b", 64) + `",
  "os_name": "Debian",
  "os_version": "13",
  "os_build": "26100",
  "arch": "amd64",
  "agent_version": "0.1.0",
  "helper_version": "0.1.0",
  "catalogue_version": 1,
  "policy_version": 3,
  "policy_sha256": "` + strings.Repeat("c", 64) + `",
  "snapshot_id": "none: no hypervisor control on this host",
  "expected": "sensitive-data commands refused",
  "observed": "refused with policy_data_not_allowed",
  "verdict": "` + verdict + `",
  "artefacts": ` + artefacts + `,
  "redaction_attested": true,
  "deferred_criteria": ["C-4A5-1"]
}
`
}

// B2: validate --evidence-dir runs the redaction scan over
// artefacts and fails on a planted secret.
func TestValidateWithEvidenceDirScansArtefacts(t *testing.T) {
	dir := t.TempDir()
	evidenceDir := filepath.Join(dir, "evidence")
	if err := os.MkdirAll(filepath.Join(evidenceDir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("seed: abcdef0123456789abcdef0123456789abcdef\n")
	if err := os.WriteFile(filepath.Join(evidenceDir, "logs", "run.log"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	manifest := filepath.Join(evidenceDir, "manifest.json")
	if err := os.WriteFile(manifest, []byte(manifestJSON("machine", "pass", hex.EncodeToString(sum[:]))), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"validate", manifest, "--evidence-dir", evidenceDir}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("validate with planted secret: exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "labelled-secret") {
		t.Fatalf("scan finding not reported: %q", stdout.String())
	}
	// Clean artefact content validates.
	clean := []byte("ordinary redacted line\n")
	if err := os.WriteFile(filepath.Join(evidenceDir, "logs", "run.log"), clean, 0o644); err != nil {
		t.Fatal(err)
	}
	sum2 := sha256.Sum256(clean)
	if err := os.WriteFile(manifest, []byte(manifestJSON("machine", "pass", hex.EncodeToString(sum2[:]))), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", manifest, "--evidence-dir", evidenceDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("validate clean: exit=%d stderr=%q", code, stderr.String())
	}
}

// S11: index reports settling coverage and missing pairs.
func TestIndexReportsSettlingAndMissing(t *testing.T) {
	dir := t.TempDir()
	sum := sha256.Sum256([]byte("x\n"))
	hash := hex.EncodeToString(sum[:])
	machine := filepath.Join(dir, "m.json")
	container := filepath.Join(dir, "c.json")
	if err := os.WriteFile(machine, []byte(manifestJSON("machine", "pass", hash)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(container, []byte(manifestJSON("container", "pass", hash)), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"index", machine, container}, &stdout, &stderr); code != 0 {
		t.Fatalf("index: exit=%d stderr=%q", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "P-06,L1,machine,pass,true,") {
		t.Fatalf("index lacks settling machine line:\n%s", out)
	}
	if !strings.Contains(out, "P-06,L1,container,pass,false,") {
		t.Fatalf("index lacks non-settling container line:\n%s", out)
	}
	if !strings.Contains(out, "coverage: 1/250") {
		t.Fatalf("index coverage wrong:\n%s", out)
	}
	if !strings.Contains(out, "missing_pairs:") || !strings.Contains(out, "P-01/W1") {
		t.Fatalf("index missing pairs not listed:\n%s", out)
	}
	if !strings.Contains(out, "settled_rows: C-4A5-1") {
		t.Fatalf("index settled rows wrong:\n%s", out)
	}
	if !strings.Contains(out, "non_settling_passes: P-06/L1:container") {
		t.Fatalf("index non-settling passes wrong:\n%s", out)
	}
	if code := run([]string{"index"}, &stdout, &stderr); code != 2 {
		t.Fatalf("index without args: exit=%d, want 2", code)
	}
}

// E6: record builder writes a strictly valid record, hashes
// artefacts from a directory, and refuses invalid records
// without writing.
func TestRecordBuilder(t *testing.T) {
	dir := t.TempDir()
	artefactsDir := filepath.Join(dir, "artefacts")
	if err := os.MkdirAll(filepath.Join(artefactsDir, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artefactsDir, "logs", "run.log"), []byte("clean line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policyFile := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyFile, []byte("version: 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "record.json")
	baseArgs := []string{
		"record", "--out", out,
		"--scenario-id", "P-06", "--matrix-row", "L1", "--substrate", "vm",
		"--run-started-at", "2027-01-02T10:00:00Z", "--run-finished-at", "2027-01-02T10:05:00Z",
		"--base-commit", strings.Repeat("a", 40),
		"--artefact-name", "sealrun_0.1.0_amd64.deb", "--artefact-version", "0.1.0",
		"--artefact-sha256", strings.Repeat("b", 64),
		"--os-name", "Debian", "--os-version", "13", "--arch", "amd64",
		"--agent-version", "0.1.0", "--helper-version", "0.1.0",
		"--catalogue-version", "1", "--policy-version", "3",
		"--policy-file", policyFile,
		"--snapshot-id", "none: container host",
		"--expected", "refusals observed", "--observed", "refused as expected",
		"--verdict", "pass", "--redaction-attested",
		"--artefacts-from", artefactsDir,
		"--deferred-criteria", "C-4A5-1",
		"--redaction-note", "hostname replaced, no usernames present",
	}
	var stdout, stderr bytes.Buffer
	if code := run(baseArgs, &stdout, &stderr); code != 0 {
		t.Fatalf("record: exit=%d stderr=%q", code, stderr.String())
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"path": "logs/run.log"`) {
		t.Fatalf("record lacks hashed artefact:\n%s", raw)
	}
	if !strings.Contains(string(raw), "redaction-checklist: hostname replaced") {
		t.Fatalf("record lacks redaction note in observed:\n%s", raw)
	}
	// Pass without artefacts refuses to write.
	out2 := filepath.Join(dir, "record2.json")
	args2 := append([]string(nil), baseArgs...)
	args2[2] = out2
	// Remove --artefacts-from (and its value).
	filtered := args2[:0]
	for i := 0; i < len(args2); i++ {
		if args2[i] == "--artefacts-from" {
			i++ // skip value
			continue
		}
		filtered = append(filtered, args2[i])
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(filtered, &stdout, &stderr); code != 1 {
		t.Fatalf("record pass without artefacts: exit=%d, want 1 (stderr=%q)", code, stderr.String())
	}
	if _, err := os.Stat(out2); !os.IsNotExist(err) {
		t.Fatalf("invalid record was written (%v)", err)
	}
	// Bad substrate refuses to write.
	out3 := filepath.Join(dir, "record3.json")
	args3 := append([]string(nil), baseArgs...)
	for i := range args3 {
		if args3[i] == "--out" {
			args3[i+1] = out3
		}
		if args3[i] == "--substrate" {
			args3[i+1] = "bare-metal"
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(args3, &stdout, &stderr); code != 1 {
		t.Fatalf("record bad substrate: exit=%d, want 1 (stderr=%q)", code, stderr.String())
	}
	if _, err := os.Stat(out3); !os.IsNotExist(err) {
		t.Fatalf("bad-substrate record was written (%v)", err)
	}
}

// NIT: the attestation scan covers explicit --artefact entries
// too, not only --artefacts-from: an attested pass whose sole
// artefact is a planted secret refuses to write.
func TestRecordBuilderScansExtraArtefacts(t *testing.T) {
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "extra.log")
	content := []byte("ordinary\napi_key = abcdef0123456789abcdef\n")
	if err := os.WriteFile(secretFile, content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	policyFile := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(policyFile, []byte("version: 3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "record.json")
	args := []string{
		"record", "--out", out,
		"--scenario-id", "P-06", "--matrix-row", "L1", "--substrate", "vm",
		"--run-started-at", "2027-01-02T10:00:00Z", "--run-finished-at", "2027-01-02T10:05:00Z",
		"--base-commit", strings.Repeat("a", 40),
		"--artefact-name", "sealrun_0.1.0_amd64.deb", "--artefact-version", "0.1.0",
		"--artefact-sha256", strings.Repeat("b", 64),
		"--os-name", "Debian", "--os-version", "13", "--arch", "amd64",
		"--agent-version", "0.1.0", "--helper-version", "0.1.0",
		"--catalogue-version", "1", "--policy-version", "3",
		"--policy-file", policyFile,
		"--snapshot-id", "none: container host",
		"--expected", "refusals observed", "--observed", "refused as expected",
		"--verdict", "pass", "--redaction-attested",
		"--artefact", secretFile + "=" + hex.EncodeToString(sum[:]),
		"--deferred-criteria", "C-4A5-1",
	}
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != 1 {
		t.Fatalf("record with secret --artefact: exit=%d, want 1 (stderr=%q stdout=%q)", code, stderr.String(), stdout.String())
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("attested record with unscanned secret was written (%v)", err)
	}
}
