package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunValidateAndScanExitCodes(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "manifest.json")
	valid := `{
  "scenario_id": "P-01",
  "matrix_row": "W2",
  "substrate": "machine",
  "run_started_at": "2027-01-02T10:00:00Z",
  "run_finished_at": "2027-01-02T10:01:00Z",
  "base_commit": "` + strings.Repeat("a", 40) + `",
  "artefact_name": "sealrun.msi",
  "artefact_version": "0.1.0",
  "artefact_sha256": "` + strings.Repeat("b", 64) + `",
  "os_name": "Windows Server",
  "os_version": "2025",
  "os_build": "26100",
  "arch": "amd64",
  "agent_version": "0.1.0",
  "helper_version": "0.1.0",
  "catalogue_version": 1,
  "policy_version": 3,
  "policy_sha256": "` + strings.Repeat("c", 64) + `",
  "snapshot_id": "none: freshly provisioned VM, reason recorded in observed",
  "expected": "install succeeds",
  "observed": "install succeeded",
  "verdict": "pass",
  "artefacts": [{"path": "logs/run.log", "sha256": "` + strings.Repeat("d", 64) + `"}],
  "redaction_attested": true,
  "deferred_criteria": []
}
`
	if err := os.WriteFile(manifest, []byte(valid), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"validate", manifest}, &stdout, &stderr); code != 0 {
		t.Fatalf("validate valid: exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verdict=pass") {
		t.Fatalf("validate output %q lacks verdict", stdout.String())
	}
	// Findings: pass without redaction attestation.
	bad := strings.Replace(valid, `"redaction_attested": true`, `"redaction_attested": false`, 1)
	if err := os.WriteFile(manifest, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"validate", manifest}, &stdout, &stderr); code != 1 {
		t.Fatalf("validate invalid: exit=%d, want 1 (stderr=%q)", code, stderr.String())
	}
	// Usage errors.
	if code := run([]string{"validate"}, &stdout, &stderr); code != 2 {
		t.Fatalf("validate without args: exit=%d, want 2", code)
	}
	if code := run([]string{"frobnicate"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown subcommand: exit=%d, want 2", code)
	}
	// Scan: planted key is a finding (exit 1), clean file exit 0.
	planted := filepath.Join(dir, "planted.log")
	if err := os.WriteFile(planted, []byte("-----BEGIN PRIVATE KEY-----\nZm9v\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := run([]string{"scan", planted}, &stdout, &stderr); code != 1 {
		t.Fatalf("scan planted: exit=%d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "pem-private-key") {
		t.Fatalf("scan output %q lacks pattern name", stdout.String())
	}
	clean := filepath.Join(dir, "clean.log")
	if err := os.WriteFile(clean, []byte("ordinary line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"scan", clean}, &stdout, &stderr); code != 0 {
		t.Fatalf("scan clean: exit=%d, want 0", code)
	}
	if code := run([]string{"scan"}, &stdout, &stderr); code != 2 {
		t.Fatalf("scan without args: exit=%d, want 2", code)
	}
	if code := run([]string{"scan", filepath.Join(dir, "missing.log")}, &stdout, &stderr); code != 2 {
		t.Fatalf("scan missing file: exit=%d, want 2", code)
	}
}
