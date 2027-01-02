package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunInitPolicyAuthAllowlist(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "roots")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init", "--out", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("init: exit=%d stderr=%q", code, stderr.String())
	}
	for _, name := range []string{"catalogue.json", "policy-default.yaml", "policy-optin.yaml", "operator-trust.json", "trust"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Fatalf("init output %s: %v", name, err)
		}
	}
	// Policy subcommand to stdout.
	stdout.Reset()
	if code := run([]string{"policy", "--kind", "default"}, &stdout, &stderr); code != 0 {
		t.Fatalf("policy: exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "max_sensitivity: operational") {
		t.Fatalf("policy output lacks default ceiling: %q", stdout.String()[:80])
	}
	if code := run([]string{"policy", "--kind", "bogus"}, &stdout, &stderr); code != 2 {
		t.Fatalf("policy bogus kind: exit=%d, want 2", code)
	}
	machineID := "11111111-2222-4333-8444-555555555555"
	jobID := "66666666-7777-4888-8999-000000000000"
	authOut := filepath.Join(dir, "auth.json")
	stdout.Reset()
	if code := run([]string{"operator-auth", "--roots", out, "--machine-id", machineID, "--job-id", jobID, "--command", "service.restart", "--params", `{"service_name":"fixture-svc"}`, "--out", authOut}, &stdout, &stderr); code != 0 {
		t.Fatalf("operator-auth: exit=%d stderr=%q", code, stderr.String())
	}
	if raw, err := os.ReadFile(authOut); err != nil || !strings.Contains(string(raw), "operator-authorisation") {
		t.Fatalf("auth envelope missing/wrong: %v %q", err, raw)
	}
	allowOut := filepath.Join(dir, "allowlist.json")
	if code := run([]string{"helper-allowlist", "--machine-id", machineID, "--services", "fixture-svc", "--out", allowOut}, &stdout, &stderr); code != 0 {
		t.Fatalf("helper-allowlist: exit=%d stderr=%q", code, stderr.String())
	}
	if code := run([]string{"revocations", "--roots", out, "--out", filepath.Join(dir, "rev2.json")}, &stdout, &stderr); code != 2 {
		t.Fatalf("revocations without --version: exit=%d, want 2 (stderr=%q)", code, stderr.String())
	}
	if code := run([]string{"revocations", "--roots", out, "--out", filepath.Join(dir, "rev2.json"), "--version", "2"}, &stdout, &stderr); code != 0 {
		t.Fatalf("revocations: exit=%d stderr=%q", code, stderr.String())
	}
	if code := run([]string{"nonsense"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown subcommand: exit=%d, want 2", code)
	}
	if code := run([]string{"init"}, &stdout, &stderr); code != 2 {
		t.Fatalf("init without --out: exit=%d, want 2", code)
	}
}
