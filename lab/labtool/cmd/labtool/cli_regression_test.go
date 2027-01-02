package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Nit: init refuses an --out inside a git worktree unless
// --allow-in-repo is passed.
func TestRunInitRefusesInRepo(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "roots")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init", "--out", out}, &stdout, &stderr); code != 2 {
		t.Fatalf("init in repo: exit=%d, want 2 (stderr=%q)", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(out, "roots.json")); !os.IsNotExist(err) {
		t.Fatal("init in repo wrote roots despite refusal")
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"init", "--out", out, "--allow-in-repo"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init in repo with flag: exit=%d stderr=%q", code, stderr.String())
	}
}

// E3 CLI smoke: catalogue with checks, job-envelope with
// minted auth, update-artefacts + update-manifest.
// NIT: inGitWorktree resolves symlinks before comparing, so a
// symlinked alias into a worktree is still detected.
func TestInGitWorktreeResolvesSymlinks(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	sub := filepath.Join(repo, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "alias")
	if err := os.Symlink(sub, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if !inGitWorktree(filepath.Join(link, "keys")) {
		t.Fatal("symlinked worktree alias not detected as in-repo")
	}
	if inGitWorktree(filepath.Join(root, "elsewhere", "keys")) {
		t.Fatal("plain temp path falsely detected as in-repo")
	}
}

func TestRunCatalogueJobAndUpdateSubcommands(t *testing.T) {
	dir := t.TempDir()
	rootsDir := filepath.Join(dir, "roots")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"init", "--out", rootsDir, "--with-checks",
		"--checks-volume-id", "vol-1234", "--checks-service", "SealrunLabSvc"}, &stdout, &stderr); code != 0 {
		t.Fatalf("init --with-checks: exit=%d stderr=%q", code, stderr.String())
	}
	catOut := filepath.Join(dir, "catalogue.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"catalogue", "--roots", rootsDir, "--out", catOut, "--version", "2",
		"--with-checks", "--checks-volume-id", "vol-1234", "--checks-service", "SealrunLabSvc"}, &stdout, &stderr); code != 0 {
		t.Fatalf("catalogue: exit=%d stderr=%q", code, stderr.String())
	}
	machineID := "11111111-2222-4333-8444-555555555555"
	jobOut := filepath.Join(dir, "job.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"job-envelope", "--roots", rootsDir, "--machine-id", machineID,
		"--command", "service.restart", "--params", `{"service_name":"SealrunLabSvc"}`,
		"--mint-operator-auth", "--out", jobOut}, &stdout, &stderr); code != 0 {
		t.Fatalf("job-envelope: exit=%d stderr=%q", code, stderr.String())
	}
	rawJob, err := os.ReadFile(jobOut)
	if err != nil {
		t.Fatal(err)
	}
	var jobEnv struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(rawJob, &jobEnv); err != nil {
		t.Fatal(err)
	}
	payload, err := base64.StdEncoding.DecodeString(jobEnv.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(payload), `"operator_authorisation"`) {
		t.Fatalf("job payload lacks minted auth: %s", payload)
	}
	agentBin := filepath.Join(dir, "sealrun.exe")
	helperBin := filepath.Join(dir, "sealrun-helper.exe")
	if err := os.WriteFile(agentBin, []byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helperBin, []byte("helper"), 0o755); err != nil {
		t.Fatal(err)
	}
	bundleDir := filepath.Join(dir, "bundle")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"update-artefacts", "--agent", agentBin, "--helper", helperBin,
		"--out-dir", bundleDir, "--os", "windows"}, &stdout, &stderr); code != 0 {
		t.Fatalf("update-artefacts: exit=%d stderr=%q", code, stderr.String())
	}
	manifestOut := filepath.Join(dir, "manifest.json")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"update-manifest", "--roots", rootsDir, "--artefacts-dir", bundleDir,
		"--out", manifestOut, "--version", "0.2.0", "--old-version", "0.1.0"}, &stdout, &stderr); code != 0 {
		t.Fatalf("update-manifest: exit=%d stderr=%q", code, stderr.String())
	}
	if raw, err := os.ReadFile(manifestOut); err != nil || !strings.Contains(string(raw), "payloadType") {
		t.Fatalf("update manifest missing: %v", err)
	}
}
