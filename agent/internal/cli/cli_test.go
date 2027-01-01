package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
)

func TestUsageTextContainsRequiredElements(t *testing.T) {
	required := []string{
		"sealrun",
		"Sealrun agent — standalone v0.1 development build",
		"--help",
		"--version",
		"sealrun run <command-id> [--catalogue PATH] [--trust-dir PATH] [--policy PATH] [--state-dir PATH] [--audit-log PATH] [--params JSON]",
		"--catalogue",
		"--trust-dir",
		"--policy",
		"--state-dir",
		"--audit-log",
		"--params",
		"signed catalogue, a trust directory and a local policy (fail-closed)",
		"system.info is the only command in this build",
	}
	for _, want := range required {
		if !strings.Contains(usageText, want) {
			t.Errorf("usage text does not contain %q", want)
		}
	}
	if !strings.HasSuffix(usageText, "\n") {
		t.Error("usage text does not end with a newline")
	}
	if strings.Contains(usageText, "No commands are available yet") {
		t.Error("usage text still claims no commands are available")
	}
}

func TestRun(t *testing.T) {
	versionLine := fmt.Sprintf("sealrun version %s (build %s, commit %s, linux/amd64)\n", buildinfo.Version, buildinfo.BuildNumber, buildinfo.Commit)
	unknown := func(arg string) string {
		return fmt.Sprintf("sealrun: unknown argument %q\n%s", arg, usageText)
	}
	unexpected := func(arg string) string {
		return fmt.Sprintf("sealrun: unexpected argument %q\n%s", arg, usageText)
	}
	problem := func(msg string) string {
		return fmt.Sprintf("sealrun: %s\n%s", msg, usageText)
	}

	tests := []struct {
		name       string
		args       []string
		wantExit   int
		wantStdout string
		wantStderr string
	}{
		{name: "no args", args: nil, wantExit: 0, wantStdout: usageText},
		{name: "double dash help", args: []string{"--help"}, wantExit: 0, wantStdout: usageText},
		{name: "short h", args: []string{"-h"}, wantExit: 0, wantStdout: usageText},
		{name: "help command", args: []string{"help"}, wantExit: 0, wantStdout: usageText},
		{name: "double dash version", args: []string{"--version"}, wantExit: 0, wantStdout: versionLine},
		{name: "single dash version", args: []string{"-version"}, wantExit: 0, wantStdout: versionLine},
		{name: "version command", args: []string{"version"}, wantExit: 0, wantStdout: versionLine},
		{name: "unknown flag", args: []string{"--nonsense"}, wantExit: 2, wantStderr: unknown("--nonsense")},
		{name: "unknown command", args: []string{"foo"}, wantExit: 2, wantStderr: unknown("foo")},
		{name: "extra arg after --help", args: []string{"--help", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after -h", args: []string{"-h", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after help", args: []string{"help", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after --version", args: []string{"--version", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after -version", args: []string{"-version", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		{name: "extra arg after version", args: []string{"version", "extra"}, wantExit: 2, wantStderr: unexpected("extra")},
		// run grammar (usage shapes only; accepted forms are covered by
		// TestRunGrammarAcceptedForms with temp fixtures).
		{name: "run no ID", args: []string{"run"}, wantExit: 2, wantStderr: problem("run requires a command ID")},
		{name: "run --help sole", args: []string{"run", "--help"}, wantExit: 0, wantStdout: usageText},
		{name: "run -h sole", args: []string{"run", "-h"}, wantExit: 0, wantStdout: usageText},
		{name: "run --help extra", args: []string{"run", "--help", "extra"}, wantExit: 2, wantStderr: problem(`unexpected argument "extra"`)},
		{name: "run -h extra", args: []string{"run", "-h", "extra"}, wantExit: 2, wantStderr: problem(`unexpected argument "extra"`)},
		{name: "flag before ID", args: []string{"run", "--catalogue", "x", "system.info"}, wantExit: 2, wantStderr: problem(`flag before command ID "--catalogue"`)},
		{name: "extra positional", args: []string{"run", "system.info", "extra"}, wantExit: 2, wantStderr: problem(`extra positional argument "extra"`)},
		{name: "unknown flag after ID", args: []string{"run", "system.info", "--bogus", "x"}, wantExit: 2, wantStderr: problem(`unknown flag "--bogus"`)},
		{name: "duplicated audit-log flag", args: []string{"run", "system.info", "--audit-log", "a", "--audit-log", "b"}, wantExit: 2, wantStderr: problem(`duplicated flag "--audit-log"`)},
		{name: "audit-log missing final value", args: []string{"run", "system.info", "--audit-log"}, wantExit: 2, wantStderr: problem(`flag "--audit-log" requires a non-empty value`)},
		{name: "audit-log empty equals value", args: []string{"run", "system.info", "--audit-log="}, wantExit: 2, wantStderr: problem(`flag "--audit-log" requires a non-empty value`)},
		{name: "single dash flag after ID", args: []string{"run", "system.info", "-h"}, wantExit: 2, wantStderr: problem(`unknown flag "-h"`)},
		{name: "double dash alone is unknown", args: []string{"run", "system.info", "--"}, wantExit: 2, wantStderr: problem(`unknown flag "--"`)},
		{name: "duplicated flag", args: []string{"run", "system.info", "--policy", "a", "--policy", "b"}, wantExit: 2, wantStderr: problem(`duplicated flag "--policy"`)},
		{name: "duplicated flag equals form", args: []string{"run", "system.info", "--policy=a", "--policy=b"}, wantExit: 2, wantStderr: problem(`duplicated flag "--policy"`)},
		{name: "missing final value", args: []string{"run", "system.info", "--policy"}, wantExit: 2, wantStderr: problem(`flag "--policy" requires a non-empty value`)},
		{name: "empty equals value", args: []string{"run", "system.info", "--policy="}, wantExit: 2, wantStderr: problem(`flag "--policy" requires a non-empty value`)},
		{name: "empty params equals value", args: []string{"run", "system.info", "--params="}, wantExit: 2, wantStderr: problem(`flag "--params" requires a non-empty value`)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			gotExit := run(tc.args, &stdout, &stderr, "linux", "amd64")
			if gotExit != tc.wantExit {
				t.Errorf("exit code = %d, want %d", gotExit, tc.wantExit)
			}
			if stdout.String() != tc.wantStdout {
				t.Errorf("stdout = %q, want %q", stdout.String(), tc.wantStdout)
			}
			if stderr.String() != tc.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestRunExportedUsesRuntimePlatform(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := Run([]string{"--version"}, &stdout, &stderr); got != 0 {
		t.Fatalf("exit code = %d, want 0", got)
	}
	want := buildinfo.VersionLine(runtime.GOOS, runtime.GOARCH) + "\n"
	if stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

// TestHelpVersionFileFree proves help/version (including run --help) read
// no config and create no files: they run inside an empty temp dir.
func TestHelpVersionFileFree(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	tmp := t.TempDir()
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("Chdir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })

	cases := [][]string{
		nil, {"--help"}, {"-h"}, {"help"},
		{"--version"}, {"-version"}, {"version"},
		{"run", "--help"}, {"run", "-h"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if got := Run(args, &stdout, &stderr); got != 0 {
			t.Errorf("Run(%v) = %d, want 0 (stderr %q)", args, got, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Errorf("Run(%v) stderr = %q, want empty", args, stderr.String())
		}
	}
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("help/version created files in empty dir: %v", entries)
	}
}

// --- minimal signed-catalogue fixture (duplicated from runner tests;
// signing happens only here in tests) ---

type cliFixture struct {
	dir           string
	cataloguePath string
	trustDir      string
	policyPath    string
	stateDir      string
}

func newCLIFixture(t *testing.T) *cliFixture {
	t.Helper()
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	trustDir := filepath.Join(dir, "trust")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(trustDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	keyID := catalogue.KeyID(pub)
	content := base64.StdEncoding.EncodeToString(pub) + "\n"
	if err := os.WriteFile(filepath.Join(trustDir, keyID+".pub"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"format_version":1,"version":1,"issued_at":"2026-01-01T00:00:00Z","commands":[{"id":"system.info","platforms":["linux","windows"],"risk":"read-only","max_timeout_seconds":30,"parameters":{"type":"object","properties":{},"required":[],"additional_properties":false}}]}`)
	payloadType := catalogue.PayloadType
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload)))
	pae = append(pae, payload...)
	sig := ed25519.Sign(priv, pae)
	type signature struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}
	type envelope struct {
		PayloadType string      `json:"payloadType"`
		Payload     string      `json:"payload"`
		Signatures  []signature `json:"signatures"`
	}
	envRaw, err := json.Marshal(envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	f := &cliFixture{
		dir:           dir,
		cataloguePath: filepath.Join(dir, "catalogue.json"),
		trustDir:      trustDir,
		policyPath:    filepath.Join(dir, "policy.yaml"),
		stateDir:      stateDir,
	}
	if err := os.WriteFile(f.cataloguePath, envRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	policy := "version: 1\nmode: read-only\nallowed_commands:\n  - system.info\nlimits:\n  max_parallel_jobs: 1\n  default_timeout_seconds: 30\n  max_timeout_seconds: 300\n  max_output_bytes: 1048576\n"
	if err := os.WriteFile(f.policyPath, []byte(policy), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

type envelopeShape struct {
	Status   string          `json:"status"`
	ExitCode int             `json:"exit_code"`
	Data     json.RawMessage `json:"data"`
	Error    *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeEnvelope(t *testing.T, stdout string) envelopeShape {
	t.Helper()
	if strings.Count(strings.TrimSuffix(stdout, "\n"), "\n") != 0 {
		t.Fatalf("stdout is not exactly one line: %q", stdout)
	}
	var env envelopeShape
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &env); err != nil {
		t.Fatalf("stdout does not parse as one JSON object: %v (%q)", err, stdout)
	}
	return env
}

func TestRunGrammarAcceptedForms(t *testing.T) {
	f := newCLIFixture(t)
	spaceForm := []string{"run", "system.info",
		"--catalogue", f.cataloguePath, "--trust-dir", f.trustDir,
		"--policy", f.policyPath, "--state-dir", f.stateDir}
	equalsForm := []string{"run", "system.info",
		"--catalogue=" + f.cataloguePath, "--trust-dir=" + f.trustDir,
		"--policy=" + f.policyPath, "--state-dir=" + f.stateDir}
	permuted := []string{"run", "system.info",
		"--state-dir", f.stateDir, "--policy=" + f.policyPath,
		"--trust-dir", f.trustDir, "--catalogue", f.cataloguePath, "--params", "{}"}

	for name, args := range map[string][]string{
		"space form":     spaceForm,
		"equals form":    equalsForm,
		"permuted order": permuted,
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := Run(args, &stdout, &stderr)
			if got != 0 {
				t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", got, stdout.String(), stderr.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
			env := decodeEnvelope(t, stdout.String())
			if env.Status != "success" || env.ExitCode != 0 {
				t.Errorf("envelope = %+v, want success/0", env)
			}
			if len(env.Data) == 0 || string(env.Data) == "null" {
				t.Errorf("success data missing: %s", stdout.String())
			}
		})
	}
}

func TestRunParamsFlowThroughGrammar(t *testing.T) {
	f := newCLIFixture(t)
	base := []string{"run", "system.info",
		"--catalogue", f.cataloguePath, "--trust-dir", f.trustDir,
		"--policy", f.policyPath, "--state-dir", f.stateDir}

	cases := []struct {
		name  string
		extra []string
		code  string
	}{
		{name: "params object rejected", extra: []string{"--params", `{"x":1}`}, code: "parameters_invalid"},
		{name: "params -1 space value is parameters not usage", extra: []string{"--params", "-1"}, code: "parameters_invalid"},
		{name: "params equals form rejected", extra: []string{"--params=" + `{"hostname":"x"}`}, code: "parameters_invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := append(append([]string{}, base...), tc.extra...)
			var stdout, stderr bytes.Buffer
			got := Run(args, &stdout, &stderr)
			if got != 3 {
				t.Fatalf("exit = %d, want 3 (stdout %q stderr %q)", got, stdout.String(), stderr.String())
			}
			if stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
			env := decodeEnvelope(t, stdout.String())
			if env.Status != "rejected" || env.Error == nil || env.Error.Code != tc.code {
				t.Errorf("envelope = %+v, want rejected/%s", env, tc.code)
			}
			// The params value (-1 and friends) must never be echoed.
			for _, extra := range tc.extra {
				if strings.Contains(extra, "-1") && strings.Contains(stdout.String(), `"-1"`) {
					t.Error("params value -1 echoed in envelope")
				}
			}
		})
	}

	// A malformed command ID is grammatical: with a valid catalogue it is
	// decided by the pipeline, never by a CLI shortcut.
	var stdout, stderr bytes.Buffer
	args := append([]string{"run", "BAD_ID"}, base[2:]...)
	if got := Run(args, &stdout, &stderr); got != 3 {
		t.Fatalf("malformed ID exit = %d, want 3 (stdout %q stderr %q)", got, stdout.String(), stderr.String())
	}
	env := decodeEnvelope(t, stdout.String())
	if env.Error == nil || env.Error.Code != "command_not_in_catalogue" {
		t.Errorf("malformed ID with valid catalogue: envelope = %+v, want command_not_in_catalogue", env)
	}
	if strings.Contains(stdout.String(), "BAD_ID") {
		t.Error("command ID echoed in envelope message")
	}
}

func TestRunMissingCatalogueEnvelope(t *testing.T) {
	dir := t.TempDir()
	trustDir := filepath.Join(dir, "trust")
	stateDir := filepath.Join(dir, "state")
	if err := os.MkdirAll(trustDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	got := Run([]string{"run", "system.info",
		"--catalogue", filepath.Join(dir, "catalogue.json"),
		"--trust-dir", trustDir,
		"--policy", filepath.Join(dir, "policy.yaml"),
		"--state-dir", stateDir}, &stdout, &stderr)
	if got != 3 {
		t.Fatalf("exit = %d, want 3", got)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	env := decodeEnvelope(t, stdout.String())
	if env.Status != "rejected" || env.Error == nil || env.Error.Code != "catalogue_missing" {
		t.Errorf("envelope = %+v, want rejected/catalogue_missing", env)
	}
	if string(env.Data) != "null" {
		t.Errorf("data = %s, want null", env.Data)
	}
}

func TestRunDefaultPathsSeam(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	got := runFull([]string{"run", "system.info"}, &stdout, &stderr, runtime.GOOS, runtime.GOARCH,
		func() (string, error) { return configDir, nil },
		func() (string, error) { return stateDir, nil },
		registerCommands)
	if got != 3 {
		t.Fatalf("exit = %d, want 3 (stdout %q)", got, stdout.String())
	}
	env := decodeEnvelope(t, stdout.String())
	if env.Error == nil || env.Error.Code != "catalogue_missing" {
		t.Errorf("envelope = %+v, want catalogue_missing from default paths", env)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
}

func TestRunDefaultPathFailureEnvelope(t *testing.T) {
	var stdout, stderr bytes.Buffer
	got := runFull([]string{"run", "system.info"}, &stdout, &stderr, runtime.GOOS, runtime.GOARCH,
		func() (string, error) { return "", fmt.Errorf("no default config dir") },
		func() (string, error) { return t.TempDir(), nil },
		registerCommands)
	if got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	env := decodeEnvelope(t, stdout.String())
	if env.Status != "failed" || env.Error == nil || env.Error.Code != "execution_failed" {
		t.Errorf("envelope = %+v, want failed/execution_failed", env)
	}
}

func TestRunRegisterFailureEnvelope(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer
	args := []string{"run", "system.info",
		"--catalogue", filepath.Join(dir, "catalogue.json"),
		"--trust-dir", filepath.Join(dir, "trust"),
		"--policy", filepath.Join(dir, "policy.yaml"),
		"--state-dir", filepath.Join(dir, "state")}
	got := runFull(args, &stdout, &stderr, runtime.GOOS, runtime.GOARCH,
		pathsUnusedConfig, pathsUnusedState,
		func(_ string, reg *commands.Registry) error {
			if err := reg.Register(&registerFailCmd{}); err != nil {
				return err
			}
			return reg.Register(&registerFailCmd{})
		})
	if got != 1 {
		t.Fatalf("exit = %d, want 1 (stdout %q)", got, stdout.String())
	}
	if stderr.Len() != 0 {
		t.Errorf("stderr = %q, want empty", stderr.String())
	}
	env := decodeEnvelope(t, stdout.String())
	if env.Status != "failed" || env.Error == nil || env.Error.Code != "execution_failed" {
		t.Errorf("envelope = %+v, want failed/execution_failed", env)
	}
}

type registerFailCmd struct{}

func (c *registerFailCmd) ID() string { return "system.info" }

func (c *registerFailCmd) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	return nil, nil
}

func pathsUnusedConfig() (string, error) { return tUnusedDir(), nil }
func pathsUnusedState() (string, error)  { return tUnusedDir(), nil }

func tUnusedDir() string { return os.TempDir() }

// --- audit log flag (#6, test 19) ---

type auditLine struct {
	JobID      string `json:"job_id"`
	Event      string `json:"event"`
	Status     string `json:"status"`
	ReasonCode string `json:"reason_code"`
	ExitCode   int    `json:"exit_code"`
	CommandID  string `json:"command_id"`
}

func readAuditLines(t *testing.T, path string) []auditLine {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		t.Fatalf("audit log not LF-terminated: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	out := make([]auditLine, 0, len(lines))
	for _, line := range lines {
		var entry auditLine
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("audit line does not parse: %v (%q)", err, line)
		}
		if entry.Event == "audit_checkpoint" {
			continue // phase-3 genesis/checkpoints: outcome counting skips them
		}
		out = append(out, entry)
	}
	return out
}

func envelopeJobID(t *testing.T, stdout string) string {
	t.Helper()
	var env struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &env); err != nil {
		t.Fatalf("envelope does not parse: %v", err)
	}
	return env.JobID
}

func TestAuditLogFlag(t *testing.T) {
	baseArgs := func(f *cliFixture) []string {
		return []string{"run", "system.info",
			"--catalogue", f.cataloguePath, "--trust-dir", f.trustDir,
			"--policy", f.policyPath, "--state-dir", f.stateDir}
	}
	t.Run("explicit audit-log honoured", func(t *testing.T) {
		f := newCLIFixture(t)
		auditPath := filepath.Join(f.dir, "custom-audit.log")
		var stdout, stderr bytes.Buffer
		args := append(baseArgs(f), "--audit-log", auditPath)
		if got := Run(args, &stdout, &stderr); got != 0 {
			t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", got, stdout.String(), stderr.String())
		}
		entries := readAuditLines(t, auditPath)
		if len(entries) != 1 || entries[0].Status != "success" || entries[0].Event != "execution" {
			t.Fatalf("entries = %+v, want one success execution", entries)
		}
		if entries[0].JobID != envelopeJobID(t, stdout.String()) {
			t.Errorf("audit job_id %q != envelope job_id", entries[0].JobID)
		}
	})
	t.Run("default is state-dir audit.log", func(t *testing.T) {
		f := newCLIFixture(t)
		var stdout, stderr bytes.Buffer
		if got := Run(baseArgs(f), &stdout, &stderr); got != 0 {
			t.Fatalf("exit = %d, want 0 (stdout %q)", got, stdout.String())
		}
		entries := readAuditLines(t, filepath.Join(f.stateDir, "audit.log"))
		if len(entries) != 1 || entries[0].Status != "success" {
			t.Fatalf("entries = %+v, want one success at default path", entries)
		}
	})
	t.Run("explicit beats state-dir for log location", func(t *testing.T) {
		f := newCLIFixture(t)
		auditPath := filepath.Join(f.dir, "elsewhere.log")
		var stdout, stderr bytes.Buffer
		args := append(baseArgs(f), "--audit-log="+auditPath)
		if got := Run(args, &stdout, &stderr); got != 0 {
			t.Fatalf("exit = %d, want 0 (stdout %q)", got, stdout.String())
		}
		if _, err := os.Stat(auditPath); err != nil {
			t.Fatalf("explicit audit file missing: %v", err)
		}
		if _, err := os.Stat(filepath.Join(f.stateDir, "audit.log")); !os.IsNotExist(err) {
			t.Errorf("state-dir audit.log created despite explicit flag (err %v)", err)
		}
		// Anti-rollback state still lives in the state dir.
		if _, err := os.Stat(filepath.Join(f.stateDir, "catalogue-state.json")); err != nil {
			t.Errorf("state file missing: %v", err)
		}
	})
	t.Run("default derivation via default state dir seam", func(t *testing.T) {
		configDir := t.TempDir()
		stateDir := t.TempDir()
		var stdout, stderr bytes.Buffer
		got := runFull([]string{"run", "system.info"}, &stdout, &stderr, runtime.GOOS, runtime.GOARCH,
			func() (string, error) { return configDir, nil },
			func() (string, error) { return stateDir, nil },
			registerCommands)
		if got != 3 {
			t.Fatalf("exit = %d, want 3", got)
		}
		entries := readAuditLines(t, filepath.Join(stateDir, "audit.log"))
		if len(entries) != 1 || entries[0].ReasonCode != "catalogue_missing" || entries[0].Event != "rejection" {
			t.Fatalf("entries = %+v, want one catalogue_missing rejection", entries)
		}
		if entries[0].JobID != envelopeJobID(t, stdout.String()) {
			t.Errorf("audit job_id != envelope job_id")
		}
	})
	t.Run("usage errors create no audit file", func(t *testing.T) {
		f := newCLIFixture(t)
		auditPath := filepath.Join(f.dir, "never.log")
		cases := [][]string{
			{"run", "system.info", "--audit-log", auditPath, "--audit-log", auditPath},
			{"run", "system.info", "--audit-log="},
			{"run", "system.info", "--audit-log"},
			{"run", "system.info", "--bogus", "x", "--audit-log", auditPath},
			{"run", "system.info", "extra", "--audit-log", auditPath},
		}
		for _, args := range cases {
			var stdout, stderr bytes.Buffer
			if got := Run(args, &stdout, &stderr); got != 2 {
				t.Errorf("Run(%v) = %d, want 2", args, got)
			}
			if stdout.Len() != 0 {
				t.Errorf("Run(%v) wrote stdout %q on usage error", args, stdout.String())
			}
		}
		if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
			t.Errorf("usage error created audit file (stat err %v)", err)
		}
	})
	t.Run("help and version create no audit file", func(t *testing.T) {
		configDir := t.TempDir()
		stateDir := t.TempDir()
		for _, args := range [][]string{
			{"--help"}, {"--version"}, {"help"}, {"version"}, {"run", "--help"},
		} {
			var stdout, stderr bytes.Buffer
			got := runFull(args, &stdout, &stderr, runtime.GOOS, runtime.GOARCH,
				func() (string, error) { return configDir, nil },
				func() (string, error) { return stateDir, nil },
				registerCommands)
			if got != 0 {
				t.Errorf("Run(%v) = %d, want 0", args, got)
			}
			if args[0] == "--help" || args[0] == "help" || (len(args) > 1 && args[1] == "--help") {
				if !strings.Contains(stdout.String(), "--audit-log") {
					t.Errorf("help for %v does not mention --audit-log", args)
				}
			}
		}
		if _, err := os.Stat(filepath.Join(stateDir, "audit.log")); !os.IsNotExist(err) {
			t.Errorf("help/version created an audit file (stat err %v)", err)
		}
	})
}
