package e2e

// Phase-2 black-box harness: drives the real sealrun binary
// (built once by TestMain in harness_test.go) in managed mode
// against the test-only reference server in refserver_test.go.
// Enrolment goes through `sealrun enrol --token-file`, managed
// mode through `sealrun serve --config <temp config>`, always by
// argument slice, never a shell. Synchronisation is by
// wait-for-condition helpers with 30-second deadlines and a full
// diagnostic bundle on failure; there are no fixed sleeps.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is a goroutine-safe capture for subprocess output.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// p2Agent is one isolated managed-mode fixture: temp config/state
// directories, a reference server, one enrolled identity and at
// most one running serve process.
type p2Agent struct {
	t *testing.T

	srv *refServer

	dir        string
	configDir  string
	stateDir   string
	configPath string
	policyPath string
	trustDir   string
	tokenPath  string
	token      string

	machineID   string
	fingerprint string

	enrolStdout string
	enrolStderr string
	enrolExit   int

	procMu    sync.Mutex
	proc      *exec.Cmd
	stdout    *lockedBuffer
	stderr    *lockedBuffer
	doneCh    chan int
	exited    bool
	exitCode  int
	serveArgv []string

	// binary, when set, replaces binaryUnderTest for enrol,
	// serve and one-shot runs of this fixture (the signed
	// update suite needs a build-number-stamped binary).
	binary string
}

func (ag *p2Agent) binaryPath() string {
	if ag.binary != "" {
		return ag.binary
	}
	return binaryUnderTest
}

func yamlDoubleQuote(s string) string {
	r := strings.NewReplacer("\\", "\\\\", "\"", "\\\"")
	return "\"" + r.Replace(s) + "\""
}

// newP2Agent creates the temp layout and writes the trust anchor,
// policy and config literals. It does not enrol or start serve;
// callers enrol explicitly so enrolment-failure scenarios can use
// the same construction with a hostile server.
func newP2Agent(t *testing.T, srv *refServer, policyMode string, policyAllowed []string) *p2Agent {
	t.Helper()
	dir := t.TempDir()
	ag := &p2Agent{
		t:         t,
		srv:       srv,
		dir:       dir,
		configDir: filepath.Join(dir, "config"),
		stateDir:  filepath.Join(dir, "state"),
		tokenPath: filepath.Join(dir, "token.txt"),
		enrolExit: -1,
	}
	ag.trustDir = filepath.Join(ag.configDir, "trust")
	ag.policyPath = filepath.Join(ag.configDir, "policy.yaml")
	ag.configPath = filepath.Join(ag.configDir, "config.yaml")
	for _, d := range []string{ag.configDir, ag.trustDir, ag.stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("%s: creating %s: %v", t.Name(), d, err)
		}
	}
	// Catalogue trust anchor (public material only).
	trustContent := base64.StdEncoding.EncodeToString(srv.catPub) + "\n"
	trustPath := filepath.Join(ag.trustDir, srv.catKeyID+".pub")
	if err := os.WriteFile(trustPath, []byte(trustContent), 0o644); err != nil {
		t.Fatalf("%s: writing the catalogue trust key: %v", t.Name(), err)
	}
	if err := os.WriteFile(ag.policyPath, []byte(policyYAML(policyMode, policyAllowed)), 0o644); err != nil {
		t.Fatalf("%s: writing the policy: %v", t.Name(), err)
	}
	configYAML := fmt.Sprintf(`version: 1
server:
  url: %s
  ca_fingerprint: %q
polling:
  heartbeat_interval_seconds: 10
  job_poll_interval_seconds: 5
  catalogue_sync_interval_seconds: 60
  request_timeout_seconds: 5
  backoff_initial_seconds: 5
  backoff_max_seconds: 5
paths:
  state_dir: %s
`, yamlDoubleQuote(srv.url()), srv.ca.fingerprint, yamlDoubleQuote(ag.stateDir))
	if err := os.WriteFile(ag.configPath, []byte(configYAML), 0o644); err != nil {
		t.Fatalf("%s: writing the config: %v", t.Name(), err)
	}
	ag.token = srv.newToken()
	if err := os.WriteFile(ag.tokenPath, []byte(ag.token+"\n"), 0o600); err != nil {
		t.Fatalf("%s: writing the token file: %v", t.Name(), err)
	}
	t.Cleanup(func() { ag.stopServeQuiet() })
	return ag
}

// runBinaryOnce runs the sealrun binary to completion with a 30s
// context, argument slice only, returning exit code and output.
func runBinaryOnce(t *testing.T, ag *p2Agent, argv []string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, ag.binaryPath(), argv...)
	cmd.Dir = ag.dir
	cmd.Env = runEnvironment()
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%s: %v timed out: argv=%q stdout=%q stderr=%q",
			t.Name(), argv[0], argv, stdoutBuf.String(), stderrBuf.String())
	}
	if err == nil {
		return 0, stdoutBuf.String(), stderrBuf.String()
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("%s: starting %v: %v: argv=%q stdout=%q stderr=%q",
			t.Name(), argv[0], err, argv, stdoutBuf.String(), stderrBuf.String())
	}
	code := exitErr.ExitCode()
	if code < 0 {
		t.Fatalf("%s: %v died by signal: %v: argv=%q stdout=%q stderr=%q",
			t.Name(), argv[0], err, argv, stdoutBuf.String(), stderrBuf.String())
	}
	return code, stdoutBuf.String(), stderrBuf.String()
}

type p2EnrolOK struct {
	Status              string `json:"status"`
	MachineID           string `json:"machine_id"`
	Fingerprint         string `json:"fingerprint"`
	JobSigningKeyID     string `json:"job_signing_key_id"`
	CertificateNotAfter string `json:"certificate_not_after"`
	EnrolmentDir        string `json:"enrolment_dir"`
}

type p2Rejected struct {
	Status string `json:"status"`
	Error  struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// enrol runs `sealrun enrol --token-file` once and records the
// outcome on the fixture (machine identity on success).
func (ag *p2Agent) enrol() {
	argv := []string{"enrol", "--token-file", ag.tokenPath, "--config", ag.configPath, "--state-dir", ag.stateDir}
	code, stdout, stderr := runBinaryOnce(ag.t, ag, argv)
	ag.enrolExit = code
	ag.enrolStdout = stdout
	ag.enrolStderr = stderr
	if code == 0 {
		var ok p2EnrolOK
		if err := json.Unmarshal([]byte(stdout), &ok); err == nil {
			ag.machineID = ok.MachineID
			ag.fingerprint = ok.Fingerprint
		}
	}
}

// enrolOK enrols and asserts the pinned success shape.
func (ag *p2Agent) enrolOK() {
	ag.t.Helper()
	ag.enrol()
	t := ag.t
	if ag.enrolExit != 0 {
		t.Fatalf("%s: enrol exit %d, want 0: stdout=%q stderr=%q audit=%q",
			t.Name(), ag.enrolExit, ag.enrolStdout, ag.enrolStderr, ag.auditRaw())
	}
	if ag.enrolStderr != "" {
		t.Errorf("%s: enrol stderr %q, want empty", t.Name(), ag.enrolStderr)
	}
	var ok p2EnrolOK
	if err := json.Unmarshal([]byte(ag.enrolStdout), &ok); err != nil {
		t.Fatalf("%s: decoding enrol success output %q: %v", t.Name(), ag.enrolStdout, err)
	}
	if ok.Status != "enrolled" || !isUUIDv4Shape(ok.MachineID) || ok.JobSigningKeyID != ag.srv.jobKeyID {
		t.Errorf("%s: enrol output = %+v, want enrolled with the pinned job key", t.Name(), ok)
	}
	// Enrolment material persisted under <state>/enrolment/.
	for _, name := range []string{"enrolment.json", "client.crt", "ca-bundle.pem"} {
		p := filepath.Join(ag.stateDir, "enrolment", name)
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: enrolment artefact %s missing: %v", t.Name(), p, err)
		}
	}
	// Token consumed server-side.
	if !ag.srv.tokenUsed(ag.token) {
		t.Errorf("%s: enrolment token was not consumed server-side", t.Name())
	}
	ag.checkTokenAbsent("after enrolment")
}

// checkTokenAbsent asserts the enrolment token canary appears in
// none of the captured enrol output, the live serve output
// snapshots or the audit file, in raw, base64 or hex form.
func (ag *p2Agent) checkTokenAbsent(when string) {
	ag.t.Helper()
	token := ag.token
	if token == "" {
		return
	}
	forms := []string{
		token,
		base64.StdEncoding.EncodeToString([]byte(token)),
		base64.RawStdEncoding.EncodeToString([]byte(token)),
		hex.EncodeToString([]byte(token)),
	}
	targets := []struct{ name, text string }{
		{"enrol stdout", ag.enrolStdout},
		{"enrol stderr", ag.enrolStderr},
		{"audit file", ag.auditRaw()},
	}
	ag.procMu.Lock()
	if ag.stdout != nil {
		targets = append(targets, struct{ name, text string }{"serve stdout", ag.stdout.String()})
	}
	if ag.stderr != nil {
		targets = append(targets, struct{ name, text string }{"serve stderr", ag.stderr.String()})
	}
	ag.procMu.Unlock()
	for _, form := range forms {
		for _, target := range targets {
			if strings.Contains(target.text, form) {
				ag.t.Errorf("%s: token canary form %q found in %s (%s)", ag.t.Name(), form, target.name, when)
			}
		}
	}
}

// startServe starts `sealrun serve --config <temp config>`.
func (ag *p2Agent) startServe() {
	ag.t.Helper()
	ag.procMu.Lock()
	defer ag.procMu.Unlock()
	if ag.proc != nil && !ag.exited {
		ag.t.Fatalf("%s: serve already running", ag.t.Name())
	}
	argv := []string{"serve", "--config", ag.configPath}
	ag.serveArgv = append([]string{ag.binaryPath()}, argv...)
	cmd := exec.Command(ag.binaryPath(), argv...)
	cmd.Dir = ag.dir
	cmd.Env = runEnvironment()
	stdout := &lockedBuffer{}
	stderr := &lockedBuffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		ag.t.Fatalf("%s: starting serve: %v: argv=%q", ag.t.Name(), err, ag.serveArgv)
	}
	ag.proc = cmd
	ag.stdout = stdout
	ag.stderr = stderr
	ag.exited = false
	ag.exitCode = -1
	done := make(chan int, 1)
	ag.doneCh = done
	go func() {
		err := cmd.Wait()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				code = -1
			}
		}
		ag.procMu.Lock()
		ag.exited = true
		ag.exitCode = code
		ag.procMu.Unlock()
		done <- code
	}()
}

// stopServe stops the running serve process: SIGINT on Linux
// (graceful exit asserted by the caller where read), kill on
// Windows (no graceful exit code asserted, per the pinned rule).
// It returns the exit code, or -1 when it was not running.
func (ag *p2Agent) stopServe() int {
	ag.procMu.Lock()
	if ag.proc == nil {
		ag.procMu.Unlock()
		return -1
	}
	if ag.exited {
		code := ag.exitCode
		ag.proc = nil
		ag.doneCh = nil
		ag.procMu.Unlock()
		return code
	}
	proc := ag.proc
	done := ag.doneCh
	ag.procMu.Unlock()

	if runtime.GOOS == "windows" {
		_ = proc.Process.Kill()
	} else {
		_ = proc.Process.Signal(os.Interrupt)
	}
	select {
	case code := <-done:
		ag.procMu.Lock()
		ag.proc = nil
		ag.doneCh = nil
		ag.procMu.Unlock()
		return code
	case <-time.After(20 * time.Second):
		_ = proc.Process.Kill()
		code := <-done
		ag.procMu.Lock()
		ag.proc = nil
		ag.doneCh = nil
		ag.procMu.Unlock()
		return code
	}
}

func (ag *p2Agent) stopServeQuiet() {
	ag.procMu.Lock()
	running := ag.proc != nil && !ag.exited
	proc := ag.proc
	ag.procMu.Unlock()
	if !running {
		return
	}
	if runtime.GOOS == "windows" {
		_ = proc.Process.Kill()
	} else {
		_ = proc.Process.Signal(os.Interrupt)
	}
	// Reap in the background of cleanup; the done goroutine in
	// startServe records success for stopServe callers. Here we
	// only need the process gone before TempDir removal.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ag.procMu.Lock()
		exited := ag.exited
		ag.procMu.Unlock()
		if exited {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = proc.Process.Kill()
}

func (ag *p2Agent) restartServe() {
	ag.t.Helper()
	_ = ag.stopServe()
	ag.startServe()
}

func (ag *p2Agent) procExited() (bool, int) {
	ag.procMu.Lock()
	defer ag.procMu.Unlock()
	if ag.proc == nil {
		return false, -1
	}
	return ag.exited, ag.exitCode
}

func (ag *p2Agent) serveAlive() bool {
	exited, _ := ag.procExited()
	ag.procMu.Lock()
	defer ag.procMu.Unlock()
	return ag.proc != nil && !exited
}

func (ag *p2Agent) serveStdout() string {
	ag.procMu.Lock()
	defer ag.procMu.Unlock()
	if ag.stdout == nil {
		return ""
	}
	return ag.stdout.String()
}

func (ag *p2Agent) serveStderr() string {
	ag.procMu.Lock()
	defer ag.procMu.Unlock()
	if ag.stderr == nil {
		return ""
	}
	return ag.stderr.String()
}

// diagnosticBundle renders the full failure context: argv,
// captured output, audit lines, state listing and server logs.
func (ag *p2Agent) diagnosticBundle() string {
	var b strings.Builder
	fmt.Fprintf(&b, "argv=%q\n", ag.serveArgv)
	if exited, code := ag.procExited(); exited {
		fmt.Fprintf(&b, "serve exited code=%d\n", code)
	} else if ag.serveAlive() {
		b.WriteString("serve still running\n")
	}
	fmt.Fprintf(&b, "enrol exit=%d stdout=%q stderr=%q\n", ag.enrolExit, ag.enrolStdout, ag.enrolStderr)
	fmt.Fprintf(&b, "serve stdout(tail)=%q\n", tailStr(ag.serveStdout(), 2000))
	fmt.Fprintf(&b, "serve stderr(tail)=%q\n", tailStr(ag.serveStderr(), 4000))
	fmt.Fprintf(&b, "audit:\n%s\n", tailStr(ag.auditRaw(), 4000))
	fmt.Fprintf(&b, "files:\n%s\n", ag.fileListing())
	fmt.Fprintf(&b, "server:\n%s", ag.srv.diagnostics())
	return b.String()
}

func tailStr(s string, max int) string {
	if len(s) > max {
		return s[len(s)-max:]
	}
	return s
}

func (ag *p2Agent) fileListing() string {
	var names []string
	for _, root := range []string{ag.stateDir, ag.configDir} {
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			rel, rerr := filepath.Rel(ag.dir, path)
			if rerr != nil {
				rel = path
			}
			if info.IsDir() {
				names = append(names, rel+"/")
			} else {
				names = append(names, fmt.Sprintf("%s (%d bytes)", rel, info.Size()))
			}
			return nil
		})
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		b.WriteString("  " + n + "\n")
	}
	return b.String()
}

// waitFor polls cond until it holds or the 30s deadline expires,
// failing with the full diagnostic bundle. If the serve process
// exits first, it fails promptly with the same bundle.
func (ag *p2Agent) waitFor(what string, cond func() bool) {
	ag.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if cond() {
			return
		}
		if exited, _ := ag.procExited(); exited {
			if cond() {
				return
			}
			ag.t.Fatalf("%s: waiting for %s: serve exited; diagnostics:\n%s",
				ag.t.Name(), what, ag.diagnosticBundle())
		}
		if time.Now().After(deadline) {
			ag.t.Fatalf("%s: waiting for %s: 30s deadline expired; diagnostics:\n%s",
				ag.t.Name(), what, ag.diagnosticBundle())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// --- file readers (non-fatal, for polling) ---

func readFileString(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(data), true
}

func (ag *p2Agent) auditPath() string {
	return filepath.Join(ag.stateDir, "audit.log")
}

func (ag *p2Agent) auditRaw() string {
	s, _ := readFileString(ag.auditPath())
	return s
}

// auditEntries parses the audit file, skipping any partial final
// line a concurrent append may still be writing.
func (ag *p2Agent) auditEntries() []auditEntryBody {
	raw, ok := readFileString(ag.auditPath())
	if !ok || raw == "" {
		return nil
	}
	var out []auditEntryBody
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		if line == "" {
			continue
		}
		var e auditEntryBody
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			continue
		}
		if e.Event == "audit_checkpoint" {
			continue // phase-3 chain checkpoints: outcome readers skip them
		}
		out = append(out, e)
	}
	return out
}

func auditForJob(entries []auditEntryBody, jobID string) []auditEntryBody {
	var out []auditEntryBody
	for _, e := range entries {
		if e.JobID == jobID {
			out = append(out, e)
		}
	}
	return out
}

func auditMatching(entries []auditEntryBody, pred func(auditEntryBody) bool) []auditEntryBody {
	var out []auditEntryBody
	for _, e := range entries {
		if pred(e) {
			out = append(out, e)
		}
	}
	return out
}

// assertAuditWellFormed verifies every audit line carries exactly
// the 18 pinned keys in order (final assertions only, after the
// lines are complete).
func (ag *p2Agent) assertAuditWellFormed() {
	ag.t.Helper()
	raw := ag.auditRaw()
	if raw == "" {
		return
	}
	for i, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		keys, err := objectKeysInOrder(line)
		if err != nil {
			ag.t.Errorf("%s: audit line %d not a JSON object: %v: %q", ag.t.Name(), i, err, line)
			continue
		}
		if len(keys) != len(pinnedAuditKeys) {
			ag.t.Errorf("%s: audit line %d has %d keys %q, want the 18 pinned keys", ag.t.Name(), i, len(keys), keys)
			continue
		}
		for j := range keys {
			if keys[j] != pinnedAuditKeys[j] {
				ag.t.Errorf("%s: audit line %d key %d = %q, want %q", ag.t.Name(), i, j, keys[j], pinnedAuditKeys[j])
			}
		}
	}
}

// catalogueState returns the parsed anti-rollback state and its
// exact raw bytes.
func (ag *p2Agent) catalogueState() (*catalogueStateBody, []byte, bool) {
	raw, err := os.ReadFile(filepath.Join(ag.stateDir, "catalogue-state.json"))
	if err != nil {
		return nil, nil, false
	}
	var st catalogueStateBody
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, raw, false
	}
	return &st, raw, true
}

// p2StoredResult mirrors the v0.1 envelope stored in a job record.
type p2StoredResult struct {
	JobID        string           `json:"job_id"`
	Status       string           `json:"status"`
	ExitCode     int              `json:"exit_code"`
	StartedAt    string           `json:"started_at"`
	FinishedAt   string           `json:"finished_at"`
	Stdout       string           `json:"stdout"`
	Stderr       string           `json:"stderr"`
	Data         json.RawMessage  `json:"data"`
	AgentVersion string           `json:"agent_version"`
	Error        *resultErrorBody `json:"error,omitempty"`
}

// p2JobRecord mirrors the 19-field job record schema.
type p2JobRecord struct {
	SchemaVersion    int             `json:"schema_version"`
	JobID            string          `json:"job_id"`
	Nonce            string          `json:"nonce"`
	JobPayloadSHA256 string          `json:"job_payload_sha256"`
	CommandID        string          `json:"command_id"`
	MachineID        string          `json:"machine_id"`
	SignerKeyID      string          `json:"signer_key_id"`
	CatalogueVersion uint64          `json:"catalogue_version"`
	IssuedAt         string          `json:"issued_at"`
	ExpiresAt        string          `json:"expires_at"`
	State            string          `json:"state"`
	ReceivedAt       string          `json:"received_at"`
	StartedAt        *string         `json:"started_at"`
	FinishedAt       *string         `json:"finished_at"`
	RejectionCode    string          `json:"rejection_code"`
	Result           *p2StoredResult `json:"result"`
	AuditRecorded    bool            `json:"audit_recorded"`
	ResultAckedAt    *string         `json:"result_acked_at"`
	UpdatedAt        string          `json:"updated_at"`
}

func (ag *p2Agent) jobRecordPath(jobID string) string {
	return filepath.Join(ag.stateDir, "jobs", jobID+".json")
}

func (ag *p2Agent) jobRecord(jobID string) (*p2JobRecord, bool) {
	data, err := os.ReadFile(ag.jobRecordPath(jobID))
	if err != nil {
		return nil, false
	}
	var rec p2JobRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, false
	}
	return &rec, true
}

func (ag *p2Agent) jobRecordExists(jobID string) bool {
	_, err := os.Stat(ag.jobRecordPath(jobID))
	return err == nil
}

func (ag *p2Agent) listJobRecordIDs() []string {
	entries, err := os.ReadDir(filepath.Join(ag.stateDir, "jobs"))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			out = append(out, strings.TrimSuffix(e.Name(), ".json"))
		}
	}
	sort.Strings(out)
	return out
}

// p2QueueEntry mirrors the result-queue entry schema.
type p2QueueEntry struct {
	SchemaVersion    int             `json:"schema_version"`
	JobID            string          `json:"job_id"`
	MachineID        string          `json:"machine_id"`
	CommandID        string          `json:"command_id"`
	CatalogueVersion uint64          `json:"catalogue_version"`
	ResultSHA256     string          `json:"result_sha256"`
	Envelope         json.RawMessage `json:"envelope"`
	State            string          `json:"state"`
	QueuedAt         string          `json:"queued_at"`
	FinishedAt       string          `json:"finished_at"`
	Attempts         int             `json:"attempts"`
	LastAttemptAt    *string         `json:"last_attempt_at"`
	NextAttemptAt    string          `json:"next_attempt_at"`
	LastOutcome      string          `json:"last_outcome"`
}

func (ag *p2Agent) queueEntryPath(jobID string) string {
	return filepath.Join(ag.stateDir, "results", jobID+".json")
}

func (ag *p2Agent) queueEntry(jobID string) (*p2QueueEntry, bool) {
	data, err := os.ReadFile(ag.queueEntryPath(jobID))
	if err != nil {
		return nil, false
	}
	var e p2QueueEntry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, false
	}
	return &e, true
}

func (ag *p2Agent) queueEntryExists(jobID string) bool {
	_, err := os.Stat(ag.queueEntryPath(jobID))
	return err == nil
}

// --- job construction (test-local, from the specification) ---

type p2JobPayload struct {
	ProtocolVersion         string          `json:"protocol_version"`
	JobID                   string          `json:"job_id"`
	MachineID               string          `json:"machine_id"`
	CommandID               string          `json:"command_id"`
	Parameters              json.RawMessage `json:"parameters"`
	IssuedAt                string          `json:"issued_at"`
	ExpiresAt               string          `json:"expires_at"`
	Nonce                   string          `json:"nonce"`
	CatalogueVersion        uint64          `json:"catalogue_version"`
	RequestedTimeoutSeconds *int            `json:"requested_timeout_seconds,omitempty"`
	// OperatorAuthorisation is the additive phase-3 carriage:
	// the complete DSSE envelope as a raw JSON value, present
	// only on sensitive jobs that carry one.
	OperatorAuthorisation json.RawMessage `json:"operator_authorisation,omitempty"`
}

type p2JobSpec struct {
	JobID            string
	MachineID        string
	CommandID        string
	Parameters       json.RawMessage
	IssuedAt         time.Time
	ExpiresAt        time.Time
	Nonce            string
	CatalogueVersion uint64
	// OperatorAuthorisation, when non-nil, is embedded
	// verbatim as the job payload carriage field.
	OperatorAuthorisation json.RawMessage
}

// buildJobPayload serialises one job payload with the pinned
// field set, filling defaults from the spec (valid window with
// wide margins, fresh nonce and job_id).
func buildJobPayload(t *testing.T, spec p2JobSpec) ([]byte, p2JobSpec) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	if spec.JobID == "" {
		spec.JobID = newRefUUID(t)
	}
	if spec.CommandID == "" {
		spec.CommandID = "system.info"
	}
	if len(spec.Parameters) == 0 {
		spec.Parameters = json.RawMessage(`{}`)
	}
	if spec.IssuedAt.IsZero() {
		spec.IssuedAt = now.Add(-time.Minute)
	}
	if spec.ExpiresAt.IsZero() {
		spec.ExpiresAt = now.Add(59 * time.Minute)
	}
	if spec.Nonce == "" {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			t.Fatalf("%s: generating a nonce: %v", t.Name(), err)
		}
		spec.Nonce = hex.EncodeToString(b[:])
	}
	if spec.CatalogueVersion == 0 {
		spec.CatalogueVersion = 1
	}
	payload := p2JobPayload{
		ProtocolVersion:       "1",
		JobID:                 spec.JobID,
		MachineID:             spec.MachineID,
		CommandID:             spec.CommandID,
		Parameters:            spec.Parameters,
		IssuedAt:              spec.IssuedAt.UTC().Format(time.RFC3339),
		ExpiresAt:             spec.ExpiresAt.UTC().Format(time.RFC3339),
		Nonce:                 spec.Nonce,
		CatalogueVersion:      spec.CatalogueVersion,
		OperatorAuthorisation: spec.OperatorAuthorisation,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("%s: marshalling the job payload: %v", t.Name(), err)
	}
	return raw, spec
}

// signDSSEGeneric builds one DSSE envelope for an arbitrary
// payload type, signed independently test-locally.
func signDSSEGeneric(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, payloadType string, payload []byte) []byte {
	t.Helper()
	keyID := keyIDForPublicKey(pub)
	sig := ed25519.Sign(priv, paeForPayload(payloadType, payload))
	env := dsseEnvelopeBody{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []dsseSignatureEntry{
			{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("%s: marshalling the DSSE envelope: %v", t.Name(), err)
	}
	return raw
}

func signJob(t *testing.T, srv *refServer, payload []byte) []byte {
	t.Helper()
	return signDSSEGeneric(t, srv.jobPriv, srv.jobPub, refJobPayloadType, payload)
}

// serveJobAndWaitAcked serves one envelope, waits until the
// agent executed it and the server stored the result, then stops
// serving it so later polls stay empty.
func (ag *p2Agent) serveJobAndWaitAcked(envelope []byte, jobID string) {
	ag.t.Helper()
	ag.srv.serveJobs([][]byte{envelope})
	ag.waitFor("job "+jobID+" executed, transmitted and acknowledged", func() bool {
		rec, ok := ag.jobRecord(jobID)
		if !ok || rec.State != "completed" || rec.ResultAckedAt == nil {
			return false
		}
		if ag.queueEntryExists(jobID) {
			return false
		}
		return ag.srv.storedHash(jobID) != ""
	})
	ag.srv.clearJobs()
}

// recoveryJob builds, serves and acknowledges a legitimate
// system.info job, proving the agent survived an attack.
func (ag *p2Agent) recoveryJob(catalogueMin uint64) string {
	ag.t.Helper()
	payload, spec := buildJobPayload(ag.t, p2JobSpec{
		MachineID:        ag.machineID,
		CatalogueVersion: catalogueMin,
	})
	env := signJob(ag.t, ag.srv, payload)
	ag.serveJobAndWaitAcked(env, spec.JobID)
	return spec.JobID
}

// assertNonExecution proves the pinned observable non-execution
// contract for one job: no execution audit entry, no transmitted
// result carrying system.info data, and any record present is
// rejected with started_at null.
func (ag *p2Agent) assertNonExecution(jobID string) {
	ag.t.Helper()
	t := ag.t
	for _, e := range auditForJob(ag.auditEntries(), jobID) {
		if e.Event == "execution" {
			t.Errorf("%s: job %s has an execution audit entry %+v, want none", t.Name(), jobID, e)
		}
	}
	for _, att := range ag.srv.attemptsFor(jobID) {
		if att.Parsed == nil {
			continue
		}
		data := string(att.Parsed.Data)
		for _, field := range []string{"hostname", "os_version", "kernel_version", "uptime_seconds", "boot_time"} {
			if strings.Contains(data, field) {
				t.Errorf("%s: transmitted result for job %s contains system.info field %q", t.Name(), jobID, field)
			}
		}
		if att.Parsed.Status == "success" {
			t.Errorf("%s: transmitted result for job %s has success status, want non-execution", t.Name(), jobID)
		}
	}
	if rec, ok := ag.jobRecord(jobID); ok {
		if rec.State != "rejected" || rec.StartedAt != nil {
			t.Errorf("%s: record for unexecuted job %s = state %q started_at %v, want rejected with null started_at",
				t.Name(), jobID, rec.State, rec.StartedAt)
		}
	}
}

// assertSystemInfoData verifies the eight-field system.info data
// contract on a raw data value.
func (ag *p2Agent) assertSystemInfoData(data json.RawMessage) {
	ag.t.Helper()
	t := ag.t
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("%s: decoding system.info data %q: %v", t.Name(), data, err)
	}
	want := []string{"hostname", "os", "os_version", "arch", "kernel_version", "agent_version", "uptime_seconds", "boot_time"}
	if len(m) != len(want) {
		t.Errorf("%s: system.info data has %d fields, want exactly %d %v: %s", t.Name(), len(m), len(want), want, data)
	}
	strField := func(name string) (string, bool) {
		raw, ok := m[name]
		if !ok {
			t.Errorf("%s: system.info data missing %q", t.Name(), name)
			return "", false
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Errorf("%s: system.info %q is not a string: %s", t.Name(), name, raw)
			return "", false
		}
		return s, true
	}
	if v, ok := strField("hostname"); ok && v == "" {
		t.Errorf("%s: system.info hostname is empty", t.Name())
	}
	if v, ok := strField("os"); ok && v != runtime.GOOS {
		t.Errorf("%s: system.info os %q, want %q", t.Name(), v, runtime.GOOS)
	}
	strField("os_version")
	if v, ok := strField("arch"); ok && v != runtime.GOARCH {
		t.Errorf("%s: system.info arch %q, want %q", t.Name(), v, runtime.GOARCH)
	}
	strField("kernel_version")
	if v, ok := strField("agent_version"); ok && v != stampedVersion {
		t.Errorf("%s: system.info agent_version %q, want stamped %q", t.Name(), v, stampedVersion)
	}
	if raw, ok := m["uptime_seconds"]; ok {
		var n int64
		if err := json.Unmarshal(raw, &n); err != nil {
			t.Errorf("%s: system.info uptime_seconds %s is not an integer", t.Name(), raw)
		} else if n < 0 {
			t.Errorf("%s: system.info uptime_seconds %d < 0", t.Name(), n)
		}
	}
	if v, ok := strField("boot_time"); ok {
		if _, parseOK := parseRFC3339UTC(v); !parseOK {
			t.Errorf("%s: system.info boot_time %q is not RFC 3339 UTC", t.Name(), v)
		}
	}
}
