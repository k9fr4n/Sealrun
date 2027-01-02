package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/jobs"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/runner"
)

const managedMachineID = "11111111-1111-4111-8111-111111111111"

func managedJobID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
func managedNonce(n int) string { return fmt.Sprintf("%064x", n+1) }
func managedHash(n int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("payload-%d", n)))
	return hex.EncodeToString(sum[:])
}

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

type countingCmd struct {
	id        string
	data      any
	err       error
	calls     atomic.Int32
	onExecute func(ctx context.Context) (any, error)
}

func (c *countingCmd) ID() string { return c.id }
func (c *countingCmd) Execute(ctx context.Context, _ json.RawMessage) (any, error) {
	c.calls.Add(1)
	if c.onExecute != nil {
		return c.onExecute(ctx)
	}
	if c.data != nil {
		return c.data, c.err
	}
	return map[string]any{"ok": true}, c.err
}

func managedPub(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

func managedPAE(payloadType string, payload []byte) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append([]byte(b.String()), payload...)
}

func signDSSE(t *testing.T, priv ed25519.PrivateKey, payloadType string, payload []byte) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, managedPAE(payloadType, payload))
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{
			{"keyid": catalogue.KeyID(managedPub(priv)), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const managedEmptySchema = `{"type":"object","properties":{},"required":[],"additional_properties":false}`

func managedCommandRaw(id, platforms, risk string, timeout int) string {
	return fmt.Sprintf(`{"id":%q,"platforms":%s,"risk":%q,"max_timeout_seconds":%d,"parameters":%s}`,
		id, platforms, risk, timeout, managedEmptySchema)
}

func managedCataloguePayload(version int, commandsRaw string) []byte {
	return []byte(fmt.Sprintf(`{"format_version":1,"version":%d,"issued_at":"2026-01-01T00:00:00Z","commands":%s}`,
		version, commandsRaw))
}

func managedPolicyYAML(mode string, allowed []string, maxParallel int) string {
	var b strings.Builder
	b.WriteString("version: 1\nmode: " + mode + "\n")
	if len(allowed) == 0 {
		b.WriteString("allowed_commands: []\n")
	} else {
		b.WriteString("allowed_commands:\n")
		for _, id := range allowed {
			fmt.Fprintf(&b, "  - %s\n", id)
		}
	}
	fmt.Fprintf(&b, "limits:\n  max_parallel_jobs: %d\n  default_timeout_seconds: 30\n  max_timeout_seconds: 300\n  max_output_bytes: 1048576\n", maxParallel)
	return b.String()
}

type managedEnv struct {
	configDir   string
	stateDir    string
	policyPath  string
	catPriv     ed25519.PrivateKey
	jobPriv     ed25519.PrivateKey
	store       *jobstate.Store
	auditLog    *audit.Log
	auditPath   string
	adapter     *managedStore
	registry    *commands.Registry
	fake        *countingCmd
	blockFake   *countingCmd
	release     chan struct{}
	releaseOnce sync.Once
	stderr      *lockedBuffer
}

func (e *managedEnv) releaseBlock() {
	e.releaseOnce.Do(func() { close(e.release) })
}

func newManagedEnv(t *testing.T, storeCfg jobstate.Config) *managedEnv {
	t.Helper()
	configDir := t.TempDir()
	stateDir := t.TempDir()
	_, catPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, jobPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e := &managedEnv{
		configDir:  configDir,
		stateDir:   stateDir,
		policyPath: filepath.Join(configDir, paths.PolicyFileName),
		catPriv:    catPriv,
		jobPriv:    jobPriv,
		release:    make(chan struct{}),
		stderr:     &lockedBuffer{},
	}
	// Trust dir + catalogue public key (real files).
	trustDir := filepath.Join(configDir, paths.TrustDirName)
	if err := os.MkdirAll(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trustContent := base64.StdEncoding.EncodeToString(managedPub(catPriv)) + "\n"
	trustName := catalogue.KeyID(managedPub(catPriv)) + ".pub"
	if err := os.WriteFile(filepath.Join(trustDir, trustName), []byte(trustContent), 0o600); err != nil {
		t.Fatal(err)
	}
	// Catalogue with system.info (read-only) and test.block.
	commandsRaw := "[" +
		managedCommandRaw("system.info", `["linux","windows"]`, "read-only", 30) + "," +
		managedCommandRaw("test.block", `["linux","windows"]`, "read-only", 30) + "," +
		managedCommandRaw("test.sensitive", `["linux","windows"]`, "sensitive", 30) + "]"
	catEnv := signDSSE(t, catPriv, catalogue.PayloadType, managedCataloguePayload(1, commandsRaw))
	if err := os.WriteFile(filepath.Join(stateDir, paths.CatalogueFileName), catEnv, 0o600); err != nil {
		t.Fatal(err)
	}
	e.writePolicy(t, managedPolicyYAML("operate", []string{"system.info", "test.block", "test.sensitive"}, 1))

	e.fake = &countingCmd{id: "system.info", data: map[string]any{"os": "test"}}
	e.blockFake = &countingCmd{id: "test.block"}
	e.blockFake.onExecute = func(ctx context.Context) (any, error) {
		select {
		case <-e.release:
			return map[string]any{"released": true}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	e.registry = commands.NewRegistry()
	for _, cmd := range []commands.Command{e.fake, e.blockFake, &countingCmd{id: "test.sensitive", data: map[string]any{}}} {
		if err := e.registry.Register(cmd); err != nil {
			t.Fatal(err)
		}
	}
	// Real audit log.
	e.auditPath = filepath.Join(stateDir, paths.AuditLogFileName)
	alog, err := audit.Open(e.auditPath, audit.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	e.auditLog = alog
	// Real store.
	storeCfg.StateDir = stateDir
	storeCfg.MachineID = managedMachineID
	if storeCfg.Stderr == nil {
		storeCfg.Stderr = e.stderr
	}
	store, err := jobstate.Open(storeCfg)
	if err != nil {
		t.Fatalf("jobstate.Open: %v", err)
	}
	e.store = store
	// Runner job mode + adapter (the production mediator).
	runnerInst := runner.New(runner.Config{
		CataloguePath: filepath.Join(stateDir, paths.CatalogueFileName),
		TrustDir:      trustDir,
		PolicyPath:    e.policyPath,
		StateDir:      stateDir,
		Registry:      e.registry,
		AgentVersion:  "0.1.0-test",
	})
	e.adapter = newManagedStore(store, runnerInst, alog, e.policyPath, e.stderr)
	e.adapter.retryEvery = 10 * time.Millisecond
	e.adapter.Start(context.Background())
	t.Cleanup(func() {
		e.releaseBlock()
		e.adapter.Close()
		_ = alog.Close()
	})
	return e
}

func (e *managedEnv) writePolicy(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(e.policyPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (e *managedEnv) verifiedJob(n int, commandID string) jobs.VerifiedJob {
	now := time.Now().UTC().Truncate(time.Second)
	return jobs.VerifiedJob{
		JobID:            managedJobID(n),
		MachineID:        managedMachineID,
		CommandID:        commandID,
		Parameters:       json.RawMessage(`{}`),
		IssuedAt:         now.Add(-time.Minute),
		ExpiresAt:        now.Add(9 * time.Minute),
		Nonce:            managedNonce(n),
		SignerKeyID:      catalogue.KeyID(managedPub(e.jobPriv)),
		PayloadSHA256:    managedHash(n),
		CatalogueVersion: 1,
		EffectiveTimeout: 30 * time.Second,
		ReceivedAt:       now,
	}
}

func waitForCond(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (e *managedEnv) waitAudited(t *testing.T, id string) *jobstate.Record {
	t.Helper()
	var got *jobstate.Record
	waitForCond(t, "record "+id+" audited", func() bool {
		rec, ok := e.store.Get(id)
		if ok {
			got = rec
		}
		return ok && jobstate.Terminal(rec.State) && rec.AuditRecorded
	})
	return got
}

func readManagedAudit(t *testing.T, path string) []audit.Event {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []audit.Event
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line unparseable: %v", err)
		}
		out = append(out, ev)
	}
	return out
}

func auditForJob(entries []audit.Event, jobID string) []audit.Event {
	var out []audit.Event
	for _, ev := range entries {
		if ev.JobID == jobID {
			out = append(out, ev)
		}
	}
	return out
}

func TestManagedExecutesVerifiedJobExactlyOnce(t *testing.T) {
	e := newManagedEnv(t, jobstate.Config{})
	admission, err := e.adapter.Admit(context.Background(), e.verifiedJob(1, "system.info"))
	if err != nil {
		t.Fatal(err)
	}
	if admission != jobs.Admitted {
		t.Fatalf("admission = %v, want Admitted", admission)
	}
	rec := e.waitAudited(t, managedJobID(1))
	if rec.State != jobstate.StateCompleted || rec.Result == nil || rec.Result.Status != "success" {
		t.Errorf("record = %+v, want completed/success", rec)
	}
	if rec.CatalogueVersion != 1 || rec.StartedAt == nil {
		t.Errorf("catalogue/started = %d/%v, want 1/set", rec.CatalogueVersion, rec.StartedAt)
	}
	if e.fake.calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", e.fake.calls.Load())
	}
	entries := auditForJob(readManagedAudit(t, e.auditPath), managedJobID(1))
	if len(entries) != 1 || entries[0].Event != audit.EventExecution || entries[0].Status != "success" {
		t.Errorf("audit entries for job = %+v, want one execution/success", entries)
	}
	// Duplicate delivery: DuplicateKnown, no re-execution. (The
	// job_replay audit entry for the duplicate is the poller's;
	// proven in the poller integration test.)
	admission, err = e.adapter.Admit(context.Background(), e.verifiedJob(1, "system.info"))
	if err != nil {
		t.Fatal(err)
	}
	if admission != jobs.DuplicateKnown {
		t.Fatalf("duplicate admission = %v, want DuplicateKnown", admission)
	}
	if e.fake.calls.Load() != 1 {
		t.Errorf("calls after duplicate = %d, want still 1", e.fake.calls.Load())
	}
}

func TestManagedPipelineRejectionBecomesRejectedRecord(t *testing.T) {
	e := newManagedEnv(t, jobstate.Config{})
	e.writePolicy(t, managedPolicyYAML("read-only", []string{}, 1))
	admission, err := e.adapter.Admit(context.Background(), e.verifiedJob(1, "system.info"))
	if err != nil {
		t.Fatal(err)
	}
	if admission != jobs.Admitted {
		t.Fatalf("admission = %v, want Admitted (record created, pipeline refuses)", admission)
	}
	rec := e.waitAudited(t, managedJobID(1))
	if rec.State != jobstate.StateRejected || rec.StartedAt != nil {
		t.Errorf("record = %+v started=%v, want rejected with null started_at", rec, rec.StartedAt)
	}
	if e.fake.calls.Load() != 0 {
		t.Errorf("command executed despite policy refusal")
	}
	entries := auditForJob(readManagedAudit(t, e.auditPath), managedJobID(1))
	if len(entries) != 1 || entries[0].Event != audit.EventRejection ||
		entries[0].ReasonCode != "policy_command_not_allowed" {
		t.Errorf("audit = %+v, want one policy_command_not_allowed rejection", entries)
	}
}

func TestManagedSensitiveRefusedBeforeRunning(t *testing.T) {
	e := newManagedEnv(t, jobstate.Config{})
	// Policy mode is operate and lists the sensitive command;
	// phase 2 still refuses it before running.
	admission, err := e.adapter.Admit(context.Background(), e.verifiedJob(1, "test.sensitive"))
	if err != nil {
		t.Fatal(err)
	}
	if admission != jobs.Admitted {
		t.Fatalf("admission = %v, want Admitted", admission)
	}
	rec := e.waitAudited(t, managedJobID(1))
	if rec.State != jobstate.StateRejected || rec.StartedAt != nil ||
		rec.RejectionCode != "policy_sensitive_not_authorised" {
		t.Errorf("record = %+v code=%q, want rejected/policy_sensitive_not_authorised/never running",
			rec, rec.RejectionCode)
	}
}

func TestManagedDuplicateInFlightConflictAndNonceReuse(t *testing.T) {
	e := newManagedEnv(t, jobstate.Config{})
	job := e.verifiedJob(1, "test.block")
	if admission, err := e.adapter.Admit(context.Background(), job); err != nil || admission != jobs.Admitted {
		t.Fatalf("admit = %v/%v", admission, err)
	}
	waitForCond(t, "blocking command entered", func() bool { return e.blockFake.calls.Load() == 1 })
	// In-flight duplicate (row 3).
	if admission, err := e.adapter.Admit(context.Background(), job); err != nil || admission != jobs.DuplicateKnown {
		t.Errorf("in-flight duplicate = %v/%v, want DuplicateKnown", admission, err)
	}
	// Same job_id, different payload (row 4).
	conflict := job
	conflict.PayloadSHA256 = managedHash(777)
	if admission, err := e.adapter.Admit(context.Background(), conflict); err != nil || admission != jobs.DuplicateConflict {
		t.Errorf("conflict = %v/%v, want DuplicateConflict", admission, err)
	}
	// Nonce reuse under a new job_id (row 5): no record created.
	reuse := e.verifiedJob(2, "test.block")
	reuse.Nonce = job.Nonce
	if admission, err := e.adapter.Admit(context.Background(), reuse); err != nil || admission != jobs.DuplicateConflict {
		t.Errorf("nonce reuse = %v/%v, want DuplicateConflict mapping", admission, err)
	}
	if _, err := os.Stat(e.store.RecordPath(managedJobID(2))); !os.IsNotExist(err) {
		t.Errorf("nonce-reuse job_id got a record")
	}
	e.releaseBlock()
	rec := e.waitAudited(t, managedJobID(1))
	if rec.State != jobstate.StateCompleted {
		t.Errorf("record state = %q, want completed", rec.State)
	}
	if e.blockFake.calls.Load() != 1 {
		t.Errorf("calls = %d, want exactly 1 execution", e.blockFake.calls.Load())
	}
	// Terminal duplicate (row 2) returns the known outcome.
	if admission, err := e.adapter.Admit(context.Background(), job); err != nil || admission != jobs.DuplicateKnown {
		t.Errorf("terminal duplicate = %v/%v, want DuplicateKnown", admission, err)
	}
	if e.blockFake.calls.Load() != 1 {
		t.Errorf("calls after terminal duplicate = %d, want 1", e.blockFake.calls.Load())
	}
}

func TestManagedAtCapacityAuditsJobStateInvalid(t *testing.T) {
	e := newManagedEnv(t, jobstate.Config{MaxRecords: 1})
	if _, err := e.adapter.Admit(context.Background(), e.verifiedJob(1, "system.info")); err != nil {
		t.Fatal(err)
	}
	e.waitAudited(t, managedJobID(1))
	admission, err := e.adapter.Admit(context.Background(), e.verifiedJob(2, "system.info"))
	if err != nil {
		t.Fatal(err)
	}
	if admission != jobs.QueueFull {
		t.Fatalf("admission at cap = %v, want QueueFull", admission)
	}
	entries := auditForJob(readManagedAudit(t, e.auditPath), managedJobID(2))
	if len(entries) != 1 || entries[0].ReasonCode != "job_state_invalid" ||
		entries[0].Event != audit.EventRejection || entries[0].ExitCode != 3 {
		t.Errorf("cap audit = %+v, want one job_state_invalid rejection", entries)
	}
	if len(entries) == 1 && (entries[0].CatalogueVersion != 0 || entries[0].SignerKeyID != "") {
		t.Errorf("cap audit catalogue/signer = %d/%q, want 0/\"\"", entries[0].CatalogueVersion, entries[0].SignerKeyID)
	}
	if _, err := os.Stat(e.store.RecordPath(managedJobID(2))); !os.IsNotExist(err) {
		t.Errorf("record created at capacity")
	}
}

func TestManagedConcurrencySlotAndAcceptancePause(t *testing.T) {
	// Default env policy: max_parallel_jobs 1.
	e := newManagedEnv(t, jobstate.Config{})
	if _, err := e.adapter.Admit(context.Background(), e.verifiedJob(1, "test.block")); err != nil {
		t.Fatal(err)
	}
	waitForCond(t, "first blocking job entered", func() bool { return e.blockFake.calls.Load() == 1 })
	if _, err := e.adapter.Admit(context.Background(), e.verifiedJob(2, "test.block")); err != nil {
		t.Fatal(err)
	}
	// Job 2 is durably received and waiting for the slot; it
	// cannot have entered Execute (single slot held by job 1).
	rec2, ok := e.store.Get(managedJobID(2))
	if !ok || rec2.State != jobstate.StateReceived {
		t.Fatalf("job2 record = %+v ok=%v, want durable received while waiting", rec2, ok)
	}
	if e.blockFake.calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 (slot bound)", e.blockFake.calls.Load())
	}
	// Fill to the acceptance pause: 1 running + 10 received = 11
	// in flight (max_parallel 1 + 10); the 12th defers (Paused)
	// with no audit entry.
	for n := 3; n <= 11; n++ {
		if _, err := e.adapter.Admit(context.Background(), e.verifiedJob(n, "test.block")); err != nil {
			t.Fatal(err)
		}
	}
	admission, err := e.adapter.Admit(context.Background(), e.verifiedJob(12, "test.block"))
	if err != nil {
		t.Fatal(err)
	}
	if admission != jobs.QueueFull {
		t.Fatalf("paused admission = %v, want QueueFull (deferral)", admission)
	}
	if entries := auditForJob(readManagedAudit(t, e.auditPath), managedJobID(12)); len(entries) != 0 {
		t.Errorf("paused job got audit entries %+v, want none (deferral, not rejection)", entries)
	}
	e.releaseBlock()
	for n := 1; n <= 11; n++ {
		e.waitAudited(t, managedJobID(n))
	}
	if e.blockFake.calls.Load() != 11 {
		t.Errorf("calls = %d, want 11", e.blockFake.calls.Load())
	}
}

func TestManagedOrderingPersistAuditFlag(t *testing.T) {
	e := newManagedEnv(t, jobstate.Config{})
	var violations atomic.Int32
	e.adapter.afterTerminalHook = func() {
		rec, ok := e.store.Get(managedJobID(1))
		if !ok || !jobstate.Terminal(rec.State) || rec.AuditRecorded {
			violations.Add(1)
			return
		}
		if n := len(auditForJob(readManagedAudit(t, e.auditPath), managedJobID(1))); n != 0 {
			violations.Add(1)
		}
	}
	e.adapter.afterAuditAppendHook = func() {
		rec, ok := e.store.Get(managedJobID(1))
		if !ok || rec.AuditRecorded {
			violations.Add(1)
			return
		}
		if n := len(auditForJob(readManagedAudit(t, e.auditPath), managedJobID(1))); n != 1 {
			violations.Add(1)
		}
	}
	if _, err := e.adapter.Admit(context.Background(), e.verifiedJob(1, "system.info")); err != nil {
		t.Fatal(err)
	}
	rec := e.waitAudited(t, managedJobID(1))
	if rec.State != jobstate.StateCompleted {
		t.Errorf("state = %q, want completed", rec.State)
	}
	if violations.Load() != 0 {
		t.Errorf("persist->audit->flag ordering violated %d time(s)", violations.Load())
	}
}

func TestManagedTerminalPersistRetryNeverReexecutes(t *testing.T) {
	e := newManagedEnv(t, jobstate.Config{})
	removed := make(chan struct{})
	var once sync.Once
	e.adapter.afterExecuteHook = func() {
		once.Do(func() {
			_ = os.RemoveAll(e.store.JobsDir())
			close(removed)
		})
	}
	if _, err := e.adapter.Admit(context.Background(), e.verifiedJob(1, "system.info")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-removed:
	case <-time.After(15 * time.Second):
		t.Fatal("execute hook never ran")
	}
	// The worker is now retrying the terminal persist against a
	// missing directory; it must not re-execute. Recreate the
	// directory so the retry can land (still exactly one call).
	if err := os.MkdirAll(e.store.JobsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	rec := e.waitAudited(t, managedJobID(1))
	if rec.State != jobstate.StateCompleted {
		t.Errorf("state = %q, want completed after retry", rec.State)
	}
	if e.fake.calls.Load() != 1 {
		t.Errorf("calls = %d, want exactly 1 (persist retry never re-executes)", e.fake.calls.Load())
	}
	if entries := auditForJob(readManagedAudit(t, e.auditPath), managedJobID(1)); len(entries) != 1 {
		t.Errorf("audit entries = %d, want 1", len(entries))
	}
}

func TestManagedCrashW5AndW6ViaWorkerHook(t *testing.T) {
	run := func(t *testing.T, panicAt string, wantEntries int) {
		t.Helper()
		e := newManagedEnv(t, jobstate.Config{})
		panicHook := func() { panic("simulated crash") }
		if panicAt == "terminal" {
			e.adapter.afterTerminalHook = panicHook
		} else {
			e.adapter.afterAuditAppendHook = panicHook
		}
		if _, err := e.adapter.Admit(context.Background(), e.verifiedJob(1, "system.info")); err != nil {
			t.Fatal(err)
		}
		// The worker recovers the hook panic and abandons the
		// sequence at its durable state (store degraded marks
		// the abandonment).
		waitForCond(t, "worker abandonment", func() bool { return e.store.Degraded() })
		e.adapter.Close()
		_ = e.auditLog.Close()
		// Restart: reopen the real store and run recovery with
		// a fresh real audit log handle.
		store2, err := jobstate.Open(jobstate.Config{
			StateDir: e.stateDir, MachineID: managedMachineID, Stderr: e.stderr,
		})
		if err != nil {
			t.Fatal(err)
		}
		alog2, err := audit.Open(e.auditPath, audit.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = alog2.Close() }()
		err = store2.Recover(jobstate.RecoveryConfig{
			AuditLogPath: e.auditPath, AuditMaxFiles: 5, AgentVersion: "0.1.0-test",
			Append: func(d jobstate.DeliveryAudit) error { return alog2.Write(convertDeliveryAudit(d)) },
		})
		if err != nil {
			t.Fatalf("Recover after %s crash: %v", panicAt, err)
		}
		entries := auditForJob(readManagedAudit(t, e.auditPath), managedJobID(1))
		if len(entries) != wantEntries {
			t.Errorf("after %s crash + recovery: audit entries = %d, want %d (%+v)",
				panicAt, len(entries), wantEntries, entries)
		}
		rec, _ := store2.Get(managedJobID(1))
		if rec == nil || rec.State != jobstate.StateCompleted || !rec.AuditRecorded {
			t.Errorf("recovered record = %+v, want completed+audited", rec)
		}
		if e.fake.calls.Load() != 1 {
			t.Errorf("calls = %d, want exactly 1 across the crash", e.fake.calls.Load())
		}
	}
	t.Run("W5 after terminal persist before audit", func(t *testing.T) { run(t, "terminal", 1) })
	t.Run("W6 after audit append before flag", func(t *testing.T) { run(t, "audit", 1) })
}

// CI correction round 3: a successful terminal persist in
// complete() lifts a degradation latched by an earlier
// transient failure (e.g. MarkRunning), not only failures
// seen by complete's own retry loop — otherwise the store
// stays degraded forever and every redelivery wedges.
func TestManagedCompleteClearsDegraded(t *testing.T) {
	e := newManagedEnv(t, jobstate.Config{})
	job := e.verifiedJob(1, "system.info")
	if _, err := e.store.DecideAndPersist(jobstate.Input{
		JobID:            job.JobID,
		MachineID:        job.MachineID,
		CommandID:        job.CommandID,
		Nonce:            job.Nonce,
		PayloadSHA256:    job.PayloadSHA256,
		SignerKeyID:      job.SignerKeyID,
		CatalogueVersion: 1,
		IssuedAt:         job.IssuedAt,
		ExpiresAt:        job.ExpiresAt,
	}, 0); err != nil {
		t.Fatalf("DecideAndPersist: %v", err)
	}
	if err := e.store.MarkRunning(job.JobID); err != nil {
		t.Fatalf("MarkRunning: %v", err)
	}
	e.store.MarkDegraded()
	if !e.store.Degraded() {
		t.Fatal("store not degraded after MarkDegraded")
	}
	nowStr := time.Now().UTC().Format(time.RFC3339)
	outcome := runner.JobOutcome{
		Result: runner.Result{
			JobID:        job.JobID,
			Status:       "success",
			ExitCode:     0,
			StartedAt:    nowStr,
			FinishedAt:   nowStr,
			Data:         json.RawMessage(`{"os":"linux"}`),
			AgentVersion: "0.1.0-test",
		},
		Event:            "execution",
		CatalogueVersion: 1,
		SignerKeyID:      job.SignerKeyID,
		ParameterNames:   []string{},
		ParametersSHA256: job.PayloadSHA256,
		FinishedRaw:      time.Now(),
	}
	e.adapter.complete(context.Background(), job, outcome)
	if e.store.Degraded() {
		t.Fatal("store still degraded after successful terminal persist in complete()")
	}
	rec, ok := e.store.Get(job.JobID)
	if !ok || rec.State != jobstate.StateCompleted || !rec.AuditRecorded {
		t.Fatalf("record = %+v ok=%v, want completed+audited", rec, ok)
	}
}
