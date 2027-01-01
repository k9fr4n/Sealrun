package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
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

// helperJob is the fixed verified job both helper modes use.
func helperJob() jobs.VerifiedJob {
	now := time.Now().UTC().Truncate(time.Second)
	return jobs.VerifiedJob{
		JobID:            managedJobID(1),
		MachineID:        managedMachineID,
		CommandID:        "system.info",
		Parameters:       json.RawMessage(`{}`),
		IssuedAt:         now.Add(-time.Minute),
		ExpiresAt:        now.Add(9 * time.Minute),
		Nonce:            managedNonce(1),
		SignerKeyID:      strings.Repeat("c", 64),
		PayloadSHA256:    managedHash(1),
		CatalogueVersion: 1,
		EffectiveTimeout: 30 * time.Second,
		ReceivedAt:       now,
	}
}

// TestManagedCrashHelper is the subprocess entry point. In the
// normal suite (no "--" marker arguments) it returns at once.
// The parent test re-execs this test binary with
// "execute" (admit the job, block inside Execute, get killed)
// or "recover" (real lock reclaim + recovery + redelivery).
// It uses the real store, real audit log and the real runner
// job-mode pipeline; only the command is a counting fake.
func TestManagedCrashHelper(t *testing.T) {
	idx := -1
	for i, arg := range os.Args {
		if arg == "--" {
			idx = i
			break
		}
	}
	if idx < 0 || len(os.Args) < idx+3 {
		return
	}
	workDir := os.Args[idx+1]
	mode := os.Args[idx+2]
	stateDir := filepath.Join(workDir, "state")
	configDir := filepath.Join(workDir, "config")
	countPath := filepath.Join(workDir, "count.txt")

	lock, err := jobstate.AcquireLock(stateDir, jobstate.LockConfig{AgentVersion: "0.1.0-test"})
	if err != nil {
		t.Fatalf("helper %s: acquire lock: %v", mode, err)
	}
	defer lock.Release()

	store, err := jobstate.Open(jobstate.Config{StateDir: stateDir, MachineID: managedMachineID})
	if err != nil {
		t.Fatalf("helper %s: open store: %v", mode, err)
	}
	auditPath := filepath.Join(stateDir, paths.AuditLogFileName)
	alog, err := audit.Open(auditPath, audit.DefaultConfig())
	if err != nil {
		t.Fatalf("helper %s: open audit: %v", mode, err)
	}
	defer func() { _ = alog.Close() }()

	if mode == "recover" {
		rerr := store.Recover(jobstate.RecoveryConfig{
			AuditLogPath: auditPath, AuditMaxFiles: 5, AgentVersion: "0.1.0-test",
			Append: func(d jobstate.DeliveryAudit) error { return alog.Write(convertDeliveryAudit(d)) },
		})
		if rerr != nil {
			t.Fatalf("helper recover: %v", rerr)
		}
	}

	// Counting command: records each execution in count.txt.
	counting := &countingCmd{id: "system.info"}
	if mode == "execute" {
		counting.onExecute = func(ctx context.Context) (any, error) {
			n := 0
			if data, err := os.ReadFile(countPath); err == nil {
				n, _ = strconv.Atoi(strings.TrimSpace(string(data)))
			}
			if err := os.WriteFile(countPath, []byte(strconv.Itoa(n+1)), 0o600); err != nil {
				return nil, err
			}
			<-ctx.Done() // block mid-execution until the parent kills us
			return nil, ctx.Err()
		}
	} else {
		counting.data = map[string]any{"os": "test"}
	}
	registry := commands.NewRegistry()
	if err := registry.Register(counting); err != nil {
		t.Fatal(err)
	}
	runnerInst := runner.New(runner.Config{
		CataloguePath: filepath.Join(stateDir, paths.CatalogueFileName),
		TrustDir:      filepath.Join(configDir, paths.TrustDirName),
		PolicyPath:    filepath.Join(configDir, paths.PolicyFileName),
		StateDir:      stateDir,
		Registry:      registry,
		AgentVersion:  "0.1.0-test",
	})
	adapter := newManagedStore(store, runnerInst, alog, filepath.Join(configDir, paths.PolicyFileName), io.Discard)
	adapter.Start(context.Background())
	defer adapter.Close()

	admission, err := adapter.Admit(context.Background(), helperJob())
	if err != nil {
		t.Fatalf("helper %s: admit: %v", mode, err)
	}
	if mode == "execute" {
		if admission != jobs.Admitted {
			t.Fatalf("helper execute: admission = %v, want Admitted", admission)
		}
		// Block inside the test until killed mid-execution.
		<-time.After(72 * time.Hour)
		return
	}
	// Recover mode: the redelivery must be a known duplicate
	// carrying the interrupted result; write the evidence out.
	rec, ok := store.Get(managedJobID(1))
	if !ok {
		t.Fatalf("helper recover: record missing after recovery")
	}
	evidence := map[string]any{
		"admission":      fmt.Sprintf("%d", admission),
		"state":          rec.State,
		"audit_recorded": rec.AuditRecorded,
	}
	if rec.Result != nil {
		evidence["stored_status"] = rec.Result.Status
		if rec.Result.Error != nil {
			evidence["stored_message"] = rec.Result.Error.Message
			evidence["stored_code"] = rec.Result.Error.Code
		}
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "result.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func startManagedHelper(t *testing.T, workDir, mode string) *os.Process {
	t.Helper()
	bin, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	stderrFile, err := os.OpenFile(filepath.Join(workDir, "helper-"+mode+".stderr.log"),
		os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stderrFile.Close() })
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devnull.Close() }()
	proc, err := os.StartProcess(bin, []string{
		bin, "-test.run=^TestManagedCrashHelper$", "-test.v", "--", workDir, mode,
	}, &os.ProcAttr{Files: []*os.File{devnull, stderrFile, stderrFile}})
	if err != nil {
		t.Fatalf("start helper %s: %v", mode, err)
	}
	return proc
}

// TestManagedSubprocessKillRestart is the true kill/restart
// proof: a child process is killed mid-execution with a durable
// running record; a restarted child reclaims the dead owner's
// lock, recovers the job to interrupted (never re-executed),
// and a redelivery returns the interrupted result as a known
// duplicate with exactly one execution audit entry.
func TestManagedSubprocessKillRestart(t *testing.T) {
	workDir := t.TempDir()
	stateDir := filepath.Join(workDir, "state")
	configDir := filepath.Join(workDir, "config")
	trustDir := filepath.Join(configDir, paths.TrustDirName)
	if err := os.MkdirAll(trustDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, catPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	trustName := catalogue.KeyID(managedPub(catPriv)) + ".pub"
	if err := os.WriteFile(filepath.Join(trustDir, trustName),
		[]byte(base64.StdEncoding.EncodeToString(managedPub(catPriv))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commandsRaw := "[" + managedCommandRaw("system.info", `["linux","windows"]`, "read-only", 30) + "]"
	catEnv := signDSSE(t, catPriv, catalogue.PayloadType, managedCataloguePayload(1, commandsRaw))
	if err := os.WriteFile(filepath.Join(stateDir, paths.CatalogueFileName), catEnv, 0o600); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(configDir, paths.PolicyFileName)
	if err := os.WriteFile(policyPath,
		[]byte(managedPolicyYAML("read-only", []string{"system.info"}, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = policyPath

	recordPath := filepath.Join(stateDir, jobstate.JobsDirName, managedJobID(1)+".json")
	readState := func() string {
		data, err := os.ReadFile(recordPath)
		if err != nil {
			return ""
		}
		var rec struct {
			State string `json:"state"`
		}
		if err := json.Unmarshal(data, &rec); err != nil {
			return ""
		}
		return rec.State
	}
	readCount := func() string {
		data, err := os.ReadFile(filepath.Join(workDir, "count.txt"))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(data))
	}

	proc := startManagedHelper(t, workDir, "execute")
	waitForCond(t, "child entered Execute with durable running record", func() bool {
		return readCount() == "1" && readState() == jobstate.StateRunning
	})
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill child: %v", err)
	}
	_, _ = proc.Wait()
	if state := readState(); state != jobstate.StateRunning {
		t.Fatalf("durable state after kill = %q, want running", state)
	}

	proc2 := startManagedHelper(t, workDir, "recover")
	done := make(chan error, 1)
	go func() {
		_, err := proc2.Wait()
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("recover helper failed: %v (see helper-recover.stderr.log)", err)
		}
	case <-time.After(30 * time.Second):
		_ = proc2.Kill()
		<-done
		t.Fatalf("recover helper did not exit within deadline")
	}

	// Evidence: interrupted record, exact synthesised message,
	// exactly one execution, exactly one audit entry.
	store, err := jobstate.Open(jobstate.Config{StateDir: stateDir, MachineID: managedMachineID})
	if err != nil {
		t.Fatal(err)
	}
	rec, ok := store.Get(managedJobID(1))
	if !ok || rec.State != jobstate.StateInterrupted {
		t.Fatalf("record = %+v ok=%v, want interrupted", rec, ok)
	}
	if rec.Result == nil || rec.Result.Error == nil ||
		rec.Result.Error.Message != jobstate.InterruptedResultMessage ||
		rec.Result.Error.Code != "execution_failed" || rec.Result.Status != "failed" || rec.Result.ExitCode != 1 {
		t.Errorf("interrupted result wrong: %+v", rec.Result)
	}
	if got := readCount(); got != "1" {
		t.Errorf("execution count after restart = %q, want still 1 (never re-executed)", got)
	}
	entries := auditForJob(readManagedAudit(t, filepath.Join(stateDir, paths.AuditLogFileName)), managedJobID(1))
	if len(entries) != 1 || entries[0].Event != "execution" || entries[0].ReasonCode != "execution_failed" {
		t.Errorf("audit entries = %+v, want exactly one execution/execution_failed", entries)
	}
	evidenceData, err := os.ReadFile(filepath.Join(workDir, "result.json"))
	if err != nil {
		t.Fatalf("recover helper evidence missing: %v", err)
	}
	var evidence map[string]any
	if err := json.Unmarshal(evidenceData, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence["admission"] != fmt.Sprintf("%d", jobs.DuplicateKnown) {
		t.Errorf("redelivery admission = %v, want DuplicateKnown (%d)", evidence["admission"], jobs.DuplicateKnown)
	}
	if evidence["stored_message"] != jobstate.InterruptedResultMessage {
		t.Errorf("redelivered stored message = %v, want interrupted synthesis", evidence["stored_message"])
	}
}
