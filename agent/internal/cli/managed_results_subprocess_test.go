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
	"io"
	"net/http"
	"net/http/httptest"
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
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/jobs"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/results"
	"github.com/sealrun/sealrun-agent/agent/internal/runner"
)

// helperPlainPoster is the subprocess helper's transport-boundary
// poster: plain loopback HTTP to the parent test server (the
// mTLS poster itself is proven in-process in results_test.go).
type helperPlainPoster struct {
	baseURL string
	client  *http.Client
}

func (p *helperPlainPoster) PostResult(ctx context.Context, jobID string, envelope []byte) (results.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		p.baseURL+"/v1/jobs/"+jobID+"/result", bytes.NewReader(envelope))
	if err != nil {
		return results.Response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return results.Response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	if err != nil {
		return results.Response{}, err
	}
	return results.Response{StatusCode: resp.StatusCode, Body: body, RetryAfter: resp.Header.Get("Retry-After")}, nil
}

func resultHelperJob(id identity.Identity, n int) jobs.VerifiedJob {
	now := time.Now().UTC().Truncate(time.Second)
	return jobs.VerifiedJob{
		JobID:            managedJobID(n),
		MachineID:        id.MachineID,
		CommandID:        "system.info",
		Parameters:       json.RawMessage(`{}`),
		IssuedAt:         now.Add(-time.Minute),
		ExpiresAt:        now.Add(9 * time.Minute),
		Nonce:            managedNonce(n),
		SignerKeyID:      strings.Repeat("c", 64),
		PayloadSHA256:    managedHash(n),
		CatalogueVersion: 1,
		EffectiveTimeout: 30 * time.Second,
		ReceivedAt:       now,
	}
}

// TestManagedResultsHelper is the subprocess entry point. The
// parent re-execs this test binary with phase1 (admit A/B/C,
// create D pending-in-record, block to be killed) or phase2
// (reconcile, duplicate check, drain, write evidence, exit).
// It uses the real store, real audit log, real runner pipeline,
// real transmitter and real queue files; only the transport and
// the command are test doubles.
func TestManagedResultsHelper(t *testing.T) {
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
	phase := os.Args[idx+2]
	stateDir := filepath.Join(workDir, "state")
	configDir := filepath.Join(workDir, "config")
	serverURLBytes, err := os.ReadFile(filepath.Join(workDir, "server.txt"))
	if err != nil {
		t.Fatalf("helper %s: read server url: %v", phase, err)
	}
	serverURL := strings.TrimSpace(string(serverURLBytes))

	lock, err := jobstate.AcquireLock(stateDir, jobstate.LockConfig{AgentVersion: "0.1.0-test"})
	if err != nil {
		t.Fatalf("helper %s: acquire lock: %v", phase, err)
	}
	defer lock.Release()

	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatalf("helper %s: identity: %v", phase, err)
	}
	store, err := jobstate.Open(jobstate.Config{StateDir: stateDir, MachineID: id.MachineID})
	if err != nil {
		t.Fatalf("helper %s: open store: %v", phase, err)
	}
	auditPath := filepath.Join(stateDir, paths.AuditLogFileName)
	alog, err := audit.Open(auditPath, audit.DefaultConfig())
	if err != nil {
		t.Fatalf("helper %s: open audit: %v", phase, err)
	}
	defer func() { _ = alog.Close() }()
	if rerr := store.Recover(jobstate.RecoveryConfig{
		AuditLogPath: auditPath, AuditMaxFiles: 5, AgentVersion: "0.1.0-test",
		Append: func(d jobstate.DeliveryAudit) error { return alog.Write(convertDeliveryAudit(d)) },
	}); rerr != nil {
		t.Fatalf("helper %s: recover: %v", phase, rerr)
	}

	counting := &countingCmd{id: "system.info", data: map[string]any{"os": "test"}}
	registry := commands.NewRegistry()
	if err := registry.Register(counting); err != nil {
		t.Fatal(err)
	}
	policyPath := filepath.Join(configDir, paths.PolicyFileName)
	runnerInst := runner.New(runner.Config{
		CataloguePath: filepath.Join(stateDir, paths.CatalogueFileName),
		TrustDir:      filepath.Join(configDir, paths.TrustDirName),
		PolicyPath:    policyPath,
		StateDir:      stateDir,
		Registry:      registry,
		AgentVersion:  "0.1.0-test",
	})
	adapter := newManagedStore(store, runnerInst, alog, policyPath, io.Discard)
	tx, err := results.NewTransmitter(results.Config{
		QueueDir:     filepath.Join(stateDir, results.DirName),
		MachineID:    id.MachineID,
		SigningKey:   id.PrivateKey,
		Poster:       &helperPlainPoster{baseURL: serverURL, client: &http.Client{}},
		Source:       &resultRecordSource{store: store},
		Ack:          store.MarkResultAcked,
		AuditAppend:  resultAuditAppender(alog, nil),
		AgentVersion: "0.1.0-test",
		Stderr:       os.Stderr,
	})
	if err != nil {
		t.Fatalf("helper %s: transmitter: %v", phase, err)
	}
	adapter.transmitter = tx
	if err := tx.Reconcile(); err != nil {
		t.Fatalf("helper %s: reconcile: %v", phase, err)
	}
	adapter.Start(context.Background())
	defer adapter.Close()

	waitTerminal := func(n int) {
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			if rec, ok := store.Get(managedJobID(n)); ok && rec.AuditRecorded {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("helper %s: job %d not terminal+audited", phase, n)
	}

	if phase == "phase1" {
		txCtx, txCancel := context.WithCancel(context.Background())
		txDone := make(chan struct{})
		go func() { defer close(txDone); tx.Run(txCtx) }()
		for _, n := range []int{1, 2, 3} {
			if _, err := adapter.Admit(context.Background(), resultHelperJob(id, n)); err != nil {
				t.Fatalf("helper phase1: admit %d: %v", n, err)
			}
			waitTerminal(n)
		}
		// Wait (in-process) until the conflict and the first
		// retryable attempt are durably processed, then stop the
		// transmitter before creating job 4 so its
		// pending-in-record state is stable (the loop's pending
		// retry would otherwise enqueue it): the crash window
		// between delivery audit and queue persist, frozen.
		deadline := time.Now().Add(30 * time.Second)
		for {
			stateA, _ := readHelperQueueState(filepath.Join(stateDir, results.DirName, managedJobID(1)+".json"))
			_, attemptsB := readHelperQueueState(filepath.Join(stateDir, results.DirName, managedJobID(2)+".json"))
			if stateA == "conflict" && attemptsB >= 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("helper phase1: conflict/first-attempt not processed (A=%q B attempts=%d)", stateA, attemptsB)
			}
			time.Sleep(5 * time.Millisecond)
		}
		txCancel()
		<-txDone
		// Job 4: terminal record + delivery audit, deliberately
		// no enqueue — the crash window between audit and queue
		// persist. Reconciliation must enqueue it after restart.
		job4 := resultHelperJob(id, 4)
		in := jobstate.Input{
			JobID: job4.JobID, MachineID: job4.MachineID, CommandID: job4.CommandID,
			Nonce: job4.Nonce, PayloadSHA256: job4.PayloadSHA256,
			SignerKeyID: job4.SignerKeyID, CatalogueVersion: 1,
			IssuedAt: job4.IssuedAt, ExpiresAt: job4.ExpiresAt,
		}
		if _, err := store.DecideAndPersist(in, 0); err != nil {
			t.Fatalf("helper phase1: accept 4: %v", err)
		}
		if err := store.MarkRunning(job4.JobID); err != nil {
			t.Fatalf("helper phase1: running 4: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		res := jobstate.Result{
			JobID:        job4.JobID,
			Status:       "success",
			ExitCode:     0,
			StartedAt:    now.Format(time.RFC3339),
			FinishedAt:   now.Format(time.RFC3339),
			Data:         json.RawMessage(`{"os":"test"}`),
			AgentVersion: "0.1.0-test",
		}
		if err := store.PersistTerminal(job4.JobID, res, 1); err != nil {
			t.Fatalf("helper phase1: terminal 4: %v", err)
		}
		paramsHash := sha256.Sum256([]byte("{}"))
		if err := alog.Write(convertDeliveryAudit(jobstate.DeliveryAudit{
			SchemaVersion:    2,
			TS:               now.Format(time.RFC3339Nano),
			JobID:            job4.JobID,
			Event:            "execution",
			CommandID:        "system.info",
			CatalogueVersion: 1,
			SignerKeyID:      job4.SignerKeyID,
			ParameterNames:   []string{},
			ParametersSHA256: hex.EncodeToString(paramsHash[:]),
			Status:           "success",
			ReasonCode:       "",
			ExitCode:         0,
			DurationMs:       0,
			AgentVersion:     "0.1.0-test",
		})); err != nil {
			t.Fatalf("helper phase1: audit 4: %v", err)
		}
		if err := store.MarkAuditRecorded(job4.JobID); err != nil {
			t.Fatalf("helper phase1: flag 4: %v", err)
		}
		// Signal readiness with a marker file (the parent polls
		// no state files while this process may still write),
		// then block until the parent kills us mid-schedule.
		if err := os.WriteFile(filepath.Join(workDir, "phase1-ready.txt"), []byte("ready\n"), 0o600); err != nil {
			t.Fatalf("helper phase1: marker: %v", err)
		}
		<-time.After(72 * time.Hour)
		return
	}

	// phase2: duplicate delivery of the conflicted job must not
	// re-sign or rewrite its entry; then drain B, C and the
	// pending-in-record D in FIFO order.
	aEntryPath := filepath.Join(stateDir, results.DirName, managedJobID(1)+".json")
	aBefore, err := os.ReadFile(aEntryPath)
	if err != nil {
		t.Fatalf("helper phase2: read conflict entry: %v", err)
	}
	admission, err := adapter.Admit(context.Background(), resultHelperJob(id, 1))
	if err != nil {
		t.Fatalf("helper phase2: duplicate admit: %v", err)
	}
	aAfter, err := os.ReadFile(aEntryPath)
	if err != nil {
		t.Fatalf("helper phase2: re-read conflict entry: %v", err)
	}
	go tx.Run(context.Background())
	deadline := time.Now().Add(60 * time.Second)
	acked := map[string]bool{}
	for time.Now().Before(deadline) {
		all := true
		for _, n := range []int{2, 3, 4} {
			rec, ok := store.Get(managedJobID(n))
			acked[managedJobID(n)] = ok && rec.ResultAckedAt != nil
			if !acked[managedJobID(n)] {
				all = false
			}
		}
		if all {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	evidence := map[string]any{
		"dup_admission":     fmt.Sprintf("%d", admission),
		"a_entry_unchanged": bytes.Equal(aBefore, aAfter),
		"acked2":            acked[managedJobID(2)],
		"acked3":            acked[managedJobID(3)],
		"acked4":            acked[managedJobID(4)],
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "evidence.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// readHelperQueueState reads one queue entry's state/attempts
// from disk (helper-side polling helper).
func readHelperQueueState(path string) (string, int) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", 0
	}
	var rec struct {
		State    string `json:"state"`
		Attempts int    `json:"attempts"`
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return "", 0
	}
	return rec.State, rec.Attempts
}

func startResultHelper(t *testing.T, workDir, phase string) *os.Process {
	t.Helper()
	bin, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	stderrFile, err := os.OpenFile(filepath.Join(workDir, "helper-"+phase+".stderr.log"),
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
		bin, "-test.run=^TestManagedResultsHelper$", "-test.v", "--", workDir, phase,
	}, &os.ProcAttr{Files: []*os.File{devnull, stderrFile, stderrFile}})
	if err != nil {
		t.Fatalf("start helper %s: %v", phase, err)
	}
	return proc
}

// TestManagedResultsSubprocessKillRestart is the true kill/restart
// proof over real files: phase 1 leaves a conflict entry, a
// backoff-pending retry head, a blocked queued entry and a
// pending-in-record result; the child is killed; phase 2 (fresh
// process, real lock reclaim + recovery + reconciliation) drains
// B/C/D in FIFO order with byte-identical retries while the
// conflict entry and its unacknowledged record are retained.
func TestManagedResultsSubprocessKillRestart(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(configDir, paths.PolicyFileName),
		[]byte(managedPolicyYAML("operate", []string{"system.info"}, 1)), 0o600); err != nil {
		t.Fatal(err)
	}

	var phase atomic.Int32
	phase.Store(1)
	var mu sync.Mutex
	type recordedPost struct {
		Phase  int32
		JobID  string
		Body   []byte
		Status int
	}
	var posts []recordedPost
	ackFor := func(jobID string, body []byte, status string) []byte {
		var env struct {
			Payload string `json:"payload"`
		}
		_ = json.Unmarshal(body, &env)
		raw, _ := base64.StdEncoding.DecodeString(env.Payload)
		sum := sha256.Sum256(raw)
		return []byte(fmt.Sprintf(
			`{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":%q,"server_time":"2026-12-29T10:00:03Z"}`,
			jobID, hex.EncodeToString(sum[:]), status))
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		jobID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/jobs/"), "/result")
		ph := phase.Load()
		status := 200
		var resp []byte
		switch {
		case ph == 1 && jobID == managedJobID(1):
			status = 409
			// Conflict ack names a different stored hash.
			resp = []byte(fmt.Sprintf(
				`{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":"duplicate","server_time":"2026-12-29T10:00:03Z"}`,
				jobID, strings.Repeat("f", 64)))
		case ph == 1:
			status = 500
			resp = []byte(`{}`)
		default:
			resp = ackFor(jobID, body, "stored")
		}
		mu.Lock()
		posts = append(posts, recordedPost{Phase: ph, JobID: jobID, Body: append([]byte(nil), body...), Status: status})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(resp)
	}))
	defer server.Close()
	if err := os.WriteFile(filepath.Join(workDir, "server.txt"), []byte(server.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	postsFor := func(phase int32, jobID string) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		var out [][]byte
		for _, p := range posts {
			if p.Phase == phase && p.JobID == jobID {
				out = append(out, p.Body)
			}
		}
		return out
	}
	phaseOrder := func(phase int32) []string {
		mu.Lock()
		defer mu.Unlock()
		var out []string
		for _, p := range posts {
			if p.Phase == phase {
				out = append(out, p.JobID)
			}
		}
		return out
	}
	auditPath := filepath.Join(stateDir, paths.AuditLogFileName)
	queuePath := func(n int) string {
		return filepath.Join(stateDir, results.DirName, managedJobID(n)+".json")
	}
	readQueueState := func(n int) (string, int) {
		data, err := os.ReadFile(queuePath(n))
		if err != nil {
			return "", -1
		}
		var rec struct {
			State    string `json:"state"`
			Attempts int    `json:"attempts"`
		}
		if err := json.Unmarshal(data, &rec); err != nil {
			t.Fatalf("queue entry %d unreadable: %v", n, err)
		}
		return rec.State, rec.Attempts
	}

	proc := startResultHelper(t, workDir, "phase1")
	// Wait on in-memory server observations plus the helper's
	// marker file only — no state-file polling while the child
	// may still write (Windows rename/interference safety, and
	// hosts where fsync-heavy pipelines are slow). The marker is
	// written after job 4's record is terminal+audited with the
	// transmitter stopped, so the pending-in-record state is
	// frozen; on-disk assertions happen after the kill.
	{
		deadline := time.Now().Add(60 * time.Second)
		for {
			_, markerErr := os.Stat(filepath.Join(workDir, "phase1-ready.txt"))
			if markerErr == nil &&
				len(postsFor(1, managedJobID(1))) >= 1 &&
				len(postsFor(1, managedJobID(2))) >= 1 {
				break
			}
			if time.Now().After(deadline) {
				stderrTail := ""
				if data, err := os.ReadFile(filepath.Join(workDir, "helper-phase1.stderr.log")); err == nil {
					text := string(data)
					if len(text) > 4000 {
						text = text[len(text)-4000:]
					}
					stderrTail = text
				}
				t.Fatalf("phase1 child did not reach ready state within 60s (posts: A=%d B=%d C=%d); helper stderr tail:\n%s",
					len(postsFor(1, managedJobID(1))), len(postsFor(1, managedJobID(2))),
					len(postsFor(1, managedJobID(3))), stderrTail)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	if err := proc.Kill(); err != nil {
		t.Fatalf("kill phase1 child: %v", err)
	}
	_, _ = proc.Wait()
	// Phase-1 durable state, read after the kill (no concurrent
	// writer): conflict retained, retry head with a persisted
	// attempt, job3 queued behind it untouched, job4 terminal
	// and audited but pending in its record with no entry.
	if stateA, _ := readQueueState(1); stateA != "conflict" {
		t.Fatalf("job1 entry phase1 = %q, want conflict", stateA)
	}
	if _, attemptsB := readQueueState(2); attemptsB < 1 {
		t.Fatalf("job2 attempts phase1 = %d, want >=1", attemptsB)
	}
	if stateC, attemptsC := readQueueState(3); stateC != "queued" || attemptsC != 0 {
		t.Fatalf("job3 entry phase1 = (%q,%d), want queued/0 behind retry head", stateC, attemptsC)
	}
	if n := len(postsFor(1, managedJobID(3))); n != 0 {
		t.Fatalf("job3 POSTs in phase1 = %d, want 0 (head-of-line)", n)
	}
	{
		data, err := os.ReadFile(filepath.Join(stateDir, jobstate.JobsDirName, managedJobID(4)+".json"))
		if err != nil {
			t.Fatalf("job4 record phase1: %v", err)
		}
		var rec struct {
			State         string  `json:"state"`
			AuditRecorded bool    `json:"audit_recorded"`
			ResultAckedAt *string `json:"result_acked_at"`
		}
		if err := json.Unmarshal(data, &rec); err != nil {
			t.Fatal(err)
		}
		if rec.State != "completed" || !rec.AuditRecorded || rec.ResultAckedAt != nil {
			t.Fatalf("job4 record phase1 = %+v, want completed+audited+unacked", rec)
		}
	}
	if _, err := os.Stat(queuePath(4)); !os.IsNotExist(err) {
		t.Fatalf("job4 entry exists in phase1 (err=%v), want pending-in-record only", err)
	}
	phase1B := postsFor(1, managedJobID(2))
	if len(phase1B) == 0 {
		t.Fatal("no phase1 body recorded for job2")
	}

	phase.Store(2)
	proc2 := startResultHelper(t, workDir, "phase2")
	done := make(chan error, 1)
	go func() { _, err := proc2.Wait(); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("phase2 helper failed: %v (see helper-phase2.stderr.log)", err)
		}
	case <-time.After(60 * time.Second):
		_ = proc2.Kill()
		<-done
		t.Fatalf("phase2 helper did not exit within deadline")
	}

	evidenceData, err := os.ReadFile(filepath.Join(workDir, "evidence.json"))
	if err != nil {
		t.Fatalf("phase2 evidence missing: %v", err)
	}
	var evidence map[string]any
	if err := json.Unmarshal(evidenceData, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence["dup_admission"] != fmt.Sprintf("%d", jobs.DuplicateKnown) {
		t.Errorf("duplicate admission = %v, want DuplicateKnown", evidence["dup_admission"])
	}
	if evidence["a_entry_unchanged"] != true {
		t.Errorf("duplicate delivery rewrote the conflict entry")
	}
	for _, n := range []int{2, 3, 4} {
		if evidence[fmt.Sprintf("acked%d", n)] != true {
			t.Errorf("job %d not acked in phase2", n)
		}
	}
	// FIFO drain in phase 2, conflict job untouched.
	wantOrder := []string{managedJobID(2), managedJobID(3), managedJobID(4)}
	gotOrder := phaseOrder(2)
	if len(gotOrder) != 3 || gotOrder[0] != wantOrder[0] || gotOrder[1] != wantOrder[1] || gotOrder[2] != wantOrder[2] {
		t.Errorf("phase2 order = %v, want %v", gotOrder, wantOrder)
	}
	phase2B := postsFor(2, managedJobID(2))
	if len(phase2B) == 0 || !bytes.Equal(phase1B[0], phase2B[0]) {
		t.Errorf("job2 envelope bytes differ across kill/restart")
	}
	// Durable end state.
	for _, n := range []int{2, 3, 4} {
		if _, err := os.Stat(queuePath(n)); !os.IsNotExist(err) {
			t.Errorf("acked job %d queue entry remains", n)
		}
	}
	if stateA, _ := readQueueState(1); stateA != "conflict" {
		t.Errorf("conflict entry after phase2 = %q, want retained conflict", stateA)
	}
	// Audit correlation across the restart: 4 delivery entries,
	// 1 conflict alarm, 3 ack successes.
	entries := readManagedAudit(t, auditPath)
	counts := map[string]int{}
	for _, ev := range entries {
		key := ev.Event + "/" + ev.JobID + "/" + ev.Status + "/" + ev.ReasonCode
		counts[key]++
	}
	for n := 1; n <= 4; n++ {
		if counts["execution/"+managedJobID(n)+"/success/"] != 1 {
			t.Errorf("delivery audit for job %d missing/wrong: %v", n, counts)
		}
	}
	if counts["result_transmission/"+managedJobID(1)+"/failed/job_state_invalid"] != 1 {
		t.Errorf("conflict alarm audit missing/wrong: %v", counts)
	}
	for _, n := range []int{2, 3, 4} {
		if counts["result_transmission/"+managedJobID(n)+"/success/"] != 1 {
			t.Errorf("ack audit for job %d missing/wrong: %v", n, counts)
		}
	}
}
