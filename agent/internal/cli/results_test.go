package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/cataloguesync"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/jobs"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/results"
	"github.com/sealrun/sealrun-agent/agent/internal/runner"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// --- output cap (managed min(policy, 512 KiB); standalone unchanged)

func TestApplyManagedOutputCapTable(t *testing.T) {
	outcome := runner.JobOutcome{Result: runner.Result{
		Status: "success", ExitCode: 0,
		Data: json.RawMessage(`{"blob":"` + strings.Repeat("x", managedDataCapBytes) + `"}`),
	}}
	applyManagedOutputCap(&outcome)
	if outcome.Result.Status != "failed" || outcome.Result.ExitCode != 1 ||
		len(outcome.Result.Data) != 0 || outcome.Result.Error == nil ||
		outcome.Result.Error.Code != rejection.CodeOutputTooLarge {
		t.Errorf("over-cap success not transformed: %+v err=%+v", outcome.Result, outcome.Result.Error)
	}
	small := outcome
	small.Result = runner.Result{Status: "success", ExitCode: 0, Data: json.RawMessage(`{"os":"linux"}`)}
	applyManagedOutputCap(&small)
	if small.Result.Status != "success" {
		t.Errorf("under-cap success transformed: %+v", small.Result)
	}
	failed := runner.JobOutcome{Result: runner.Result{
		Status: "failed", ExitCode: 1,
		Data:  json.RawMessage(`{"blob":"` + strings.Repeat("x", managedDataCapBytes) + `"}`),
		Error: &runner.ResultError{Code: "execution_failed", Message: "command execution failed"},
	}}
	applyManagedOutputCap(&failed)
	if failed.Result.Status != "failed" || failed.Result.Error.Code != "execution_failed" {
		t.Errorf("non-success outcome altered: %+v", failed.Result)
	}
}

func TestManagedOutputCapEndToEnd(t *testing.T) {
	// Serialised size of {"blob":"<pad>"} crosses 512 KiB at pad
	// 524288-12; pad just over the cap must become
	// output_too_large (failed/exit 1/data null) stored and
	// audited, under a 1 MiB policy cap.
	env := newManagedEnv(t, jobstate.Config{})
	env.fake.data = map[string]any{"blob": strings.Repeat("x", 600*1024)}
	if _, err := env.adapter.Admit(context.Background(), env.verifiedJob(1, "system.info")); err != nil {
		t.Fatal(err)
	}
	rec := env.waitAudited(t, managedJobID(1))
	if rec.State != jobstate.StateCompleted || rec.Result == nil ||
		rec.Result.Status != "failed" || rec.Result.ExitCode != 1 ||
		rec.Result.Error == nil || rec.Result.Error.Code != rejection.CodeOutputTooLarge ||
		len(rec.Result.Data) != 0 {
		t.Fatalf("over-cap record = %+v result=%+v", rec.State, rec.Result)
	}
	entries := auditForJob(readManagedAudit(t, env.auditPath), managedJobID(1))
	if len(entries) != 1 || entries[0].Event != "execution" || entries[0].Status != "failed" ||
		entries[0].ReasonCode != rejection.CodeOutputTooLarge || entries[0].ExitCode != 1 {
		t.Fatalf("over-cap audit = %+v, want one execution/failed/output_too_large/1", entries)
	}
}

// --- preflight signing-key refusal (exit 3 before polling)

func TestServePreflightInvalidSigningKeyExits3(t *testing.T) {
	_, stateDir, id, seams, calls := managedServeEnv(t)
	badPriv := append(ed25519.PrivateKey(nil), id.PrivateKey...)
	badPriv[0] ^= 0xff // seed corruption: derived pub differs
	bad := id
	seams.loadIdentity = func(string) (identity.Identity, error) {
		bad.PrivateKey = badPriv
		return bad, nil
	}
	_, stderr, code := runPhase2(t, []string{"serve"}, seams)
	if code != 3 {
		t.Fatalf("exit = %d, want 3 (stderr %q)", code, stderr)
	}
	if !strings.Contains(stderr, rejection.CodeIdentityInvalid) {
		t.Errorf("stderr %q must carry identity_invalid", stderr)
	}
	if calls.count() != 0 {
		t.Errorf("serveRun called despite invalid signing key")
	}
	if _, err := os.Stat(filepath.Join(stateDir, jobstate.LockDirName)); !os.IsNotExist(err) {
		t.Errorf("lock left behind after signing-key refusal")
	}
}

// --- poster over real mTLS (incl. wrong-CA classification)

func resultTestIdentity(t *testing.T, machineID string) identity.Identity {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	return identity.Identity{
		MachineID:   machineID,
		PrivateKey:  priv,
		PublicKey:   pub,
		Fingerprint: hex.EncodeToString(sum[:]),
	}
}

func startResultMTLSServer(t *testing.T, ca managedCA, handler http.Handler) *httptest.Server {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{mintManagedServerCert(t, ca)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS12,
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func resultTestClient(t *testing.T, serverURL string, ca managedCA, id identity.Identity) *transport.Client {
	t.Helper()
	der, leaf := mintManagedClientCert(t, ca, id)
	material := transport.Material{
		Identity: id,
		Certificate: tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  id.PrivateKey,
			Leaf:        leaf,
		},
		Leaf:   leaf,
		Bundle: []*x509.Certificate{ca.cert},
	}
	cfg := config.Config{
		Version: 1,
		Server:  config.Server{URL: serverURL, CAFingerprint: ca.fingerprint},
		Polling: config.Polling{
			HeartbeatIntervalSeconds:     60,
			JobPollIntervalSeconds:       30,
			CatalogueSyncIntervalSeconds: 300,
			RequestTimeoutSeconds:        10,
			BackoffInitialSeconds:        5,
			BackoffMaxSeconds:            300,
		},
	}
	client, err := transport.NewClient(cfg, material)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestTransportResultPosterOverMTLS(t *testing.T) {
	ca := makeManagedCA(t)
	id := resultTestIdentity(t, managedMachineID)
	jobID := managedJobID(1)
	var gotBody []byte
	var gotPath string
	server := startResultMTLSServer(t, ca, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = body
		gotPath = r.URL.Path
		var env struct {
			Payload string `json:"payload"`
		}
		_ = json.Unmarshal(body, &env)
		raw, _ := base64.StdEncoding.DecodeString(env.Payload)
		sum := sha256.Sum256(raw)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		fmt.Fprintf(w, `{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":"stored","server_time":"2026-12-29T10:00:03Z"}`,
			jobID, hex.EncodeToString(sum[:]))
	}))
	client := resultTestClient(t, server.URL, ca, id)
	poster := &transportResultPoster{client: client}
	envelope := signDSSE(t, id.PrivateKey, results.PayloadType, []byte(`{"probe":true}`))
	resp, err := poster.PostResult(context.Background(), jobID, envelope)
	if err != nil {
		t.Fatalf("PostResult: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if gotPath != "/v1/jobs/"+jobID+"/result" {
		t.Errorf("path = %q", gotPath)
	}
	if string(gotBody) != string(envelope) {
		t.Errorf("server received different bytes than the stored envelope")
	}
}

func TestTransportResultPosterWrongCAIsUntrusted(t *testing.T) {
	caPinned := makeManagedCA(t)
	caForeign := makeManagedCA(t)
	id := resultTestIdentity(t, managedMachineID)
	// Server presents a foreign-CA certificate; the client pins caPinned.
	server := startResultMTLSServer(t, caForeign, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	client := resultTestClient(t, server.URL, caPinned, id)
	poster := &transportResultPoster{client: client}
	envelope := signDSSE(t, id.PrivateKey, results.PayloadType, []byte(`{"probe":true}`))
	_, err := poster.PostResult(context.Background(), managedJobID(1), envelope)
	if !errors.Is(err, results.ErrUntrusted) {
		t.Fatalf("wrong-CA err = %v, want results.ErrUntrusted", err)
	}
}

// --- poller supervisor pause/resume

type countingJobsHandler struct {
	mu    sync.Mutex
	hits  int
	batch []byte
}

func (h *countingJobsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.hits++
	batch := h.batch
	h.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	_, _ = w.Write(batch)
}

func (h *countingJobsHandler) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits
}

func TestPollerSupervisorPausesAndResumesFetching(t *testing.T) {
	env := newManagedEnv(t, jobstate.Config{})
	ca := makeManagedCA(t)
	id := resultTestIdentity(t, managedMachineID)
	emptyBatch := []byte(fmt.Sprintf(
		`{"protocol_version":"1","server_time":%q,"jobs":[]}`,
		time.Now().UTC().Format(time.RFC3339)))
	jobsHandler := &countingJobsHandler{batch: emptyBatch}
	server := startResultMTLSServer(t, ca, jobsHandler)
	client := resultTestClient(t, server.URL, ca, id)
	// Real catalogue snapshot so the poller runs its full path.
	trustStore, err := catalogue.LoadTrustStore(filepath.Join(env.configDir, paths.TrustDirName))
	if err != nil {
		t.Fatal(err)
	}
	catEnvelope, err := catalogue.ReadEnvelopeFile(filepath.Join(env.stateDir, paths.CatalogueFileName))
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalogue.VerifyAndAccept(catEnvelope, trustStore, env.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	holder := &fakeSnapshotSource{snap: &cataloguesync.Snapshot{
		Catalogue: cat, Version: cat.Version, PayloadSHA256: cat.PayloadSHA256, SignerKeyID: cat.SignerKeyID,
	}}
	cfg := config.Config{
		Version: 1,
		Server:  config.Server{URL: server.URL, CAFingerprint: ca.fingerprint},
		Polling: config.Polling{
			HeartbeatIntervalSeconds:     60,
			JobPollIntervalSeconds:       5,
			CatalogueSyncIntervalSeconds: 300,
			RequestTimeoutSeconds:        10,
			BackoffInitialSeconds:        5,
			BackoffMaxSeconds:            300,
		},
		Paths: config.Paths{StateDir: env.stateDir},
	}
	poller, err := jobs.NewPoller(jobs.Deps{
		Client:              client,
		Store:               env.adapter,
		Audit:               env.auditLog,
		MachineID:           managedMachineID,
		JobSigningPublicKey: managedPub(env.jobPriv),
		JobSigningKeyID:     catalogue.KeyID(managedPub(env.jobPriv)),
		Holder:              holder,
		Registry:            env.registry,
		PolicyPath:          env.policyPath,
		Config:              cfg,
		Stderr:              env.stderr,
		GOOS:                runtime.GOOS,
	})
	if err != nil {
		t.Fatal(err)
	}
	loop := &managedLoop{
		poller:    poller,
		adapter:   env.adapter,
		store:     env.store,
		fetchWake: make(chan struct{}, 1),
	}
	loop.fetchPaused.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); loop.runPollerSupervisor(ctx) }()
	defer func() { cancel(); <-done }()

	// Bounded negative observation: while paused the supervisor
	// must never start the poller. 300ms is far longer than the
	// goroutine needs to (incorrectly) start its first poll,
	// which is immediate on Run.
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if jobsHandler.count() != 0 {
			t.Fatalf("jobs fetched while paused (%d hits)", jobsHandler.count())
		}
		time.Sleep(5 * time.Millisecond)
	}
	loop.setFetchPaused(false)
	waitForCond(t, "polling resumes", func() bool { return jobsHandler.count() >= 1 })
	loop.setFetchPaused(true)
}

// --- full managed loop: poll -> execute -> transmit -> ack

func TestManagedLoopTransmitsAcknowledgedResult(t *testing.T) {
	env := newManagedEnv(t, jobstate.Config{})
	ca := makeManagedCA(t)
	id := resultTestIdentity(t, managedMachineID)
	// Catalogue envelope bytes for the sync loop.
	catBytes, err := os.ReadFile(filepath.Join(env.stateDir, paths.CatalogueFileName))
	if err != nil {
		t.Fatal(err)
	}
	// One signed system.info job.
	now := time.Now().UTC().Truncate(time.Second)
	payload, err := json.Marshal(map[string]any{
		"protocol_version":  "1",
		"job_id":            managedJobID(1),
		"machine_id":        managedMachineID,
		"command_id":        "system.info",
		"parameters":        map[string]any{},
		"issued_at":         now.Add(-time.Minute).Format(time.RFC3339),
		"expires_at":        now.Add(9 * time.Minute).Format(time.RFC3339),
		"nonce":             managedNonce(1),
		"catalogue_version": 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	jobEnvelope := signDSSE(t, env.jobPriv, jobs.PayloadType, payload)
	batch := []byte(fmt.Sprintf(`{"protocol_version":"1","server_time":%q,"jobs":[%s]}`,
		now.Format(time.RFC3339), jobEnvelope))

	var mu sync.Mutex
	resultPosts := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/v1/catalogue":
			w.WriteHeader(200)
			_, _ = w.Write(catBytes)
		case r.URL.Path == "/v1/jobs":
			w.WriteHeader(200)
			_, _ = w.Write(batch)
		case strings.HasPrefix(r.URL.Path, "/v1/jobs/") && strings.HasSuffix(r.URL.Path, "/result"):
			body, _ := io.ReadAll(r.Body)
			var envJSON struct {
				Payload string `json:"payload"`
			}
			_ = json.Unmarshal(body, &envJSON)
			raw, _ := base64.StdEncoding.DecodeString(envJSON.Payload)
			sum := sha256.Sum256(raw)
			jobID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/jobs/"), "/result")
			mu.Lock()
			resultPosts++
			mu.Unlock()
			w.WriteHeader(200)
			fmt.Fprintf(w, `{"protocol_version":"1","job_id":%q,"result_sha256":%q,"status":"stored","server_time":%q}`,
				jobID, hex.EncodeToString(sum[:]), time.Now().UTC().Format(time.RFC3339))
		default:
			w.WriteHeader(404)
		}
	})
	server := startResultMTLSServer(t, ca, handler)
	client := resultTestClient(t, server.URL, ca, id)
	cfg := config.Config{
		Version: 1,
		Server:  config.Server{URL: server.URL, CAFingerprint: ca.fingerprint},
		Polling: config.Polling{
			HeartbeatIntervalSeconds:     60,
			JobPollIntervalSeconds:       5,
			CatalogueSyncIntervalSeconds: 300,
			RequestTimeoutSeconds:        10,
			BackoffInitialSeconds:        5,
			BackoffMaxSeconds:            300,
		},
		Paths: config.Paths{StateDir: env.stateDir},
	}
	pre := &managedPreflight{
		store:     env.store,
		machineID: managedMachineID,
		jobPub:    managedPub(env.jobPriv),
		jobKeyID:  catalogue.KeyID(managedPub(env.jobPriv)),
		identity:  id,
	}
	deps := transport.ServeDeps{
		Client:    client,
		Audit:     env.auditLog,
		Config:    cfg,
		StateDir:  env.stateDir,
		ConfigDir: env.configDir,
		Stderr:    env.stderr,
	}
	counting := env.fake
	register := func(_ string, reg *commands.Registry) error {
		return reg.Register(counting)
	}
	built, err := buildManagedLoop(deps, pre, register)
	if err != nil {
		t.Fatalf("buildManagedLoop: %v", err)
	}
	loop, ok := built.(*managedLoop)
	if !ok {
		t.Fatalf("built loop type %T, want *managedLoop", built)
	}
	if loop.transmitter == nil {
		t.Fatal("managed loop has no transmitter")
	}
	built.StartupLoad()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx) }()
	defer func() { cancel(); <-done }()

	waitForCond(t, "result acknowledged in record", func() bool {
		rec, ok := env.store.Get(managedJobID(1))
		return ok && rec.ResultAckedAt != nil
	})
	// Entry deletion follows the ack persist (audit append in
	// between); wait for it rather than racing the loop.
	waitForCond(t, "queue entry deleted after ack", func() bool {
		_, err := os.Stat(filepath.Join(env.stateDir, results.DirName, managedJobID(1)+".json"))
		return os.IsNotExist(err)
	})
	mu.Lock()
	posts := resultPosts
	mu.Unlock()
	if posts != 1 {
		t.Errorf("result POSTs = %d, want 1", posts)
	}
	entries := auditForJob(readManagedAudit(t, env.auditPath), managedJobID(1))
	var executions, transmissions int
	for _, ev := range entries {
		switch ev.Event {
		case "execution":
			executions++
		case "result_transmission":
			transmissions++
			if ev.Status != "success" || ev.ReasonCode != "" || ev.ExitCode != 0 ||
				ev.SignerKeyID != id.Fingerprint || len(ev.ParameterNames) != 0 {
				t.Errorf("transmission audit wrong: %+v", ev)
			}
		}
	}
	if executions != 1 || transmissions != 1 {
		t.Errorf("execution=%d transmission=%d entries, want 1/1 (%+v)", executions, transmissions, entries)
	}
	if counting.calls.Load() != 1 {
		t.Errorf("executions = %d, want 1", counting.calls.Load())
	}
}
