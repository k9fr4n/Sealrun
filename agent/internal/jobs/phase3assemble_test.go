//go:build linux || windows

package jobs

// Production security tests, assembled positive control at the
// achievable CI level: a job-signing-key-bearing server job for
// the sensitive command travels the real poller pipeline
// (envelope, catalogue, policy, operator authorisation,
// replay reservation), the real sensitive executor (durable
// admission, dispatch intent, terminal persistence, audit),
// a real helper client transport, and a real helper server
// (independent re-verification, allowlist, replay store,
// hash-chained audit) to a recording fixture controller that
// stands in for the restarted service. The restart counter on
// that controller is the non-execution oracle for the replay
// and helper-unavailable legs that follow.
//
// Named approximations (honest limits, not hidden): peer
// identities are injected through the internal test seams
// (the test process stands in for the agent and helper
// accounts), the controller is a recording fake rather than
// systemd or the SCM under installed supervision, and paths
// are temporary through internal constructors. The packaged
// binaries under real service accounts are proven by the
// packaging smoke suites; the live-system residuals are
// named in the production-status documentation.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/helper"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/servicerestart"
)

type phase3RecordingController struct {
	mu    sync.Mutex
	calls []string
}

func (c *phase3RecordingController) RestartService(_ context.Context, name string) helper.RestartOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, name)
	return helper.OutcomeRestarted
}

func (c *phase3RecordingController) recorded() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

func writePhase3HelperTrust(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
}

func TestPhase3AssembledServiceRestartThroughRealHelper(t *testing.T) {
	e := newEnv(t)
	setupServiceRestart(t, e)

	dir := t.TempDir()
	etcDir := filepath.Join(dir, "etc")
	stateDir := filepath.Join(dir, "var")
	for _, d := range []string{etcDir, stateDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	opPub := pubOf(operatorTestKey())
	anchorsPath := filepath.Join(etcDir, "operator-trust.json")
	writePhase3HelperTrust(t, anchorsPath, fmt.Sprintf(
		`{"anchors":[{"role":"operator","key_id":%q,"public_key":%q,"provisioned_at":"2026-01-01T00:00:00Z","revoked":false}]}`,
		keyIDOf(operatorTestKey()), base64.StdEncoding.EncodeToString(opPub)))
	allowlistPath := filepath.Join(etcDir, "allowlist.json")
	writePhase3HelperTrust(t, allowlistPath,
		`{"version":1,"machine_id":"`+e.id.MachineID+`","allowed_operations":["restart_service"],"allowed_services":["sshd"]}`)

	controller := &phase3RecordingController{}
	cfg := helper.Config{
		AnchorsPath:        anchorsPath,
		AllowlistPath:      allowlistPath,
		StatePath:          filepath.Join(stateDir, "state.json"),
		AuditPath:          filepath.Join(stateDir, "audit.log"),
		CreateStateMissing: true,
		Controller:         controller,
		Now:                e.nowFn,
	}
	applyPhase3Identities(t, &cfg, dir)

	server, err := helper.NewServer(cfg)
	if err != nil {
		t.Fatalf("helper NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx) }()
	helperUp := true
	stopHelper := func() {
		if !helperUp {
			return
		}
		helperUp = false
		cancel()
		<-serveErr
		server.Close()
	}
	defer stopHelper()

	storeDir := t.TempDir()
	jstore, err := jobstate.Open(jobstate.Config{
		StateDir:  storeDir,
		MachineID: e.id.MachineID,
		Now:       e.nowFn,
		Stderr:    e.stderr,
	})
	if err != nil {
		t.Fatalf("opening executor store: %v", err)
	}
	var enqueued []string
	exec, err := servicerestart.New(servicerestart.Config{
		Store:      jstore,
		Client:     phase3HelperClient(t, cfg),
		AuditWrite: e.faudit.Write,
		Enqueue: func(rec *jobstate.Record) error {
			enqueued = append(enqueued, rec.JobID)
			return nil
		},
		Now:          e.nowFn,
		Stderr:       e.stderr,
		AgentVersion: "phase3-assemble-test",
	})
	if err != nil {
		t.Fatalf("building executor: %v", err)
	}
	e.sensitiveNext = exec

	// Positive leg: exactly one dispatch, terminal success
	// persisted before transmission, one execution audit entry.
	authEnv := signRestartAuth(t, e, operatorTestKey(), nil)
	e.serveEnvelopes(t, restartJobEnvelope(t, e, "sshd", authEnv, nil))
	pollOnceExpect(t, e)
	if got := controller.recorded(); len(got) != 1 || got[0] != "sshd" {
		t.Fatalf("fixture controller calls = %v, want exactly [sshd]", got)
	}
	rec, ok := jstore.Get(jobID(1))
	if !ok || rec.State != jobstate.StateCompleted || rec.Result == nil ||
		rec.Result.Status != "success" || rec.Result.Error != nil ||
		string(rec.Result.Data) != `{"service_name":"sshd","action":"restart"}` {
		t.Fatalf("executor terminal record = %+v (found=%v)", rec, ok)
	}
	if rec.DispatchIntentAt == nil {
		t.Error("dispatch intent was not persisted before IPC")
	}
	events := e.faudit.snapshot()
	if len(events) != 1 || events[0].Event != "execution" || events[0].Status != "success" ||
		events[0].ReasonCode != "" || events[0].JobID != jobID(1) {
		t.Fatalf("audit events after positive leg = %+v, want one execution success", events)
	}
	if len(enqueued) != 1 || enqueued[0] != jobID(1) {
		t.Fatalf("enqueued transmissions = %v, want [%s]", enqueued, jobID(1))
	}

	// Replay leg: the same authorisation (same authorisation
	// id and nonce, rebound to a second job by the offline
	// signer) is refused at the agent replay reservation; the
	// fixture controller is untouched a second time.
	auth2 := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
		m["job_id"] = jobID(2)
	})
	job2 := restartJobEnvelope(t, e, "sshd", auth2, func(m map[string]any) {
		m["job_id"] = jobID(2)
		m["nonce"] = nonceFor(2)
	})
	e.serveEnvelopes(t, job2)
	pollOnceExpect(t, e)
	if got := controller.recorded(); len(got) != 1 {
		t.Fatalf("fixture controller calls after replay = %v, want still exactly one call", got)
	}
	events = e.faudit.snapshot()
	if len(events) != 2 || events[1].JobID != jobID(2) || events[1].ReasonCode != rejection.CodeOperatorAuthorisationReplayed {
		t.Fatalf("audit events after replay leg = %+v, want a replayed rejection for the second job", events)
	}

	// Helper-unavailable leg: with the helper stopped, a
	// fresh valid authorisation reaches the executor and
	// terminates helper_unavailable with no dispatch and no
	// fallback to agent-side execution.
	stopHelper()
	auth3 := signRestartAuth(t, e, operatorTestKey(), func(m map[string]any) {
		m["job_id"] = jobID(3)
		m["authorisation_id"] = "00000000-0000-4000-8000-0000000000d3"
		m["nonce"] = authNonce("restart-nonce-3")
	})
	job3 := restartJobEnvelope(t, e, "sshd", auth3, func(m map[string]any) {
		m["job_id"] = jobID(3)
		m["nonce"] = nonceFor(3)
	})
	e.serveEnvelopes(t, job3)
	pollOnceExpect(t, e)
	if got := controller.recorded(); len(got) != 1 {
		t.Fatalf("fixture controller calls after helper stop = %v, want still exactly one call", got)
	}
	rec3, ok := jstore.Get(jobID(3))
	if !ok || rec3.Result == nil || rec3.Result.Error == nil ||
		rec3.Result.Error.Code != rejection.CodeHelperUnavailable {
		t.Fatalf("helper-down terminal record = %+v (found=%v), want helper_unavailable", rec3, ok)
	}
	events = e.faudit.snapshot()
	foundUnavailable := false
	for _, ev := range events {
		if ev.JobID == jobID(3) && ev.ReasonCode == rejection.CodeHelperUnavailable {
			foundUnavailable = true
		}
	}
	if !foundUnavailable {
		t.Fatalf("audit events = %+v, want a helper_unavailable entry for the third job", events)
	}
	// The service name is a parameter value: it must appear
	// in no audit entry the agent wrote.
	for _, ev := range events {
		raw, _ := json.Marshal(ev)
		if strings.Contains(string(raw), "sshd") {
			t.Errorf("service name leaked into agent audit entry: %s", raw)
		}
	}
}
