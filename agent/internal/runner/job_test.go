package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const jobTestID = "33333333-3333-4333-8333-333333333333"

func jobReq(commandID string, params string) JobRequest {
	if params == "" {
		params = "{}"
	}
	return JobRequest{
		JobID:      jobTestID,
		CommandID:  commandID,
		Parameters: json.RawMessage(params),
	}
}

func TestRunJobSuccessUsesVerifiedJobIDAndAuditFields(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	var beforeExecuteRan atomic.Bool
	fake := &fakeCommand{id: "system.info", data: map[string]any{"os": "test"}}
	fake.onExecute = func(ctx context.Context) (any, error) {
		if !beforeExecuteRan.Load() {
			t.Errorf("Execute ran before BeforeExecute callback")
		}
		return map[string]any{"os": "test"}, nil
	}
	r := New(f.config(registryWith(t, fake), "{}"))
	req := jobReq("system.info", "{}")
	req.BeforeExecute = func() error {
		beforeExecuteRan.Store(true)
		return nil
	}
	out := r.RunJob(context.Background(), req)
	if out.Result.JobID != jobTestID {
		t.Errorf("envelope job_id = %q, want verified %q", out.Result.JobID, jobTestID)
	}
	assertEnvelope(t, out.Result, "success", 0, "")
	if out.Event != "execution" {
		t.Errorf("event = %q, want execution", out.Event)
	}
	if out.CatalogueVersion != 1 {
		t.Errorf("catalogue_version = %d, want 1", out.CatalogueVersion)
	}
	if want := catalogue.KeyID(pubOf(f.priv)); out.SignerKeyID != want {
		t.Errorf("signer = %q, want %q", out.SignerKeyID, want)
	}
	if len(out.ParameterNames) != 0 {
		t.Errorf("parameter_names = %v, want []", out.ParameterNames)
	}
	sum := sha256.Sum256([]byte("{}"))
	if out.ParametersSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("parameters_sha256 = %q, want hash of {}", out.ParametersSHA256)
	}
	if out.DurationMs < 0 || out.FinishedRaw.IsZero() || out.AbortedBeforeExecute {
		t.Errorf("duration/finished/aborted = %d/%v/%v", out.DurationMs, out.FinishedRaw, out.AbortedBeforeExecute)
	}
	if fake.calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", fake.calls.Load())
	}
	// Job mode writes no audit entry itself (the caller does,
	// after persisting the terminal record).
	if _, err := os.Stat(f.auditPath()); !os.IsNotExist(err) {
		t.Errorf("job mode created an audit log at %s", f.auditPath())
	}
}

func TestRunJobBeforeExecuteFailureAborts(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	fake := &fakeCommand{id: "system.info", data: map[string]any{}}
	r := New(f.config(registryWith(t, fake), "{}"))
	req := jobReq("system.info", "{}")
	req.BeforeExecute = func() error { return errors.New("test: persist failed") }
	out := r.RunJob(context.Background(), req)
	if !out.AbortedBeforeExecute {
		t.Errorf("AbortedBeforeExecute = false, want true")
	}
	assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeJobStateInvalid)
	if fake.calls.Load() != 0 {
		t.Errorf("command executed despite BeforeExecute failure")
	}
	if out.Event != "rejection" || out.CatalogueVersion != 1 {
		t.Errorf("outcome = %+v, want rejection at verified catalogue 1", out)
	}
}

func TestRunJobPipelineRejections(t *testing.T) {
	t.Run("catalogue missing", func(t *testing.T) {
		f := newFixture(t)
		f.writeTrustValid(t)
		f.writeDefaultPolicy(t)
		fake := &fakeCommand{id: "system.info", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeCatalogueMissing)
		assertNotExecuted(t, fake)
		if out.CatalogueVersion != 0 || out.SignerKeyID != "" {
			t.Errorf("unverified catalogue fields = %d/%q, want 0/\"\"", out.CatalogueVersion, out.SignerKeyID)
		}
	})
	t.Run("command not in catalogue", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("other.cmd", "{}"))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeCommandNotInCatalogue)
		assertNotExecuted(t, fake)
	})
	t.Run("command not implemented", func(t *testing.T) {
		f := newFixture(t)
		f.writeTrustValid(t)
		raw := "[" + systemInfoRaw(`["linux","windows"]`, "read-only", 30) + "," +
			commandRaw("test.volumes", `["linux","windows"]`, "read-only", 30, emptySchemaRaw) + "]"
		f.writeCatalogue(t, 1, raw, f.priv)
		f.writePolicy(t, policyYAML([]string{"system.info", "test.volumes"}, 1, 30, 300, 1048576))
		fake := &fakeCommand{id: "system.info", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("test.volumes", "{}"))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeCommandNotImplemented)
		assertNotExecuted(t, fake)
		if out.CatalogueVersion != 1 {
			t.Errorf("catalogue_version = %d, want verified 1", out.CatalogueVersion)
		}
	})
	t.Run("platform not supported", func(t *testing.T) {
		f := newFixture(t)
		f.writeTrustValid(t)
		other := `["windows"]`
		if runtime.GOOS == "windows" {
			other = `["linux"]`
		}
		f.writeCatalogue(t, 1, "["+systemInfoRaw(other, "read-only", 30)+"]", f.priv)
		f.writeDefaultPolicy(t)
		fake := &fakeCommand{id: "system.info", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodePlatformNotSupported)
		assertNotExecuted(t, fake)
	})
	t.Run("policy not allowed", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		f.writePolicy(t, policyYAML([]string{}, 1, 30, 300, 1048576))
		fake := &fakeCommand{id: "system.info", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodePolicyCommandNotAllowed)
		assertNotExecuted(t, fake)
	})
	t.Run("sensitive refused in read-only mode", func(t *testing.T) {
		f := newFixture(t)
		f.writeTrustValid(t)
		f.writeCatalogue(t, 1, "["+commandRaw("test.sensitive", `["linux","windows"]`, "sensitive", 30, emptySchemaRaw)+"]", f.priv)
		f.writePolicy(t, policyYAML([]string{"test.sensitive"}, 1, 30, 300, 1048576))
		fake := &fakeCommand{id: "test.sensitive", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("test.sensitive", "{}"))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodePolicySensitiveNotAuthorised)
		assertNotExecuted(t, fake)
		if out.Event != "rejection" {
			t.Errorf("event = %q, want rejection (never execution)", out.Event)
		}
	})
	t.Run("sensitive refused in operate mode", func(t *testing.T) {
		f := newFixture(t)
		f.writeTrustValid(t)
		f.writeCatalogue(t, 1, "["+commandRaw("test.sensitive", `["linux","windows"]`, "sensitive", 30, emptySchemaRaw)+"]", f.priv)
		f.writePolicy(t, "version: 1\nmode: operate\nallowed_commands:\n  - test.sensitive\nlimits:\n  max_parallel_jobs: 1\n  default_timeout_seconds: 30\n  max_timeout_seconds: 300\n  max_output_bytes: 1048576\n")
		fake := &fakeCommand{id: "test.sensitive", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("test.sensitive", "{}"))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodePolicySensitiveNotAuthorised)
		assertNotExecuted(t, fake)
	})
	t.Run("parameters invalid", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("system.info", `{"x":1}`))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeParametersInvalid)
		assertNotExecuted(t, fake)
	})
	t.Run("catalogue rollback carries verified fields", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		f.writeCatalogue(t, 2, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
		fake := &fakeCommand{id: "system.info", data: map[string]any{"ok": true}}
		r := New(f.config(registryWith(t, fake), "{}"))
		// Standalone Run opens the audit log; Windows cannot
		// unlink it while open, so close the runner at subtest end.
		defer func() { _ = r.Close() }()
		_ = r.Run(context.Background(), "system.info") // accepts v2 (standalone)
		f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
		out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeCatalogueRollback)
		if out.CatalogueVersion != 1 {
			t.Errorf("rollback catalogue_version = %d, want attempted verified 1", out.CatalogueVersion)
		}
		if want := catalogue.KeyID(pubOf(f.priv)); out.SignerKeyID != want {
			t.Errorf("rollback signer = %q, want %q", out.SignerKeyID, want)
		}
	})
}

func TestRunJobAntiRollbackAdvancesOnPolicyRefusal(t *testing.T) {
	f := newFixture(t)
	f.writeTrustValid(t)
	f.writeCatalogue(t, 2, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
	f.writePolicy(t, policyYAML([]string{}, 1, 30, 300, 1048576)) // refuses everything
	fake := &fakeCommand{id: "system.info", data: map[string]any{}}
	r := New(f.config(registryWith(t, fake), "{}"))
	out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
	assertEnvelope(t, out.Result, "rejected", 3, rejection.CodePolicyCommandNotAllowed)
	statePath := filepath.Join(f.stateDir, "catalogue-state.json")
	data, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("catalogue state after policy refusal: %v", err)
	}
	var state struct {
		LastAcceptedVersion uint64 `json:"last_accepted_version"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if state.LastAcceptedVersion != 2 {
		t.Errorf("anti-rollback not advanced on policy refusal: version = %d, want 2", state.LastAcceptedVersion)
	}
	// And v1 is now a rollback.
	f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
	f.writeDefaultPolicy(t)
	out = r.RunJob(context.Background(), jobReq("system.info", "{}"))
	assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeCatalogueRollback)
}

func TestRunJobTimeoutCapShortensNeverLengthens(t *testing.T) {
	blockUntilDone := func(deadlineSeen *atomic.Int64) func(ctx context.Context) (any, error) {
		return func(ctx context.Context) (any, error) {
			if dl, ok := ctx.Deadline(); ok {
				deadlineSeen.Store(time.Until(dl).Milliseconds())
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
	}
	t.Run("verified timeout cap shortens catalogue/policy bound", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t) // catalogue 30s, policy max 300s -> recomputed 30s
		var seen atomic.Int64
		fake := &fakeCommand{id: "system.info"}
		fake.onExecute = blockUntilDone(&seen)
		r := New(f.config(registryWith(t, fake), "{}"))
		req := jobReq("system.info", "{}")
		req.TimeoutCap = 120 * time.Millisecond
		out := r.RunJob(context.Background(), req)
		assertEnvelope(t, out.Result, "timeout", 1, rejection.CodeExecutionTimeout)
		if seen.Load() > 250 || seen.Load() <= 0 {
			t.Errorf("effective deadline at Execute = %dms, want ~120ms cap", seen.Load())
		}
	})
	t.Run("long verified cap never lengthens past catalogue/policy", func(t *testing.T) {
		f := newFixture(t)
		f.writeTrustValid(t)
		f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 1)+"]", f.priv)
		f.writeDefaultPolicy(t) // policy max 300s; catalogue max 1s -> recomputed 1s
		var seen atomic.Int64
		fake := &fakeCommand{id: "system.info"}
		fake.onExecute = blockUntilDone(&seen)
		r := New(f.config(registryWith(t, fake), "{}"))
		req := jobReq("system.info", "{}")
		req.TimeoutCap = 30 * time.Second
		out := r.RunJob(context.Background(), req)
		assertEnvelope(t, out.Result, "timeout", 1, rejection.CodeExecutionTimeout)
		if seen.Load() <= 500 || seen.Load() > 1500 {
			t.Errorf("effective deadline at Execute = %dms, want ~1000ms (catalogue bound, not 30s cap)", seen.Load())
		}
	})
}

func TestRunJobOutputTooLargeAndExecutionFailure(t *testing.T) {
	t.Run("output too large is a completed failure", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		f.writePolicy(t, policyYAML([]string{"system.info"}, 1, 30, 300, 1024))
		fake := &fakeCommand{id: "system.info", data: map[string]any{"blob": strings.Repeat("x", 4096)}}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
		assertEnvelope(t, out.Result, "failed", 1, rejection.CodeOutputTooLarge)
		if out.Event != "execution" {
			t.Errorf("event = %q, want execution (completed outcome)", out.Event)
		}
		// assertEnvelope above already checks the serialised
		// envelope carries `"data":null` on failure.
	})
	t.Run("execution failure", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", err: errors.New("boom")}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
		assertEnvelope(t, out.Result, "failed", 1, rejection.CodeExecutionFailed)
	})
	t.Run("command parameters_invalid after start is completed failure", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info",
			err: rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")}
		r := New(f.config(registryWith(t, fake), "{}"))
		out := r.RunJob(context.Background(), jobReq("system.info", "{}"))
		// Job mode: running is durable, so this is a completed
		// failed outcome, never a rejected record.
		assertEnvelope(t, out.Result, "failed", 1, rejection.CodeExecutionFailed)
		if out.Event != "execution" {
			t.Errorf("event = %q, want execution", out.Event)
		}
	})
}

func TestRunJobAuditCheckAndLimitsFailures(t *testing.T) {
	t.Run("audit check failure refuses execution", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		req := jobReq("system.info", "{}")
		req.AuditCheck = func() error { return errors.New("test: audit closed") }
		out := r.RunJob(context.Background(), req)
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeAuditUnavailable)
		assertNotExecuted(t, fake)
	})
	t.Run("audit setlimits failure refuses execution", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]any{}}
		r := New(f.config(registryWith(t, fake), "{}"))
		req := jobReq("system.info", "{}")
		req.AuditSetLimits = func(cfg audit.Config) error { return errors.New("test: closed") }
		out := r.RunJob(context.Background(), req)
		assertEnvelope(t, out.Result, "rejected", 3, rejection.CodeAuditUnavailable)
		assertNotExecuted(t, fake)
	})
}

func TestRunJobRegistryOutputCap(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": strings.Repeat("x", 16384)}}
	out := New(f.config(registryWith(t, fake), "{}")).RunJob(context.Background(), jobReq("system.info", "{}"))
	assertEnvelope(t, out.Result, "failed", 1, rejection.CodeOutputTooLarge)
	if out.Result.Data != nil {
		t.Errorf("data = %s", out.Result.Data)
	}
}
