package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/catalogue"
	"github.com/k9fr4n/sealrun/agent/internal/commands"
	"github.com/k9fr4n/sealrun/agent/internal/commands/systeminfo"
	"github.com/k9fr4n/sealrun/agent/internal/policy"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

// --- fixture builder (tests only: signing happens here, never shipped) ---

const testPayloadType = catalogue.PayloadType

func testPAE(payloadType string, payload []byte) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append([]byte(b.String()), payload...)
}

type fixture struct {
	dir           string
	priv          ed25519.PrivateKey
	otherPriv     ed25519.PrivateKey
	cataloguePath string
	trustDir      string
	policyPath    string
	stateDir      string
}

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey {
	return priv.Public().(ed25519.PublicKey)
}

// newFixture creates a temp layout with explicit paths. Every test passes
// explicit temp paths via flags/config, so no test touches the default
// %ProgramData%, /etc/sealrun or /var/lib/sealrun locations.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	f := &fixture{
		dir:           dir,
		priv:          priv,
		otherPriv:     other,
		cataloguePath: filepath.Join(dir, "catalogue.json"),
		trustDir:      filepath.Join(dir, "trust"),
		policyPath:    filepath.Join(dir, "policy.yaml"),
		stateDir:      filepath.Join(dir, "state"),
	}
	if err := os.MkdirAll(f.trustDir, 0o755); err != nil {
		t.Fatalf("MkdirAll trust: %v", err)
	}
	if err := os.MkdirAll(f.stateDir, 0o755); err != nil {
		t.Fatalf("MkdirAll state: %v", err)
	}
	return f
}

const emptySchemaRaw = `{"type":"object","properties":{},"required":[],"additional_properties":false}`

func commandRaw(id, platforms, risk string, timeout int, schema string) string {
	return fmt.Sprintf(`{"id":%q,"platforms":%s,"risk":%q,"max_timeout_seconds":%d,"parameters":%s}`,
		id, platforms, risk, timeout, schema)
}

func systemInfoRaw(platforms, risk string, timeout int) string {
	return commandRaw("system.info", platforms, risk, timeout, emptySchemaRaw)
}

func payloadFor(version int, commandsRaw string) []byte {
	return []byte(fmt.Sprintf(`{"format_version":1,"version":%d,"issued_at":"2026-01-01T00:00:00Z","commands":%s}`,
		version, commandsRaw))
}

func signEnvelope(t *testing.T, priv ed25519.PrivateKey, payload []byte) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, testPAE(testPayloadType, payload))
	type signature struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}
	type envelope struct {
		PayloadType string      `json:"payloadType"`
		Payload     string      `json:"payload"`
		Signatures  []signature `json:"signatures"`
	}
	raw, err := json.Marshal(envelope{
		PayloadType: testPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []signature{{KeyID: catalogue.KeyID(pubOf(priv)), Sig: base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatalf("Marshal envelope: %v", err)
	}
	return raw
}

func (f *fixture) writeCatalogue(t *testing.T, version int, commandsRaw string, priv ed25519.PrivateKey) {
	t.Helper()
	env := signEnvelope(t, priv, payloadFor(version, commandsRaw))
	if err := os.WriteFile(f.cataloguePath, env, 0o644); err != nil {
		t.Fatalf("write catalogue: %v", err)
	}
}

func (f *fixture) writeTrustValid(t *testing.T) {
	t.Helper()
	content := base64.StdEncoding.EncodeToString(pubOf(f.priv)) + "\n"
	name := catalogue.KeyID(pubOf(f.priv)) + ".pub"
	if err := os.WriteFile(filepath.Join(f.trustDir, name), []byte(content), 0o644); err != nil {
		t.Fatalf("write trust: %v", err)
	}
}

func policyYAML(allowed []string, maxParallel, defaultTimeout, maxTimeout, maxOutput int) string {
	var b strings.Builder
	b.WriteString("version: 1\nmode: read-only\n")
	if len(allowed) == 0 {
		b.WriteString("allowed_commands: []\n")
	} else {
		b.WriteString("allowed_commands:\n")
		for _, id := range allowed {
			fmt.Fprintf(&b, "  - %s\n", id)
		}
	}
	fmt.Fprintf(&b, "limits:\n  max_parallel_jobs: %d\n  default_timeout_seconds: %d\n  max_timeout_seconds: %d\n  max_output_bytes: %d\n",
		maxParallel, defaultTimeout, maxTimeout, maxOutput)
	return b.String()
}

func (f *fixture) writePolicy(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(f.policyPath, []byte(content), 0o644); err != nil {
		t.Fatalf("write policy: %v", err)
	}
}

func (f *fixture) writeDefaultPolicy(t *testing.T) {
	t.Helper()
	f.writePolicy(t, policyYAML([]string{"system.info"}, 1, 30, 300, 1048576))
}

// setupValid writes a valid catalogue (system.info, linux+windows), a
// valid trust dir and the default policy.
func (f *fixture) setupValid(t *testing.T) {
	t.Helper()
	f.writeTrustValid(t)
	f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
	f.writeDefaultPolicy(t)
}

func (f *fixture) config(reg *commands.Registry, params string) Config {
	if params == "" {
		params = `{}`
	}
	return Config{
		CataloguePath: f.cataloguePath,
		TrustDir:      f.trustDir,
		PolicyPath:    f.policyPath,
		StateDir:      f.stateDir,
		Params:        json.RawMessage(params),
		Registry:      reg,
		GOOS:          runtime.GOOS,
	}
}

func (f *fixture) run(t *testing.T, reg *commands.Registry, commandID, params string) Result {
	t.Helper()
	return New(f.config(reg, params)).Run(context.Background(), commandID)
}

// --- fake commands ---

type fakeCommand struct {
	id        string
	data      any
	err       error
	calls     atomic.Int32
	onExecute func(ctx context.Context) (any, error)
}

func (f *fakeCommand) ID() string { return f.id }

func (f *fakeCommand) Execute(ctx context.Context, _ json.RawMessage) (any, error) {
	f.calls.Add(1)
	if f.onExecute != nil {
		return f.onExecute(ctx)
	}
	return f.data, f.err
}

func registryWith(t *testing.T, cmd commands.Command) *commands.Registry {
	t.Helper()
	reg := commands.NewRegistry()
	if err := reg.Register(cmd); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return reg
}

func marshalResult(t *testing.T, res Result) string {
	t.Helper()
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("Marshal result: %v", err)
	}
	if strings.Contains(string(raw), "\n") {
		t.Fatalf("result is not one line: %s", raw)
	}
	return string(raw)
}

func assertEnvelope(t *testing.T, res Result, wantStatus string, wantExit int, wantCode string) {
	t.Helper()
	if res.Status != wantStatus {
		t.Errorf("status = %q, want %q", res.Status, wantStatus)
	}
	if res.ExitCode != wantExit {
		t.Errorf("exit_code = %d, want %d", res.ExitCode, wantExit)
	}
	if res.Stdout != "" || res.Stderr != "" {
		t.Errorf("stdout/stderr = %q/%q, want empty", res.Stdout, res.Stderr)
	}
	raw := marshalResult(t, res)
	if wantCode == "" {
		if res.Error != nil {
			t.Errorf("error present on success: %+v", res.Error)
		}
		if strings.Contains(raw, `"error"`) {
			t.Errorf("success envelope contains error field: %s", raw)
		}
		return
	}
	if res.Error == nil {
		t.Fatalf("error absent, want code %q (raw %s)", wantCode, raw)
	}
	if res.Error.Code != wantCode {
		t.Errorf("error.code = %q, want %q", res.Error.Code, wantCode)
	}
	if wantMsg := fixedMessages[wantCode]; res.Error.Message != wantMsg {
		t.Errorf("error.message = %q, want %q", res.Error.Message, wantMsg)
	}
	if !strings.Contains(raw, `"data":null`) {
		t.Errorf("non-success envelope data is not null: %s", raw)
	}
}

func assertNotExecuted(t *testing.T, fake *fakeCommand) {
	t.Helper()
	if got := fake.calls.Load(); got != 0 {
		t.Errorf("command executed %d times, want 0", got)
	}
}

// --- envelope ---

func TestEnvelopeShapeAndOrder(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	reg := registryWith(t, fake)
	cfg := f.config(reg, `{}`)
	fixed := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	cfg.Now = func() time.Time { return fixed }
	cfg.NewJobID = func() (string, error) { return "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b", nil }
	res := New(cfg).Run(context.Background(), "system.info")
	assertEnvelope(t, res, "success", 0, "")
	raw := marshalResult(t, res)
	wantKeys := []string{`"job_id"`, `"status"`, `"exit_code"`, `"started_at"`, `"finished_at"`, `"stdout"`, `"stderr"`, `"data"`, `"agent_version"`}
	last := -1
	for _, key := range wantKeys {
		idx := strings.Index(raw, key)
		if idx < 0 {
			t.Errorf("envelope missing %s: %s", key, raw)
		} else if idx < last {
			t.Errorf("envelope key %s out of order: %s", key, raw)
		}
		if idx > last {
			last = idx
		}
	}
	if res.JobID != "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b" {
		t.Errorf("job_id = %q", res.JobID)
	}
	if res.StartedAt != "2026-12-28T10:00:00Z" || res.FinishedAt != "2026-12-28T10:00:00Z" {
		t.Errorf("timestamps = %q/%q", res.StartedAt, res.FinishedAt)
	}
	if res.AgentVersion != buildinfo.Version {
		t.Errorf("agent_version = %q, want %q", res.AgentVersion, buildinfo.Version)
	}

	// Rejection shape: error present with pinned code/message, data null.
	res2 := New(f.config(reg, `{"x":1}`)).Run(context.Background(), "system.info")
	assertEnvelope(t, res2, "rejected", 3, rejection.CodeParametersInvalid)
	raw2 := marshalResult(t, res2)
	if !strings.Contains(raw2, `"error":{"code":"parameters_invalid","message":"parameters do not match the declared schema"}`) {
		t.Errorf("rejection error shape: %s", raw2)
	}
}

func TestEnvelopeBackwardsClockClamped(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	cfg := f.config(registryWith(t, fake), `{}`)
	start := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	var calls atomic.Int32
	cfg.Now = func() time.Time {
		if calls.Add(1) == 1 {
			return start
		}
		return start.Add(-2 * time.Hour)
	}
	res := New(cfg).Run(context.Background(), "system.info")
	assertEnvelope(t, res, "success", 0, "")
	if res.FinishedAt != res.StartedAt {
		t.Errorf("finished_at %q != started_at %q after backwards step", res.FinishedAt, res.StartedAt)
	}
}

func TestUUIDv4Shape(t *testing.T) {
	for i := 0; i < 200; i++ {
		id, err := newUUIDv4()
		if err != nil {
			t.Fatalf("newUUIDv4: %v", err)
		}
		if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
			t.Fatalf("uuid shape %q", id)
		}
		if id[14] != '4' {
			t.Fatalf("uuid version nibble %q in %q", id[14], id)
		}
		switch id[19] {
		case '8', '9', 'a', 'b':
		default:
			t.Fatalf("uuid variant nibble %q in %q", id[19], id)
		}
		if strings.ToLower(id) != id {
			t.Fatalf("uuid not lowercase: %q", id)
		}
	}
}

func TestRandFailureZeroUUIDStateUntouched(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	stateDir := filepath.Join(f.dir, "never-created")
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	cfg := f.config(registryWith(t, fake), `{}`)
	cfg.StateDir = stateDir
	cfg.NewJobID = func() (string, error) { return "", fmt.Errorf("rand unavailable") }
	res := New(cfg).Run(context.Background(), "system.info")
	assertEnvelope(t, res, "failed", 1, rejection.CodeExecutionFailed)
	if res.JobID != zeroUUID {
		t.Errorf("job_id = %q, want zero UUID", res.JobID)
	}
	if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
		t.Errorf("state dir exists after rand failure (err %v)", err)
	}
	assertNotExecuted(t, fake)
}

// --- pipeline short-circuits ---

func tamperSignature(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read catalogue: %v", err)
	}
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	sig := env.Signatures[0].Sig
	repl := byte('A')
	if sig[0] == 'A' {
		repl = 'B'
	}
	env.Signatures[0].Sig = string(repl) + sig[1:]
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal tampered: %v", err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
}

func TestPipelineShortCircuits(t *testing.T) {
	bothPlatforms := `["linux","windows"]`
	storageBoth := commandRaw("storage.volumes", bothPlatforms, "read-only", 30, emptySchemaRaw)
	storageDarwin := commandRaw("storage.volumes", `["darwin"]`, "read-only", 30, emptySchemaRaw)
	runtimePlatform := fmt.Sprintf(`["%s"]`, runtime.GOOS)

	cases := []struct {
		name   string
		setup  func(t *testing.T, f *fixture)
		runID  string
		params string
		code   string
	}{
		{
			name: "catalogue missing",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				if err := os.Remove(f.cataloguePath); err != nil {
					t.Fatal(err)
				}
			},
			runID: "system.info", code: rejection.CodeCatalogueMissing,
		},
		{
			name: "catalogue invalid",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				if err := os.WriteFile(f.cataloguePath, []byte("not json"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			runID: "system.info", code: rejection.CodeCatalogueInvalid,
		},
		{
			name: "bad signature",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				tamperSignature(t, f.cataloguePath)
			},
			runID: "system.info", code: rejection.CodeCatalogueSignatureInvalid,
		},
		{
			name: "unknown key",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+systemInfoRaw(bothPlatforms, "read-only", 30)+"]", f.otherPriv)
				f.writeDefaultPolicy(t)
			},
			runID: "system.info", code: rejection.CodeCatalogueUnknownKey,
		},
		{
			name: "catalogue present trust empty",
			setup: func(t *testing.T, f *fixture) {
				f.writeCatalogue(t, 1, "["+systemInfoRaw(bothPlatforms, "read-only", 30)+"]", f.priv)
				f.writeDefaultPolicy(t)
				// trust dir left empty
			},
			runID: "system.info", code: rejection.CodeCatalogueUnknownKey,
		},
		{
			name: "trust malformed",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				if err := os.WriteFile(filepath.Join(f.trustDir, "bad.pub"), []byte("garbage\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			runID: "system.info", code: rejection.CodeTrustStoreInvalid,
		},
		{
			name: "rollback preseeded state",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				state := fmt.Sprintf(`{"last_accepted_version":2,"catalogue_sha256":%q,"signer_key_id":%q,"accepted_at":"2026-01-01T00:00:00Z"}`+"\n",
					strings.Repeat("0", 64), catalogue.KeyID(pubOf(f.priv)))
				if err := os.WriteFile(filepath.Join(f.stateDir, "catalogue-state.json"), []byte(state), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			runID: "system.info", code: rejection.CodeCatalogueRollback,
		},
		{
			name: "state invalid",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				if err := os.WriteFile(filepath.Join(f.stateDir, "catalogue-state.json"), []byte("garbage"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			runID: "system.info", code: rejection.CodeCatalogueStateInvalid,
		},
		{
			name: "not in catalogue",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+storageBoth+"]", f.priv)
				f.writePolicy(t, policyYAML([]string{"storage.volumes"}, 1, 30, 300, 1048576))
			},
			runID: "system.info", code: rejection.CodeCommandNotInCatalogue,
		},
		{
			name: "not implemented",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+commandRaw("storage.volumes", runtimePlatform, "read-only", 30, emptySchemaRaw)+"]", f.priv)
				f.writePolicy(t, policyYAML([]string{"storage.volumes"}, 1, 30, 300, 1048576))
			},
			runID: "storage.volumes", code: rejection.CodeCommandNotImplemented,
		},
		{
			name: "not implemented before platform",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+storageDarwin+"]", f.priv)
				f.writePolicy(t, policyYAML([]string{"storage.volumes"}, 1, 30, 300, 1048576))
			},
			runID: "storage.volumes", code: rejection.CodeCommandNotImplemented,
		},
		{
			name: "platform mismatch darwin only",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+systemInfoRaw(`["darwin"]`, "read-only", 30)+"]", f.priv)
				f.writeDefaultPolicy(t)
			},
			runID: "system.info", code: rejection.CodePlatformNotSupported,
		},
		{
			name: "policy missing",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				if err := os.Remove(f.policyPath); err != nil {
					t.Fatal(err)
				}
			},
			runID: "system.info", code: rejection.CodePolicyMissing,
		},
		{
			name: "policy invalid",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				f.writePolicy(t, "version: 99\nmode: read-only\nallowed_commands: []\n")
			},
			runID: "system.info", code: rejection.CodePolicyInvalid,
		},
		{
			name: "policy not allowed",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				f.writePolicy(t, policyYAML([]string{}, 1, 30, 300, 1048576))
			},
			runID: "system.info", code: rejection.CodePolicyCommandNotAllowed,
		},
		{
			name: "policy sensitive not authorised",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+systemInfoRaw(bothPlatforms, "sensitive", 30)+"]", f.priv)
				f.writeDefaultPolicy(t)
			},
			runID: "system.info", code: rejection.CodePolicySensitiveNotAuthorised,
		},
		{
			name:  "parameters invalid object",
			setup: func(t *testing.T, f *fixture) { f.setupValid(t) },
			runID: "system.info", params: `{"x":1}`, code: rejection.CodeParametersInvalid,
		},
		{
			name:  "parameters invalid array",
			setup: func(t *testing.T, f *fixture) { f.setupValid(t) },
			runID: "system.info", params: `[]`, code: rejection.CodeParametersInvalid,
		},
		{
			name:  "parameters invalid string",
			setup: func(t *testing.T, f *fixture) { f.setupValid(t) },
			runID: "system.info", params: `"x"`, code: rejection.CodeParametersInvalid,
		},
		{
			name:  "parameters malformed json",
			setup: func(t *testing.T, f *fixture) { f.setupValid(t) },
			runID: "system.info", params: `not-json`, code: rejection.CodeParametersInvalid,
		},
		{
			name: "catalogue missing plus trust missing",
			setup: func(t *testing.T, f *fixture) {
				f.writeDefaultPolicy(t)
				if err := os.RemoveAll(f.trustDir); err != nil {
					t.Fatal(err)
				}
				// catalogue file never written
			},
			runID: "system.info", code: rejection.CodeCatalogueMissing,
		},
		{
			name: "policy forbidden plus bad params yields policy code",
			setup: func(t *testing.T, f *fixture) {
				f.setupValid(t)
				f.writePolicy(t, policyYAML([]string{}, 1, 30, 300, 1048576))
			},
			runID: "system.info", params: `{"x":1}`, code: rejection.CodePolicyCommandNotAllowed,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.setup(t, f)
			fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
			res := f.run(t, registryWith(t, fake), tc.runID, tc.params)
			assertEnvelope(t, res, "rejected", 3, tc.code)
			assertNotExecuted(t, fake)
		})
	}
}

func TestStateAdvancesOnAcceptance(t *testing.T) {
	f := newFixture(t)
	f.writeTrustValid(t)
	f.writeCatalogue(t, 2, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
	f.writePolicy(t, policyYAML([]string{}, 1, 30, 300, 1048576))
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	reg := registryWith(t, fake)

	res := f.run(t, reg, "system.info", `{}`)
	assertEnvelope(t, res, "rejected", 3, rejection.CodePolicyCommandNotAllowed)
	assertNotExecuted(t, fake)

	// Acceptance persisted v2 even though policy refused the command.
	stateBytes, err := os.ReadFile(filepath.Join(f.stateDir, "catalogue-state.json"))
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if !strings.Contains(string(stateBytes), `"last_accepted_version":2`) {
		t.Errorf("state does not record v2: %s", stateBytes)
	}

	// A v1 catalogue now rolls back.
	f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
	f.writeDefaultPolicy(t)
	res2 := f.run(t, reg, "system.info", `{}`)
	assertEnvelope(t, res2, "rejected", 3, rejection.CodeCatalogueRollback)
	assertNotExecuted(t, fake)
}

// --- positive pipeline with the real command ---

func TestPositivePipelineRealSystemInfo(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	reg := registryWith(t, systeminfo.New())
	res := f.run(t, reg, "system.info", `{}`)
	assertEnvelope(t, res, "success", 0, "")
	if len(res.Data) == 0 {
		t.Fatal("success data empty")
	}
	raw := string(res.Data)
	wantOrder := []string{`"hostname"`, `"os"`, `"os_version"`, `"arch"`, `"kernel_version"`, `"agent_version"`, `"uptime_seconds"`, `"boot_time"`}
	last := -1
	for _, key := range wantOrder {
		idx := strings.Index(raw, key)
		if idx < 0 {
			t.Errorf("data missing %s: %s", key, raw)
		} else if idx < last {
			t.Errorf("data key %s out of order: %s", key, raw)
		}
		if idx > last {
			last = idx
		}
	}
	var decoded map[string]any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("decode data: %v", err)
	}
	if len(decoded) != 8 {
		t.Errorf("data has %d fields, want exactly 8: %s", len(decoded), raw)
	}
	for _, key := range []string{"hostname", "os", "os_version", "arch", "kernel_version", "agent_version", "boot_time"} {
		if _, ok := decoded[key].(string); !ok {
			t.Errorf("field %s type %T, want string", key, decoded[key])
		}
	}
	uptime, ok := decoded["uptime_seconds"].(json.Number)
	if !ok {
		t.Fatalf("uptime_seconds type %T, want number", decoded["uptime_seconds"])
	}
	if n, err := strconv.ParseInt(uptime.String(), 10, 64); err != nil || n < 0 {
		t.Errorf("uptime_seconds = %q (err %v), want integer >= 0", uptime.String(), err)
	}
	if decoded["hostname"] == "" {
		t.Error("hostname empty")
	}
	if decoded["os"] != runtime.GOOS {
		t.Errorf("os = %v, want %q", decoded["os"], runtime.GOOS)
	}
	if decoded["arch"] != runtime.GOARCH {
		t.Errorf("arch = %v, want %q", decoded["arch"], runtime.GOARCH)
	}
	if decoded["agent_version"] != buildinfo.Version {
		t.Errorf("data agent_version = %v, want %q", decoded["agent_version"], buildinfo.Version)
	}
	if res.AgentVersion != buildinfo.Version {
		t.Errorf("envelope agent_version = %q, want %q", res.AgentVersion, buildinfo.Version)
	}
	bootStr, _ := decoded["boot_time"].(string)
	if _, err := time.Parse(time.RFC3339, bootStr); err != nil {
		t.Errorf("boot_time %q does not parse: %v", bootStr, err)
	}
}

// --- timeout ---

func timeoutFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t)
	f.writeTrustValid(t)
	f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 1)+"]", f.priv)
	f.writePolicy(t, policyYAML([]string{"system.info"}, 1, 1, 1, 1048576))
	return f
}

func TestTimeoutCooperative(t *testing.T) {
	f := timeoutFixture(t)
	fake := &fakeCommand{id: "system.info", onExecute: func(ctx context.Context) (any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	start := time.Now()
	res := f.run(t, registryWith(t, fake), "system.info", `{}`)
	elapsed := time.Since(start)
	assertEnvelope(t, res, "timeout", 1, rejection.CodeExecutionTimeout)
	if elapsed > 4*time.Second {
		t.Errorf("cooperative timeout took %v, want bounded near 1s", elapsed)
	}
	if fake.calls.Load() != 1 {
		t.Errorf("calls = %d, want 1", fake.calls.Load())
	}
}

func TestTimeoutUncooperative(t *testing.T) {
	f := timeoutFixture(t)
	release := make(chan struct{})
	fake := &fakeCommand{id: "system.info", onExecute: func(_ context.Context) (any, error) {
		<-release
		return map[string]string{"k": "v"}, nil
	}}
	start := time.Now()
	res := f.run(t, registryWith(t, fake), "system.info", `{}`)
	elapsed := time.Since(start)
	close(release)
	assertEnvelope(t, res, "timeout", 1, rejection.CodeExecutionTimeout)
	if elapsed > 3*time.Second {
		t.Errorf("uncooperative timeout took %v, want prompt return near 1s", elapsed)
	}
}

func TestTimeoutWinsOverLateError(t *testing.T) {
	f := timeoutFixture(t)
	fake := &fakeCommand{id: "system.info", onExecute: func(ctx context.Context) (any, error) {
		<-ctx.Done()
		return nil, rejection.New(rejection.CodeParametersInvalid, "late")
	}}
	res := f.run(t, registryWith(t, fake), "system.info", `{}`)
	assertEnvelope(t, res, "timeout", 1, rejection.CodeExecutionTimeout)
}

func TestCommandErrorMapping(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	rej := &fakeCommand{id: "system.info", err: rejection.New(rejection.CodeParametersInvalid, "bad params")}
	res := f.run(t, registryWith(t, rej), "system.info", `{}`)
	assertEnvelope(t, res, "rejected", 3, rejection.CodeParametersInvalid)

	plain := &fakeCommand{id: "system.info", err: fmt.Errorf("raw secret path /etc/passwd")}
	res2 := f.run(t, registryWith(t, plain), "system.info", `{}`)
	assertEnvelope(t, res2, "failed", 1, rejection.CodeExecutionFailed)
	if strings.Contains(marshalResult(t, res2), "/etc/passwd") {
		t.Error("raw error text leaked into envelope")
	}
}

// --- output cap ---

func TestOutputCap(t *testing.T) {
	f := newFixture(t)
	f.writeTrustValid(t)
	f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
	f.writePolicy(t, policyYAML([]string{"system.info"}, 1, 30, 300, 1024))

	mkData := func(padLen int) map[string]string {
		return map[string]string{"pad": strings.Repeat("x", padLen)}
	}
	exactLen, err := json.Marshal(mkData(1014))
	if err != nil {
		t.Fatalf("marshal exact: %v", err)
	}
	if len(exactLen) != 1024 {
		t.Fatalf("test precondition: exact data is %d bytes, want 1024 (%s)", len(exactLen), exactLen[:20])
	}

	exact := &fakeCommand{id: "system.info", data: mkData(1014)}
	res := f.run(t, registryWith(t, exact), "system.info", `{}`)
	assertEnvelope(t, res, "success", 0, "")
	if len(res.Data) != 1024 {
		t.Errorf("success data len = %d, want 1024", len(res.Data))
	}

	over := &fakeCommand{id: "system.info", data: mkData(1015)}
	res2 := f.run(t, registryWith(t, over), "system.info", `{}`)
	assertEnvelope(t, res2, "failed", 1, rejection.CodeOutputTooLarge)

	nilData := &fakeCommand{id: "system.info", data: nil, err: nil}
	res3 := f.run(t, registryWith(t, nilData), "system.info", `{}`)
	assertEnvelope(t, res3, "failed", 1, rejection.CodeExecutionFailed)

	badData := &fakeCommand{id: "system.info", data: make(chan int)}
	res4 := f.run(t, registryWith(t, badData), "system.info", `{}`)
	assertEnvelope(t, res4, "failed", 1, rejection.CodeExecutionFailed)
}

// --- semaphore ---

type boundedFake struct {
	id       string
	blockFor time.Duration
	calls    atomic.Int32
	current  atomic.Int32
	peak     atomic.Int32
}

func (b *boundedFake) ID() string { return b.id }

func (b *boundedFake) Execute(ctx context.Context, _ json.RawMessage) (any, error) {
	b.calls.Add(1)
	cur := b.current.Add(1)
	for {
		peak := b.peak.Load()
		if cur <= peak || b.peak.CompareAndSwap(peak, cur) {
			break
		}
	}
	defer b.current.Add(-1)
	select {
	case <-time.After(b.blockFor):
		return map[string]string{"k": "v"}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestSemaphorePeak(t *testing.T) {
	f := newFixture(t)
	f.writeTrustValid(t)
	f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
	f.writePolicy(t, policyYAML([]string{"system.info"}, 2, 30, 300, 1048576))

	// Seed anti-rollback state with a separate runner so concurrent runs
	// re-present the catalogue idempotently without rewriting state.
	seed := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	seedRes := f.run(t, registryWith(t, seed), "system.info", `{}`)
	assertEnvelope(t, seedRes, "success", 0, "")

	bounded := &boundedFake{id: "system.info", blockFor: 500 * time.Millisecond}
	r := New(f.config(registryWith(t, bounded), `{}`))

	const runs = 5
	start := make(chan struct{})
	ready := make(chan struct{}, runs)
	results := make(chan Result, runs)
	var wg sync.WaitGroup
	for i := 0; i < runs; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			<-start
			results <- r.Run(context.Background(), "system.info")
		}()
	}
	for i := 0; i < runs; i++ {
		<-ready
	}
	close(start)
	wg.Wait()
	close(results)
	for res := range results {
		assertEnvelope(t, res, "success", 0, "")
	}
	if peak := bounded.peak.Load(); peak > 2 {
		t.Errorf("peak concurrency = %d, want <= 2", peak)
	}
	if got := bounded.calls.Load(); got != runs {
		t.Errorf("calls = %d, want %d", got, runs)
	}
	// The shared runner's semaphore is sized by the first authorised run.
	if got := cap(r.sem); got != 2 {
		t.Errorf("semaphore capacity = %d, want 2 (first limit wins)", got)
	}
}

type releaseFake struct {
	id      string
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (rf *releaseFake) ID() string { return rf.id }

func (rf *releaseFake) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	rf.calls.Add(1)
	rf.entered <- struct{}{}
	<-rf.release
	return map[string]string{"k": "v"}, nil
}

func TestSemaphoreQueuedTimeout(t *testing.T) {
	f := newFixture(t)
	f.writeTrustValid(t)
	f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
	f.writePolicy(t, policyYAML([]string{"system.info"}, 1, 30, 300, 1048576))

	seed := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	assertEnvelope(t, f.run(t, registryWith(t, seed), "system.info", `{}`), "success", 0, "")

	rf := &releaseFake{id: "system.info", entered: make(chan struct{}, 1), release: make(chan struct{})}
	r := New(f.config(registryWith(t, rf), `{}`))

	first := make(chan Result, 1)
	go func() { first <- r.Run(context.Background(), "system.info") }()
	select {
	case <-rf.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first run never entered the command")
	}

	// Shrink the effective timeout to 1s for the queued run by rewriting
	// the policy file (the first run already loaded its policy).
	f.writePolicy(t, policyYAML([]string{"system.info"}, 1, 1, 1, 1048576))
	second := r.Run(context.Background(), "system.info")
	assertEnvelope(t, second, "timeout", 1, rejection.CodeExecutionTimeout)
	if got := rf.calls.Load(); got != 1 {
		t.Errorf("calls = %d, want 1 (queued run must not execute)", got)
	}

	close(rf.release)
	select {
	case res := <-first:
		assertEnvelope(t, res, "success", 0, "")
	case <-time.After(5 * time.Second):
		t.Fatal("first run did not finish after release")
	}
}

// --- read-only snapshot ---

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			out[rel+"/"] = "<dir>"
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[rel] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	return out
}

func TestReadOnlySnapshotOnlyStateFileWritten(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	before := snapshotTree(t, f.dir)
	reg := registryWith(t, systeminfo.New())
	res := f.run(t, reg, "system.info", `{}`)
	assertEnvelope(t, res, "success", 0, "")
	after := snapshotTree(t, f.dir)

	stateRel := filepath.Join("state", "catalogue-state.json")
	for rel, content := range before {
		afterContent, ok := after[rel]
		if !ok {
			t.Errorf("file removed by run: %s", rel)
			continue
		}
		if afterContent != content {
			t.Errorf("file modified by run: %s", rel)
		}
	}
	for rel := range after {
		if _, ok := before[rel]; !ok && rel != stateRel {
			t.Errorf("unexpected new file from run: %s (only %s may appear)", rel, stateRel)
		}
	}
	if _, ok := after[stateRel]; !ok {
		t.Errorf("anti-rollback state file %s missing after run", stateRel)
	}
}

// Ensure the policy API used for effective timeout is the pinned one:
// min(catalogue, policy) with the default_timeout ignored in v0.1. This
// also documents why timeout fixtures use a 1-second catalogue/policy
// maximum as the shortest expressible effective timeout.
func TestEffectiveTimeoutFromPolicyAPI(t *testing.T) {
	pol, err := policy.Parse([]byte(policyYAML([]string{"system.info"}, 1, 30, 300, 1048576)))
	if err != nil {
		t.Fatalf("Parse policy: %v", err)
	}
	cmd := catalogue.Command{
		ID:                "system.info",
		Platforms:         []string{"linux"},
		Risk:              "read-only",
		MaxTimeoutSeconds: 30,
		Parameters:        catalogue.Schema{Type: "object", Properties: map[string]catalogue.Property{}, Required: []string{}, AdditionalProperties: false},
	}
	if got := pol.EffectiveTimeout(cmd); got != 30*time.Second {
		t.Errorf("EffectiveTimeout = %v, want 30s", got)
	}
}
