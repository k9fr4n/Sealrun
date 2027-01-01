package runner

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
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

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/commands"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systeminfo"
	"github.com/sealrun/sealrun-agent/agent/internal/policy"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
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
		CataloguePath:    f.cataloguePath,
		TrustDir:         f.trustDir,
		PolicyPath:       f.policyPath,
		StateDir:         f.stateDir,
		AuditLogPath:     filepath.Join(f.stateDir, "audit.log"),
		AuditLogExplicit: false,
		Params:           json.RawMessage(params),
		Registry:         reg,
		GOOS:             runtime.GOOS,
	}
}

func (f *fixture) run(t *testing.T, reg *commands.Registry, commandID, params string) Result {
	t.Helper()
	r := New(f.config(reg, params))
	res := r.Run(context.Background(), commandID)
	_ = r.Close()
	return res
}

// auditPath is the default-derived audit file for this fixture.
func (f *fixture) auditPath() string {
	return filepath.Join(f.stateDir, "audit.log")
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

// readAuditEntries parses every line of the audit file at path.
func readAuditEntries(t *testing.T, path string) []audit.Event {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log %s: %v", path, err)
	}
	return parseAuditBytes(t, raw)
}

func parseAuditBytes(t *testing.T, raw []byte) []audit.Event {
	t.Helper()
	if len(raw) == 0 {
		return nil
	}
	if raw[len(raw)-1] != '\n' {
		t.Fatalf("audit content not LF-terminated: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	entries := make([]audit.Event, 0, len(lines))
	for _, line := range lines {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line does not parse: %v (%q)", err, line)
		}
		if ev.Event == audit.EventAuditCheckpoint {
			// Phase-3 genesis/checkpoint lines: outcome
			// counting helpers skip them.
			continue
		}
		entries = append(entries, ev)
	}
	return entries
}

// readAllAuditBytes concatenates the raw bytes of the active
// audit file and every rotated sibling in dir.
func readAllAuditBytes(t *testing.T, dir string) []byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	var out []byte
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "audit.log") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		out = append(out, raw...)
	}
	return out
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// assertEntry checks one audit entry against the envelope and the
// pinned outcome values.
func assertEntry(t *testing.T, ev audit.Event, res Result, wantEvent, wantStatus, wantCode string, wantExit int, wantVersion uint64, wantSigner string) {
	t.Helper()
	if ev.SchemaVersion != 2 {
		t.Errorf("schema_version = %d, want 2", ev.SchemaVersion)
	}
	if ev.JobID != res.JobID {
		t.Errorf("job_id = %q, want envelope %q", ev.JobID, res.JobID)
	}
	if ev.Event != wantEvent {
		t.Errorf("event = %q, want %q", ev.Event, wantEvent)
	}
	if ev.Status != wantStatus {
		t.Errorf("status = %q, want %q", ev.Status, wantStatus)
	}
	if ev.ReasonCode != wantCode {
		t.Errorf("reason_code = %q, want %q", ev.ReasonCode, wantCode)
	}
	if ev.ExitCode != wantExit {
		t.Errorf("exit_code = %d, want %d", ev.ExitCode, wantExit)
	}
	if ev.CatalogueVersion != wantVersion {
		t.Errorf("catalogue_version = %d, want %d", ev.CatalogueVersion, wantVersion)
	}
	if ev.SignerKeyID != wantSigner {
		t.Errorf("signer_key_id = %q, want %q", ev.SignerKeyID, wantSigner)
	}
	if ev.ParameterNames == nil {
		t.Error("parameter_names is nil, want []-able non-nil")
	}
	if _, err := time.Parse(time.RFC3339Nano, ev.TS); err != nil {
		t.Errorf("ts %q does not parse as RFC3339: %v", ev.TS, err)
	}
	if ev.DurationMs < 0 {
		t.Errorf("duration_ms = %d, want >= 0", ev.DurationMs)
	}
	if ev.AgentVersion != res.AgentVersion {
		t.Errorf("agent_version = %q, want envelope %q", ev.AgentVersion, res.AgentVersion)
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
	r1 := New(cfg)
	defer func() { _ = r1.Close() }()
	res := r1.Run(context.Background(), "system.info")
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
	r2 := New(f.config(reg, `{"x":1}`))
	defer func() { _ = r2.Close() }()
	res2 := r2.Run(context.Background(), "system.info")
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
	r := New(cfg)
	defer func() { _ = r.Close() }()
	res := r.Run(context.Background(), "system.info")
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
	cfg.AuditLogPath = filepath.Join(stateDir, "audit.log")
	cfg.AuditLogExplicit = false
	cfg.NewJobID = func() (string, error) { return "", fmt.Errorf("rand unavailable") }
	r := New(cfg)
	defer func() { _ = r.Close() }()
	res := r.Run(context.Background(), "system.info")
	assertEnvelope(t, res, "failed", 1, rejection.CodeExecutionFailed)
	if res.JobID != zeroUUID {
		t.Errorf("job_id = %q, want zero UUID", res.JobID)
	}
	// #6 pinned behaviour: the audit log opens first (creating
	// the default-derived state dir) and the zero-UUID outcome
	// is logged; the anti-rollback state file stays untouched.
	if _, err := os.Stat(filepath.Join(stateDir, "catalogue-state.json")); !os.IsNotExist(err) {
		t.Errorf("anti-rollback state exists after rand failure (err %v)", err)
	}
	entries := readAuditEntries(t, filepath.Join(stateDir, "audit.log"))
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want exactly 1", len(entries))
	}
	assertEntry(t, entries[0], res, "execution", "failed", rejection.CodeExecutionFailed, 1, 0, "")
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
	storageBoth := commandRaw("test.volumes", bothPlatforms, "read-only", 30, emptySchemaRaw)
	storageDarwin := commandRaw("test.volumes", `["darwin"]`, "read-only", 30, emptySchemaRaw)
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
				f.writePolicy(t, policyYAML([]string{"test.volumes"}, 1, 30, 300, 1048576))
			},
			runID: "system.info", code: rejection.CodeCommandNotInCatalogue,
		},
		{
			name: "not implemented",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+commandRaw("test.volumes", runtimePlatform, "read-only", 30, emptySchemaRaw)+"]", f.priv)
				f.writePolicy(t, policyYAML([]string{"test.volumes"}, 1, 30, 300, 1048576))
			},
			runID: "test.volumes", code: rejection.CodeCommandNotImplemented,
		},
		{
			name: "not implemented before platform",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+storageDarwin+"]", f.priv)
				f.writePolicy(t, policyYAML([]string{"test.volumes"}, 1, 30, 300, 1048576))
			},
			runID: "test.volumes", code: rejection.CodeCommandNotImplemented,
		},
		{
			name: "platform mismatch darwin only",
			setup: func(t *testing.T, f *fixture) {
				f.writeTrustValid(t)
				f.writeCatalogue(t, 1, "["+commandRaw("test.darwin", `["darwin"]`, "read-only", 30, emptySchemaRaw)+"]", f.priv)
				f.writePolicy(t, policyYAML([]string{"test.darwin"}, 1, 30, 300, 1048576))
			},
			runID: "test.darwin", code: rejection.CodePlatformNotSupported,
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
				f.writeCatalogue(t, 1, "["+commandRaw("test.sensitive", bothPlatforms, "sensitive", 30, emptySchemaRaw)+"]", f.priv)
				f.writePolicy(t, policyYAML([]string{"test.sensitive"}, 1, 30, 300, 1048576))
			},
			runID: "test.sensitive", code: rejection.CodePolicySensitiveNotAuthorised,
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
			implID := "system.info"
			// test.volumes stands in for a declared-but-unimplemented
			// command: the fake must not implement it.
			if strings.HasPrefix(tc.runID, "test.") && tc.runID != "test.volumes" {
				implID = tc.runID
			}
			fake := &fakeCommand{id: implID, data: map[string]string{"k": "v"}}
			res := f.run(t, registryWith(t, fake), tc.runID, tc.params)
			assertEnvelope(t, res, "rejected", 3, tc.code)
			assertNotExecuted(t, fake)
			// Test 12: exactly one rejection entry per outcome,
			// catalogue fields verified-only (rollback excepted).
			entries := readAuditEntries(t, f.auditPath())
			if len(entries) != 1 {
				t.Fatalf("audit entries = %d, want exactly 1", len(entries))
			}
			wantVersion := uint64(1)
			wantSigner := catalogue.KeyID(pubOf(f.priv))
			switch tc.code {
			case rejection.CodeCatalogueMissing, rejection.CodeCatalogueInvalid,
				rejection.CodeTrustStoreInvalid, rejection.CodeCatalogueStateInvalid,
				rejection.CodeCatalogueSignatureInvalid, rejection.CodeCatalogueUnknownKey:
				wantVersion, wantSigner = 0, ""
			case rejection.CodeCatalogueRollback:
				wantVersion = 1 // attempted version; signer stays verified
			}
			assertEntry(t, entries[0], res, "rejection", "rejected", tc.code, 3, wantVersion, wantSigner)
			if entries[0].CommandID != tc.runID {
				t.Errorf("command_id = %q, want requested %q", entries[0].CommandID, tc.runID)
			}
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
	defer func() { _ = r.Close() }()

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
	defer func() { _ = r.Close() }()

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
	auditRel := filepath.Join("state", "audit.log")
	headRel := filepath.Join("state", "audit-head.json")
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
		if _, ok := before[rel]; !ok && rel != stateRel && rel != auditRel && rel != headRel {
			t.Errorf("unexpected new file from run: %s (only %s, %s and %s may appear)", rel, stateRel, auditRel, headRel)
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

// --- audit log (#6) ---

// Test 11: success produces exactly one execution entry matching
// the envelope, with verified catalogue facts and the {} hash.
func TestAuditSuccessEntry(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	res := f.run(t, registryWith(t, fake), "system.info", `{}`)
	assertEnvelope(t, res, "success", 0, "")
	entries := readAuditEntries(t, f.auditPath())
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want exactly 1", len(entries))
	}
	assertEntry(t, entries[0], res, "execution", "success", "", 0, 1, catalogue.KeyID(pubOf(f.priv)))
	if entries[0].CommandID != "system.info" {
		t.Errorf("command_id = %q, want system.info", entries[0].CommandID)
	}
	if len(entries[0].ParameterNames) != 0 {
		t.Errorf("parameter_names = %v, want []", entries[0].ParameterNames)
	}
	if want := sha256Hex(`{}`); entries[0].ParametersSHA256 != want {
		t.Errorf("parameters_sha256 = %q, want hash of {} %q", entries[0].ParametersSHA256, want)
	}
}

// Test 13: execution-stage outcomes map to pinned entries.
func TestAuditExecutionOutcomes(t *testing.T) {
	t.Run("execution failed", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", err: errors.New("boom")}
		res := f.run(t, registryWith(t, fake), "system.info", `{}`)
		assertEnvelope(t, res, "failed", 1, rejection.CodeExecutionFailed)
		entries := readAuditEntries(t, f.auditPath())
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		assertEntry(t, entries[0], res, "execution", "failed", rejection.CodeExecutionFailed, 1, 1, catalogue.KeyID(pubOf(f.priv)))
	})
	t.Run("execution timeout", func(t *testing.T) {
		f := timeoutFixture(t)
		fake := &fakeCommand{id: "system.info", onExecute: func(ctx context.Context) (any, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		res := f.run(t, registryWith(t, fake), "system.info", `{}`)
		assertEnvelope(t, res, "timeout", 1, rejection.CodeExecutionTimeout)
		entries := readAuditEntries(t, f.auditPath())
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		assertEntry(t, entries[0], res, "execution", "timeout", rejection.CodeExecutionTimeout, 1, 1, catalogue.KeyID(pubOf(f.priv)))
	})
	t.Run("output too large", func(t *testing.T) {
		f := newFixture(t)
		f.writeTrustValid(t)
		f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
		f.writePolicy(t, policyYAML([]string{"system.info"}, 1, 30, 300, 1024))
		fake := &fakeCommand{id: "system.info", data: map[string]string{"pad": strings.Repeat("x", 2000)}}
		res := f.run(t, registryWith(t, fake), "system.info", `{}`)
		assertEnvelope(t, res, "failed", 1, rejection.CodeOutputTooLarge)
		entries := readAuditEntries(t, f.auditPath())
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		assertEntry(t, entries[0], res, "execution", "failed", rejection.CodeOutputTooLarge, 1, 1, catalogue.KeyID(pubOf(f.priv)))
	})
	t.Run("command parameters_invalid at execution stage", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", err: rejection.New(rejection.CodeParametersInvalid, "bad params")}
		res := f.run(t, registryWith(t, fake), "system.info", `{}`)
		assertEnvelope(t, res, "rejected", 3, rejection.CodeParametersInvalid)
		entries := readAuditEntries(t, f.auditPath())
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		assertEntry(t, entries[0], res, "rejection", "rejected", rejection.CodeParametersInvalid, 3, 1, catalogue.KeyID(pubOf(f.priv)))
	})
}

const tokenCountSchemaRaw = `{"type":"object","properties":{"token":{"type":"string"},"count":{"type":"integer"}},"required":[],"additional_properties":false}`

// Test 14: parameter values/secrets never reach any audit file
// (raw bytes, base64 and hex forms), on success and rejection,
// nor the envelope. Names are sorted; hash covers exact bytes.
func TestAuditSecretCanaryAbsent(t *testing.T) {
	canary := "FAKE-SECRET-CANARY-7d3a9e1b-unique"
	f := newFixture(t)
	f.writeTrustValid(t)
	f.writeCatalogue(t, 1, "["+commandRaw("test.info", `["linux","windows"]`, "read-only", 30, tokenCountSchemaRaw)+"]", f.priv)
	f.writePolicy(t, policyYAML([]string{"test.info"}, 1, 30, 300, 1048576))
	fake := &fakeCommand{id: "test.info", data: map[string]string{"k": "v"}}
	reg := registryWith(t, fake)
	assertAbsent := func(label string, res Result) {
		t.Helper()
		all := readAllAuditBytes(t, f.stateDir)
		if len(all) == 0 {
			t.Fatalf("%s: no audit bytes found", label)
		}
		for name, needle := range map[string]string{
			"raw canary":    canary,
			"base64 canary": base64.StdEncoding.EncodeToString([]byte(canary)),
			"hex canary":    hex.EncodeToString([]byte(canary)),
		} {
			if strings.Contains(string(all), needle) {
				t.Errorf("%s: audit bytes contain %s %q", label, name, needle)
			}
		}
		if strings.Contains(marshalResult(t, res), canary) {
			t.Errorf("%s: envelope contains canary", label)
		}
	}
	rawParams := `{"token":"` + canary + `","count":1}`
	res := f.run(t, reg, "test.info", rawParams)
	assertEnvelope(t, res, "success", 0, "")
	assertAbsent("success", res)
	entries := readAuditEntries(t, f.auditPath())
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	if got := entries[0].ParameterNames; len(got) != 2 || got[0] != "count" || got[1] != "token" {
		t.Errorf("parameter_names = %v, want [count token]", got)
	}
	if want := sha256Hex(rawParams); entries[0].ParametersSHA256 != want {
		t.Errorf("parameters_sha256 = %q, want %q (exact raw bytes)", entries[0].ParametersSHA256, want)
	}
	// Rejection carrying the canary (invalid extra parameter).
	rawBad := `{"token":"` + canary + `","count":1,"unexpected":true}`
	res2 := f.run(t, reg, "test.info", rawBad)
	assertEnvelope(t, res2, "rejected", 3, rejection.CodeParametersInvalid)
	assertAbsent("rejection", res2)
	entries2 := readAuditEntries(t, f.auditPath())
	if len(entries2) != 2 {
		t.Fatalf("entries after rejection = %d, want 2", len(entries2))
	}
	last := entries2[1]
	if last.ReasonCode != rejection.CodeParametersInvalid {
		t.Errorf("rejection reason_code = %q, want parameters_invalid", last.ReasonCode)
	}
	if want := sha256Hex(rawBad); last.ParametersSHA256 != want {
		t.Errorf("rejection parameters_sha256 = %q, want %q", last.ParametersSHA256, want)
	}
}

// Test 15: audit-open failure refuses execution, takes precedence,
// and an explicit parent is never created.
func TestAuditUnavailableRefusal(t *testing.T) {
	t.Run("explicit parent missing refuses without execution", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		cfg := f.config(registryWith(t, fake), `{}`)
		parent := filepath.Join(f.dir, "missing-parent")
		cfg.AuditLogPath = filepath.Join(parent, "audit.log")
		cfg.AuditLogExplicit = true
		r := New(cfg)
		res := r.Run(context.Background(), "system.info")
		_ = r.Close()
		assertEnvelope(t, res, "rejected", 3, rejection.CodeAuditUnavailable)
		assertNotExecuted(t, fake)
		if _, err := os.Stat(parent); !os.IsNotExist(err) {
			t.Errorf("explicit parent was created (stat err %v)", err)
		}
		if _, err := os.Stat(f.auditPath()); !os.IsNotExist(err) {
			t.Errorf("default-derived audit file created despite explicit path (err %v)", err)
		}
	})
	t.Run("bad catalogue and bad audit path yields audit_unavailable", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		if err := os.Remove(f.cataloguePath); err != nil {
			t.Fatal(err)
		}
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		cfg := f.config(registryWith(t, fake), `{}`)
		cfg.AuditLogPath = filepath.Join(f.dir, "missing-parent", "audit.log")
		cfg.AuditLogExplicit = true
		r := New(cfg)
		res := r.Run(context.Background(), "system.info")
		_ = r.Close()
		assertEnvelope(t, res, "rejected", 3, rejection.CodeAuditUnavailable)
		assertNotExecuted(t, fake)
	})
	t.Run("directory where the audit file should be", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		cfg := f.config(registryWith(t, fake), `{}`)
		cfg.AuditLogPath = f.dir
		cfg.AuditLogExplicit = true
		r := New(cfg)
		res := r.Run(context.Background(), "system.info")
		_ = r.Close()
		assertEnvelope(t, res, "rejected", 3, rejection.CodeAuditUnavailable)
		assertNotExecuted(t, fake)
	})
}

// failingAuditWriter is the tests-only failing seam installed
// directly on the runner (same package). Production code never
// installs it; there is no config path to it. See PR disclosure.
type failingAuditWriter struct {
	checkErr error
	writeErr error
}

func (w *failingAuditWriter) Check() error                 { return w.checkErr }
func (w *failingAuditWriter) Write(audit.Event) error      { return w.writeErr }
func (w *failingAuditWriter) SetLimits(audit.Config) error { return nil }
func (w *failingAuditWriter) Close() error                 { return nil }

// Test 16: completion-write failure -> failed/audit_unavailable/
// exit 1 with data preserved (success) and uniformly on rejection.
func TestAuditCompletionWriteFailure(t *testing.T) {
	t.Run("successful execution data preserved", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		r := New(f.config(registryWith(t, fake), `{}`))
		r.auditLog = &failingAuditWriter{writeErr: errors.New("simulated write failure")}
		res := r.Run(context.Background(), "system.info")
		_ = r.Close()
		if fake.calls.Load() != 1 {
			t.Errorf("calls = %d, want 1 (execution happened, write failed)", fake.calls.Load())
		}
		if res.Status != "failed" || res.ExitCode != 1 || res.Error == nil || res.Error.Code != rejection.CodeAuditUnavailable {
			t.Fatalf("envelope = %+v, want failed/audit_unavailable/1", res)
		}
		if res.Error.Message != fixedMessages[rejection.CodeAuditUnavailable] {
			t.Errorf("message = %q, want fixed audit message", res.Error.Message)
		}
		if string(res.Data) != `{"k":"v"}` {
			t.Errorf("data = %s, want preserved {\"k\":\"v\"}", res.Data)
		}
	})
	t.Run("rejection entry write failure transforms uniformly", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		r := New(f.config(registryWith(t, fake), `{"x":1}`))
		r.auditLog = &failingAuditWriter{writeErr: errors.New("simulated write failure")}
		res := r.Run(context.Background(), "system.info")
		_ = r.Close()
		assertNotExecuted(t, fake)
		if res.Status != "failed" || res.ExitCode != 1 || res.Error == nil || res.Error.Code != rejection.CodeAuditUnavailable {
			t.Fatalf("envelope = %+v, want failed/audit_unavailable/1 (never audited rejection)", res)
		}
		if res.Data != nil {
			t.Errorf("data = %s, want null on rejection write failure", res.Data)
		}
	})
}

// Pre-execution Check failure: rejected/audit_unavailable/exit 3,
// no execution (exactly like an open failure).
func TestAuditCheckFailurePreExecution(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	r := New(f.config(registryWith(t, fake), `{}`))
	r.auditLog = &failingAuditWriter{checkErr: errors.New("simulated check failure")}
	res := r.Run(context.Background(), "system.info")
	_ = r.Close()
	assertEnvelope(t, res, "rejected", 3, rejection.CodeAuditUnavailable)
	assertNotExecuted(t, fake)
}

// Test 17: deterministic clock gives exact ts/duration; backwards
// clock clamps duration to 0.
func TestAuditDeterministicClock(t *testing.T) {
	t.Run("exact ts and duration", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		startRaw := time.Date(2026, 12, 28, 10, 0, 0, 123456789, time.UTC)
		finishRaw := startRaw.Add(250 * time.Millisecond)
		var calls atomic.Int32
		cfg := f.config(registryWith(t, fake), `{}`)
		cfg.Now = func() time.Time {
			if calls.Add(1) == 1 {
				return startRaw
			}
			return finishRaw
		}
		r := New(cfg)
		defer func() { _ = r.Close() }()
		res := r.Run(context.Background(), "system.info")
		assertEnvelope(t, res, "success", 0, "")
		if res.StartedAt != "2026-12-28T10:00:00Z" || res.FinishedAt != "2026-12-28T10:00:00Z" {
			t.Errorf("envelope times = %q/%q, want second precision", res.StartedAt, res.FinishedAt)
		}
		entries := readAuditEntries(t, f.auditPath())
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		if want := finishRaw.Format(time.RFC3339Nano); entries[0].TS != want {
			t.Errorf("ts = %q, want exact raw finished %q", entries[0].TS, want)
		}
		if entries[0].DurationMs != 250 {
			t.Errorf("duration_ms = %d, want exactly 250", entries[0].DurationMs)
		}
	})
	t.Run("backwards clock clamps duration to zero", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		startRaw := time.Date(2026, 12, 28, 10, 0, 0, 123456789, time.UTC)
		var calls atomic.Int32
		cfg := f.config(registryWith(t, fake), `{}`)
		cfg.Now = func() time.Time {
			if calls.Add(1) == 1 {
				return startRaw
			}
			return startRaw.Add(-2 * time.Hour)
		}
		r := New(cfg)
		defer func() { _ = r.Close() }()
		res := r.Run(context.Background(), "system.info")
		assertEnvelope(t, res, "success", 0, "")
		entries := readAuditEntries(t, f.auditPath())
		if len(entries) != 1 {
			t.Fatalf("entries = %d, want 1", len(entries))
		}
		if entries[0].DurationMs != 0 {
			t.Errorf("duration_ms = %d, want clamped 0", entries[0].DurationMs)
		}
		if want := startRaw.Format(time.RFC3339Nano); entries[0].TS != want {
			t.Errorf("ts = %q, want clamped-to-start %q", entries[0].TS, want)
		}
	})
}

// One shared Log across Run calls; a failed open is not cached.
func TestAuditSharedLogAndFailedOpenNotCached(t *testing.T) {
	f := newFixture(t)
	f.setupValid(t)
	fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
	cfg := f.config(registryWith(t, fake), `{}`)
	parent := filepath.Join(f.dir, "late")
	auditPath := filepath.Join(parent, "audit.log")
	cfg.AuditLogPath = auditPath
	cfg.AuditLogExplicit = true
	r := New(cfg)
	defer func() { _ = r.Close() }()
	res1 := r.Run(context.Background(), "system.info")
	assertEnvelope(t, res1, "rejected", 3, rejection.CodeAuditUnavailable)
	assertNotExecuted(t, fake)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	res2 := r.Run(context.Background(), "system.info")
	assertEnvelope(t, res2, "success", 0, "")
	res3 := r.Run(context.Background(), "system.info")
	assertEnvelope(t, res3, "success", 0, "")
	if fake.calls.Load() != 2 {
		t.Errorf("calls = %d, want 2", fake.calls.Load())
	}
	entries := readAuditEntries(t, auditPath)
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2 on the shared log", len(entries))
	}
	if entries[0].JobID != res2.JobID || entries[1].JobID != res3.JobID {
		t.Errorf("entry job_ids = %q/%q, want %q/%q", entries[0].JobID, entries[1].JobID, res2.JobID, res3.JobID)
	}
}

// SetLimits from policy governs the completion entry's rotation;
// pre-policy rejections are written under the defaults. The
// prefill is a valid chained log (the chain refuses garbage
// seeds), filled near the 65536 policy limit with real writer
// entries.
func TestAuditSetLimitsFromPolicy(t *testing.T) {
	prefillValid := func(t *testing.T, f *fixture) {
		t.Helper()
		log, err := audit.Open(f.auditPath(), audit.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; ; i++ {
			ev := audit.Event{
				SchemaVersion:    2,
				TS:               "2026-12-28T20:15:04.123456789Z",
				JobID:            fmt.Sprintf("prefill-%d", i),
				Event:            audit.EventExecution,
				CommandID:        strings.Repeat("x", 8000),
				CatalogueVersion: 0,
				SignerKeyID:      "",
				ParameterNames:   []string{},
				ParametersSHA256: "",
				Status:           "success",
				ReasonCode:       "",
				ExitCode:         0,
				DurationMs:       0,
				AgentVersion:     "0.1.0-dev",
			}
			if err := log.Write(ev); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(f.auditPath())
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() > 65536-1000 {
				break
			}
		}
		if err := log.Close(); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("policy limits trigger rotation on completion entry", func(t *testing.T) {
		f := newFixture(t)
		f.writeTrustValid(t)
		f.writeCatalogue(t, 1, "["+systemInfoRaw(`["linux","windows"]`, "read-only", 30)+"]", f.priv)
		f.writePolicy(t, policyYAML([]string{"system.info"}, 1, 30, 300, 1048576)+"audit:\n  max_size_bytes: 65536\n  max_files: 5\n")
		prefillValid(t, f)
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		res := f.run(t, registryWith(t, fake), "system.info", `{}`)
		assertEnvelope(t, res, "success", 0, "")
		if _, err := os.Stat(f.auditPath() + ".1"); err != nil {
			t.Fatalf("expected rotation under policy limits: %v", err)
		}
		entries := readAuditEntries(t, f.auditPath())
		if len(entries) != 1 || entries[0].Status != "success" {
			t.Errorf("active entries after rotation = %+v, want one success", entries)
		}
	})
	t.Run("pre-policy rejection stays under default limits", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		if err := os.Remove(f.policyPath); err != nil {
			t.Fatal(err)
		}
		prefillValid(t, f)
		prefill, err := os.ReadFile(f.auditPath())
		if err != nil {
			t.Fatal(err)
		}
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		res := f.run(t, registryWith(t, fake), "system.info", `{}`)
		assertEnvelope(t, res, "rejected", 3, rejection.CodePolicyMissing)
		if _, err := os.Stat(f.auditPath() + ".1"); !os.IsNotExist(err) {
			t.Errorf("rotation happened under default limits (err %v)", err)
		}
		raw, err := os.ReadFile(f.auditPath())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(raw), string(prefill)) {
			t.Fatal("prefilled bytes not preserved under default limits")
		}
		var last audit.Event
		lastLine := strings.TrimSuffix(string(raw), "\n")
		lastLine = lastLine[strings.LastIndex(lastLine, "\n")+1:]
		if err := json.Unmarshal([]byte(lastLine), &last); err != nil {
			t.Fatalf("last audit line does not parse: %v", err)
		}
		if last.ReasonCode != rejection.CodePolicyMissing {
			t.Errorf("last reason_code = %q, want policy_missing", last.ReasonCode)
		}
	})
}

// Test 8 (runner part): default-derived audit creation makes the
// missing state dir 0700 on Linux; existing dirs keep permissions.
func TestAuditStateDirCreationPermissions(t *testing.T) {
	t.Run("created state dir is 0700 on Linux", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		if err := os.RemoveAll(f.stateDir); err != nil {
			t.Fatal(err)
		}
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		res := f.run(t, registryWith(t, fake), "system.info", `{}`)
		assertEnvelope(t, res, "success", 0, "")
		if _, err := os.Stat(f.auditPath()); err != nil {
			t.Fatalf("audit file missing: %v", err)
		}
		if runtime.GOOS == "linux" {
			info, err := os.Stat(f.stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o700 {
				t.Errorf("created state dir perm = %o, want 700", perm)
			}
		}
	})
	t.Run("existing state dir permissions unchanged", func(t *testing.T) {
		f := newFixture(t)
		f.setupValid(t)
		fake := &fakeCommand{id: "system.info", data: map[string]string{"k": "v"}}
		res := f.run(t, registryWith(t, fake), "system.info", `{}`)
		assertEnvelope(t, res, "success", 0, "")
		if runtime.GOOS == "linux" {
			info, err := os.Stat(f.stateDir)
			if err != nil {
				t.Fatal(err)
			}
			if perm := info.Mode().Perm(); perm != 0o755 {
				t.Errorf("existing state dir perm = %o, want 755 unchanged (fixture)", perm)
			}
		}
	})
}
