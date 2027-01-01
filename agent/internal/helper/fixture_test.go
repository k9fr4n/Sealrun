package helper

// Test fixtures for helper pipeline tests (issue #40):
// TEST ONLY deterministic Ed25519 keys from public seed labels
// (no committed private key material, signing exists only in
// tests), injected temporary paths/identities/clock, a fake
// service controller recording calls, and request/envelope
// builders. Peer identities are injected through Config;
// platform-specific fields are filled by the _linux/_windows
// fixture files.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/operatorauth"
)

const (
	testMachineID = "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"
	testJobID     = "00000000-0000-4000-8000-000000000001"
	testJobID2    = "00000000-0000-4000-8000-000000000002"
	testAuthID    = "00000000-0000-4000-8000-0000000000a1"
	testAuthID2   = "00000000-0000-4000-8000-0000000000a2"
	testReqID     = "00000000-0000-4000-8000-0000000000b1"
	testReqID2    = "00000000-0000-4000-8000-0000000000b2"
	testCatalogue = 3
)

func testKeyFromLabel(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte(label))
	return ed25519.NewKeyFromSeed(seed[:])
}

// TEST ONLY keys (public seed labels; never trusted).
func operatorTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-helper-operator-v1")
}
func revokedTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-helper-operator-revoked-v1")
}
func unknownTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-helper-unknown-v1")
}
func catalogueTestKey() ed25519.PrivateKey {
	return testKeyFromLabel("sealrun-test-only-helper-catalogue-v1")
}

func pubOf(priv ed25519.PrivateKey) ed25519.PublicKey { return priv.Public().(ed25519.PublicKey) }
func keyIDOf(priv ed25519.PrivateKey) string          { return operatorauth.KeyID(pubOf(priv)) }

func testNonce(seed string) string {
	raw := sha256.Sum256([]byte(seed))
	return base64.StdEncoding.EncodeToString(raw[:])
}

// fakeClock is a mutex-guarded injected clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Now().UTC().Truncate(time.Second)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *fakeClock) At() time.Time { return c.Now() }

// fakeController records calls and scripts outcomes. gate, when
// set, blocks RestartService until closed; entered, when set,
// receives each service name on entry. onCall runs inside the
// call (outcome-audit-failure injection).
type fakeController struct {
	mu      sync.Mutex
	calls   []string
	outcome RestartOutcome
	gate    chan struct{}
	entered chan string
	onCall  func()
}

func newFakeController() *fakeController {
	return &fakeController{outcome: OutcomeRestarted}
}

func (f *fakeController) RestartService(ctx context.Context, serviceName string) RestartOutcome {
	if f.entered != nil {
		f.entered <- serviceName
	}
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-ctx.Done():
			return OutcomeFailed
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, serviceName)
	f.mu.Unlock()
	if f.onCall != nil {
		f.onCall()
	}
	return f.outcome
}

func (f *fakeController) callsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeController) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// authPayloadMap builds the payload map bound to the standard
// request at clock now for serviceName.
func authPayloadMap(clock *fakeClock, serviceName string) map[string]any {
	digest, err := helperipc.ParametersDigest(serviceName)
	if err != nil {
		panic(err)
	}
	now := clock.At()
	return map[string]any{
		"protocol_version":  "1",
		"authorisation_id":  testAuthID,
		"machine_id":        testMachineID,
		"job_id":            testJobID,
		"command_id":        "service.restart",
		"parameters_sha256": digest,
		"catalogue_version": testCatalogue,
		"issued_at":         now.Add(-30 * time.Second).UTC().Format(time.RFC3339),
		"expires_at":        now.Add(300 * time.Second).UTC().Format(time.RFC3339),
		"nonce":             testNonce("helper-nonce-one"),
		"operator_key_id":   keyIDOf(operatorTestKey()),
	}
}

func signEnvelope(t *testing.T, priv ed25519.PrivateKey, payloadType string, payload []byte) []byte {
	t.Helper()
	sig := ed25519.Sign(priv, operatorauth.PAE(payloadType, payload))
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{
			{"keyid": keyIDOf(priv), "sig": base64.StdEncoding.EncodeToString(sig)},
		},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func validEnvelope(t *testing.T, clock *fakeClock, serviceName string, mutate func(map[string]any)) []byte {
	t.Helper()
	m := authPayloadMap(clock, serviceName)
	if mutate != nil {
		mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return signEnvelope(t, operatorTestKey(), operatorauth.PayloadType, raw)
}

// standardRequest builds a valid typed request for serviceName
// carrying envelope.
func standardRequest(clock *fakeClock, serviceName string, envelope []byte) helperipc.Request {
	digest, err := helperipc.ParametersDigest(serviceName)
	if err != nil {
		panic(err)
	}
	return helperipc.Request{
		Version:               helperipc.Version,
		RequestID:             testReqID,
		Operation:             helperipc.OperationRestartService,
		Parameters:            helperipc.RestartServiceParameters{ServiceName: serviceName},
		JobID:                 testJobID,
		MachineID:             testMachineID,
		CommandID:             helperipc.CommandServiceRestart,
		CatalogueVersion:      testCatalogue,
		ParametersSHA256:      digest,
		OperatorAuthorisation: envelope,
		DeadlineAt:            clock.At().Add(20 * time.Second),
	}
}

func frameOf(t *testing.T, req helperipc.Request) []byte {
	t.Helper()
	body, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// writeAnchorsFile writes the helper operator-anchor copy with
// one live and one revoked TEST ONLY operator anchor, mode 0400
// (not writable by its owner, satisfying the Linux
// agent-writable check when the agent identity is the test
// process).
func writeAnchorsFile(t *testing.T, path string) {
	t.Helper()
	record := func(priv ed25519.PrivateKey, revoked bool) string {
		return fmt.Sprintf(
			`{"role":"operator","key_id":%q,"public_key":%q,"provisioned_at":"2026-12-01T00:00:00Z","revoked":%v}`,
			keyIDOf(priv), base64.StdEncoding.EncodeToString(pubOf(priv)), revoked)
	}
	content := `{"anchors":[` + record(operatorTestKey(), false) + "," + record(revokedTestKey(), true) + "]}"
	writeFile0400(t, path, []byte(content))
}

func writeAllowlistFile(t *testing.T, path, content string) {
	t.Helper()
	writeFile0400(t, path, []byte(content))
}

func writeFile0400(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	// A previous 0400 fixture file must be made writable
	// before replacement.
	_ = os.Chmod(path, 0o600)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
}

func defaultAllowlistJSON() string {
	return fmt.Sprintf(
		`{"version":1,"machine_id":%q,"allowed_operations":["restart_service"],"allowed_services":["svc1","svc2"]}`,
		testMachineID)
}

// baseTestConfig builds a Config in a fresh temp dir. The
// caller applies platform identity fields via
// applyPlatformIdentities.
func baseTestConfig(t *testing.T) (Config, *fakeClock, *fakeController, string) {
	t.Helper()
	dir := t.TempDir()
	etcDir := filepath.Join(dir, "etc")
	stateDir := filepath.Join(dir, "var")
	for _, d := range []string{etcDir, stateDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	anchorsPath := filepath.Join(etcDir, "operator-trust.json")
	allowlistPath := filepath.Join(etcDir, "allowlist.json")
	writeAnchorsFile(t, anchorsPath)
	writeAllowlistFile(t, allowlistPath, defaultAllowlistJSON())
	clock := newFakeClock()
	controller := newFakeController()
	stderrBuf := &lockedBuffer{}
	t.Cleanup(func() {
		if out := stderrBuf.String(); out != "" {
			t.Logf("helper stderr:\n%s", out)
		}
	})
	cfg := Config{
		AnchorsPath:        anchorsPath,
		AllowlistPath:      allowlistPath,
		StatePath:          filepath.Join(stateDir, "state.json"),
		AuditPath:          filepath.Join(stateDir, "audit.log"),
		CreateStateMissing: true,
		Controller:         controller,
		Now:                clock.Now,
		Stderr:             stderrBuf,
	}
	applyPlatformIdentities(t, &cfg, dir, true)
	return cfg, clock, controller, dir
}

// startTestServer starts Serve in a goroutine and returns a
// stop function that cancels and waits.
func startTestServer(t *testing.T, cfg Config) (*Server, func()) {
	t.Helper()
	server, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(ctx) }()
	stop := func() {
		cancel()
		if err := <-serveErr; err != nil {
			t.Errorf("Serve returned %v on shutdown, want nil", err)
		}
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-serveErr:
		default:
		}
		server.Close()
	})
	return server, stop
}

// roundTrip sends one frame body and reads one response frame
// with a bounded wait. It returns the decoded response.
func roundTrip(t *testing.T, conn net.Conn, body []byte) *helperipc.Response {
	t.Helper()
	if err := helperipc.WriteFrame(conn, body); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	return readResponse(t, conn)
}

func readResponse(t *testing.T, conn net.Conn) *helperipc.Response {
	t.Helper()
	type res struct {
		body []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		body, err := helperipc.ReadFrame(conn)
		ch <- res{body, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("read response frame: %v", r.err)
		}
		resp, err := helperipc.DecodeResponse(r.body)
		if err != nil {
			t.Fatalf("decode response (%q): %v", r.body, err)
		}
		return resp
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for helper response")
		return nil
	}
}

// readAuditEntries parses the helper audit log.
func readAuditEntries(t *testing.T, path string) []AuditEntry {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var entries []AuditEntry
	for _, line := range splitLines(string(data)) {
		if line == "" {
			continue
		}
		var entry AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("audit line malformed: %v (%q)", err, line)
		}
		if entry.Event == "audit_checkpoint" {
			// Phase-3 chain checkpoints (genesis/startup):
			// these tests count intent/outcome/refusal
			// entries.
			continue
		}
		entries = append(entries, entry)
	}
	return entries
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// readAuditEntriesQuiet is readAuditEntries without test
// failure: undecodable content yields nil (poll again).
func readAuditEntriesQuiet(path string) []AuditEntry {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var entries []AuditEntry
	for _, line := range splitLines(string(data)) {
		if line == "" {
			continue
		}
		var entry AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return nil
		}
		if entry.Event == "audit_checkpoint" {
			continue
		}
		entries = append(entries, entry)
	}
	return entries
}

// waitForAuditCount polls until the audit log holds at least n
// entries or the deadline passes.
func waitForAuditCount(t *testing.T, path string, n int) []AuditEntry {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			_ = data
			if entries := readAuditEntriesQuiet(path); len(entries) >= n {
				return entries
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("audit log did not reach %d entries within deadline", n)
	return nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// lockedBuffer is a goroutine-safe stderr capture for tests.
type lockedBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
