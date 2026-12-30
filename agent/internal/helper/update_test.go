package helper

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/k9fr4n/sealrun/agent/internal/buildinfo"
	"github.com/k9fr4n/sealrun/agent/internal/helperipc"
	"github.com/k9fr4n/sealrun/agent/internal/paths"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
	"github.com/k9fr4n/sealrun/agent/internal/revocation/verify"
	"github.com/k9fr4n/sealrun/agent/internal/updateverify"
)

type fakeInstall struct {
	mu       sync.Mutex
	prepared int
	swapped  int
	back     int
	cleanups int
	failSwap bool
}

func (f *fakeInstall) preparePair(handoffDir string, tr updateTransition) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prepared++
	return nil
}
func (f *fakeInstall) swapToNew(tr updateTransition) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failSwap {
		return fmt.Errorf("simulated swap failure")
	}
	f.swapped++
	return nil
}
func (f *fakeInstall) swapBack(tr updateTransition) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.back++
	return nil
}
func (f *fakeInstall) currentBuild(tr updateTransition) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.swapped > 0 && f.back == 0 {
		return tr.ToBuild, nil
	}
	return tr.FromBuild, nil
}
func (f *fakeInstall) cleanupAfterCommit(tr updateTransition) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cleanups++
	return nil
}
func (f *fakeInstall) counts() (int, int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.prepared, f.swapped, f.back
}

type updateFixture struct {
	signer    ed25519.PrivateKey
	pub       ed25519.PublicKey
	keyID     string
	hash      string
	agentByte []byte
	helperByt []byte
}

func shaHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func (fx *updateFixture) manifestPayload(build uint64, version string, issued, expires time.Time, agent, helper []byte, agentURL, helperURL string) []byte {
	payload := fmt.Sprintf(`{
  "protocol_version":"1","version":%q,"build_number":%d,
  "issued_at":%q,"expires_at":%q,
  "min_catalogue_version":0,"min_protocol_version":"1",
  "artefacts":[{"os":%q,"arch":%q,"agent":{"sha256":%q,"size_bytes":%d,"url":%q},"helper":{"sha256":%q,"size_bytes":%d,"url":%q}}]
}`, version, build,
		issued.UTC().Format(time.RFC3339), expires.UTC().Format(time.RFC3339),
		runtimeGOOSForTest(), runtimeGOARCHForTest(),
		shaHex(agent), len(agent), agentURL, shaHex(helper), len(helper), helperURL)
	return []byte(payload)
}

func runtimeGOOSForTest() string {
	if agentExeName() == paths.UpdateAgentFileName {
		return "linux"
	}
	return "windows"
}

func runtimeGOARCHForTest() string { return runtimeGOARCH() }

func writeUpdateTrust(t *testing.T, path string, pub ed25519.PublicKey, keyID string) {
	t.Helper()
	body := fmt.Sprintf(`{"anchors":[{"role":"update","key_id":%q,"public_key":%q,"provisioned_at":"2026-01-01T00:00:00Z","revoked":false}]}`,
		keyID, base64.StdEncoding.EncodeToString(pub))
	if err := os.WriteFile(path, []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
}

func writeUpdateMirror(t *testing.T, path string, priv ed25519.PrivateKey, pub ed25519.PublicKey, keyID string, listVersion uint64, nextUpdate time.Time, entries string) {
	t.Helper()
	payload := fmt.Sprintf(`{"format_version":1,"root_role":"update","signer_key_id":%q,"list_version":%d,"issued_at":"2026-05-01T00:00:00Z","next_update":%q,"entries":%s}`,
		keyID, listVersion, nextUpdate.UTC().Format("2006-01-02T15:04:05Z"), entries)
	env := signEnvelope(t, priv, verify.PayloadType, []byte(payload))
	var buf strings.Builder
	buf.WriteString(`{"format_version":1,"envelope":`)
	buf.Write(env)
	fmt.Fprintf(&buf, `,"signer_public_key":%q,"payload_sha256":%q}`, base64.StdEncoding.EncodeToString(pub), shaHex([]byte(payload)))
	if err := os.WriteFile(path, []byte(buf.String()), 0o640); err != nil {
		t.Fatal(err)
	}
}

func setupUpdateFixture(t *testing.T, cfg *Config, clock *fakeClock, mode string, withMirror bool) *updateFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keyID := keyIDOf(priv)
	dir := filepath.Dir(cfg.AllowlistPath)
	writeUpdateTrust(t, filepath.Join(dir, "update-trust.json"), pub, keyID)
	if withMirror {
		writeUpdateMirror(t, filepath.Join(dir, "revocations-update.json"), priv, pub, keyID, 1, clock.At().Add(24*time.Hour), `[]`)
	}
	allow := fmt.Sprintf(`{"version":1,"machine_id":%q,"allowed_operations":["restart_service","apply_update"],"allowed_services":["svc1"],"update_mode":%q}`, testMachineID, mode)
	if err := os.WriteFile(cfg.AllowlistPath, []byte(allow), 0o640); err != nil {
		t.Fatal(err)
	}
	cfg.UpdateTrustPath = filepath.Join(dir, "update-trust.json")
	cfg.UpdateMirrorPath = filepath.Join(dir, "revocations-update.json")
	cfg.UpdateStatePath = filepath.Join(filepath.Dir(cfg.StatePath), "update-state.json")
	cfg.HandoffDir = filepath.Join(filepath.Dir(cfg.StatePath), "handoff")
	cfg.InstallDir = filepath.Join(filepath.Dir(cfg.StatePath), "install")
	if err := os.MkdirAll(cfg.HandoffDir, 0o770); err != nil {
		t.Fatal(err)
	}
	return &updateFixture{signer: priv, pub: pub, keyID: keyID, agentByte: []byte("agent-v2-bytes"), helperByt: []byte("helper-v2-bytes")}
}

func (fx *updateFixture) stageHandoff(t *testing.T, cfg Config, envelope, payload []byte) string {
	t.Helper()
	hash := shaHex(payload)
	dir := filepath.Join(cfg.HandoffDir, hash)
	if err := os.MkdirAll(dir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, paths.UpdateManifestFileName), envelope, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, agentExeName()), fx.agentByte, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, helperExeName()), fx.helperByt, 0o644); err != nil {
		t.Fatal(err)
	}
	fx.hash = hash
	return hash
}

func applyRequest(clock *fakeClock, hash string, from, to uint64) helperipc.ApplyUpdateRequest {
	return helperipc.ApplyUpdateRequest{
		Version: helperipc.Version, RequestID: mustUUID(t2Helper{}), Operation: helperipc.OperationApplyUpdate,
		MachineID: testMachineID, ManifestPayloadSHA256: hash,
		FromBuild: from, ToBuild: to, DeadlineAt: clock.At().Add(20 * time.Second),
	}
}

type t2Helper struct{}

func mustUUID(_ t2Helper) string { return "11111111-2222-4333-8444-555555555555" }

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func TestApplyUpdateHappyPathCommitsAtNextStart(t *testing.T) {
	origBuild := buildinfo.BuildNumber
	buildinfo.BuildNumber = "1000"
	t.Cleanup(func() { buildinfo.BuildNumber = origBuild })

	cfg, clock, controller, _ := baseTestConfig(t)
	fx := setupUpdateFixture(t, &cfg, clock, "auto", true)
	fake := &fakeInstall{}
	server, stop := startTestServer(t, cfg)
	// Install seam is injected under the server for tests.
	server.install = fake

	payload := fx.manifestPayload(1001, "0.1.1", clock.At().Add(-time.Hour), clock.At().Add(24*time.Hour), fx.agentByte, fx.helperByt, "agent.bin", "helper.bin")
	env := signEnvelope(t, fx.signer, updateverify.PayloadType, payload)
	hash := fx.stageHandoff(t, cfg, env, payload)

	req := applyRequest(clock, hash, 1000, 1001)
	frame, err := req.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, frame)
	_ = conn.Close()
	if resp.Status != helperipc.StatusOK {
		t.Fatalf("apply_update status=%s reason=%s, want ok", resp.Status, resp.ReasonCode)
	}
	// Exact replay returns recorded acceptance, no second install.
	conn = dialHelper(t, cfg)
	resp2 := roundTrip(t, conn, frame)
	_ = conn.Close()
	if resp2.Status != helperipc.StatusOK {
		t.Fatalf("replay: %+v", resp2)
	}
	waitFor(t, "swap and agent restart", func() bool {
		_, swapped, _ := fake.counts()
		return swapped >= 1 && controller.callCount() >= 1
	})
	if p, s2, _ := fake.counts(); p != 1 || s2 != 1 {
		t.Fatalf("install calls prepared=%d swapped=%d, want 1/1 (replay must not re-install)", p, s2)
	}
	// Write the health marker as the new agent would after
	// self-test + first heartbeat.
	marker := fmt.Sprintf(`{"build_number":1001,"manifest_payload_sha256":%q,"written_at":%q}`+"\n", hash, clock.At().UTC().Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(cfg.HandoffDir, paths.HealthMarkerFileName), []byte(marker), 0o640); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "helper self-restart after marker", func() bool {
		return controller.callCount() >= 2
	})
	stop()
	// New helper (build 1001) commits at startup.
	buildinfo.BuildNumber = "1001"
	server2, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("second NewServer: %v", err)
	}
	defer server2.Close()
	st, corrupt := server2.updateStore.snapshot()
	if corrupt || st.HighWaterBuild != 1001 || st.InstalledBuild != 1001 {
		t.Fatalf("after commit: corrupt=%v state=%+v", corrupt, st)
	}
	entries := readAuditEntries(t, cfg.AuditPath)
	var intents, outcomes int
	for _, e := range entries {
		if e.Operation == "apply_update" && e.Event == "intent" {
			intents++
		}
		if e.Operation == "apply_update" && e.Event == "outcome" && e.CommandID == "update:committed:1000->1001:auto" {
			outcomes++
		}
	}
	if intents != 1 || outcomes != 1 {
		t.Errorf("apply audit intent=%d committed outcomes=%d, want 1/1", intents, outcomes)
	}
}

func TestApplyUpdateRefusals(t *testing.T) {
	origBuild := buildinfo.BuildNumber
	buildinfo.BuildNumber = "1000"
	t.Cleanup(func() { buildinfo.BuildNumber = origBuild })

	cases := []struct {
		name       string
		mutate     func(fx *updateFixture, clock *fakeClock, cfg *Config) (payload []byte, tamperArtefact bool)
		wantCode   string
		withMirror bool
	}{
		{"wrong root", func(fx *updateFixture, clock *fakeClock, cfg *Config) ([]byte, bool) {
			return fx.manifestPayload(1001, "0.1.1", clock.At().Add(-time.Hour), clock.At().Add(24*time.Hour), fx.agentByte, fx.helperByt, "a", "h"), false
		}, rejection.CodeUpdateInvalid, true},
		{"tampered artefact", func(fx *updateFixture, clock *fakeClock, cfg *Config) ([]byte, bool) {
			return fx.manifestPayload(1001, "0.1.1", clock.At().Add(-time.Hour), clock.At().Add(24*time.Hour), fx.agentByte, fx.helperByt, "a", "h"), true
		}, rejection.CodeUpdateInvalid, true},
		{"expired manifest", func(fx *updateFixture, clock *fakeClock, cfg *Config) ([]byte, bool) {
			return fx.manifestPayload(1001, "0.1.1", clock.At().Add(-48*time.Hour), clock.At().Add(-24*time.Hour), fx.agentByte, fx.helperByt, "a", "h"), false
		}, rejection.CodeUpdateInvalid, true},
		{"stale mirror", func(fx *updateFixture, clock *fakeClock, cfg *Config) ([]byte, bool) {
			return fx.manifestPayload(1001, "0.1.1", clock.At().Add(-time.Hour), clock.At().Add(24*time.Hour), fx.agentByte, fx.helperByt, "a", "h"), false
		}, rejection.CodeUpdateInvalid, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, clock, controller, _ := baseTestConfig(t)
			fx := setupUpdateFixture(t, &cfg, clock, "auto", tc.withMirror)
			server, stop := startTestServer(t, cfg)
			defer stop()
			fake := &fakeInstall{}
			server.install = fake
			payload, tamper := tc.mutate(fx, clock, &cfg)
			signer := fx.signer
			if tc.name == "wrong root" {
				_, priv2, _ := ed25519.GenerateKey(nil)
				signer = priv2
			}
			env := signEnvelope(t, signer, updateverify.PayloadType, payload)
			hash := fx.stageHandoff(t, cfg, env, payload)
			if tamper {
				if err := os.WriteFile(filepath.Join(cfg.HandoffDir, hash, agentExeName()), []byte("tampered!!"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			req := applyRequest(clock, hash, 1000, 1001)
			frame, _ := req.Marshal()
			conn := dialHelper(t, cfg)
			resp := roundTrip(t, conn, frame)
			_ = conn.Close()
			if resp.Status == helperipc.StatusOK || resp.ReasonCode != tc.wantCode {
				t.Fatalf("status=%s reason=%s, want rejected/%s", resp.Status, resp.ReasonCode, tc.wantCode)
			}
			if p, s2, b := fake.counts(); p+s2+b != 0 {
				t.Errorf("install attempted on refusal: %d/%d/%d", p, s2, b)
			}
			if controller.callCount() != 0 {
				t.Errorf("service restarted on refusal")
			}
			entries := readAuditEntries(t, cfg.AuditPath)
			refusals := 0
			for _, e := range entries {
				if e.Operation == "apply_update" && e.Event == "refusal" {
					refusals++
				}
			}
			if refusals != 1 {
				t.Errorf("refusal audit entries = %d, want exactly 1", refusals)
			}
		})
	}
}

func TestApplyUpdateManualApprovalAndPin(t *testing.T) {
	origBuild := buildinfo.BuildNumber
	buildinfo.BuildNumber = "1000"
	t.Cleanup(func() { buildinfo.BuildNumber = origBuild })

	cfg, clock, _, _ := baseTestConfig(t)
	fx := setupUpdateFixture(t, &cfg, clock, "manual", true)
	server, stop := startTestServer(t, cfg)
	defer stop()
	server.install = &fakeInstall{}
	payload := fx.manifestPayload(1001, "0.1.1", clock.At().Add(-time.Hour), clock.At().Add(24*time.Hour), fx.agentByte, fx.helperByt, "a", "h")
	env := signEnvelope(t, fx.signer, updateverify.PayloadType, payload)
	hash := fx.stageHandoff(t, cfg, env, payload)
	req := applyRequest(clock, hash, 1000, 1001)
	frame, _ := req.Marshal()
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, frame)
	_ = conn.Close()
	if resp.Status == helperipc.StatusOK {
		t.Fatal("manual mode without approval accepted")
	}
	// Approval naming a different hash also refuses.
	cfg.ApprovalPath = filepath.Join(filepath.Dir(cfg.StatePath), "update-approval.json")
	approval := fmt.Sprintf(`{"version":"0.1.1","build_number":1001,"manifest_payload_sha256":%q,"approved_at":%q,"expires_at":%q}`,
		strings.Repeat("f", 64), clock.At().Add(-time.Hour).UTC().Format(time.RFC3339), clock.At().Add(time.Hour).UTC().Format(time.RFC3339))
	if err := os.WriteFile(cfg.ApprovalPath, []byte(approval), 0o640); err != nil {
		t.Fatal(err)
	}
	server.cfg.ApprovalPath = cfg.ApprovalPath
	conn = dialHelper(t, cfg)
	resp = roundTrip(t, conn, frame)
	_ = conn.Close()
	if resp.Status == helperipc.StatusOK {
		t.Fatal("mismatched approval accepted")
	}
}

func TestApplyUpdateRollbackOnMarkerDeadline(t *testing.T) {
	origBuild := buildinfo.BuildNumber
	buildinfo.BuildNumber = "1000"
	t.Cleanup(func() { buildinfo.BuildNumber = origBuild })

	cfg, clock, controller, _ := baseTestConfig(t)
	fx := setupUpdateFixture(t, &cfg, clock, "auto", true)
	server, stop := startTestServer(t, cfg)
	defer stop()
	fake := &fakeInstall{}
	server.install = fake
	// Shorten the window by advancing the fake clock.
	payload := fx.manifestPayload(1001, "0.1.1", clock.At().Add(-time.Hour), clock.At().Add(24*time.Hour), fx.agentByte, fx.helperByt, "a", "h")
	env := signEnvelope(t, fx.signer, updateverify.PayloadType, payload)
	hash := fx.stageHandoff(t, cfg, env, payload)
	req := applyRequest(clock, hash, 1000, 1001)
	frame, _ := req.Marshal()
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, frame)
	_ = conn.Close()
	if resp.Status != helperipc.StatusOK {
		t.Fatalf("resp=%+v", resp)
	}
	waitFor(t, "swap", func() bool { _, s2, _ := fake.counts(); return s2 >= 1 })
	// No marker: jump past the 600s health window.
	clock.Advance(601 * time.Second)
	waitFor(t, "swap back", func() bool { _, _, b := fake.counts(); return b >= 1 })
	// Previous agent marker (build 1000) completes rollback.
	marker := fmt.Sprintf(`{"build_number":1000,"manifest_payload_sha256":%q,"written_at":%q}`+"\n", hash, clock.At().UTC().Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(cfg.HandoffDir, paths.HealthMarkerFileName), []byte(marker), 0o640); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "rolled back state", func() bool {
		st, corrupt := server.updateStore.snapshot()
		return !corrupt && st.LastOutcome == "rolled_back" && st.FailedBuild == 1001 && st.HighWaterBuild == 1000
	})
	if controller.callCount() < 2 {
		t.Errorf("expected agent restart + rollback agent restart, got %d", controller.callCount())
	}
}
