package update_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/helperclient"
	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
	"github.com/sealrun/sealrun-agent/agent/internal/update"
	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
)

func testPAE(payloadType string, payload []byte) []byte {
	var out []byte
	out = append(out, "DSSEv1 "...)
	out = strconv.AppendInt(out, int64(len(payloadType)), 10)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = strconv.AppendInt(out, int64(len(payload)), 10)
	out = append(out, ' ')
	out = append(out, payload...)
	return out
}

func shaHex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

type memAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (m *memAudit) Write(ev audit.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	return nil
}

func (m *memAudit) find(name string) []audit.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []audit.Event
	for _, e := range m.events {
		if e.Event == name {
			out = append(out, e)
		}
	}
	return out
}

type fakeHelper struct {
	mu   sync.Mutex
	reqs []helperipc.ApplyUpdateRequest
	resp helperclient.Result
	err  error
}

func (f *fakeHelper) ApplyUpdate(ctx context.Context, req helperipc.ApplyUpdateRequest) (helperclient.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	if f.err != nil {
		return helperclient.Result{}, f.err
	}
	if f.resp.Status == "" {
		return helperclient.Result{Status: helperipc.StatusOK}, nil
	}
	return f.resp, nil
}

func (f *fakeHelper) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

type fixture struct {
	t         *testing.T
	signer    ed25519.PrivateKey
	pub       ed25519.PublicKey
	keyID     string
	now       time.Time
	agentByte []byte
	helpByte  []byte
	manifest  []byte
	payload   []byte
	hash      string
	build     uint64
	version   string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	fx := &fixture{
		t: t, signer: priv, pub: pub, keyID: shaHex(pub),
		now:       time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		agentByte: []byte("agent-v2-bytes!"), helpByte: []byte("helper-v2-bytes"),
		build: 1001, version: "0.1.1",
	}
	fx.payload = fx.payloadFor(fx.now.Add(-time.Hour), fx.now.Add(24*time.Hour), fx.agentByte, fx.helpByte)
	fx.manifest = fx.sign(fx.payload)
	fx.hash = shaHex(fx.payload)
	return fx
}

func (fx *fixture) payloadFor(issued, expires time.Time, agent, helper []byte) []byte {
	raw := fmt.Sprintf(`{
  "protocol_version":"1","version":%q,"build_number":%d,
  "issued_at":%q,"expires_at":%q,
  "min_catalogue_version":0,"min_protocol_version":"1",
  "artefacts":[{"os":%q,"arch":%q,"agent":{"sha256":%q,"size_bytes":%d,"url":"agent.bin"},"helper":{"sha256":%q,"size_bytes":%d,"url":"helper.bin"}}]
}`, fx.version, fx.build,
		issued.UTC().Format(time.RFC3339), expires.UTC().Format(time.RFC3339),
		runtime.GOOS, runtime.GOARCH,
		shaHex(agent), len(agent), shaHex(helper), len(helper))
	return []byte(raw)
}

func (fx *fixture) sign(payload []byte) []byte {
	sig := ed25519.Sign(fx.signer, testPAE(updateverify.PayloadType, payload))
	obj := map[string]any{
		"payloadType": updateverify.PayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"keyid": fx.keyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	}
	raw, _ := json.Marshal(obj)
	return raw
}

func (fx *fixture) revocationEnvelope(nextUpdate time.Time) []byte {
	payload := fmt.Sprintf(`{"format_version":1,"root_role":"update","signer_key_id":%q,"list_version":1,"issued_at":%q,"next_update":%q,"entries":[]}`,
		fx.keyID, nextUpdate.Add(-24*time.Hour).UTC().Format("2006-01-02T15:04:05Z"), nextUpdate.UTC().Format("2006-01-02T15:04:05Z"))
	sig := ed25519.Sign(fx.signer, testPAE("application/vnd.sealrun.revocations.v1+json", []byte(payload)))
	obj := map[string]any{
		"payloadType": "application/vnd.sealrun.revocations.v1+json",
		"payload":     base64.StdEncoding.EncodeToString([]byte(payload)),
		"signatures":  []map[string]string{{"keyid": fx.keyID, "sig": base64.StdEncoding.EncodeToString(sig)}},
	}
	raw, _ := json.Marshal(obj)
	return raw
}

type testEnv struct {
	coord     *update.Coordinator
	audit     *memAudit
	helper    *fakeHelper
	dirs      string
	stateDir  string
	configDir string
	handoff   string
	fx        *fixture
	revStore  *revocation.Store
}

func (fx *fixture) newEnv(t *testing.T, mode string, acceptRevocation bool) *testEnv {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	configDir := filepath.Join(dir, "config")
	handoff := filepath.Join(dir, "handoff")
	for _, d := range []string{stateDir, configDir, handoff} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	origBuild := buildinfo.BuildNumber
	buildinfo.BuildNumber = "1000"
	t.Cleanup(func() { buildinfo.BuildNumber = origBuild })
	// Install the anchor record the file lookup reads.
	signData, _ := json.Marshal(map[string]any{"anchors": []any{map[string]any{
		"role": "update", "key_id": fx.keyID,
		"public_key":     base64.StdEncoding.EncodeToString(fx.pub),
		"provisioned_at": "2026-01-01T00:00:00Z", "revoked": false,
	}}})
	if err := os.WriteFile(filepath.Join(configDir, paths.UpdateTrustFileName), signData, 0o640); err != nil {
		t.Fatal(err)
	}
	ev := &testEnv{dirs: dir, stateDir: stateDir, configDir: configDir, handoff: handoff, fx: fx, helper: &fakeHelper{}, audit: &memAudit{}}
	nowFn := func() time.Time { return fx.now }
	revStore := revocation.NewStore(revocation.Config{
		StateDir: stateDir, ConfigDir: configDir, Audit: ev.audit, Now: nowFn,
		Lookup: func(keyID string) (ed25519.PublicKey, string, bool) {
			if keyID == fx.keyID {
				return fx.pub, "update", true
			}
			return nil, "", false
		},
	})
	if err := revStore.LoadOrCreate(); err != nil {
		t.Fatalf("revocation load: %v", err)
	}
	if acceptRevocation {
		outcomes := revStore.AcceptBundle([][]byte{fx.revocationEnvelope(fx.now.Add(24 * time.Hour))})
		found := false
		for _, o := range outcomes {
			if o.Accepted {
				found = true
			}
		}
		if !found {
			t.Fatalf("revocation accept failed: %+v", outcomes)
		}
	}
	ev.revStore = revStore
	cfg := config.Config{
		Update: config.Update{Mode: mode, HealthWindowSeconds: 600, CheckIntervalSeconds: 3600},
		Paths:  config.Paths{StateDir: stateDir},
	}
	ev.coord = update.NewCoordinator(update.Deps{
		Config: cfg, ConfigDir: configDir, StateDir: stateDir, HandoffDir: handoff,
		MachineID: "11111111-2222-4333-8444-555555555555",
		Audit:     ev.audit, AuditCheck: func() error { return nil },
		Now: nowFn, Stderr: io.Discard,
		Anchors:      update.FileAnchorLookup(stateDir, configDir),
		Revocation:   revStore,
		CatalogueVer: func() uint64 { return 0 },
		Helper:       ev.helper,
		MTLSStream: func(ctx context.Context, path, accept string, maxBytes int64, timeout time.Duration, dest *os.File) (transport.StreamResult, error) {
			return streamRoute(t, fx, path, maxBytes, dest)
		},
	})
	ev.coord.Startup()
	return ev
}

func streamRoute(t *testing.T, fx *fixture, path string, maxBytes int64, dest *os.File) (transport.StreamResult, error) {
	var body []byte
	var ct string
	switch {
	case path == "/v1/update/manifest.json":
		body, ct = fx.manifest, "application/json"
	case strings.HasSuffix(path, "agent.bin"):
		body, ct = fx.agentByte, "application/octet-stream"
	case strings.HasSuffix(path, "helper.bin"):
		body, ct = fx.helpByte, "application/octet-stream"
	default:
		return transport.StreamResult{StatusCode: 404}, fmt.Errorf("no route %s", path)
	}
	if int64(len(body)) > maxBytes {
		_, _ = dest.Write(body[:maxBytes+1])
		return transport.StreamResult{StatusCode: 200, BytesWritten: maxBytes + 1}, fmt.Errorf("stream exceeds bound")
	}
	n, err := dest.Write(body)
	if err != nil {
		return transport.StreamResult{}, err
	}
	h := http.Header{}
	h.Set("Content-Type", ct)
	return transport.StreamResult{StatusCode: 200, Header: h, BytesWritten: int64(n), SHA256: shaHex(body[:n])}, nil
}

func TestCoordinatorAutoInstalls(t *testing.T) {
	fx := newFixture(t)
	env := fx.newEnv(t, "auto", true)
	res := env.coord.Attempt(context.Background())
	if res.Outcome != update.OutcomeInstalling {
		t.Fatalf("outcome=%s reason=%s, want installing", res.Outcome, res.ReasonCode)
	}
	if env.helper.calls() != 1 {
		t.Fatalf("helper calls=%d, want 1", env.helper.calls())
	}
	// Handoff trio exists with exact names.
	for _, name := range []string{paths.UpdateManifestFileName, agentNameForTest(), helperNameForTest()} {
		if _, err := os.Stat(filepath.Join(env.handoff, fx.hash, name)); err != nil {
			t.Errorf("handoff %s: %v", name, err)
		}
	}
	if got := env.audit.find(audit.EventUpdateStaged); len(got) != 1 {
		t.Errorf("staged entries=%d, want 1", len(got))
	}
	if got := env.audit.find(audit.EventUpdateInstalling); len(got) != 1 {
		t.Errorf("installing entries=%d, want 1", len(got))
	}
	st := env.coord.Status()
	if st.InstalledBuild != 1000 || st.HighWaterBuild != 1000 {
		t.Errorf("status before commit = %+v, want installed/HW 1000 (commit happens helper-side)", st)
	}
}

func agentNameForTest() string {
	if runtime.GOOS == "windows" {
		return paths.UpdateAgentExeFileName
	}
	return paths.UpdateAgentFileName
}
func helperNameForTest() string {
	if runtime.GOOS == "windows" {
		return paths.UpdateHelperExeFileName
	}
	return paths.UpdateHelperFileName
}

func TestCoordinatorManualHoldsThenApproves(t *testing.T) {
	fx := newFixture(t)
	env := fx.newEnv(t, "manual", true)
	res := env.coord.Attempt(context.Background())
	if res.Outcome != update.OutcomeHeld {
		t.Fatalf("outcome=%s reason=%s, want held", res.Outcome, res.ReasonCode)
	}
	if env.helper.calls() != 0 {
		t.Fatal("helper called without approval")
	}
	// Approval naming a different hash still holds.
	writeApproval(t, env, strings.Repeat("f", 64))
	res = env.coord.Attempt(context.Background())
	if res.Outcome != update.OutcomeHeld || env.helper.calls() != 0 {
		t.Fatalf("mismatched approval: outcome=%s calls=%d", res.Outcome, env.helper.calls())
	}
	// Correct approval installs (resume path re-verifies staging).
	writeApproval(t, env, fx.hash)
	res = env.coord.Attempt(context.Background())
	if res.Outcome != update.OutcomeInstalling {
		t.Fatalf("approved outcome=%s reason=%s", res.Outcome, res.ReasonCode)
	}
	if env.helper.calls() != 1 {
		t.Fatalf("helper calls=%d, want 1", env.helper.calls())
	}
}

func writeApproval(t *testing.T, env *testEnv, hash string) {
	t.Helper()
	body := fmt.Sprintf(`{"version":%q,"build_number":%d,"manifest_payload_sha256":%q,"approved_at":%q,"expires_at":%q}`,
		env.fx.version, env.fx.build, hash,
		env.fx.now.Add(-time.Hour).UTC().Format(time.RFC3339),
		env.fx.now.Add(time.Hour).UTC().Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(env.configDir, paths.UpdateApprovalFileName), []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestCoordinatorRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(fx *fixture)
		accept bool
		want   string
	}{
		{"stale revocation", func(fx *fixture) {}, false, "update_invalid"},
		{"tampered signature", func(fx *fixture) {
			b := append([]byte(nil), fx.manifest...)
			b[len(b)-10] ^= 0xff
			fx.manifest = b
		}, true, "update_invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t)
			tc.mutate(fx)
			env := fx.newEnv(t, "auto", tc.accept)
			res := env.coord.Attempt(context.Background())
			if res.Outcome != update.OutcomeRejected {
				t.Fatalf("outcome=%s, want rejected", res.Outcome)
			}
			if res.ReasonCode != tc.want {
				t.Errorf("reason=%s, want %s", res.ReasonCode, tc.want)
			}
			if env.helper.calls() != 0 {
				t.Error("helper called on rejection")
			}
			if got := env.audit.find(audit.EventUpdateRejected); len(got) != 1 {
				t.Errorf("rejected audit entries=%d, want 1", len(got))
			}
		})
	}
}

func TestCoordinatorDowngradeAndAggregation(t *testing.T) {
	fx := newFixture(t)
	// Manifest build 1000 equals installed/high-water 1000:
	// bootstrap sets HW=1000, manifest build must exceed it.
	fx.build = 1000
	fx.version = "0.1.0"
	fx.payload = fx.payloadFor(fx.now.Add(-time.Hour), fx.now.Add(24*time.Hour), fx.agentByte, fx.helpByte)
	fx.manifest = fx.sign(fx.payload)
	fx.hash = shaHex(fx.payload)
	env := fx.newEnv(t, "auto", true)
	res := env.coord.Attempt(context.Background())
	if res.Outcome != update.OutcomeRejected {
		t.Fatalf("downgrade outcome=%s", res.Outcome)
	}
	res = env.coord.Attempt(context.Background())
	if res.Outcome != update.OutcomeRejected {
		t.Fatalf("second downgrade outcome=%s", res.Outcome)
	}
	if got := env.audit.find(audit.EventUpdateRejected); len(got) != 1 {
		t.Errorf("aggregated rejected entries=%d, want exactly 1", len(got))
	}
}

func TestCoordinatorHelperRefusalHolds(t *testing.T) {
	fx := newFixture(t)
	env := fx.newEnv(t, "auto", true)
	env.helper.resp = helperclient.Result{Status: helperipc.StatusRejected, ReasonCode: "trust_anchor_revoked"}
	res := env.coord.Attempt(context.Background())
	if res.Outcome != update.OutcomeRejected || res.ReasonCode != "trust_anchor_revoked" {
		t.Fatalf("outcome=%s reason=%s", res.Outcome, res.ReasonCode)
	}
	st := env.coord.Status()
	if st.Phase != "held" {
		t.Errorf("phase=%s, want held after helper refusal", st.Phase)
	}
}
