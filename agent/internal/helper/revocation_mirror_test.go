package helper

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/revocation/verify"
)

// mirrorListEnvelope builds a signed operator revocation
// list envelope for the mirror file.
func mirrorListEnvelope(t *testing.T, clock *fakeClock, signer ed25519.PrivateKey, version uint64, entries []map[string]any) []byte {
	t.Helper()
	if entries == nil {
		entries = []map[string]any{}
	}
	now := clock.At()
	payload, err := json.Marshal(map[string]any{
		"format_version": 1,
		"root_role":      verify.RoleOperator,
		"signer_key_id":  keyIDOf(signer),
		"list_version":   version,
		"issued_at":      now.Add(-time.Hour).UTC().Format("2006-01-02T15:04:05Z"),
		"next_update":    now.Add(23 * time.Hour).UTC().Format("2006-01-02T15:04:05Z"),
		"entries":        entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(signer, verify.PAE(verify.PayloadType, payload))
	env, err := json.Marshal(map[string]any{
		"payloadType": verify.PayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]any{{"keyid": keyIDOf(signer), "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func writeMirrorFile(t *testing.T, path string, clock *fakeClock, signer ed25519.PrivateKey, version uint64, entries []map[string]any) {
	t.Helper()
	envRaw := mirrorListEnvelope(t, clock, signer, version, entries)
	var env map[string]any
	if err := json.Unmarshal(envRaw, &env); err != nil {
		t.Fatal(err)
	}
	payloadB64, _ := env["payload"].(string)
	payload, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	mirror, err := json.Marshal(map[string]any{
		"format_version":    1,
		"envelope":          json.RawMessage(envRaw),
		"signer_public_key": base64.StdEncoding.EncodeToString(pubOf(signer)),
		"payload_sha256":    hex.EncodeToString(sum[:]),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	writeFile0400(t, path, mirror)
}

func revokedEntry(keyID string) map[string]any {
	return map[string]any{
		"key_id": keyID, "certificate_serial": "", "machine_id": "",
		"reason": "key_compromise", "revoked_at": "2026-01-01T00:00:00Z",
	}
}

func TestHelperMirrorRevokedOperatorRefused(t *testing.T) {
	cfg, clock, controller, dir := baseTestConfig(t)
	mirrorPath := filepath.Join(dir, "etc", "revocations-operator.json")
	// The mirror is signed by a second live anchor key (a
	// list never names its own signer) and revokes the
	// authorisation-signing key.
	signer := testKeyFromLabel("sealrun-test-only-mirror-signer")
	record := func(priv ed25519.PrivateKey) string {
		return `{"role":"operator","key_id":"` + keyIDOf(priv) + `","public_key":"` + base64.StdEncoding.EncodeToString(pubOf(priv)) + `","provisioned_at":"2026-12-01T00:00:00Z","revoked":false}`
	}
	anchorsJSON := `{"anchors":[` + record(operatorTestKey()) + "," + record(signer) + `]}`
	writeFile0400(t, cfg.AnchorsPath, []byte(anchorsJSON))
	writeMirrorFile(t, mirrorPath, clock, signer, 1, []map[string]any{
		revokedEntry(keyIDOf(operatorTestKey())),
	})
	cfg.MirrorPath = mirrorPath
	_, stop := startTestServer(t, cfg)
	defer stop()
	req := standardRequest(clock, "svc1", validEnvelope(t, clock, "svc1", nil))
	conn := dialHelper(t, cfg)
	resp := roundTrip(t, conn, frameOf(t, req))
	_ = conn.Close()
	assertRefusal(t, resp, rejection.CodeTrustAnchorRevoked, req.RequestID)
	if controller.callCount() != 0 {
		t.Fatalf("controller called %d times, want 0", controller.callCount())
	}
	entries := waitForAuditCount(t, cfg.AuditPath, 1)
	if entries[0].ReasonCode != rejection.CodeTrustAnchorRevoked {
		t.Fatalf("audit reason = %q, want trust_anchor_revoked", entries[0].ReasonCode)
	}
}

func TestHelperMirrorRollbackRefusedAtStartup(t *testing.T) {
	cfg, clock, _, dir := baseTestConfig(t)
	mirrorPath := filepath.Join(dir, "etc", "revocations-operator.json")
	cfg.MirrorPath = mirrorPath
	writeMirrorFile(t, mirrorPath, clock, operatorTestKey(), 2, nil)
	_, stop := startTestServer(t, cfg)
	stop()
	// Replace with a lower version: startup must refuse.
	writeMirrorFile(t, mirrorPath, clock, operatorTestKey(), 1, nil)
	if _, err := NewServer(cfg); err == nil {
		t.Fatal("NewServer accepted rolled-back mirror, want startup failure")
	} else if !strings.Contains(err.Error(), "revocation mirror") {
		t.Fatalf("error %q does not name the revocation mirror check", err)
	}
}

func TestHelperMirrorMalformedAndUnknownSignerRefusedAtStartup(t *testing.T) {
	t.Run("malformed", func(t *testing.T) {
		cfg, _, _, dir := baseTestConfig(t)
		mirrorPath := filepath.Join(dir, "etc", "revocations-operator.json")
		if err := os.WriteFile(mirrorPath, []byte("not json"), 0600); err != nil {
			t.Fatal(err)
		}
		cfg.MirrorPath = mirrorPath
		if _, err := NewServer(cfg); err == nil {
			t.Fatal("NewServer accepted malformed mirror")
		}
	})
	t.Run("signer not an anchor", func(t *testing.T) {
		cfg, clock, _, dir := baseTestConfig(t)
		mirrorPath := filepath.Join(dir, "etc", "revocations-operator.json")
		writeMirrorFile(t, mirrorPath, clock, unknownTestKey(), 1, nil)
		cfg.MirrorPath = mirrorPath
		if _, err := NewServer(cfg); err == nil {
			t.Fatal("NewServer accepted mirror signed by non-anchor key")
		}
	})
}

func TestHelperEmergencyMalformedAndRevoked(t *testing.T) {
	t.Run("malformed refuses invocation", func(t *testing.T) {
		cfg, clock, controller, dir := baseTestConfig(t)
		emPath := filepath.Join(dir, "etc", "revocations-emergency.json")
		if err := os.WriteFile(emPath, []byte(`{"format_version":1,"entries":[{"root_role":"operator"}]}`), 0600); err != nil {
			t.Fatal(err)
		}
		cfg.RevocationEmergencyPath = emPath
		_, stop := startTestServer(t, cfg)
		defer stop()
		req := standardRequest(clock, "svc1", validEnvelope(t, clock, "svc1", nil))
		conn := dialHelper(t, cfg)
		resp := roundTrip(t, conn, frameOf(t, req))
		_ = conn.Close()
		assertRefusal(t, resp, rejection.CodeHelperRejected, req.RequestID)
		if controller.callCount() != 0 {
			t.Fatalf("controller called on malformed emergency")
		}
	})
	t.Run("entry revokes operator key", func(t *testing.T) {
		cfg, clock, controller, dir := baseTestConfig(t)
		emPath := filepath.Join(dir, "etc", "revocations-emergency.json")
		body := `{"format_version":1,"entries":[{"root_role":"operator","key_id":"` + keyIDOf(operatorTestKey()) + `","certificate_serial":"","machine_id":"","reason":"key_compromise","revoked_at":"2026-01-01T00:00:00Z"}]}`
		if err := os.WriteFile(emPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		cfg.RevocationEmergencyPath = emPath
		_, stop := startTestServer(t, cfg)
		defer stop()
		req := standardRequest(clock, "svc1", validEnvelope(t, clock, "svc1", nil))
		conn := dialHelper(t, cfg)
		resp := roundTrip(t, conn, frameOf(t, req))
		_ = conn.Close()
		assertRefusal(t, resp, rejection.CodeTrustAnchorRevoked, req.RequestID)
		if controller.callCount() != 0 {
			t.Fatalf("controller called on emergency-revoked key")
		}
	})
	t.Run("unrelated emergency entry still dispatches", func(t *testing.T) {
		cfg, clock, controller, dir := baseTestConfig(t)
		emPath := filepath.Join(dir, "etc", "revocations-emergency.json")
		body := `{"format_version":1,"entries":[{"root_role":"operator","key_id":"` + strings.Repeat("e", 64) + `","certificate_serial":"","machine_id":"","reason":"key_compromise","revoked_at":"2026-01-01T00:00:00Z"}]}`
		if err := os.WriteFile(emPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		cfg.RevocationEmergencyPath = emPath
		_, stop := startTestServer(t, cfg)
		defer stop()
		req := standardRequest(clock, "svc1", validEnvelope(t, clock, "svc1", nil))
		conn := dialHelper(t, cfg)
		resp := roundTrip(t, conn, frameOf(t, req))
		_ = conn.Close()
		if resp.Status != helperipc.StatusOK {
			t.Fatalf("status = %q (%s), want ok", resp.Status, resp.ReasonCode)
		}
		if controller.callCount() != 1 {
			t.Fatalf("controller calls = %d, want 1", controller.callCount())
		}
	})
}
