package updateverify_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/updateverify"
)

// Independent test signer: builds DSSE PAE itself rather than
// calling production code, so a PAE bug cannot cancel out
// between signer and verifier.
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

type testSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newTestSigner(t *testing.T) testSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return testSigner{pub: pub, priv: priv}
}

func (s testSigner) keyID() string {
	sum := sha256.Sum256(s.pub)
	return hex.EncodeToString(sum[:])
}

func (s testSigner) envelope(payloadType string, payload []byte) []byte {
	sig := ed25519.Sign(s.priv, testPAE(payloadType, payload))
	obj := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{
			"keyid": s.keyID(),
			"sig":   base64.StdEncoding.EncodeToString(sig),
		}},
	}
	raw, _ := json.Marshal(obj)
	return raw
}

var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func validPayload() []byte {
	raw := fmt.Sprintf(`{
  "protocol_version": "1",
  "version": "1.2.3",
  "build_number": 1002003,
  "issued_at": "2026-05-01T00:00:00Z",
  "expires_at": "2026-07-01T00:00:00Z",
  "min_catalogue_version": 0,
  "min_protocol_version": "1",
  "artefacts": [
    {"os":"linux","arch":"amd64","agent":{"sha256":%q,"size_bytes":1234,"url":"agent-linux-amd64"},"helper":{"sha256":%q,"size_bytes":567,"url":"helper-linux-amd64"}},
    {"os":"windows","arch":"amd64","agent":{"sha256":%q,"size_bytes":1234,"url":"agent.exe"},"helper":{"sha256":%q,"size_bytes":567,"url":"helper.exe"}}
  ]
}`, strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64))
	return []byte(raw)
}

func usableLookup(s testSigner) updateverify.AnchorLookup {
	return func(keyID string) (ed25519.PublicKey, updateverify.AnchorState) {
		if keyID == s.keyID() {
			return s.pub, updateverify.AnchorUsable
		}
		return nil, updateverify.AnchorUnknown
	}
}

func freshQuery(string, time.Time) updateverify.RevocationDecision {
	return updateverify.RevocationDecision{}
}

func TestVerifyValidManifest(t *testing.T) {
	s := newTestSigner(t)
	m, rerr := updateverify.Verify(s.envelope(updateverify.PayloadType, validPayload()), usableLookup(s), freshQuery, testNow)
	if rerr != nil {
		t.Fatalf("Verify(valid) = %v", rerr)
	}
	if m.Payload.BuildNumber != 1002003 || m.Payload.Version != "1.2.3" {
		t.Errorf("payload mismatch: %+v", m.Payload)
	}
	if m.PayloadSHA256 != updateverify.PayloadSHA256(validPayload()) {
		t.Error("payload hash mismatch")
	}
	entry, ok := m.EntryFor("linux", "amd64")
	if !ok || entry.Agent.SizeBytes != 1234 {
		t.Errorf("EntryFor linux/amd64 = %+v,%v", entry, ok)
	}
	if _, ok := m.EntryFor("linux", "arm64"); ok {
		t.Error("EntryFor linux/arm64 unexpectedly found")
	}
}

func TestVerifyRejections(t *testing.T) {
	s := newTestSigner(t)
	other := newTestSigner(t)
	payload := validPayload()
	good := s.envelope(updateverify.PayloadType, payload)

	mutate := func(mut func(map[string]any)) []byte {
		var obj map[string]any
		if err := json.Unmarshal(payload, &obj); err != nil {
			t.Fatal(err)
		}
		mut(obj)
		raw, _ := json.Marshal(obj)
		return s.envelope(updateverify.PayloadType, raw)
	}
	tamperPayload := func() []byte {
		raw := append([]byte(nil), payload...)
		raw[10] = 'x'
		return s.envelope(updateverify.PayloadType, raw)
	}
	twoSigs := func() []byte {
		var obj map[string]any
		_ = json.Unmarshal(good, &obj)
		obj["signatures"] = append(obj["signatures"].([]any), obj["signatures"].([]any)[0])
		raw, _ := json.Marshal(obj)
		return raw
	}

	tests := []struct {
		name   string
		env    []byte
		lookup updateverify.AnchorLookup
		query  updateverify.RevocationQuery
		want   string
	}{
		{"wrong payloadType", s.envelope("application/vnd.sealrun.catalogue.v1+json", payload), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"wrong root", other.envelope(updateverify.PayloadType, payload), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"unknown key", good, func(string) (ed25519.PublicKey, updateverify.AnchorState) { return nil, updateverify.AnchorUnknown }, freshQuery, rejection.CodeUpdateInvalid},
		{"revoked anchor record", good, func(keyID string) (ed25519.PublicKey, updateverify.AnchorState) {
			return s.pub, updateverify.AnchorRevoked
		}, freshQuery, rejection.CodeTrustAnchorRevoked},
		{"revoked by list", good, usableLookup(s), func(string, time.Time) updateverify.RevocationDecision {
			return updateverify.RevocationDecision{Revoked: true}
		}, rejection.CodeTrustAnchorRevoked},
		{"revoked beats stale", good, usableLookup(s), func(string, time.Time) updateverify.RevocationDecision {
			return updateverify.RevocationDecision{Revoked: true, Stale: true}
		}, rejection.CodeTrustAnchorRevoked},
		{"stale revocation", good, usableLookup(s), func(string, time.Time) updateverify.RevocationDecision {
			return updateverify.RevocationDecision{Stale: true}
		}, rejection.CodeUpdateInvalid},
		{"tampered payload signature", tamperPayload(), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"two signatures", twoSigs(), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"unknown payload field", mutate(func(m map[string]any) { m["surprise"] = 1 }), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"build version mismatch", mutate(func(m map[string]any) { m["build_number"] = float64(1002004) }), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"version grammar", mutate(func(m map[string]any) { m["version"] = "v1.2.3" }), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"min protocol not 1", mutate(func(m map[string]any) { m["min_protocol_version"] = "2" }), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"min catalogue string", mutate(func(m map[string]any) { m["min_catalogue_version"] = "3" }), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"expired window too long", mutate(func(m map[string]any) { m["expires_at"] = "2027-05-01T00:00:00Z" }), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"duplicate platform", mutate(func(m map[string]any) {
			arts := m["artefacts"].([]any)
			m["artefacts"] = append(arts, arts[0])
		}), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"absolute artefact url", mutate(func(m map[string]any) {
			m["artefacts"].([]any)[0].(map[string]any)["agent"].(map[string]any)["url"] = "https://evil.example/agent"
		}), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"escaping artefact url", mutate(func(m map[string]any) {
			m["artefacts"].([]any)[0].(map[string]any)["agent"].(map[string]any)["url"] = "../escape"
		}), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"oversized declared size", mutate(func(m map[string]any) {
			m["artefacts"].([]any)[0].(map[string]any)["agent"].(map[string]any)["size_bytes"] = float64(134217729)
		}), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"expired manifest", mutate(func(m map[string]any) { m["expires_at"] = "2026-05-02T00:00:00Z" }), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
		{"not yet valid", mutate(func(m map[string]any) {
			m["issued_at"] = "2026-06-02T00:00:00Z"
			m["expires_at"] = "2026-08-01T00:00:00Z"
		}), usableLookup(s), freshQuery, rejection.CodeUpdateInvalid},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, rerr := updateverify.Verify(tc.env, tc.lookup, tc.query, testNow)
			if rerr == nil {
				t.Fatalf("Verify accepted (%+v), want %s", m, tc.want)
			}
			if rerr.Code != tc.want {
				t.Errorf("code = %s, want %s", rerr.Code, tc.want)
			}
		})
	}
}

func TestAntiDowngradeAndCompat(t *testing.T) {
	s := newTestSigner(t)
	m, rerr := updateverify.Verify(s.envelope(updateverify.PayloadType, validPayload()), usableLookup(s), freshQuery, testNow)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if err := m.CheckAntiDowngrade(1002003, 0); err == nil {
		t.Error("equal build accepted")
	}
	if err := m.CheckAntiDowngrade(1002004, 0); err == nil {
		t.Error("lower build accepted")
	}
	if err := m.CheckAntiDowngrade(1002002, 1002003); err == nil {
		t.Error("failed build re-offer accepted")
	}
	if err := m.CheckAntiDowngrade(1002002, 0); err != nil {
		t.Errorf("higher build refused: %v", err)
	}
	if err := m.CheckCompatibility(0); err != nil {
		t.Errorf("compat 0 refused: %v", err)
	}
}

func TestValidBaseURL(t *testing.T) {
	valid := []string{
		"https://updates.example.com",
		"https://updates.example.com/releases",
		"https://updates.example.com:8443/a/b",
		"https://cdn.example.co.uk/x-y_z/1.2",
	}
	invalid := []string{
		"",
		"http://updates.example.com",
		"https://updates.example.com/",
		"https://updates.example.com/a/",
		"https://updates.example.com/a/../b",
		"https://updates.example.com/a/./b",
		"https://updates.example.com/a//b",
		"https://user@updates.example.com",
		"https://updates.example.com?x=1",
		"https://updates.example.com#frag",
		"https://updates.example.com/%2e%2e/x",
		"https://updates.example.com:0",
		"https://updates.example.com:70000",
		"https://",
		"updates.example.com",
		"https://updates.example.com\\evil",
	}
	for _, s := range valid {
		if !updateverify.ValidBaseURL(s) {
			t.Errorf("ValidBaseURL(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if updateverify.ValidBaseURL(s) {
			t.Errorf("ValidBaseURL(%q) = true, want false", s)
		}
	}
}

func TestValidArtefactURL(t *testing.T) {
	valid := []string{"agent", "builds/1.2/agent.exe", "a-b_c.d/e"}
	invalid := []string{"", "/agent", "//evil.example/agent", "https://evil/agent", "../x", "a/../b", "a//b", "a?x", "a#f", `a\b`, "%2e%2e/x", "./agent"}
	for _, s := range valid {
		if !updateverify.ValidArtefactURL(s) {
			t.Errorf("ValidArtefactURL(%q) = false, want true", s)
		}
	}
	for _, s := range invalid {
		if updateverify.ValidArtefactURL(s) {
			t.Errorf("ValidArtefactURL(%q) = true, want false", s)
		}
	}
	joined, ok := updateverify.JoinUnderBase("/releases", "a/agent")
	if !ok || joined != "/releases/a/agent" {
		t.Errorf("JoinUnderBase = %q,%v", joined, ok)
	}
	if _, ok := updateverify.JoinUnderBase("/releases", "../x"); ok {
		t.Error("JoinUnderBase accepted escape")
	}
}

func TestLoadApproval(t *testing.T) {
	dir := t.TempDir()
	hash := strings.Repeat("e", 64)
	body := fmt.Sprintf(`{"version":"1.2.3","build_number":1002003,"manifest_payload_sha256":%q,"approved_at":"2026-05-30T00:00:00Z","expires_at":"2026-06-05T00:00:00Z"}`, hash)
	path := filepath.Join(dir, "update-approval.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ap, state := updateverify.LoadApproval(path, "1.2.3", 1002003, hash, testNow)
	if state != updateverify.ApprovalMatched || ap == nil {
		t.Fatalf("matched state=%v ap=%v", state, ap)
	}
	if _, state := updateverify.LoadApproval(path, "1.2.3", 1002003, strings.Repeat("f", 64), testNow); state != updateverify.ApprovalMismatch {
		t.Errorf("hash mismatch state=%v", state)
	}
	if _, state := updateverify.LoadApproval(path, "1.2.3", 1002003, hash, testNow.Add(30*24*time.Hour)); state != updateverify.ApprovalExpired {
		t.Errorf("expired state=%v", state)
	}
	if _, state := updateverify.LoadApproval(filepath.Join(dir, "absent.json"), "1.2.3", 1002003, hash, testNow); state != updateverify.ApprovalAbsent {
		t.Errorf("absent state=%v", state)
	}
	// Symlink is malformed, never followed.
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(path, link); err == nil {
		if _, state := updateverify.LoadApproval(link, "1.2.3", 1002003, hash, testNow); state != updateverify.ApprovalMalformed {
			t.Errorf("symlink state=%v, want malformed", state)
		}
	}
}

func TestVerifyPairFiles(t *testing.T) {
	s := newTestSigner(t)
	m, rerr := updateverify.Verify(s.envelope(updateverify.PayloadType, validPayload()), usableLookup(s), freshQuery, testNow)
	if rerr != nil {
		t.Fatal(rerr)
	}
	entry, _ := m.EntryFor("linux", "amd64")
	dir := t.TempDir()
	agentPath := filepath.Join(dir, "agent")
	helperPath := filepath.Join(dir, "helper")
	// Declared sizes/hashes in validPayload are placeholders;
	// craft files matching the declared sha/size of 'a'*64? No:
	// size 1234 with sha of 'a'*64 cannot be forged; instead
	// assert mismatch rejection for arbitrary bytes, then build
	// a manifest over real files.
	if err := os.WriteFile(agentPath, []byte("agent-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helperPath, []byte("helper-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := entry.VerifyPairFiles(agentPath, helperPath); err == nil || err.Code != rejection.CodeUpdateInvalid {
		t.Fatalf("mismatch accepted: %v", err)
	}
	sha := func(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
	payload := []byte(fmt.Sprintf(`{
  "protocol_version": "1", "version": "1.2.3", "build_number": 1002003,
  "issued_at": "2026-05-01T00:00:00Z", "expires_at": "2026-07-01T00:00:00Z",
  "min_catalogue_version": 5, "min_protocol_version": "1",
  "artefacts": [{"os":"linux","arch":"amd64","agent":{"sha256":%q,"size_bytes":11,"url":"a"},"helper":{"sha256":%q,"size_bytes":12,"url":"h"}}]
}`, sha([]byte("agent-bytes")), sha([]byte("helper-bytes"))))
	m2, rerr := updateverify.Verify(s.envelope(updateverify.PayloadType, payload), usableLookup(s), freshQuery, testNow)
	if rerr != nil {
		t.Fatal(rerr)
	}
	entry2, _ := m2.EntryFor("linux", "amd64")
	if err := entry2.VerifyPairFiles(agentPath, helperPath); err != nil {
		t.Errorf("matching pair refused: %v", err)
	}
	if err := m2.CheckCompatibility(4); err == nil {
		t.Error("catalogue below minimum accepted")
	}
}
