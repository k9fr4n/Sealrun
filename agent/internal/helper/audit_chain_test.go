package helper

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
)

// Phase 3: a fresh helper start writes genesis + startup
// checkpoints in the exact pinned helper checkpoint form,
// verifies through the shared engine under the published
// key, and the published key matches the signing key.
func TestHelperChainFormAndVerify(t *testing.T) {
	cfg, _, _, _ := baseTestConfig(t)
	server, stop := startTestServer(t, cfg)
	fp := server.AuditKeyFingerprint()
	if fp == "" {
		t.Fatal("server reported no audit fingerprint")
	}
	stop()

	raw, err := os.ReadFile(cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := splitLines(string(raw))
	if len(lines) != 2 {
		t.Fatalf("audit lines = %d, want genesis + startup:\n%s", len(lines), raw)
	}
	for i, line := range lines {
		var fields map[string]any
		if err := json.Unmarshal([]byte(line), &fields); err != nil {
			t.Fatal(err)
		}
		if len(fields) != 22 {
			t.Fatalf("line %d fields = %d, want 22: %s", i, len(fields), line)
		}
		checks := map[string]any{
			"schema_version":    float64(2),
			"request_id":        "",
			"job_id":            "",
			"operation":         "",
			"service_name":      "",
			"catalogue_version": float64(0),
			"operator_key_id":   fp,
			"authorisation_id":  "",
			"parameters_sha256": "",
			"peer":              "",
			"event":             "audit_checkpoint",
			"status":            "success",
			"reason_code":       "",
			"duration_ms":       float64(0),
		}
		for k, want := range checks {
			if fields[k] != want {
				t.Errorf("line %d %s = %v, want %v", i, k, fields[k], want)
			}
		}
		if sig, _ := fields["checkpoint_signature"].(string); len(sig) != 128 {
			t.Errorf("line %d checkpoint_signature len = %d, want 128", i, len(sig))
		}
		if id, _ := fields["audit_id"].(string); len(id) != 36 {
			t.Errorf("line %d audit_id = %q, want UUID form", i, id)
		}
	}
	var genesis map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &genesis)
	if genesis["command_id"] != "audit.checkpoint.genesis" || genesis["seq"] != float64(1) {
		t.Errorf("genesis = command %v seq %v", genesis["command_id"], genesis["seq"])
	}
	var startup map[string]any
	_ = json.Unmarshal([]byte(lines[1]), &startup)
	if startup["command_id"] != "audit.checkpoint.startup" || startup["seq"] != float64(2) {
		t.Errorf("startup = command %v seq %v", startup["command_id"], startup["seq"])
	}

	// Published key (derived beside the audit log in tests)
	// matches the fingerprint and verifies the chain.
	pubPath := filepath.Join(filepath.Dir(cfg.AuditPath), "audit-public-key.pub")
	pubData, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("published key missing: %v", err)
	}
	pub, ok := auditchain.ParsePublicKey(pubData)
	if !ok {
		t.Fatalf("published key not canonical: %q", pubData)
	}
	if auditchain.Fingerprint(pub) != fp {
		t.Errorf("published fingerprint mismatch")
	}
	files := []auditchain.File{{
		Name: "audit.log", Path: cfg.AuditPath,
		Open: func() (io.ReadCloser, error) { return os.Open(cfg.AuditPath) },
	}}
	res, cerr, ioErr := auditchain.VerifyFiles(files, auditchain.VerifyOptions{
		Schema: auditchain.HelperSchema(),
		Keys:   map[string]ed25519.PublicKey{fp: pub},
	})
	if ioErr != nil || cerr != nil {
		t.Fatalf("verify helper chain: io=%v chain=%v", ioErr, cerr)
	}
	if res.Entries != 2 || res.CheckpointsSigned != 2 {
		t.Errorf("verify result = %+v, want 2 entries 2/2 signed", res)
	}
}

// Phase 3: a tampered helper chain fails helper startup
// (exit-3 class) before any endpoint exists.
func TestHelperTamperedChainStartupFails(t *testing.T) {
	cfg, _, _, _ := baseTestConfig(t)
	_, stop := startTestServer(t, cfg)
	stop()
	raw, err := os.ReadFile(cfg.AuditPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	idx := strings.LastIndex(text, `"duration_ms":0`)
	if idx < 0 {
		t.Fatal("duration marker not found")
	}
	tampered := text[:idx] + `"duration_ms":9` + text[idx+len(`"duration_ms":0`):]
	if err := os.WriteFile(cfg.AuditPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(audit)") {
		t.Fatalf("NewServer on tampered chain = %v, want (audit) failure", err)
	}
}

// Phase 3: published-key mismatch fails startup; a missing
// published key is republished atomically.
func TestHelperPublishedKeyMismatchAndRepublish(t *testing.T) {
	cfg, _, _, _ := baseTestConfig(t)
	server, stop := startTestServer(t, cfg)
	fp := server.AuditKeyFingerprint()
	stop()
	pubPath := filepath.Join(filepath.Dir(cfg.AuditPath), "audit-public-key.pub")
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	formed, _ := auditchain.FormatPublicKey(otherPub)
	if err := os.WriteFile(pubPath, formed, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(cfg); err == nil || !strings.Contains(err.Error(), "(audit)") {
		t.Fatalf("NewServer on mismatched published key = %v, want (audit) failure", err)
	}
	if err := os.Remove(pubPath); err != nil {
		t.Fatal(err)
	}
	server2, stop2 := startTestServer(t, cfg)
	defer stop2()
	if server2.AuditKeyFingerprint() != fp {
		t.Errorf("fingerprint changed across republish: %q vs %q", server2.AuditKeyFingerprint(), fp)
	}
	if _, err := os.Stat(pubPath); err != nil {
		t.Errorf("published key not republished: %v", err)
	}
}

func TestHelperExitCodeBrokenIs3(t *testing.T) {
	if helperExitCode(ErrAuditBroken) != 3 {
		t.Errorf("helperExitCode(ErrAuditBroken) = %d, want 3", helperExitCode(ErrAuditBroken))
	}
}
