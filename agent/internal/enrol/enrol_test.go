package enrol

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/config"
	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

var testNow = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

const testToken = "test-enrol-token-0123456789abcdef"

func fixedNow() time.Time { return testNow }

func testConfig(serverURL, fingerprint, stateDir string) config.Config {
	return config.Config{
		Version: 1,
		Server:  config.Server{URL: serverURL, CAFingerprint: fingerprint},
		Polling: config.Polling{RequestTimeoutSeconds: 5},
		Paths:   config.Paths{StateDir: stateDir},
	}
}

func baseOptions(stateDir string) Options {
	return Options{
		Config:       testConfig("https://127.0.0.1:8443", strings.Repeat("a", 64), stateDir),
		StateDir:     stateDir,
		TokenReader:  strings.NewReader(testToken),
		AgentVersion: "0.1.0-test",
		Platform:     "linux",
		Arch:         "amd64",
		nowFn:        fixedNow,
	}
}

func TestValidateTokenShapes(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		ok   bool
	}{
		{"plain 32", testToken, true},
		{"trailing LF", testToken + "\n", true},
		{"trailing CRLF", testToken + "\r\n", true},
		{"minimum 16", strings.Repeat("a", 16), true},
		{"maximum 512", strings.Repeat("a", 512), true},
		{"empty", "", false},
		{"only LF", "\n", false},
		{"too short 15", strings.Repeat("a", 15), false},
		{"too long 513", strings.Repeat("a", 513), false},
		{"space inside", "abcd efgh ijkl mnop", false},
		{"leading space", " " + testToken, false},
		{"trailing space", testToken + " ", false},
		{"tab inside", testToken[:8] + "\t" + testToken[8:], false},
		{"double LF", testToken + "\n\n", false},
		{"lone CR trailing", testToken + "\r", false},
		{"non-ascii", strings.Repeat("é", 16), false},
		{"DEL byte", testToken[:8] + "\x7f" + testToken[9:], false},
		{"control byte", testToken[:8] + "\x01" + testToken[9:], false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := validateToken([]byte(tc.raw))
			if ok != tc.ok {
				t.Fatalf("validateToken(%q) ok=%v want %v", tc.raw, ok, tc.ok)
			}
			if ok && strings.Contains(got, "\n") {
				t.Errorf("stripped token contains newline: %q", got)
			}
		})
	}
}

func TestBuildCSRBindsIdentity(t *testing.T) {
	stateDir := t.TempDir()
	id, _, err := identity.Ensure(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM, err := buildCSR(id)
	if err != nil {
		t.Fatalf("buildCSR: %v", err)
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("PEM block = %+v, want CERTIFICATE REQUEST", block)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Errorf("CSR self-signature: %v", err)
	}
	if csr.Subject.CommonName != id.MachineID {
		t.Errorf("CN = %q, want %q", csr.Subject.CommonName, id.MachineID)
	}
	wantURI := "urn:sealrun:machine:" + id.MachineID
	if len(csr.URIs) != 1 || csr.URIs[0].String() != wantURI {
		t.Errorf("URIs = %v, want exactly [%s]", csr.URIs, wantURI)
	}
	if len(csr.DNSNames) != 0 || len(csr.IPAddresses) != 0 || len(csr.EmailAddresses) != 0 {
		t.Errorf("unexpected SANs dns=%v ip=%v email=%v", csr.DNSNames, csr.IPAddresses, csr.EmailAddresses)
	}
	if csr.SignatureAlgorithm != x509.PureEd25519 {
		t.Errorf("signature algorithm = %v, want PureEd25519", csr.SignatureAlgorithm)
	}
	pub, ok := csr.PublicKey.(ed25519.PublicKey)
	if !ok || string(pub) != string(id.PublicKey) {
		t.Errorf("CSR public key does not equal identity public key")
	}
	// Exactly one extension (the SAN) is present.
	if len(csr.Extensions) != 1 {
		t.Errorf("extensions = %d, want exactly 1 (SAN): %v", len(csr.Extensions), csr.Extensions)
	}
}

func TestRunMalformedTokenAuditedNoNetworkShape(t *testing.T) {
	stateDir := t.TempDir()
	opts := baseOptions(stateDir)
	opts.TokenReader = strings.NewReader("short")
	res := Run(context.Background(), opts)
	if res.ExitCode != 3 || res.Code != rejection.CodeEnrolmentRejected {
		t.Fatalf("result = %+v, want exit 3 enrolment_rejected", res)
	}
	if strings.Contains(res.Message+res.Code, "short") {
		t.Errorf("result echoes token material: %+v", res)
	}
	// Identity was ensured before the token read (pinned order).
	if _, err := identity.Load(stateDir); err != nil {
		t.Errorf("identity after malformed token: %v", err)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeEnrolmentRejected, exit: 3})
}

func TestRunAuditUnavailableBeforeIdentity(t *testing.T) {
	stateDir := t.TempDir()
	// audit.log as a directory makes audit.Open fail on both OSes.
	if err := os.Mkdir(filepath.Join(stateDir, "audit.log"), 0o700); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), baseOptions(stateDir))
	if res.ExitCode != 3 || res.Code != rejection.CodeAuditUnavailable {
		t.Fatalf("result = %+v, want exit 3 audit_unavailable", res)
	}
	// Token not read, identity not created (audit opens first).
	if _, err := identity.Load(stateDir); err == nil {
		t.Error("identity was created despite audit unavailable")
	}
}

func TestRunConfigErrorAuditedWhenStateKnown(t *testing.T) {
	stateDir := t.TempDir()
	opts := baseOptions(stateDir)
	opts.ConfigError = rejection.New(rejection.CodeConfigMissing, "config file is missing")
	opts.AuditStateDir = stateDir
	res := Run(context.Background(), opts)
	if res.ExitCode != 3 || res.Code != rejection.CodeConfigMissing {
		t.Fatalf("result = %+v, want exit 3 config_missing", res)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeConfigMissing, exit: 3})
	if _, err := identity.Load(stateDir); err == nil {
		t.Error("identity created on config failure")
	}
}

func TestRunConfigErrorNoAuditStateNoEntry(t *testing.T) {
	stateDir := t.TempDir()
	opts := baseOptions(stateDir)
	opts.ConfigError = rejection.New(rejection.CodeConfigInvalid, "config is invalid: server.url is invalid")
	opts.AuditStateDir = ""
	res := Run(context.Background(), opts)
	if res.ExitCode != 3 || res.Code != rejection.CodeConfigInvalid {
		t.Fatalf("result = %+v, want exit 3 config_invalid", res)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "audit.log")); !os.IsNotExist(err) {
		t.Errorf("audit log created without a known state dir (stat err %v)", err)
	}
}

type auditExpect struct {
	event  string
	status string
	reason string
	exit   int
}

// assertAuditLines asserts the audit log holds exactly want
// enrolment entries (plus the one genesis checkpoint written
// at the first write) and the last entry matches expect with
// the pinned enrolment field values (empty ids, schema 2,
// 18 fields).
func assertAuditLines(t *testing.T, stateDir string, want int, expect auditExpect) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(stateDir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	var lines []string
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	wantTotal := want
	if want > 0 {
		wantTotal = want + 1 // genesis checkpoint at first write
		if !strings.Contains(lines[0], `"event":"audit_checkpoint"`) {
			t.Fatalf("first audit line is not the genesis checkpoint: %q", lines[0])
		}
	}
	if len(lines) != wantTotal {
		t.Fatalf("audit lines = %d, want %d (%d enrolment + genesis): %q", len(lines), wantTotal, want, raw)
	}
	if want == 0 {
		return
	}
	last := lines[len(lines)-1]
	var fields map[string]any
	if err := json.Unmarshal([]byte(last), &fields); err != nil {
		t.Fatalf("audit line does not parse: %v", err)
	}
	if len(fields) != 18 {
		t.Errorf("audit fields = %d, want exactly 18: %v", len(fields), fields)
	}
	checks := map[string]any{
		"schema_version":    float64(2),
		"job_id":            "",
		"event":             expect.event,
		"command_id":        "",
		"catalogue_version": float64(0),
		"signer_key_id":     "",
		"parameter_names":   []any{},
		"parameters_sha256": "",
		"status":            expect.status,
		"reason_code":       expect.reason,
		"exit_code":         float64(expect.exit),
		"agent_version":     "0.1.0-test",
	}
	for key, wantVal := range checks {
		got := fields[key]
		// JSON arrays decode as []any; compare via string form.
		if key == "parameter_names" {
			arr, ok := got.([]any)
			if !ok || len(arr) != 0 {
				t.Errorf("audit %s = %v, want []", key, got)
			}
			continue
		}
		if got != wantVal {
			t.Errorf("audit %s = %v, want %v (line %s)", key, got, wantVal, last)
		}
	}
	if _, ok := fields["ts"].(string); !ok {
		t.Errorf("audit ts missing/not string: %v", fields["ts"])
	}
	if _, ok := fields["duration_ms"].(float64); !ok {
		t.Errorf("audit duration_ms missing: %v", fields["duration_ms"])
	}
}
