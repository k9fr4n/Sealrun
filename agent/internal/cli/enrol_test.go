package cli

// CLI-level enrolment tests against a minimal test-only TLS
// fixture (generated per run, never shipped; it implements only
// POST /v1/enrol issuance). The exhaustive protocol negatives
// live in agent/internal/enrol; these tests prove the CLI wiring:
// flag grammar (including that --token VALUE cannot exist), token
// sources, output shape and exit codes.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const cliEnrolToken = "cli-test-enrol-token-0123456789"

type cliTestCA struct {
	cert        *x509.Certificate
	key         ed25519.PrivateKey
	der         []byte
	pemBytes    []byte
	fingerprint string
}

func cliSerial(t *testing.T) *big.Int {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	b[0] &= 0x7f
	n := new(big.Int).SetBytes(b[:])
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}

func makeCLICA(t *testing.T, cn string) cliTestCA {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          cliSerial(t),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return cliTestCA{cert: cert, key: key, der: der,
		pemBytes:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		fingerprint: hex.EncodeToString(sum[:])}
}

type cliEnrolFixture struct {
	ca     cliTestCA
	server *httptest.Server
	jobPub ed25519.PublicKey

	mu       sync.Mutex
	requests int
	lastAuth string
}

func cliServerCert(t *testing.T, ca cliTestCA) tls.Certificate {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: cliSerial(t),
		Subject:      pkix.Name{CommonName: "cli test server"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.der}, PrivateKey: key}
}

func newCLIEnrolFixture(t *testing.T) *cliEnrolFixture {
	t.Helper()
	return newCLIEnrolFixtureWithCert(t, makeCLICA(t, "cli pinned CA"), nil)
}

func newCLIEnrolFixtureWrongCA(t *testing.T) *cliEnrolFixture {
	t.Helper()
	pinned := makeCLICA(t, "cli pinned CA")
	wrong := makeCLICA(t, "cli wrong CA")
	fx := newCLIEnrolFixtureWithCert(t, pinned, &wrong)
	return fx
}

func newCLIEnrolFixtureWithCert(t *testing.T, enrolCA cliTestCA, serverCA *cliTestCA) *cliEnrolFixture {
	t.Helper()
	seed := sha256.Sum256([]byte("sealrun-test-only-cli-job-key"))
	jobPriv := ed25519.NewKeyFromSeed(seed[:])
	fx := &cliEnrolFixture{ca: enrolCA, jobPub: jobPriv.Public().(ed25519.PublicKey)}
	caForServer := enrolCA
	if serverCA != nil {
		caForServer = *serverCA
	}
	fx.server = httptest.NewUnstartedServer(http.HandlerFunc(fx.handle))
	fx.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	fx.server.TLS = &tls.Config{
		Certificates: []tls.Certificate{cliServerCert(t, caForServer)},
		MinVersion:   tls.VersionTLS12,
	}
	fx.server.StartTLS()
	t.Cleanup(fx.server.Close)
	return fx
}

func (fx *cliEnrolFixture) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	fx.mu.Lock()
	fx.requests++
	fx.lastAuth = r.Header.Get("Authorization")
	fx.mu.Unlock()

	writeErr := func(status int) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"protocol_version":"1","request_id":"3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b","error":{"code":"enrolment_rejected","message":"fixture","retryable":false}}`))
	}
	if r.Header.Get("Authorization") != "Bearer "+cliEnrolToken {
		writeErr(http.StatusUnauthorized)
		return
	}
	var reqMap map[string]any
	if err := json.Unmarshal(body, &reqMap); err != nil {
		writeErr(http.StatusBadRequest)
		return
	}
	machineID, _ := reqMap["machine_id"].(string)
	csrText, _ := reqMap["csr_pem"].(string)
	block, _ := pem.Decode([]byte(csrText))
	if block == nil {
		writeErr(http.StatusBadRequest)
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		writeErr(http.StatusBadRequest)
		return
	}
	now := time.Now()
	var serialBytes [16]byte
	if _, err := rand.Read(serialBytes[:]); err != nil {
		writeErr(http.StatusInternalServerError)
		return
	}
	serialBytes[0] &= 0x7f
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serialBytes[:]),
		Subject:      pkix.Name{CommonName: machineID},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	u, _ := url.Parse("urn:sealrun:machine:" + machineID)
	tmpl.URIs = []*url.URL{u}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, fx.ca.cert, csr.PublicKey, fx.ca.key)
	if err != nil {
		writeErr(http.StatusInternalServerError)
		return
	}
	cert, _ := x509.ParseCertificate(der)
	jobSum := sha256.Sum256(fx.jobPub)
	resp := map[string]any{
		"protocol_version":       "1",
		"machine_id":             machineID,
		"client_certificate_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"ca_bundle_pem":          string(fx.ca.pemBytes),
		"job_signing_public_key": base64.StdEncoding.EncodeToString(fx.jobPub),
		"job_signing_key_id":     hex.EncodeToString(jobSum[:]),
		"server_time":            now.UTC().Format(time.RFC3339),
		"certificate_not_after":  cert.NotAfter.UTC().Format(time.RFC3339),
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

func (fx *cliEnrolFixture) requestCount() int {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.requests
}

func writeCLIEnrolConfig(t *testing.T, path, serverURL, fingerprint, stateDir string) {
	t.Helper()
	content := "version: 1\nserver:\n  url: " + serverURL + "\n  ca_fingerprint: " + fingerprint + "\npaths:\n  state_dir: '" + stateDir + "'\n"
	writePhase2Config(t, path, content)
}

func runCLIEnrol(t *testing.T, args []string, seams phase2Seams) (string, string, int) {
	t.Helper()
	return runPhase2(t, args, seams)
}

func TestEnrolCLIHappyTokenStdinAndFile(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, seams *phase2Seams, tokenPath string) []string
	}{
		{
			name: "token-stdin",
			setup: func(t *testing.T, seams *phase2Seams, tokenPath string) []string {
				seams.stdin = strings.NewReader(cliEnrolToken + "\n")
				return []string{"enrol", "--token-stdin"}
			},
		},
		{
			name: "token-file CRLF",
			setup: func(t *testing.T, seams *phase2Seams, tokenPath string) []string {
				if err := os.WriteFile(tokenPath, []byte(cliEnrolToken+"\r\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				return []string{"enrol", "--token-file", tokenPath}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newCLIEnrolFixture(t)
			configDir := t.TempDir()
			stateDir := filepath.Join(t.TempDir(), "state")
			configPath := filepath.Join(configDir, "config.yaml")
			writeCLIEnrolConfig(t, configPath, fx.server.URL, fx.ca.fingerprint, stateDir)
			configBefore, _ := os.ReadFile(configPath)

			seams := testPhase2Seams(configDir, "/unused-default")
			tokenPath := filepath.Join(t.TempDir(), "token.txt")
			args := tc.setup(t, &seams, tokenPath)
			args = append(args, "--config", configPath, "--state-dir", stateDir)
			stdout, stderr, code := runCLIEnrol(t, args, seams)
			if code != 0 {
				t.Fatalf("exit = %d, want 0 (stdout %q stderr %q)", code, stdout, stderr)
			}
			if stderr != "" {
				t.Errorf("stderr = %q, want empty", stderr)
			}
			obj := decodeOneJSONObject(t, stdout)
			assertKeysExactly(t, obj, "status", "machine_id", "fingerprint", "job_signing_key_id", "certificate_not_after", "enrolment_dir")
			if obj["status"] != "enrolled" {
				t.Errorf("status = %v, want enrolled", obj["status"])
			}
			if got := fx.requestCount(); got != 1 {
				t.Errorf("fixture requests = %d, want 1", got)
			}
			if strings.Contains(stdout, cliEnrolToken) {
				t.Error("token in stdout")
			}
			// Artefacts + audit.
			if _, err := os.Stat(filepath.Join(stateDir, "enrolment", "enrolment.json")); err != nil {
				t.Errorf("enrolment.json missing: %v", err)
			}
			auditRaw, err := os.ReadFile(filepath.Join(stateDir, "audit.log"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(auditRaw), `"event":"enrolment_success"`) {
				t.Errorf("audit log missing enrolment_success: %s", auditRaw)
			}
			if strings.Contains(string(auditRaw), cliEnrolToken) {
				t.Error("token in audit log")
			}
			// Config file unmodified.
			configAfter, _ := os.ReadFile(configPath)
			if string(configAfter) != string(configBefore) {
				t.Error("config file modified by enrol")
			}
			// Already enrolled now: a second run without the flag
			// refuses without network.
			seams2 := testPhase2Seams(configDir, "/unused-default")
			seams2.stdin = strings.NewReader(cliEnrolToken)
			_, _, code2 := runCLIEnrol(t, []string{"enrol", "--token-stdin", "--config", configPath, "--state-dir", stateDir}, seams2)
			if code2 != 3 {
				t.Errorf("second enrol exit = %d, want 3 (already enrolled)", code2)
			}
			if got := fx.requestCount(); got != 1 {
				t.Errorf("fixture requests after refusal = %d, want still 1", got)
			}
		})
	}
}

func TestEnrolCLITokenFlagAndSourcesUsage(t *testing.T) {
	seamsBase := func() phase2Seams {
		s := testPhase2Seams(t.TempDir(), "/unused")
		s.stdin = strings.NewReader(cliEnrolToken)
		return s
	}
	secret := "argv-secret-token-value-012345"
	cases := []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"token flag separate value", []string{"enrol", "--token", secret}, nil},
		{"token flag equals value", []string{"enrol", "--token=" + secret}, nil},
		{"neither source", []string{"enrol"}, nil},
		{"both sources", []string{"enrol", "--token-stdin", "--token-file", "x"}, nil},
		{"bool with value", []string{"enrol", "--token-stdin=true"}, nil},
		{"force with value", []string{"enrol", "--token-stdin", "--force-reenrol=yes"}, nil},
		{"extra positional secret", []string{"enrol", "--token-stdin", secret}, nil},
		{"unknown flag", []string{"enrol", "--token-stdin", "--bogus", "x"}, nil},
		{"env token is not a source", []string{"enrol"}, map[string]string{"SEALRUN_TOKEN": secret, "TOKEN": secret}},
		{"help extra secret not echoed", []string{"enrol", "--help", secret}, nil},
		{"duplicated token-file", []string{"enrol", "--token-file", "a", "--token-file", "b"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			stdout, stderr, code := runCLIEnrol(t, tc.args, seamsBase())
			if code != 2 {
				t.Fatalf("exit = %d, want usage 2 (stdout %q)", code, stdout)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want empty on usage error", stdout)
			}
			if strings.Contains(stderr, secret) {
				t.Errorf("stderr echoes the secret value: %q", firstLine(stderr))
			}
		})
	}
}

func TestEnrolCLITokenFlagDoesNotExistInHelp(t *testing.T) {
	// Help documents the pinned grammar honestly, including the
	// single-use token note, and reads/creates nothing.
	tmp := t.TempDir()
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origDir) })
	seams := testPhase2Seams(t.TempDir(), "/unused")
	out, errOut, code := runCLIEnrol(t, []string{"enrol", "--help"}, seams)
	if code != 0 || out != usageText || errOut != "" {
		t.Fatalf("enrol --help = code %d stdout-is-usage %v stderr %q", code, out == usageText, errOut)
	}
	for _, want := range []string{
		"sealrun enrol (--token-file PATH | --token-stdin)",
		"single-use",
		"--force-reenrol",
	} {
		if !strings.Contains(usageText, want) {
			t.Errorf("usage text missing %q", want)
		}
	}
	entries, _ := os.ReadDir(tmp)
	if len(entries) != 0 {
		t.Errorf("enrol --help created files: %v", entries)
	}
}

func TestEnrolCLIWrongCA(t *testing.T) {
	fx := newCLIEnrolFixtureWrongCA(t)
	configDir := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	configPath := filepath.Join(configDir, "config.yaml")
	writeCLIEnrolConfig(t, configPath, fx.server.URL, fx.ca.fingerprint, stateDir)
	seams := testPhase2Seams(configDir, "/unused")
	seams.stdin = strings.NewReader(cliEnrolToken)
	stdout, stderr, code := runCLIEnrol(t, []string{"enrol", "--token-stdin", "--config", configPath, "--state-dir", stateDir}, seams)
	if code != 3 {
		t.Fatalf("exit = %d, want 3 (stdout %q stderr %q)", code, stdout, stderr)
	}
	_, message := decodeRejected(t, stdout)
	_ = message
	objCode, _ := decodeRejected(t, stdout)
	if objCode != "server_untrusted" {
		t.Errorf("code = %q, want server_untrusted", objCode)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("fixture requests = %d, want 0 (Authorization never sent)", got)
	}
	if strings.Contains(stdout+stderr, cliEnrolToken) {
		t.Error("token in CLI output")
	}
}

func TestEnrolCLIConfigMissingAuditedWithStateFlag(t *testing.T) {
	configDir := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")
	missingConfig := filepath.Join(configDir, "does-not-exist.yaml")
	seams := testPhase2Seams(configDir, "/unused-default-state")
	seams.stdin = strings.NewReader(cliEnrolToken)
	stdout, _, code := runCLIEnrol(t, []string{"enrol", "--token-stdin", "--config", missingConfig, "--state-dir", stateDir}, seams)
	if code != 3 {
		t.Fatalf("exit = %d, want 3 (stdout %q)", code, stdout)
	}
	objCode, _ := decodeRejected(t, stdout)
	if objCode != "config_missing" {
		t.Errorf("code = %q, want config_missing", objCode)
	}
	auditRaw, err := os.ReadFile(filepath.Join(stateDir, "audit.log"))
	if err != nil {
		t.Fatalf("audit log for config failure: %v", err)
	}
	if !strings.Contains(string(auditRaw), `"event":"enrolment_failure"`) ||
		!strings.Contains(string(auditRaw), `"reason_code":"config_missing"`) {
		t.Errorf("audit entry wrong: %s", auditRaw)
	}
	if !strings.Contains(string(auditRaw), `"status":"rejected"`) {
		t.Errorf("audit status wrong: %s", auditRaw)
	}
	// No identity created on a config failure.
	if _, err := os.Stat(filepath.Join(stateDir, "identity")); !os.IsNotExist(err) {
		t.Errorf("identity created on config failure (stat err %v)", err)
	}
}
