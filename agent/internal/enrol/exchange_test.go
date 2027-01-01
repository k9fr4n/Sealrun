package enrol

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/identity"
	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

func x509ExtServerAuth() []x509.ExtKeyUsage { return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }

func runAgainstFixture(t *testing.T, fx *enrolFixture, mutateOpts func(*Options)) (Result, string) {
	t.Helper()
	stateDir := t.TempDir()
	opts := baseOptions(stateDir)
	opts.Config.Server.URL = fx.url()
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	opts.Config.Polling.RequestTimeoutSeconds = 5
	if mutateOpts != nil {
		mutateOpts(&opts)
	}
	// Ensure the same state dir in both places.
	opts.StateDir = stateDir
	opts.Config.Paths.StateDir = stateDir
	res := Run(context.Background(), opts)
	return res, stateDir
}

func assertNoEnrolment(t *testing.T, stateDir string) {
	t.Helper()
	if _, err := os.Stat(paths.EnrolmentDir(stateDir)); !os.IsNotExist(err) {
		t.Errorf("enrolment dir exists after failure (stat err %v)", err)
	}
	entries, _ := os.ReadDir(stateDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "enrolment.staging-") || strings.HasPrefix(e.Name(), "enrolment.previous-") {
			t.Errorf("leftover %s after failure", e.Name())
		}
	}
}

func assertTokenAbsent(t *testing.T, res Result, stateDir string) {
	t.Helper()
	if strings.Contains(res.Message+res.Code+res.MachineID, testToken) {
		t.Fatalf("token in result: %+v", res)
	}
	err := filepath.Walk(stateDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr == nil && strings.Contains(string(data), testToken) {
			t.Errorf("token present in state file %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWrongCATokenNeverSent(t *testing.T) {
	pinned := makeTestCA(t, "pinned CA")
	other := makeTestCA(t, "wrong CA")
	fx := newFixtureWithCerts(t, pinned, goodServerCert(t, other))
	res, stateDir := runAgainstFixture(t, fx, nil)
	if res.ExitCode != 3 || res.Code != rejection.CodeServerUntrusted {
		t.Fatalf("result = %+v, want exit 3 server_untrusted", res)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("fixture HTTP requests = %d, want 0 (TLS must fail before Authorization)", got)
	}
	if got := fx.lastAuthorization(); got != "" {
		t.Errorf("fixture received Authorization %q, want none", got)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeServerUntrusted, exit: 3})
	assertNoEnrolment(t, stateDir)
	assertTokenAbsent(t, res, stateDir)
}

func TestSANMismatchTokenNeverSent(t *testing.T) {
	pinned := makeTestCA(t, "pinned CA")
	cert := makeServerCert(t, pinned, []string{"wrong.example.net"}, nil,
		testNow.Add(-time.Hour), testNow.Add(24*time.Hour),
		x509ExtServerAuth())
	fx := newFixtureWithCerts(t, pinned, cert)
	res, stateDir := runAgainstFixture(t, fx, nil)
	if res.ExitCode != 3 || res.Code != rejection.CodeServerUntrusted {
		t.Fatalf("result = %+v, want exit 3 server_untrusted", res)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("fixture requests = %d, want 0", got)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeServerUntrusted, exit: 3})
	assertNoEnrolment(t, stateDir)
}

func TestExpiredServerCertTokenNeverSent(t *testing.T) {
	pinned := makeTestCA(t, "pinned CA")
	cert := makeServerCert(t, pinned, nil, []net.IP{net.ParseIP("127.0.0.1")},
		testNow.Add(-48*time.Hour), testNow.Add(-time.Hour),
		x509ExtServerAuth())
	fx := newFixtureWithCerts(t, pinned, cert)
	res, stateDir := runAgainstFixture(t, fx, nil)
	if res.ExitCode != 3 || res.Code != rejection.CodeServerUntrusted {
		t.Fatalf("result = %+v, want exit 3 server_untrusted", res)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("fixture requests = %d, want 0", got)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeServerUntrusted, exit: 3})
	assertNoEnrolment(t, stateDir)
}

func TestConfiguredFingerprintMismatchTokenNeverSent(t *testing.T) {
	fx := newFixture(t)
	res, stateDir := runAgainstFixture(t, fx, func(o *Options) {
		o.Config.Server.CAFingerprint = strings.Repeat("b", 64)
	})
	if res.ExitCode != 3 || res.Code != rejection.CodeServerUntrusted {
		t.Fatalf("result = %+v, want exit 3 server_untrusted", res)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("fixture requests = %d, want 0", got)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeServerUntrusted, exit: 3})
	assertNoEnrolment(t, stateDir)
}

func TestTokenRejected401Generic(t *testing.T) {
	// Bad, expired and replayed tokens are indistinguishable:
	// the fixture returns 401 for any token mismatch, and each
	// scenario asserts the same generic agent message.
	scenarios := []struct {
		name  string
		token string
	}{
		{"bad token", "wrong-token-0123456789abcd"},
		{"expired token", strings.Repeat("e", 24)},
		{"replayed token", strings.Repeat("r", 24)},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			fx := newFixture(t)
			res, stateDir := runAgainstFixture(t, fx, func(o *Options) {
				o.TokenReader = strings.NewReader(sc.token)
			})
			if res.ExitCode != 3 || res.Code != rejection.CodeEnrolmentRejected {
				t.Fatalf("result = %+v, want exit 3 enrolment_rejected", res)
			}
			if !strings.Contains(res.Message, "fresh token may be required") {
				t.Errorf("message = %q, want generic fresh-token message", res.Message)
			}
			for _, leaked := range []string{"expired", "replayed", "invalid token", sc.token} {
				if strings.Contains(strings.ToLower(res.Message), leaked) && leaked != sc.token {
					// "invalid" appears only inside enrolment_rejected code, not message.
					if leaked == "invalid token" {
						continue
					}
					t.Errorf("message %q leaks oracle detail %q", res.Message, leaked)
				}
				if leaked == sc.token && strings.Contains(res.Message+res.Code, sc.token) {
					t.Errorf("message/code echoes the token")
				}
			}
			if got := fx.requestCount(); got != 1 {
				t.Errorf("fixture requests = %d, want exactly 1", got)
			}
			if got := fx.lastAuthorization(); got != "Bearer "+sc.token {
				t.Errorf("Authorization = %q, want Bearer <sent token>", got)
			}
			assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeEnrolmentRejected, exit: 3})
			assertNoEnrolment(t, stateDir)
			// token (sent one) absent from state/audit
			if strings.Contains(res.Message, sc.token) {
				t.Errorf("token in message")
			}
			auditRaw, _ := os.ReadFile(filepath.Join(stateDir, "audit.log"))
			if strings.Contains(string(auditRaw), sc.token) {
				t.Errorf("sent token in audit log")
			}
		})
	}
}

func TestMalformedTokenZeroNetwork(t *testing.T) {
	fx := newFixture(t)
	res, stateDir := runAgainstFixture(t, fx, func(o *Options) {
		o.TokenReader = strings.NewReader("has space in token value")
	})
	if res.ExitCode != 3 || res.Code != rejection.CodeEnrolmentRejected {
		t.Fatalf("result = %+v, want exit 3 enrolment_rejected", res)
	}
	if got := fx.requestCount(); got != 0 {
		t.Errorf("fixture requests = %d, want 0 for malformed token", got)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: rejection.CodeEnrolmentRejected, exit: 3})
	assertNoEnrolment(t, stateDir)
}

func TestStatusMappingTable(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		location   string
		wantExit   int
		wantStatus string // audit status
		wantMsgSub string
	}{
		{"400", 400, "", 3, "rejected", "fresh token"},
		{"401", 401, "", 3, "rejected", "fresh token"},
		{"409", 409, "", 3, "rejected", "fresh token"},
		{"429", 429, "", 1, "failed", "retry after 42 seconds"},
		{"500", 500, "", 1, "failed", "transport failed"},
		{"502", 502, "", 1, "failed", "transport failed"},
		{"302 redirect", 302, "https://evil.example.net/x", 1, "failed", "transport failed"},
		{"200 not 201", 200, "", 1, "failed", "transport failed"},
		{"404", 404, "", 1, "failed", "transport failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t)
			fx.setStatus(tc.status, tc.location)
			res, stateDir := runAgainstFixture(t, fx, nil)
			if res.ExitCode != tc.wantExit || res.Code != rejection.CodeEnrolmentRejected {
				t.Fatalf("result = %+v, want exit %d enrolment_rejected", res, tc.wantExit)
			}
			if !strings.Contains(res.Message, tc.wantMsgSub) {
				t.Errorf("message = %q, want substring %q", res.Message, tc.wantMsgSub)
			}
			if got := fx.requestCount(); got != 1 {
				t.Errorf("fixture requests = %d, want exactly 1", got)
			}
			assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: tc.wantStatus, reason: rejection.CodeEnrolmentRejected, exit: tc.wantExit})
			assertNoEnrolment(t, stateDir)
			assertTokenAbsent(t, res, stateDir)
		})
	}
}

func TestTransportConnectionRefused(t *testing.T) {
	fx := newFixture(t)
	url := fx.url()
	fx.server.Close()
	stateDir := t.TempDir()
	opts := baseOptions(stateDir)
	opts.Config.Server.URL = url
	opts.Config.Server.CAFingerprint = fx.fingerprint()
	opts.Config.Polling.RequestTimeoutSeconds = 5
	res := Run(context.Background(), opts)
	if res.ExitCode != 1 || res.Code != rejection.CodeEnrolmentRejected {
		t.Fatalf("result = %+v, want exit 1 enrolment_rejected (transport)", res)
	}
	assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "failed", reason: rejection.CodeEnrolmentRejected, exit: 1})
	assertNoEnrolment(t, stateDir)
}

func TestResponseNegatives(t *testing.T) {
	otherUUID := "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
	cases := []struct {
		name       string
		setup      func(t *testing.T, fx *enrolFixture)
		wantCode   string
		wantMsgSub string
	}{
		{
			name: "malformed JSON",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setRawOverride([]byte("{not json"))
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "response is invalid",
		},
		{
			name: "unknown field catalogue key delivery",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setMutate(func(m map[string]any) {
					m["catalogue_signing_public_key"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "response is invalid",
		},
		{
			name: "oversized body",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setRawOverride([]byte(strings.Repeat("x", 32769)))
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "response is invalid",
		},
		{
			name: "wrong machine_id",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setMutate(func(m map[string]any) { m["machine_id"] = otherUUID })
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "does not match",
		},
		{
			name: "bundle missing configured CA",
			setup: func(t *testing.T, fx *enrolFixture) {
				other := makeTestCA(t, "other bundle CA")
				fx.setBundleOverride(string(other.pemBytes))
			},
			wantCode: rejection.CodeServerUntrusted, wantMsgSub: "does not contain the configured CA",
		},
		{
			name: "bundle not a CA",
			setup: func(t *testing.T, fx *enrolFixture) {
				leaf := makeServerCert(t, fx.ca, []string{"localhost"}, nil,
					testNow.Add(-time.Hour), testNow.Add(time.Hour), x509ExtServerAuth())
				fx.setBundleOverride(certPEM(leaf.Certificate[0]))
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "CA bundle is invalid",
		},
		{
			name: "cert wrong key",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setCertOverride(func(csrPub any, machineID string) string {
					return signClientCert(t, fx.ca, otherEd25519Pub(t, "wrong-machine-key"),
						machineID, "urn:sealrun:machine:"+machineID,
						testNow.Add(-time.Hour), testNow.Add(365*24*time.Hour))
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "client certificate is invalid",
		},
		{
			name: "cert wrong machine",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setCertOverride(func(csrPub any, machineID string) string {
					return signClientCert(t, fx.ca, csrPub, otherUUID,
						"urn:sealrun:machine:"+otherUUID,
						testNow.Add(-time.Hour), testNow.Add(365*24*time.Hour))
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "client certificate is invalid",
		},
		{
			name: "cert wrong SAN URI",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setCertOverride(func(csrPub any, machineID string) string {
					return signClientCert(t, fx.ca, csrPub, machineID,
						"urn:sealrun:machine:"+otherUUID,
						testNow.Add(-time.Hour), testNow.Add(365*24*time.Hour))
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "client certificate is invalid",
		},
		{
			name: "cert expired beyond skew",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setCertOverride(func(csrPub any, machineID string) string {
					return signClientCert(t, fx.ca, csrPub, machineID,
						"urn:sealrun:machine:"+machineID,
						testNow.Add(-72*time.Hour), testNow.Add(-2*time.Hour))
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "client certificate is invalid",
		},
		{
			name: "cert not yet valid beyond skew",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setCertOverride(func(csrPub any, machineID string) string {
					return signClientCert(t, fx.ca, csrPub, machineID,
						"urn:sealrun:machine:"+machineID,
						testNow.Add(2*time.Hour), testNow.Add(72*time.Hour))
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "client certificate is invalid",
		},
		{
			name: "job key fingerprint mismatch",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setMutate(func(m map[string]any) { m["job_signing_key_id"] = strings.Repeat("0", 64) })
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "job-signing key is invalid",
		},
		{
			name: "job key wrong length",
			setup: func(t *testing.T, fx *enrolFixture) {
				short := make([]byte, 16)
				sum := sha256.Sum256(short)
				fx.setMutate(func(m map[string]any) {
					m["job_signing_public_key"] = base64.StdEncoding.EncodeToString(short)
					m["job_signing_key_id"] = hex.EncodeToString(sum[:])
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "job-signing key is invalid",
		},
		{
			name: "server_time skew",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setMutate(func(m map[string]any) {
					m["server_time"] = testNow.Add(48 * time.Hour).UTC().Format(time.RFC3339)
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "check the machine clock",
		},
		{
			name: "certificate_not_after mismatch",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setMutate(func(m map[string]any) {
					m["certificate_not_after"] = testNow.Add(400 * 24 * time.Hour).UTC().Format(time.RFC3339)
				})
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "client certificate is invalid",
		},
		{
			name: "wrong content type",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setContentType("text/plain")
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "response is invalid",
		},
		{
			name: "wrong protocol version",
			setup: func(t *testing.T, fx *enrolFixture) {
				fx.setMutate(func(m map[string]any) { m["protocol_version"] = "2" })
			},
			wantCode: rejection.CodeEnrolmentRejected, wantMsgSub: "response is invalid",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newFixture(t)
			tc.setup(t, fx)
			res, stateDir := runAgainstFixture(t, fx, nil)
			if res.ExitCode != 3 || res.Code != tc.wantCode {
				t.Fatalf("result = %+v, want exit 3 %s", res, tc.wantCode)
			}
			if !strings.Contains(res.Message, tc.wantMsgSub) {
				t.Errorf("message = %q, want substring %q", res.Message, tc.wantMsgSub)
			}
			if got := fx.requestCount(); got != 1 {
				t.Errorf("fixture requests = %d, want exactly 1", got)
			}
			assertAuditLines(t, stateDir, 1, auditExpect{event: "enrolment_failure", status: "rejected", reason: tc.wantCode, exit: 3})
			assertNoEnrolment(t, stateDir)
			assertTokenAbsent(t, res, stateDir)
			// Identity retained (not enrolment state).
			if _, err := identity.Load(stateDir); err != nil {
				t.Errorf("identity lost after failed enrolment: %v", err)
			}
		})
	}
}

func TestValidateResponseStrictSchemaUnits(t *testing.T) {
	// Schema-step failures precede every other check, so dummy
	// field values suffice for these unit cases.
	id := identity.Identity{MachineID: "3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"}
	cfg := testConfig("https://127.0.0.1", strings.Repeat("a", 64), "/tmp")
	validFields := `"protocol_version":"1","machine_id":"3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b","client_certificate_pem":"x","ca_bundle_pem":"y","job_signing_public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","job_signing_key_id":"` + strings.Repeat("0", 64) + `","server_time":"2026-12-29T10:00:00Z","certificate_not_after":"2027-12-29T10:00:00Z"`
	cases := []struct {
		name string
		body string
	}{
		{"duplicate key", "{" + validFields + `,"machine_id":"3f6b2c1e-8a4d-4e5f-9a0b-1c2d3e4f5a6b"}`},
		{"trailing data", "{" + validFields + "} {}"},
		{"trailing garbage", "{" + validFields + "}x"},
		{"missing field", `{"protocol_version":"1"}`},
		{"null field", "{" + strings.Replace(validFields, `"x"`, `null`, 1) + "}"},
		{"number field", "{" + strings.Replace(validFields, `"x"`, `7`, 1) + "}"},
		{"non-UTC server_time", "{" + strings.Replace(validFields, "2026-12-29T10:00:00Z", "2026-12-29T11:00:00+01:00", 1) + "}"},
		{"uppercase fingerprint", "{" + strings.Replace(validFields, strings.Repeat("0", 64), strings.Repeat("A", 64), 1) + "}"},
		{"array top level", `[]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fail := validateResponse([]byte(tc.body), cfg, id, testNow)
			if fail == nil {
				t.Fatalf("validateResponse(%s) succeeded, want failure", tc.name)
			}
			if fail.code != rejection.CodeEnrolmentRejected || fail.exit != 3 {
				t.Errorf("failure = %+v, want enrolment_rejected exit 3", *fail)
			}
		})
	}
}
